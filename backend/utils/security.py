import base64
import hashlib
import hmac
import ipaddress
import json
import os
from datetime import datetime
from typing import Any

from fastapi import Request
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from utils.timezone import server_now, unix_now, unix_timestamp


def timezone_server_now() -> datetime:
    return server_now()


def env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def hash_token(token: str) -> str:
    return hashlib.sha512(token.encode("utf-8")).hexdigest()


def is_timestamp_valid(timestamp: int, *, window_seconds: int = 300) -> bool:
    now = unix_now()
    return abs(now - timestamp) <= window_seconds


def sign_body(*, body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha512).hexdigest()


def verify_body_signature(
    *,
    body: bytes,
    signature: str | None,
    secret: str | None,
) -> bool:
    if not signature or not secret:
        return False

    normalized_signature = signature.removeprefix("sha512=").strip()
    expected_signature = sign_body(body=body, secret=secret)
    return hmac.compare_digest(normalized_signature, expected_signature)


def parse_allowed_ips(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = [value]
    if isinstance(value, list):
        return {str(item).strip() for item in value if str(item).strip()}
    return set()


def is_ip_allowed(request_ip: str | None, allowed_ips: set[str]) -> bool:
    if not allowed_ips:
        return True
    if not request_ip:
        return False

    request_ip = request_ip.strip()
    try:
        request_address = ipaddress.ip_address(request_ip)
    except ValueError:
        return request_ip in allowed_ips

    for allowed_ip in allowed_ips:
        if "/" in allowed_ip:
            try:
                if request_address in ipaddress.ip_network(allowed_ip, strict=False):
                    return True
            except ValueError:
                continue
        else:
            try:
                if request_address == ipaddress.ip_address(allowed_ip):
                    return True
            except ValueError:
                if request_ip == allowed_ip:
                    return True
    return False


def get_request_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _base64url_decode(data: str) -> bytes:
    padding_length = (-len(data)) % 4
    return base64.urlsafe_b64decode(data + ("=" * padding_length))


def _decode_jwt_json(part: str) -> dict[str, Any]:
    try:
        value = json.loads(_base64url_decode(part).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Invalid JWT encoding") from exc
    if not isinstance(value, dict):
        raise ValueError("Invalid JWT JSON object")
    return value


def get_jwt_header(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")
    return _decode_jwt_json(parts[0])


def _sign_rs512(message: bytes, private_key_pem: str) -> str:
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"),
        password=None,
        backend=default_backend(),
    )
    signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA512())
    return _base64url(signature)


def generate_rsa_key_pair(*, key_size: int = 2048) -> tuple[str, str]:
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend(),
    )
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_key_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_key_pem, public_key_pem


def verify_rs512_jwt(
    *,
    token: str,
    public_key_pem: str,
    verify_exp: bool = True,
) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")

    header = _decode_jwt_json(parts[0])
    if header.get("alg") != "RS512":
        raise ValueError("Invalid JWT algorithm")

    try:
        signature = _base64url_decode(parts[2])
    except ValueError as exc:
        raise ValueError("Invalid JWT signature encoding") from exc

    public_key = serialization.load_pem_public_key(
        public_key_pem.encode("utf-8"),
        backend=default_backend(),
    )
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Public key must be an RSA public key")

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA512())
    except InvalidSignature as exc:
        raise ValueError("Invalid JWT signature") from exc

    payload = _decode_jwt_json(parts[1])
    exp = payload.get("exp")
    if verify_exp and (not isinstance(exp, int) or exp < unix_now()):
        raise ValueError("JWT expired")

    return payload


def _base64url_uint(value: int) -> str:
    value_bytes = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return _base64url(value_bytes)


def public_key_to_jwk(*, public_key_pem: str, kid: str, alg: str = "RS512") -> dict[str, str]:
    public_key = serialization.load_pem_public_key(
        public_key_pem.encode("utf-8"),
        backend=default_backend(),
    )
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Public key must be an RSA public key")

    numbers = public_key.public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": alg,
        "kid": kid,
        "n": _base64url_uint(numbers.n),
        "e": _base64url_uint(numbers.e),
    }


def create_jwt(
    *,
    client_id: str,
    unique_key: str,
    session_id: str,
    jti: str,
    typ: str,
    expires_at: datetime,
    private_key: str,
    kid: str,
) -> str:
    now = timezone_server_now()
    header = {"alg": "RS512", "typ": "JWT", "kid": kid}
    payload = {
        "iss": "auth-server",
        "aud": client_id,
        "sub": unique_key,
        "session_id": session_id,
        "jti": jti,
        "iat": unix_timestamp(now),
        "exp": unix_timestamp(expires_at),
        "typ": typ,
        "unique_key": unique_key,
    }

    encoded_header = _base64url(
        json.dumps(header, separators=(",", ":")).encode("utf-8")
    )
    encoded_payload = _base64url(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    message = f"{encoded_header}.{encoded_payload}".encode("ascii")
    signature = _sign_rs512(message, private_key)
    return f"{encoded_header}.{encoded_payload}.{signature}"


def create_access_token(
    *,
    client_id: str,
    unique_key: str,
    session_id: str,
    jti: str,
    expires_at: datetime,
    private_key: str,
    kid: str,
) -> str:
    return create_jwt(
        client_id=client_id,
        unique_key=unique_key,
        session_id=session_id,
        jti=jti,
        typ="access",
        expires_at=expires_at,
        private_key=private_key,
        kid=kid,
    )


def create_refresh_token(
    *,
    client_id: str,
    unique_key: str,
    session_id: str,
    jti: str,
    expires_at: datetime,
    private_key: str,
    kid: str,
) -> str:
    return create_jwt(
        client_id=client_id,
        unique_key=unique_key,
        session_id=session_id,
        jti=jti,
        typ="refresh",
        expires_at=expires_at,
        private_key=private_key,
        kid=kid,
    )
