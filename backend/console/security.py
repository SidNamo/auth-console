import base64
import hashlib
import hmac
import os
import secrets


def _password_iterations() -> int:
    value = os.getenv("PASSWORD_HASH_ITERATIONS")
    if value is None:
        return 210_000
    try:
        parsed = int(value)
    except ValueError:
        return 210_000
    return max(parsed, 100_000)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    iterations = _password_iterations()
    digest = hashlib.pbkdf2_hmac(
        "sha512",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        iterations,
    )
    encoded_digest = base64.b64encode(digest).decode("ascii")
    return f"pbkdf2_sha512${iterations}${salt}${encoded_digest}"


def verify_password(password: str, password_hash: str) -> bool:
    try:
        scheme, iterations_text, salt, expected_digest = password_hash.split("$", 3)
        iterations = int(iterations_text)
    except ValueError:
        return False

    if scheme != "pbkdf2_sha512":
        return False

    digest = hashlib.pbkdf2_hmac(
        "sha512",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        iterations,
    )
    actual_digest = base64.b64encode(digest).decode("ascii")
    return hmac.compare_digest(actual_digest, expected_digest)
