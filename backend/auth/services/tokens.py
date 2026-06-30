import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth.schemas import (
    RefreshRequest,
    RevokeRequest,
    RevokeResponse,
    TokenRequest,
    TokenResponse,
    VerifyRequest,
    VerifyResponse,
)
from auth.services.keys import get_active_signing_app_key, get_app_key_by_kid
from auth.services.settings import (
    get_access_token_expire_minutes,
    get_refresh_token_expire_days,
)
from models import App, Token
from utils import (
    create_access_token,
    create_refresh_token,
    get_jwt_header,
    hash_token,
    timezone_server_now,
    unix_now,
    verify_rs512_jwt,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GeneratedTokenPair:
    access_token: str
    refresh_token: str
    access_jti: str
    refresh_jti: str
    access_expires_at: datetime
    refresh_expires_at: datetime
    expires_in: int
    refresh_expires_in: int
    session_id: str

    def to_response(self) -> TokenResponse:
        return TokenResponse(
            access_token=self.access_token,
            refresh_token=self.refresh_token,
            expires_in=self.expires_in,
            refresh_expires_in=self.refresh_expires_in,
            session_id=self.session_id,
        )


async def generate_unique_jti(db: AsyncSession) -> str:
    while True:
        date_prefix = timezone_server_now().strftime("%Y%m%d")
        jti = f"{date_prefix}-{uuid.uuid4()}"
        result = await db.execute(select(Token).where(Token.jti == jti))
        if result.scalar_one_or_none() is None:
            return jti


async def revoke_active_tokens(
    db: AsyncSession,
    *,
    app_uid: int,
    unique_key: str,
    session_id: str,
    now: datetime,
) -> int:
    result = await db.execute(
        update(Token)
        .where(
            Token.app_uid == app_uid,
            Token.unique_key == unique_key,
            Token.session_id == session_id,
            Token.revoked.is_(False),
            Token.expired_at > now,
        )
        .values(revoked=True)
    )
    return result.rowcount or 0


async def revoke_tokens_by_unique_key(
    db: AsyncSession,
    *,
    app_uid: int,
    unique_key: str,
    now: datetime,
) -> int:
    result = await db.execute(
        update(Token)
        .where(
            Token.app_uid == app_uid,
            Token.unique_key == unique_key,
            Token.revoked.is_(False),
            Token.expired_at > now,
        )
        .values(revoked=True)
    )
    return result.rowcount or 0


async def revoke_tokens_by_app(
    db: AsyncSession,
    *,
    app_uid: int,
    now: datetime,
) -> int:
    result = await db.execute(
        update(Token)
        .where(
            Token.app_uid == app_uid,
            Token.revoked.is_(False),
            Token.expired_at > now,
        )
        .values(revoked=True)
    )
    return result.rowcount or 0


async def revoke_tokens_by_unique_key_and_session(
    db: AsyncSession,
    *,
    app_uid: int,
    unique_key: str,
    session_id: str,
    now: datetime,
) -> int:
    result = await db.execute(
        update(Token)
        .where(
            Token.app_uid == app_uid,
            Token.unique_key == unique_key,
            Token.session_id == session_id,
            Token.revoked.is_(False),
            Token.expired_at > now,
        )
        .values(revoked=True)
    )
    return result.rowcount or 0


async def insert_token(
    db: AsyncSession,
    *,
    app_uid: int,
    typ: str,
    unique_key: str,
    session_id: str,
    jti: str,
    token: str,
    meta: dict[str, Any] | None,
    created_at: datetime,
    expired_at: datetime,
) -> Token:
    row = Token(
        app_uid=app_uid,
        typ=typ,
        unique_key=unique_key,
        session_id=session_id,
        jti=jti,
        token_hash=hash_token(token),
        meta=meta,
        revoked=False,
        created_at=created_at,
        expired_at=expired_at,
    )
    db.add(row)
    return row


async def build_token_pair(
    db: AsyncSession,
    *,
    app: App,
    unique_key: str,
    session_id: str,
    now: datetime,
) -> GeneratedTokenPair:
    access_jti = await generate_unique_jti(db)
    refresh_jti = await generate_unique_jti(db)
    while refresh_jti == access_jti:
        refresh_jti = await generate_unique_jti(db)

    access_minutes = get_access_token_expire_minutes(app)
    refresh_days = get_refresh_token_expire_days(app)
    access_expires_at = now + timedelta(minutes=access_minutes)
    refresh_expires_at = now + timedelta(days=refresh_days)

    app_key = await get_active_signing_app_key(db, app_uid=app.uid, now=now)
    if app_key is None:
        logger.error("[AUTH] No active RS512 signing key client_id=%s", app.client_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="No active signing key",
        )

    access_token = create_access_token(
        client_id=app.client_id,
        unique_key=unique_key,
        session_id=session_id,
        jti=access_jti,
        expires_at=access_expires_at,
        private_key=app_key.private_key,
        kid=app_key.kid,
    )
    refresh_token = create_refresh_token(
        client_id=app.client_id,
        unique_key=unique_key,
        session_id=session_id,
        jti=refresh_jti,
        expires_at=refresh_expires_at,
        private_key=app_key.private_key,
        kid=app_key.kid,
    )

    return GeneratedTokenPair(
        access_token=access_token,
        refresh_token=refresh_token,
        access_jti=access_jti,
        refresh_jti=refresh_jti,
        access_expires_at=access_expires_at,
        refresh_expires_at=refresh_expires_at,
        expires_in=access_minutes * 60,
        refresh_expires_in=refresh_days * 24 * 60 * 60,
        session_id=session_id,
    )


async def store_token_pair(
    db: AsyncSession,
    *,
    app: App,
    unique_key: str,
    pair: GeneratedTokenPair,
    meta: dict[str, Any] | None,
    now: datetime,
) -> None:
    await insert_token(
        db,
        app_uid=app.uid,
        typ="access",
        unique_key=unique_key,
        session_id=pair.session_id,
        jti=pair.access_jti,
        token=pair.access_token,
        meta=meta,
        created_at=now,
        expired_at=pair.access_expires_at,
    )
    await insert_token(
        db,
        app_uid=app.uid,
        typ="refresh",
        unique_key=unique_key,
        session_id=pair.session_id,
        jti=pair.refresh_jti,
        token=pair.refresh_token,
        meta=meta,
        created_at=now,
        expired_at=pair.refresh_expires_at,
    )


async def issue_token(
    db: AsyncSession,
    *,
    app: App,
    payload: TokenRequest,
    request_ip: str | None,
) -> TokenResponse:
    session_id = payload.session_id or secrets.token_urlsafe(32)
    now = timezone_server_now()

    meta = dict(payload.meta or {})
    if request_ip:
        meta.setdefault("request_ip", request_ip)

    pair = await build_token_pair(
        db,
        app=app,
        unique_key=payload.unique_key,
        session_id=session_id,
        now=now,
    )

    revoked_count = await revoke_active_tokens(
        db,
        app_uid=app.uid,
        unique_key=payload.unique_key,
        session_id=session_id,
        now=now,
    )
    if revoked_count:
        logger.info(
            "[AUTH] Revoked active tokens before issuing new tokens client_id=%s unique_key=%s session_id=%s count=%s",
            app.client_id,
            payload.unique_key,
            session_id,
            revoked_count,
        )

    await store_token_pair(
        db,
        app=app,
        unique_key=payload.unique_key,
        pair=pair,
        meta=meta or None,
        now=now,
    )

    logger.info(
        "[AUTH] Issued token client_id=%s unique_key=%s session_id=%s request_ip=%s",
        app.client_id,
        payload.unique_key,
        session_id,
        request_ip,
    )

    return pair.to_response()


def raise_invalid_refresh_token() -> None:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid refresh token",
    )


def raise_invalid_verify_token() -> None:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid token",
    )


def validate_token_claims(
    payload: dict[str, Any],
    *,
    client_id: str,
    expected_typ: str,
) -> tuple[str, str, str, int, int]:
    unique_key = payload.get("unique_key")
    session_id = payload.get("session_id")
    jti = payload.get("jti")
    sub = payload.get("sub")
    iat = payload.get("iat")
    exp = payload.get("exp")

    if (
        payload.get("iss") != "auth-server"
        or payload.get("aud") != client_id
        or payload.get("typ") != expected_typ
        or not isinstance(unique_key, str)
        or not unique_key
        or not isinstance(session_id, str)
        or not session_id
        or not isinstance(jti, str)
        or not jti
        or sub != unique_key
        or not isinstance(iat, int)
        or not isinstance(exp, int)
    ):
        raise ValueError("Invalid token claims")

    return unique_key, session_id, jti, iat, exp


async def revoke_tokens_after_inactive_reuse(
    db: AsyncSession,
    *,
    app: App,
    unique_key: str,
    reason: str,
    jti: str | None = None,
) -> int:
    revoked_count = await revoke_tokens_by_unique_key(
        db,
        app_uid=app.uid,
        unique_key=unique_key,
        now=timezone_server_now(),
    )
    logger.warning(
        "[AUTH] Revoked all tokens after inactive token reuse client_id=%s unique_key=%s jti=%s reason=%s count=%s",
        app.client_id,
        unique_key,
        jti,
        reason,
        revoked_count,
    )
    return revoked_count


async def decode_and_validate_token(
    db: AsyncSession,
    *,
    app: App,
    token: str,
    expected_typ: str,
    invalid_handler,
) -> tuple[str, str, str, int, int]:
    now = timezone_server_now()
    try:
        token_header = get_jwt_header(token)
    except ValueError as exc:
        logger.warning(
            "[AUTH] Invalid %s token header client_id=%s error=%s",
            expected_typ,
            app.client_id,
            exc,
        )
        invalid_handler()

    kid = token_header.get("kid")
    if not isinstance(kid, str) or not kid:
        logger.warning("[AUTH] Missing %s token kid client_id=%s", expected_typ, app.client_id)
        invalid_handler()

    app_key = await get_app_key_by_kid(db, app_uid=app.uid, kid=kid, now=now)
    if app_key is None:
        logger.warning(
            "[AUTH] %s token key not found client_id=%s kid=%s",
            expected_typ.title(),
            app.client_id,
            kid,
        )
        invalid_handler()

    try:
        token_payload = verify_rs512_jwt(
            token=token,
            public_key_pem=app_key.public_key,
            verify_exp=False,
        )
    except ValueError as exc:
        logger.warning(
            "[AUTH] Invalid %s token signature client_id=%s kid=%s error=%s",
            expected_typ,
            app.client_id,
            kid,
            exc,
        )
        invalid_handler()

    try:
        return validate_token_claims(
            token_payload,
            client_id=app.client_id,
            expected_typ=expected_typ,
        )
    except ValueError as exc:
        logger.warning(
            "[AUTH] Invalid %s token claims client_id=%s error=%s",
            expected_typ,
            app.client_id,
            exc,
        )
        invalid_handler()

    raise AssertionError("unreachable")


async def refresh_token(
    db: AsyncSession,
    *,
    app: App,
    payload: RefreshRequest,
    request_ip: str | None,
) -> TokenResponse:
    now = timezone_server_now()
    unique_key, session_id, jti, _iat, exp = await decode_and_validate_token(
        db,
        app=app,
        token=payload.refresh_token,
        expected_typ="refresh",
        invalid_handler=raise_invalid_refresh_token,
    )

    if exp <= unix_now():
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="jwt_expired",
        )
        raise_invalid_refresh_token()

    result = await db.execute(
        select(Token)
        .where(
            Token.jti == jti,
            Token.app_uid == app.uid,
            Token.typ == "refresh",
            Token.unique_key == unique_key,
            Token.session_id == session_id,
        )
        .with_for_update()
    )
    stored_token = result.scalar_one_or_none()
    if stored_token is not None and stored_token.revoked:
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="db_revoked",
        )
        raise_invalid_refresh_token()

    if stored_token is not None and stored_token.expired_at <= now:
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="db_expired",
        )
        raise_invalid_refresh_token()

    if stored_token is None or stored_token.token_hash != hash_token(payload.refresh_token):
        logger.warning(
            "[AUTH] Refresh token is not active client_id=%s unique_key=%s session_id=%s jti=%s",
            app.client_id,
            unique_key,
            session_id,
            jti,
        )
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="db_missing_or_hash_mismatch",
        )
        raise_invalid_refresh_token()

    meta = dict(payload.meta or {})
    if request_ip:
        meta.setdefault("request_ip", request_ip)

    pair = await build_token_pair(
        db,
        app=app,
        unique_key=unique_key,
        session_id=session_id,
        now=now,
    )

    revoked_count = await revoke_active_tokens(
        db,
        app_uid=app.uid,
        unique_key=unique_key,
        session_id=session_id,
        now=now,
    )
    await store_token_pair(
        db,
        app=app,
        unique_key=unique_key,
        pair=pair,
        meta=meta or None,
        now=now,
    )

    logger.info(
        "[AUTH] Refreshed token client_id=%s unique_key=%s session_id=%s request_ip=%s revoked_count=%s",
        app.client_id,
        unique_key,
        session_id,
        request_ip,
        revoked_count,
    )

    return pair.to_response()


async def revoke_token(
    db: AsyncSession,
    *,
    app: App,
    payload: RevokeRequest,
    request_ip: str | None,
) -> RevokeResponse:
    if payload.session_id and not payload.unique_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="session_id requires unique_key",
        )

    if payload.unique_key and payload.session_id:
        now = timezone_server_now()
        revoked_count = await revoke_tokens_by_unique_key_and_session(
            db,
            app_uid=app.uid,
            unique_key=payload.unique_key,
            session_id=payload.session_id,
            now=now,
        )
        scope = "session"
    elif payload.unique_key:
        now = timezone_server_now()
        revoked_count = await revoke_tokens_by_unique_key(
            db,
            app_uid=app.uid,
            unique_key=payload.unique_key,
            now=now,
        )
        scope = "user"
    else:
        now = timezone_server_now()
        revoked_count = await revoke_tokens_by_app(
            db,
            app_uid=app.uid,
            now=now,
        )
        scope = "app"

    logger.info(
        "[AUTH] Revoked tokens client_id=%s unique_key=%s session_id=%s scope=%s request_ip=%s count=%s",
        app.client_id,
        payload.unique_key,
        payload.session_id,
        scope,
        request_ip,
        revoked_count,
    )

    return RevokeResponse(
        client_id=app.client_id,
        unique_key=payload.unique_key,
        session_id=payload.session_id,
        scope=scope,
        revoked_count=revoked_count,
    )


async def verify_token(
    db: AsyncSession,
    *,
    app: App,
    payload: VerifyRequest,
    request_ip: str | None,
) -> VerifyResponse:
    now = timezone_server_now()
    unique_key, session_id, jti, iat, exp = await decode_and_validate_token(
        db,
        app=app,
        token=payload.token,
        expected_typ="access",
        invalid_handler=raise_invalid_verify_token,
    )

    if exp <= unix_now():
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="jwt_expired",
        )
        raise_invalid_verify_token()

    result = await db.execute(
        select(Token).where(
            Token.jti == jti,
            Token.app_uid == app.uid,
            Token.typ == "access",
            Token.unique_key == unique_key,
            Token.session_id == session_id,
        )
    )
    stored_token = result.scalar_one_or_none()
    if stored_token is not None and stored_token.revoked:
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="db_revoked",
        )
        raise_invalid_verify_token()

    if stored_token is not None and stored_token.expired_at <= now:
        await revoke_tokens_after_inactive_reuse(
            db,
            app=app,
            unique_key=unique_key,
            jti=jti,
            reason="db_expired",
        )
        raise_invalid_verify_token()

    if stored_token is None or stored_token.token_hash != hash_token(payload.token):
        logger.warning(
            "[AUTH] Access token is not active client_id=%s unique_key=%s session_id=%s jti=%s",
            app.client_id,
            unique_key,
            session_id,
            jti,
        )
        raise_invalid_verify_token()

    logger.info(
        "[AUTH] Verified token client_id=%s unique_key=%s session_id=%s request_ip=%s",
        app.client_id,
        unique_key,
        session_id,
        request_ip,
    )

    return VerifyResponse(
        client_id=app.client_id,
        unique_key=unique_key,
        session_id=session_id,
        jti=jti,
        typ="access",
        iat=iat,
        exp=exp,
    )
