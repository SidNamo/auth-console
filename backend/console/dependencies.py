import logging

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.services.tokens import decode_and_validate_token
from console.services import (
    ConsolePrincipal,
    get_console_app,
    parse_console_unique_key,
)
from db import get_db
from models import Token, User
from utils import hash_token, timezone_server_now, unix_now

logger = logging.getLogger(__name__)


def raise_invalid_console_token() -> None:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid console token",
    )


async def get_current_console_user(
    authorization: str | None = Header(default=None, alias="Authorization"),
    db: AsyncSession = Depends(get_db),
) -> ConsolePrincipal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )

    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise_invalid_console_token()

    app = await get_console_app(db)
    unique_key, session_id, jti, _iat, exp = await decode_and_validate_token(
        db,
        app=app,
        token=token,
        expected_typ="access",
        invalid_handler=raise_invalid_console_token,
    )

    if exp <= unix_now():
        raise_invalid_console_token()

    now = timezone_server_now()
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
    if (
        stored_token is None
        or stored_token.revoked
        or stored_token.expired_at <= now
        or stored_token.token_hash != hash_token(token)
    ):
        logger.warning(
            "[CONSOLE] Inactive console token app_uid=%s unique_key=%s session_id=%s jti=%s",
            app.uid,
            unique_key,
            session_id,
            jti,
        )
        raise_invalid_console_token()

    user_uid = parse_console_unique_key(unique_key)
    if user_uid is None:
        raise_invalid_console_token()

    user_result = await db.execute(select(User).where(User.uid == user_uid))
    user = user_result.scalar_one_or_none()
    if user is None:
        raise_invalid_console_token()

    return ConsolePrincipal(
        user=user,
        console_app=app,
        unique_key=unique_key,
        session_id=session_id,
    )
