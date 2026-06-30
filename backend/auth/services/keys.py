import logging
import uuid
from datetime import timedelta

from fastapi import HTTPException, status
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth.schemas import AppKeyResponse, KeyExpireResponse, KeyRotateResponse
from auth.services.settings import (
    get_access_token_expire_minutes,
    get_refresh_token_expire_days,
)
from models import App, AppKey
from utils import generate_rsa_key_pair, public_key_to_jwk, timezone_server_now

logger = logging.getLogger(__name__)


async def get_active_signing_app_key(
    db: AsyncSession,
    *,
    app_uid: int,
    now,
) -> AppKey | None:
    result = await db.execute(
        select(AppKey)
        .where(
            AppKey.app_uid == app_uid,
            AppKey.alg == "RS512",
            AppKey.use == "sig",
            AppKey.signing_enabled.is_(True),
            or_(AppKey.expired_at.is_(None), AppKey.expired_at > now),
        )
        .order_by(AppKey.created_at.desc(), AppKey.kid.desc())
        .limit(1)
    )
    return result.scalar_one_or_none()


async def get_app_key_by_kid(
    db: AsyncSession,
    *,
    app_uid: int,
    kid: str,
    now,
) -> AppKey | None:
    result = await db.execute(
        select(AppKey)
        .where(
            AppKey.app_uid == app_uid,
            AppKey.kid == kid,
            AppKey.alg == "RS512",
            AppKey.use == "sig",
            or_(AppKey.expired_at.is_(None), AppKey.expired_at > now),
        )
        .limit(1)
    )
    return result.scalar_one_or_none()


async def get_app_key_by_kid_any_status(
    db: AsyncSession,
    *,
    app_uid: int,
    kid: str,
) -> AppKey | None:
    result = await db.execute(
        select(AppKey)
        .where(
            AppKey.app_uid == app_uid,
            AppKey.kid == kid,
            AppKey.alg == "RS512",
            AppKey.use == "sig",
        )
        .limit(1)
    )
    return result.scalar_one_or_none()


async def get_active_app_keys(
    db: AsyncSession,
    *,
    app_uid: int,
    now,
) -> list[AppKey]:
    result = await db.execute(
        select(AppKey)
        .where(
            AppKey.app_uid == app_uid,
            AppKey.alg == "RS512",
            AppKey.use == "sig",
            or_(AppKey.expired_at.is_(None), AppKey.expired_at > now),
        )
        .order_by(AppKey.created_at.desc(), AppKey.kid.desc())
    )
    return list(result.scalars().all())


def app_key_response(*, app: App, app_key: AppKey) -> AppKeyResponse:
    return AppKeyResponse(
        client_id=app.client_id,
        kid=app_key.kid,
        alg=app_key.alg,
        use=app_key.use,
        signing_enabled=app_key.signing_enabled,
        created_at=app_key.created_at,
        expired_at=app_key.expired_at,
    )


async def generate_unique_kid(db: AsyncSession, *, app_uid: int) -> str:
    while True:
        date_prefix = timezone_server_now().strftime("%Y%m%d")
        kid = f"{date_prefix}-{uuid.uuid4()}"
        result = await db.execute(
            select(AppKey).where(AppKey.app_uid == app_uid, AppKey.kid == kid)
        )
        if result.scalar_one_or_none() is None:
            return kid


async def rotate_app_key(
    db: AsyncSession,
    *,
    app: App,
    request_ip: str | None,
) -> KeyRotateResponse:
    now = timezone_server_now()
    refresh_days = get_refresh_token_expire_days(app)
    access_minutes = get_access_token_expire_minutes(app)
    old_keys_expired_at = now + timedelta(days=refresh_days)

    private_key, public_key = generate_rsa_key_pair()

    await db.execute(select(App).where(App.uid == app.uid).with_for_update())

    result = await db.execute(
        update(AppKey)
        .where(
            AppKey.app_uid == app.uid,
            AppKey.alg == "RS512",
            AppKey.use == "sig",
            AppKey.signing_enabled.is_(True),
            or_(AppKey.expired_at.is_(None), AppKey.expired_at > now),
        )
        .values(signing_enabled=False, expired_at=old_keys_expired_at)
    )
    scheduled_old_key_count = result.rowcount or 0

    kid = await generate_unique_kid(db, app_uid=app.uid)
    app_key = AppKey(
        app_uid=app.uid,
        kid=kid,
        alg="RS512",
        use="sig",
        signing_enabled=True,
        public_key=public_key,
        private_key=private_key,
        created_at=now,
        expired_at=None,
    )
    db.add(app_key)

    logger.info(
        "[AUTH] Rotated app key client_id=%s kid=%s old_keys_expired_at=%s scheduled_old_key_count=%s request_ip=%s",
        app.client_id,
        kid,
        old_keys_expired_at,
        scheduled_old_key_count,
        request_ip,
    )

    return KeyRotateResponse(
        key=app_key_response(app=app, app_key=app_key),
        old_keys_expired_at=old_keys_expired_at,
        scheduled_old_key_count=scheduled_old_key_count,
        access_token_expire_minutes=access_minutes,
        refresh_token_expire_days=refresh_days,
    )


async def expire_app_key(
    db: AsyncSession,
    *,
    app: App,
    kid: str,
    request_ip: str | None,
) -> KeyExpireResponse:
    app_key = await get_app_key_by_kid_any_status(
        db,
        app_uid=app.uid,
        kid=kid,
    )
    if app_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="App key not found",
        )

    now = timezone_server_now()
    was_active = (
        app_key.signing_enabled
        or app_key.expired_at is None
        or app_key.expired_at > now
    )
    app_key.signing_enabled = False
    app_key.expired_at = now

    logger.info(
        "[AUTH] Expired app key client_id=%s kid=%s request_ip=%s was_active=%s",
        app.client_id,
        kid,
        request_ip,
        was_active,
    )

    return KeyExpireResponse(
        key=app_key_response(app=app, app_key=app_key),
        expired_key_count=1 if was_active else 0,
    )


async def jwks_for_app(db: AsyncSession, *, app: App) -> dict[str, list[dict[str, str]]]:
    now = timezone_server_now()
    app_keys = await get_active_app_keys(db, app_uid=app.uid, now=now)
    keys = []
    for app_key in app_keys:
        try:
            keys.append(
                public_key_to_jwk(
                    public_key_pem=app_key.public_key,
                    kid=app_key.kid,
                    alg=app_key.alg,
                )
            )
        except ValueError as exc:
            logger.error(
                "[AUTH] Invalid public key in app_key client_id=%s kid=%s error=%s",
                app.client_id,
                app_key.kid,
                exc,
            )

    return {"keys": keys}
