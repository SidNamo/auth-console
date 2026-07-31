import logging
import secrets
from dataclasses import dataclass
from datetime import timedelta

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.schemas import RefreshRequest, TokenResponse
from auth.services.keys import (
    app_key_response,
    expire_app_key,
    generate_unique_kid,
    rotate_app_key,
)
from auth.services.settings import (
    get_access_token_expire_minutes,
    get_refresh_token_expire_days,
)
from auth.services.tokens import (
    decode_and_validate_token,
    refresh_token,
    revoke_tokens_by_app,
    revoke_tokens_by_unique_key,
    revoke_tokens_by_unique_key_and_session,
)
from console.schemas import (
    AdminRemoveResponse,
    AppMemberResponse,
    AppResponse,
    ConsoleConfigResponse,
    ConsoleRefreshRequest,
    ConsoleLogoutResponse,
    ConsoleSessionRevokeRequest,
    ConsoleTokenRevokeResponse,
    LoginRequest,
    SignupRequest,
    UsageResponse,
    UsagePointResponse,
    AppUsageResponse,
    TokenListResponse,
    TokenRowResponse,
    UserResponse,
)
from console.security import hash_password, verify_password
from models import App, AppKey, AppUser, Token, User
from utils import (
    env_int,
    generate_rsa_key_pair,
    get_timezone,
    is_timestamp_valid,
    timezone_server_now,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ConsolePrincipal:
    user: User
    console_app: App
    unique_key: str
    session_id: str


def console_app_uid() -> int:
    return env_int("CONSOLE_APP_UID", 1)


def console_unique_key(user_uid: int) -> str:
    return f"user:{user_uid}"


def parse_console_unique_key(unique_key: str) -> int | None:
    if not unique_key.startswith("user:"):
        return None
    try:
        return int(unique_key.removeprefix("user:"))
    except ValueError:
        return None


def validate_request_timestamp(timestamp: int) -> None:
    if not is_timestamp_valid(timestamp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Request timestamp is outside the allowed window",
        )


async def get_console_app(db: AsyncSession) -> App:
    result = await db.execute(select(App).where(App.uid == console_app_uid()))
    app = result.scalar_one_or_none()
    if app is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Console app is not configured",
        )
    return app


async def get_console_config(db: AsyncSession) -> ConsoleConfigResponse:
    await get_console_app(db)
    return ConsoleConfigResponse(timezone=get_timezone().key)


def user_response(user: User) -> UserResponse:
    return UserResponse(
        uid=user.uid,
        email=user.email,
        name=user.name,
        created_at=user.created_at,
    )


def app_response(
    *,
    app: App,
    is_admin: bool,
    client_secret: str | None = None,
) -> AppResponse:
    return AppResponse(
        uid=app.uid,
        name=app.name,
        client_id=app.client_id,
        client_secret=client_secret,
        allowed_ips=app.allowed_ips,
        access_token_expire_minutes=get_access_token_expire_minutes(app),
        refresh_token_expire_days=get_refresh_token_expire_days(app),
        created_at=app.created_at,
        updated_at=app.updated_at,
        is_admin=is_admin,
    )


async def _get_user_by_email(db: AsyncSession, *, email: str) -> User | None:
    result = await db.execute(select(User).where(User.email == email))
    return result.scalar_one_or_none()


async def signup(
    db: AsyncSession,
    *,
    payload: SignupRequest,
) -> UserResponse:
    validate_request_timestamp(payload.timestamp)
    existing = await _get_user_by_email(db, email=payload.email)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already exists",
        )

    now = timezone_server_now()
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        name=payload.name,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    await db.flush()

    logger.info("[CONSOLE] Signed up user_uid=%s email=%s", user.uid, user.email)
    return user_response(user)


async def login(
    db: AsyncSession,
    *,
    payload: LoginRequest,
) -> UserResponse:
    validate_request_timestamp(payload.timestamp)
    user = await _get_user_by_email(db, email=payload.email)
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    logger.info("[CONSOLE] Logged in user_uid=%s email=%s", user.uid, user.email)
    return user_response(user)


async def refresh_console_session(
    db: AsyncSession,
    *,
    payload: ConsoleRefreshRequest,
    request_ip: str | None,
) -> TokenResponse:
    validate_request_timestamp(payload.timestamp)
    app = await get_console_app(db)
    return await refresh_token(
        db,
        app=app,
        payload=RefreshRequest(
            refresh_token=payload.refresh_token,
            timestamp=payload.timestamp,
            meta={"actor": "console"},
        ),
        request_ip=request_ip,
    )


async def logout_console_session(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
) -> ConsoleLogoutResponse:
    now = timezone_server_now()
    revoked_count = await revoke_tokens_by_unique_key_and_session(
        db,
        app_uid=principal.console_app.uid,
        unique_key=principal.unique_key,
        session_id=principal.session_id,
        now=now,
    )
    logger.info(
        "[CONSOLE] Logged out user_uid=%s app_uid=%s unique_key=%s session_id=%s revoked_count=%s",
        principal.user.uid,
        principal.console_app.uid,
        principal.unique_key,
        principal.session_id,
        revoked_count,
    )
    return ConsoleLogoutResponse(
        app_uid=principal.console_app.uid,
        unique_key=principal.unique_key,
        session_id=principal.session_id,
        revoked_count=revoked_count,
    )


def raise_invalid_session_revoke_token() -> None:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid refresh token",
    )


async def revoke_console_user_sessions(
    db: AsyncSession,
    *,
    payload: ConsoleSessionRevokeRequest,
) -> ConsoleTokenRevokeResponse:
    validate_request_timestamp(payload.timestamp)
    app = await get_console_app(db)
    unique_key, _session_id, jti, _iat, _exp = await decode_and_validate_token(
        db,
        app=app,
        token=payload.refresh_token,
        expected_typ="refresh",
        invalid_handler=raise_invalid_session_revoke_token,
    )
    if parse_console_unique_key(unique_key) is None:
        raise_invalid_session_revoke_token()

    now = timezone_server_now()
    revoked_count = await revoke_tokens_by_unique_key(
        db,
        app_uid=app.uid,
        unique_key=unique_key,
        now=now,
    )
    logger.warning(
        "[CONSOLE] Revoked all console sessions app_uid=%s unique_key=%s refresh_jti=%s revoked_count=%s",
        app.uid,
        unique_key,
        jti,
        revoked_count,
    )
    return ConsoleTokenRevokeResponse(
        app_uid=app.uid,
        unique_key=unique_key,
        session_id=None,
        scope="user",
        revoked_count=revoked_count,
    )


async def generate_unique_client_id(db: AsyncSession) -> str:
    while True:
        client_id = secrets.token_hex(16)
        result = await db.execute(select(App).where(App.client_id == client_id))
        if result.scalar_one_or_none() is None:
            return client_id


def _normalize_allowed_ips(allowed_ips: list[str] | None) -> list[str] | None:
    if not allowed_ips:
        return None
    values = [value.strip() for value in allowed_ips if value.strip()]
    return values or None


async def create_app(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    name: str,
    allowed_ips: list[str] | None,
    access_token_expire_minutes: int | None,
    refresh_token_expire_days: int | None,
) -> AppResponse:
    now = timezone_server_now()
    client_id = await generate_unique_client_id(db)
    client_secret = secrets.token_urlsafe(64)
    app = App(
        name=name,
        client_id=client_id,
        client_secret=client_secret,
        allowed_ips=_normalize_allowed_ips(allowed_ips),
        access_token_expire_minutes=access_token_expire_minutes
        or env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 5),
        refresh_token_expire_days=refresh_token_expire_days
        or env_int("REFRESH_TOKEN_EXPIRE_DAYS", 15),
        created_at=now,
        updated_at=now,
    )
    db.add(app)
    await db.flush()

    db.add(
        AppUser(
            app_uid=app.uid,
            user_uid=principal.user.uid,
            is_admin=True,
            created_at=now,
            updated_at=now,
        )
    )

    private_key, public_key = generate_rsa_key_pair()
    kid = await generate_unique_kid(db, app_uid=app.uid)
    db.add(
        AppKey(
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
    )

    logger.info(
        "[CONSOLE] Created app app_uid=%s client_id=%s owner_user_uid=%s",
        app.uid,
        app.client_id,
        principal.user.uid,
    )
    return app_response(app=app, is_admin=True, client_secret=client_secret)


async def list_apps(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    q: str | None = None,
    limit: int = 100,
) -> list[AppResponse]:
    statement = (
        select(App, AppUser)
        .join(AppUser, AppUser.app_uid == App.uid)
        .where(AppUser.user_uid == principal.user.uid)
    )
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(or_(App.name.like(pattern), App.client_id.like(pattern)))
    statement = statement.order_by(App.created_at.desc(), App.uid.desc()).limit(
        min(max(limit, 1), 100)
    )

    result = await db.execute(statement)
    return [
        app_response(app=app, is_admin=membership.is_admin)
        for app, membership in result.all()
    ]


async def update_app(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    name: str | None,
    allowed_ips: list[str] | None,
    update_allowed_ips: bool,
    access_token_expire_minutes: int | None,
    refresh_token_expire_days: int | None,
) -> AppResponse:
    app, membership = await require_app_admin(
        db,
        principal=principal,
        app_uid=app_uid,
    )
    if name is not None:
        normalized_name = name.strip()
        if not normalized_name:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="App name is required",
            )
        app.name = normalized_name
    if update_allowed_ips:
        app.allowed_ips = _normalize_allowed_ips(allowed_ips)
    if access_token_expire_minutes is not None:
        app.access_token_expire_minutes = access_token_expire_minutes
    if refresh_token_expire_days is not None:
        app.refresh_token_expire_days = refresh_token_expire_days
    app.updated_at = timezone_server_now()

    logger.info(
        "[CONSOLE] Updated app app_uid=%s actor_user_uid=%s",
        app.uid,
        principal.user.uid,
    )
    await db.flush()
    return app_response(app=app, is_admin=membership.is_admin, client_secret=app.client_secret)


async def require_app_member(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
) -> tuple[App, AppUser]:
    result = await db.execute(
        select(App, AppUser)
        .join(AppUser, AppUser.app_uid == App.uid)
        .where(App.uid == app_uid, AppUser.user_uid == principal.user.uid)
    )
    row = result.first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="App not found",
        )
    app, membership = row
    return app, membership


async def require_app_admin(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
) -> tuple[App, AppUser]:
    app, membership = await require_app_member(
        db,
        principal=principal,
        app_uid=app_uid,
    )
    if not membership.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin permission required",
        )
    return app, membership


async def get_app(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
) -> AppResponse:
    app, membership = await require_app_member(
        db,
        principal=principal,
        app_uid=app_uid,
    )
    return app_response(
        app=app,
        is_admin=membership.is_admin,
        client_secret=app.client_secret if membership.is_admin else None,
    )


def member_response(*, user: User, membership: AppUser) -> AppMemberResponse:
    return AppMemberResponse(
        user_uid=user.uid,
        email=user.email,
        name=user.name,
        is_admin=membership.is_admin,
        created_at=membership.created_at,
    )


async def list_admins(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
) -> list[AppMemberResponse]:
    await require_app_member(db, principal=principal, app_uid=app_uid)
    result = await db.execute(
        select(User, AppUser)
        .join(AppUser, AppUser.user_uid == User.uid)
        .where(AppUser.app_uid == app_uid, AppUser.is_admin.is_(True))
        .order_by(User.email)
    )
    return [
        member_response(user=user, membership=membership)
        for user, membership in result.all()
    ]


async def add_admin(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    email: str,
) -> AppMemberResponse:
    await require_app_admin(db, principal=principal, app_uid=app_uid)
    target_user = await _get_user_by_email(db, email=email)
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    now = timezone_server_now()
    result = await db.execute(
        select(AppUser)
        .where(AppUser.app_uid == app_uid, AppUser.user_uid == target_user.uid)
        .with_for_update()
    )
    membership = result.scalar_one_or_none()
    if membership is None:
        membership = AppUser(
            app_uid=app_uid,
            user_uid=target_user.uid,
            is_admin=True,
            created_at=now,
            updated_at=now,
        )
        db.add(membership)
    else:
        membership.is_admin = True
        membership.updated_at = now

    logger.info(
        "[CONSOLE] Added admin app_uid=%s target_user_uid=%s actor_user_uid=%s",
        app_uid,
        target_user.uid,
        principal.user.uid,
    )
    await db.flush()
    return member_response(user=target_user, membership=membership)


async def remove_admin(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    user_uid: int,
) -> AdminRemoveResponse:
    await require_app_admin(db, principal=principal, app_uid=app_uid)
    result = await db.execute(
        select(AppUser)
        .where(AppUser.app_uid == app_uid, AppUser.user_uid == user_uid)
        .with_for_update()
    )
    membership = result.scalar_one_or_none()
    if membership is None or not membership.is_admin:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Admin not found",
        )

    count_result = await db.execute(
        select(func.count())
        .select_from(AppUser)
        .where(AppUser.app_uid == app_uid, AppUser.is_admin.is_(True))
    )
    if (count_result.scalar_one() or 0) <= 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one admin is required",
        )

    membership.is_admin = False
    membership.updated_at = timezone_server_now()
    logger.info(
        "[CONSOLE] Removed admin app_uid=%s target_user_uid=%s actor_user_uid=%s",
        app_uid,
        user_uid,
        principal.user.uid,
    )
    return AdminRemoveResponse(app_uid=app_uid, user_uid=user_uid, is_admin=False)


async def list_keys(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
):
    app, _membership = await require_app_member(
        db,
        principal=principal,
        app_uid=app_uid,
    )
    result = await db.execute(
        select(AppKey)
        .where(AppKey.app_uid == app_uid)
        .order_by(AppKey.created_at.desc(), AppKey.kid.desc())
    )
    return [
        app_key_response(app=app, app_key=app_key)
        for app_key in result.scalars().all()
    ]


async def rotate_key_for_app(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    request_ip: str | None,
):
    app, _membership = await require_app_admin(
        db,
        principal=principal,
        app_uid=app_uid,
    )
    return await rotate_app_key(db, app=app, request_ip=request_ip)


async def expire_key_for_app(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    kid: str,
    request_ip: str | None,
):
    app, _membership = await require_app_admin(
        db,
        principal=principal,
        app_uid=app_uid,
    )
    return await expire_app_key(db, app=app, kid=kid, request_ip=request_ip)


async def list_tokens(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    unique_key: str | None,
    session_id: str | None,
    typ: str | None,
    active_only: bool,
    limit: int,
) -> TokenListResponse:
    await require_app_member(db, principal=principal, app_uid=app_uid)
    now = timezone_server_now()
    statement = select(Token).where(Token.app_uid == app_uid)
    if unique_key:
        statement = statement.where(Token.unique_key == unique_key)
    if session_id:
        statement = statement.where(Token.session_id == session_id)
    if typ:
        statement = statement.where(Token.typ == typ)
    if active_only:
        statement = statement.where(Token.revoked.is_(False), Token.expired_at > now)
    statement = statement.order_by(Token.created_at.desc(), Token.jti.desc()).limit(
        min(max(limit, 1), 500)
    )
    result = await db.execute(statement)
    rows = list(result.scalars().all())
    items = [
        TokenRowResponse(
            app_uid=row.app_uid,
            typ=row.typ,
            unique_key=row.unique_key,
            session_id=row.session_id,
            jti=row.jti,
            meta=row.meta,
            revoked=row.revoked,
            created_at=row.created_at,
            expired_at=row.expired_at,
        )
        for row in rows
    ]
    return TokenListResponse(items=items, count=len(items))


async def list_recent_tokens(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int | None,
    q: str | None,
    typ: str | None,
    active_only: bool | None,
    limit: int,
) -> TokenListResponse:
    now = timezone_server_now()
    statement = (
        select(Token)
        .join(AppUser, AppUser.app_uid == Token.app_uid)
        .where(AppUser.user_uid == principal.user.uid)
    )
    if app_uid is not None:
        statement = statement.where(Token.app_uid == app_uid)
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(
            or_(
                Token.unique_key.like(pattern),
                Token.session_id.like(pattern),
                Token.jti.like(pattern),
            )
        )
    if typ:
        statement = statement.where(Token.typ == typ)
    if active_only is not None:
        if active_only:
            statement = statement.where(Token.revoked.is_(False), Token.expired_at > now)
        else:
            statement = statement.where(
                or_(Token.revoked.is_(True), Token.expired_at <= now)
            )

    statement = statement.order_by(Token.created_at.desc(), Token.jti.desc()).limit(
        min(max(limit, 1), 100)
    )
    result = await db.execute(statement)
    rows = list(result.scalars().all())
    return TokenListResponse(
        items=[
            TokenRowResponse(
                app_uid=row.app_uid,
                typ=row.typ,
                unique_key=row.unique_key,
                session_id=row.session_id,
                jti=row.jti,
                meta=row.meta,
                revoked=row.revoked,
                created_at=row.created_at,
                expired_at=row.expired_at,
            )
            for row in rows
        ],
        count=len(rows),
    )


def _usage_window(bucket: str) -> tuple[str, timedelta]:
    if bucket == "month":
        return "%Y-%m", timedelta(days=366)
    if bucket == "day":
        return "%Y-%m-%d", timedelta(days=30)
    if bucket == "hour":
        return "%Y-%m-%d %H:00", timedelta(hours=24)
    if bucket == "minute":
        return "%Y-%m-%d %H:%i", timedelta(hours=1)
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="bucket must be one of month, day, hour, minute",
    )


def _shift_month(value, offset: int):
    month_index = value.year * 12 + value.month - 1 + offset
    year = month_index // 12
    month = month_index % 12 + 1
    return value.replace(year=year, month=month)


def _usage_bucket_series(bucket: str, now) -> list[str]:
    if bucket == "month":
        base = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return [_shift_month(base, -offset).strftime("%Y-%m") for offset in range(11, -1, -1)]
    if bucket == "day":
        base = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return [(base - timedelta(days=offset)).strftime("%Y-%m-%d") for offset in range(29, -1, -1)]
    if bucket == "hour":
        base = now.replace(minute=0, second=0, microsecond=0)
        return [(base - timedelta(hours=offset)).strftime("%Y-%m-%d %H:00") for offset in range(24, -1, -1)]
    if bucket == "minute":
        base = now.replace(second=0, microsecond=0)
        return [(base - timedelta(minutes=offset)).strftime("%Y-%m-%d %H:%M") for offset in range(60, -1, -1)]
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="bucket must be one of month, day, hour, minute",
    )


async def list_usage(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    bucket: str,
) -> UsageResponse:
    date_format, window = _usage_window(bucket)
    apps = await list_apps(db, principal=principal, limit=100)
    app_ids = [app.uid for app in apps]
    if not app_ids:
        return UsageResponse(bucket=bucket, items=[])

    now = timezone_server_now()
    started_at = now - window
    bucket_series = _usage_bucket_series(bucket, now)
    bucket_expr = func.date_format(Token.created_at, date_format).label("bucket")
    result = await db.execute(
        select(Token.app_uid, bucket_expr, func.count().label("count"))
        .where(
            Token.app_uid.in_(app_ids),
            Token.typ == "access",
            Token.created_at >= started_at,
        )
        .group_by(Token.app_uid, bucket_expr)
        .order_by(bucket_expr)
    )

    counts_by_app: dict[int, dict[str, int]] = {app_uid: {} for app_uid in app_ids}
    for app_uid, bucket_value, count in result.all():
        counts_by_app.setdefault(app_uid, {})[str(bucket_value)] = int(count or 0)

    items = []
    for app in apps:
        app_counts = counts_by_app.get(app.uid, {})
        points = [
            UsagePointResponse(bucket=bucket_value, count=app_counts.get(bucket_value, 0))
            for bucket_value in bucket_series
        ]
        items.append(
            AppUsageResponse(
                app_uid=app.uid,
                name=app.name,
                client_id=app.client_id,
                total=sum(point.count for point in points),
                points=points,
            )
        )

    return UsageResponse(bucket=bucket, items=items)


async def revoke_tokens_for_app(
    db: AsyncSession,
    *,
    principal: ConsolePrincipal,
    app_uid: int,
    unique_key: str | None,
    session_id: str | None,
) -> ConsoleTokenRevokeResponse:
    await require_app_admin(db, principal=principal, app_uid=app_uid)
    if session_id and not unique_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="session_id requires unique_key",
        )

    now = timezone_server_now()
    if unique_key and session_id:
        revoked_count = await revoke_tokens_by_unique_key_and_session(
            db,
            app_uid=app_uid,
            unique_key=unique_key,
            session_id=session_id,
            now=now,
        )
        scope = "session"
    elif unique_key:
        revoked_count = await revoke_tokens_by_unique_key(
            db,
            app_uid=app_uid,
            unique_key=unique_key,
            now=now,
        )
        scope = "user"
    else:
        revoked_count = await revoke_tokens_by_app(db, app_uid=app_uid, now=now)
        scope = "app"

    logger.info(
        "[CONSOLE] Revoked tokens app_uid=%s unique_key=%s session_id=%s scope=%s actor_user_uid=%s count=%s",
        app_uid,
        unique_key,
        session_id,
        scope,
        principal.user.uid,
        revoked_count,
    )
    return ConsoleTokenRevokeResponse(
        app_uid=app_uid,
        unique_key=unique_key,
        session_id=session_id,
        scope=scope,
        revoked_count=revoked_count,
    )
