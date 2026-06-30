from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from auth.schemas import AppKeyResponse, KeyExpireResponse, KeyRotateResponse, TokenResponse
from console.dependencies import get_current_console_user
from console.schemas import (
    AdminAddRequest,
    AdminRemoveResponse,
    AppCreateRequest,
    AppMemberResponse,
    AppResponse,
    AppUpdateRequest,
    ConsoleConfigResponse,
    ConsoleKeyExpireRequest,
    ConsoleKeyRotateRequest,
    ConsoleLogoutResponse,
    ConsoleRefreshRequest,
    ConsoleSessionRevokeRequest,
    ConsoleTokenRevokeRequest,
    ConsoleTokenRevokeResponse,
    LoginRequest,
    SignupRequest,
    TimestampBody,
    TokenListResponse,
    UsageResponse,
    UserResponse,
)
from console.services import (
    ConsolePrincipal,
    add_admin,
    create_app,
    expire_key_for_app,
    get_app,
    get_console_config,
    list_admins,
    list_apps,
    list_keys,
    list_tokens,
    list_recent_tokens,
    list_usage,
    login,
    logout_console_session,
    refresh_console_session,
    remove_admin,
    revoke_console_user_sessions,
    revoke_tokens_for_app,
    rotate_key_for_app,
    signup,
    update_app,
    user_response,
    validate_request_timestamp,
)
from db import get_db, get_transactional_db
from utils import get_request_ip

router = APIRouter(prefix="/console", tags=["console"])


@router.get("/config", response_model=ConsoleConfigResponse)
async def console_config(db: AsyncSession = Depends(get_db)):
    return await get_console_config(db)


@router.post("/signup", response_model=UserResponse)
async def signup_user(
    payload: SignupRequest,
    db: AsyncSession = Depends(get_transactional_db),
):
    return await signup(
        db,
        payload=payload,
    )


@router.post("/login", response_model=UserResponse)
async def login_user(
    payload: LoginRequest,
    db: AsyncSession = Depends(get_transactional_db),
):
    return await login(
        db,
        payload=payload,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_user_session(
    payload: ConsoleRefreshRequest,
    request: Request,
    db: AsyncSession = Depends(get_transactional_db),
):
    return await refresh_console_session(
        db,
        payload=payload,
        request_ip=get_request_ip(request),
    )


@router.post("/logout", response_model=ConsoleLogoutResponse)
async def logout_user_session(
    payload: TimestampBody,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await logout_console_session(db, principal=principal)


@router.post("/session/revoke", response_model=ConsoleTokenRevokeResponse)
async def revoke_user_console_sessions(
    payload: ConsoleSessionRevokeRequest,
    db: AsyncSession = Depends(get_db),
):
    try:
        response = await revoke_console_user_sessions(db, payload=payload)
        await db.commit()
        return response
    except Exception:
        await db.rollback()
        raise


@router.get("/me", response_model=UserResponse)
async def me(
    principal: ConsolePrincipal = Depends(get_current_console_user),
):
    return user_response(principal.user)


@router.get("/apps", response_model=list[AppResponse])
async def get_apps(
    q: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=100),
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_apps(db, principal=principal, q=q, limit=limit)


@router.get("/tokens", response_model=TokenListResponse)
async def get_recent_tokens(
    app_uid: int | None = Query(default=None),
    q: str | None = Query(default=None),
    typ: str | None = Query(default=None, pattern="^(access|refresh)$"),
    active_only: bool | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=100),
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_recent_tokens(
        db,
        principal=principal,
        app_uid=app_uid,
        q=q,
        typ=typ,
        active_only=active_only,
        limit=limit,
    )


@router.get("/usage", response_model=UsageResponse)
async def get_usage(
    bucket: str = Query(default="day", pattern="^(month|day|hour|minute)$"),
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_usage(db, principal=principal, bucket=bucket)


@router.post("/apps", response_model=AppResponse)
async def create_console_app(
    payload: AppCreateRequest,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await create_app(
        db,
        principal=principal,
        name=payload.name,
        allowed_ips=payload.allowed_ips,
        access_token_expire_minutes=payload.access_token_expire_minutes,
        refresh_token_expire_days=payload.refresh_token_expire_days,
    )


@router.get("/apps/{app_uid}", response_model=AppResponse)
async def get_console_app(
    app_uid: int,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_app(db, principal=principal, app_uid=app_uid)


@router.patch("/apps/{app_uid}", response_model=AppResponse)
async def update_console_app(
    app_uid: int,
    payload: AppUpdateRequest,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await update_app(
        db,
        principal=principal,
        app_uid=app_uid,
        name=payload.name,
        allowed_ips=payload.allowed_ips,
        update_allowed_ips="allowed_ips" in payload.model_fields_set,
        access_token_expire_minutes=payload.access_token_expire_minutes,
        refresh_token_expire_days=payload.refresh_token_expire_days,
    )


@router.get("/apps/{app_uid}/admins", response_model=list[AppMemberResponse])
async def get_app_admins(
    app_uid: int,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_admins(db, principal=principal, app_uid=app_uid)


@router.post("/apps/{app_uid}/admins", response_model=AppMemberResponse)
async def add_app_admin(
    app_uid: int,
    payload: AdminAddRequest,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await add_admin(
        db,
        principal=principal,
        app_uid=app_uid,
        email=payload.email,
    )


@router.post("/apps/{app_uid}/admins/{user_uid}/remove", response_model=AdminRemoveResponse)
async def remove_app_admin(
    app_uid: int,
    user_uid: int,
    payload: TimestampBody,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await remove_admin(
        db,
        principal=principal,
        app_uid=app_uid,
        user_uid=user_uid,
    )


@router.get("/apps/{app_uid}/keys", response_model=list[AppKeyResponse])
async def get_app_keys(
    app_uid: int,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_keys(db, principal=principal, app_uid=app_uid)


@router.post("/apps/{app_uid}/keys/rotate", response_model=KeyRotateResponse)
async def rotate_app_key(
    app_uid: int,
    payload: ConsoleKeyRotateRequest,
    request: Request,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await rotate_key_for_app(
        db,
        principal=principal,
        app_uid=app_uid,
        request_ip=get_request_ip(request),
    )


@router.post("/apps/{app_uid}/keys/expire", response_model=KeyExpireResponse)
async def expire_app_key(
    app_uid: int,
    payload: ConsoleKeyExpireRequest,
    request: Request,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await expire_key_for_app(
        db,
        principal=principal,
        app_uid=app_uid,
        kid=payload.kid,
        request_ip=get_request_ip(request),
    )


@router.get("/apps/{app_uid}/tokens", response_model=TokenListResponse)
async def get_app_tokens(
    app_uid: int,
    unique_key: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    typ: str | None = Query(default=None, pattern="^(access|refresh)$"),
    active_only: bool = Query(default=True),
    limit: int = Query(default=100, ge=1, le=500),
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_tokens(
        db,
        principal=principal,
        app_uid=app_uid,
        unique_key=unique_key,
        session_id=session_id,
        typ=typ,
        active_only=active_only,
        limit=limit,
    )


@router.post("/apps/{app_uid}/tokens/revoke", response_model=ConsoleTokenRevokeResponse)
async def revoke_app_tokens(
    app_uid: int,
    payload: ConsoleTokenRevokeRequest,
    principal: ConsolePrincipal = Depends(get_current_console_user),
    db: AsyncSession = Depends(get_transactional_db),
):
    validate_request_timestamp(payload.timestamp)
    return await revoke_tokens_for_app(
        db,
        principal=principal,
        app_uid=app_uid,
        unique_key=payload.unique_key,
        session_id=payload.session_id,
    )
