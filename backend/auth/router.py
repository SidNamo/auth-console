from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from auth.dependencies import authenticate_signed_request, get_app_by_client_id
from auth.schemas import (
    KeyExpireRequest,
    KeyExpireResponse,
    KeyRotateRequest,
    KeyRotateResponse,
    RefreshRequest,
    RevokeRequest,
    RevokeResponse,
    TokenRequest,
    TokenResponse,
    VerifyRequest,
    VerifyResponse,
)
from auth.services.keys import (
    expire_app_key as expire_app_key_service,
    jwks_for_app,
    rotate_app_key as rotate_app_key_service,
)
from auth.services.tokens import (
    issue_token as issue_token_service,
    refresh_token as refresh_token_service,
    revoke_token as revoke_token_service,
    verify_token as verify_token_service,
)
from db import get_db, get_transactional_db

router = APIRouter(tags=["auth"])


@router.post("/token", response_model=TokenResponse)
async def issue_token(
    payload: TokenRequest,
    request: Request,
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    db: AsyncSession = Depends(get_transactional_db),
):
    app, request_ip = await authenticate_signed_request(
        request=request,
        db=db,
        x_client_id=x_client_id,
        x_signature=x_signature,
        timestamp=payload.timestamp,
        unique_key=payload.unique_key,
    )
    return await issue_token_service(
        db,
        app=app,
        payload=payload,
        request_ip=request_ip,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(
    payload: RefreshRequest,
    request: Request,
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    db: AsyncSession = Depends(get_transactional_db),
):
    app, request_ip = await authenticate_signed_request(
        request=request,
        db=db,
        x_client_id=x_client_id,
        x_signature=x_signature,
        timestamp=payload.timestamp,
    )
    return await refresh_token_service(
        db,
        app=app,
        payload=payload,
        request_ip=request_ip,
    )


@router.post("/revoke", response_model=RevokeResponse)
async def revoke_token(
    payload: RevokeRequest,
    request: Request,
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    db: AsyncSession = Depends(get_transactional_db),
):
    app, request_ip = await authenticate_signed_request(
        request=request,
        db=db,
        x_client_id=x_client_id,
        x_signature=x_signature,
        timestamp=payload.timestamp,
        unique_key=payload.unique_key,
    )
    return await revoke_token_service(
        db,
        app=app,
        payload=payload,
        request_ip=request_ip,
    )


@router.post("/verify", response_model=VerifyResponse)
async def verify_token(
    payload: VerifyRequest,
    request: Request,
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    db: AsyncSession = Depends(get_transactional_db),
):
    app, request_ip = await authenticate_signed_request(
        request=request,
        db=db,
        x_client_id=x_client_id,
        x_signature=x_signature,
        timestamp=payload.timestamp,
    )
    return await verify_token_service(
        db,
        app=app,
        payload=payload,
        request_ip=request_ip,
    )


@router.post("/keys/rotate", response_model=KeyRotateResponse)
async def rotate_app_key(
    payload: KeyRotateRequest,
    request: Request,
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    db: AsyncSession = Depends(get_transactional_db),
):
    app, request_ip = await authenticate_signed_request(
        request=request,
        db=db,
        x_client_id=x_client_id,
        x_signature=x_signature,
        timestamp=payload.timestamp,
    )
    return await rotate_app_key_service(db, app=app, request_ip=request_ip)


@router.post("/keys/expire", response_model=KeyExpireResponse)
async def expire_app_key(
    payload: KeyExpireRequest,
    request: Request,
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    db: AsyncSession = Depends(get_transactional_db),
):
    app, request_ip = await authenticate_signed_request(
        request=request,
        db=db,
        x_client_id=x_client_id,
        x_signature=x_signature,
        timestamp=payload.timestamp,
    )
    return await expire_app_key_service(
        db,
        app=app,
        kid=payload.kid,
        request_ip=request_ip,
    )


@router.get("/jwks.json")
async def get_jwks(
    x_client_id: str | None = Header(default=None, alias="X-Client-Id"),
    db: AsyncSession = Depends(get_db),
):
    if not x_client_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-Client-Id header",
        )

    app = await get_app_by_client_id(db, client_id=x_client_id)
    if app is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="App not found",
        )

    return await jwks_for_app(db, app=app)
