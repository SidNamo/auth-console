from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class TokenRequest(BaseModel):
    unique_key: str = Field(..., min_length=1, max_length=128)
    timestamp: int = Field(..., description="Unix timestamp seconds")
    session_id: str | None = Field(default=None, max_length=255)
    meta: dict[str, Any] | None = None


class TokenResponse(BaseModel):
    token_type: str = "Bearer"
    access_token: str
    refresh_token: str
    expires_in: int
    refresh_expires_in: int
    session_id: str


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=1)
    timestamp: int = Field(..., description="Unix timestamp seconds")
    meta: dict[str, Any] | None = None


class VerifyRequest(BaseModel):
    token: str = Field(..., min_length=1)
    timestamp: int = Field(..., description="Unix timestamp seconds")


class VerifyResponse(BaseModel):
    active: bool = True
    client_id: str
    unique_key: str
    session_id: str
    jti: str
    typ: str
    iat: int
    exp: int


class RevokeRequest(BaseModel):
    unique_key: str | None = Field(default=None, min_length=1, max_length=128)
    timestamp: int = Field(..., description="Unix timestamp seconds")
    session_id: str | None = Field(default=None, min_length=1, max_length=255)


class RevokeResponse(BaseModel):
    revoked: bool = True
    client_id: str
    unique_key: str | None = None
    session_id: str | None = None
    scope: str
    revoked_count: int


class KeyRotateRequest(BaseModel):
    timestamp: int = Field(..., description="Unix timestamp seconds")


class KeyExpireRequest(BaseModel):
    kid: str = Field(..., min_length=1, max_length=128)
    timestamp: int = Field(..., description="Unix timestamp seconds")


class AppKeyResponse(BaseModel):
    client_id: str
    kid: str
    alg: str
    use: str
    signing_enabled: bool
    created_at: datetime
    expired_at: datetime | None = None


class KeyRotateResponse(BaseModel):
    key: AppKeyResponse
    old_keys_expired_at: datetime
    scheduled_old_key_count: int
    access_token_expire_minutes: int
    refresh_token_expire_days: int


class KeyExpireResponse(BaseModel):
    key: AppKeyResponse
    expired_key_count: int
