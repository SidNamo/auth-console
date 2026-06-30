from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_serializer, field_validator

from utils import get_timezone


def _normalize_email(value: str) -> str:
    normalized = value.strip().lower()
    if not normalized or "@" not in normalized or len(normalized) > 255:
        raise ValueError("Invalid email")
    return normalized


def _with_timezone(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value
    return value.replace(tzinfo=get_timezone())


class TimestampBody(BaseModel):
    timestamp: int = Field(..., description="Unix timestamp seconds")


class SignupRequest(TimestampBody):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)
    name: str | None = Field(default=None, max_length=100)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return _normalize_email(value)


class LoginRequest(TimestampBody):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return _normalize_email(value)


class ConsoleRefreshRequest(TimestampBody):
    refresh_token: str = Field(..., min_length=1)


class ConsoleConfigResponse(BaseModel):
    timezone: str


class UserResponse(BaseModel):
    uid: int
    email: str
    name: str | None = None
    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> str:
        return _with_timezone(value).isoformat()


class AppCreateRequest(TimestampBody):
    name: str = Field(..., min_length=1, max_length=100)
    allowed_ips: list[str] | None = None
    access_token_expire_minutes: int | None = Field(default=None, ge=1, le=1440)
    refresh_token_expire_days: int | None = Field(default=None, ge=1, le=365)


class AppUpdateRequest(TimestampBody):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    allowed_ips: list[str] | None = None
    access_token_expire_minutes: int | None = Field(default=None, ge=1, le=1440)
    refresh_token_expire_days: int | None = Field(default=None, ge=1, le=365)


class AppResponse(BaseModel):
    uid: int
    name: str
    client_id: str
    client_secret: str | None = None
    allowed_ips: list[str] | None = None
    access_token_expire_minutes: int
    refresh_token_expire_days: int
    created_at: datetime
    updated_at: datetime
    is_admin: bool

    @field_serializer("created_at", "updated_at")
    def serialize_datetimes(self, value: datetime) -> str:
        return _with_timezone(value).isoformat()


class AppMemberResponse(BaseModel):
    user_uid: int
    email: str
    name: str | None = None
    is_admin: bool
    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> str:
        return _with_timezone(value).isoformat()


class AdminAddRequest(TimestampBody):
    email: str = Field(..., min_length=3, max_length=255)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return _normalize_email(value)


class AdminRemoveResponse(BaseModel):
    app_uid: int
    user_uid: int
    is_admin: bool


class ConsoleKeyRotateRequest(TimestampBody):
    pass


class ConsoleKeyExpireRequest(TimestampBody):
    kid: str = Field(..., min_length=1, max_length=128)


class TokenRowResponse(BaseModel):
    app_uid: int
    typ: str
    unique_key: str
    session_id: str
    jti: str
    meta: dict[str, Any] | None = None
    revoked: bool
    created_at: datetime
    expired_at: datetime

    @field_serializer("created_at", "expired_at")
    def serialize_datetimes(self, value: datetime) -> str:
        return _with_timezone(value).isoformat()


class TokenListResponse(BaseModel):
    items: list[TokenRowResponse]
    count: int


class UsagePointResponse(BaseModel):
    bucket: str
    count: int


class AppUsageResponse(BaseModel):
    app_uid: int
    name: str
    client_id: str
    total: int
    points: list[UsagePointResponse]


class UsageResponse(BaseModel):
    bucket: str
    items: list[AppUsageResponse]


class ConsoleTokenRevokeRequest(TimestampBody):
    unique_key: str | None = Field(default=None, min_length=1, max_length=128)
    session_id: str | None = Field(default=None, min_length=1, max_length=255)


class ConsoleTokenRevokeResponse(BaseModel):
    app_uid: int
    unique_key: str | None = None
    session_id: str | None = None
    scope: str
    revoked_count: int


class ConsoleLogoutResponse(BaseModel):
    app_uid: int
    unique_key: str
    session_id: str
    revoked_count: int


class ConsoleSessionRevokeRequest(ConsoleRefreshRequest):
    pass
