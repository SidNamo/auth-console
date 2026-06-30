import os
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _access_token_expire_minutes_default() -> int:
    return _env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 5)


def _refresh_token_expire_days_default() -> int:
    return _env_int("REFRESH_TOKEN_EXPIRE_DAYS", 15)


class App(Base):
    __tablename__ = "app"
    __table_args__ = (
        UniqueConstraint("client_id", name="uq_app_client_id"),
        {"comment": "인증 서버와 연동되는 앱 정보"},
    )

    uid: Mapped[int] = mapped_column(
        BigInteger,
        primary_key=True,
        autoincrement=True,
        comment="앱 고유 PK",
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False, comment="앱 이름")
    client_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        comment="앱 식별용 클라이언트 ID",
    )
    client_secret: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="앱 인증용 클라이언트 시크릿",
    )
    allowed_ips: Mapped[list[str] | None] = mapped_column(
        JSON,
        nullable=True,
        comment="토큰 요청을 허용할 IP 목록(JSON 배열)",
    )
    access_token_expire_minutes: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=_access_token_expire_minutes_default,
        server_default=text(str(_access_token_expire_minutes_default())),
        comment="App-specific access token expiry minutes.",
    )
    refresh_token_expire_days: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=_refresh_token_expire_days_default,
        server_default=text(str(_refresh_token_expire_days_default())),
        comment="App-specific refresh token expiry days.",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="생성 일시",
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="수정 일시",
    )

    tokens: Mapped[list["Token"]] = relationship(
        back_populates="app",
        cascade="all, delete-orphan",
    )
    keys: Mapped[list["AppKey"]] = relationship(
        back_populates="app",
        cascade="all, delete-orphan",
    )
    users: Mapped[list["AppUser"]] = relationship(
        back_populates="app",
        cascade="all, delete-orphan",
    )


class AppKey(Base):
    __tablename__ = "app_key"
    __table_args__ = (
        Index("ix_appkey_app", "app_uid"),
        {"comment": "앱별 JWT 서명 키 정보"},
    )

    app_uid: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("app.uid", ondelete="CASCADE"),
        primary_key=True,
        comment="키를 소유한 앱 UID",
    )
    kid: Mapped[str] = mapped_column(
        String(128),
        primary_key=True,
        comment="JWT key ID",
    )
    alg: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="RS512",
        server_default=text("'RS512'"),
        comment="JWT 서명 알고리즘",
    )
    use: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="sig",
        server_default=text("'sig'"),
        comment="키 용도(sig 등)",
    )
    signing_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("TRUE"),
        comment="Whether this key can sign newly issued tokens.",
    )
    public_key: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment="PEM 형식 RSA public key",
    )
    private_key: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment="PEM 형식 RSA private key",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="생성 일시",
    )
    expired_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
        comment="키 만료 일시. NULL이면 활성 키",
    )

    app: Mapped[App] = relationship(back_populates="keys")


class Token(Base):
    __tablename__ = "token"
    __table_args__ = (
        Index(
            "ix_token_app_key_session_typ",
            "app_uid",
            "unique_key",
            "session_id",
            "typ",
        ),
        {"comment": "앱별 사용자 토큰 발급 및 폐기 이력"},
    )

    app_uid: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("app.uid", ondelete="CASCADE"),
        nullable=False,
        comment="토큰을 발급한 앱 UID",
    )
    typ: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        comment="토큰 유형(예: access, refresh)",
    )
    unique_key: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        comment="앱 기준 사용자 고유 식별값",
    )
    session_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="",
        comment="로그인 세션 ID",
    )
    jti: Mapped[str] = mapped_column(
        String(128),
        primary_key=True,
        comment="토큰 고유 ID(JWT ID)",
    )
    token_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="토큰 원문 대신 저장하는 해시값",
    )
    meta: Mapped[dict[str, Any] | None] = mapped_column(
        JSON,
        nullable=True,
        comment="IP, device, user_agent 등 부가 정보(JSON)",
    )
    revoked: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("FALSE"),
        comment="토큰 폐기 여부",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="발급 일시",
    )
    expired_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        comment="만료 일시",
    )

    app: Mapped[App] = relationship(back_populates="tokens")


class User(Base):
    __tablename__ = "user"
    __table_args__ = (
        UniqueConstraint("email", name="uq_user_email"),
        {"comment": "Console user accounts"},
    )

    uid: Mapped[int] = mapped_column(
        BigInteger,
        primary_key=True,
        autoincrement=True,
        comment="User primary key",
    )
    email: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="Login email",
    )
    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="Password hash",
    )
    name: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
        comment="Display name",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="Created datetime",
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="Updated datetime",
    )

    apps: Mapped[list["AppUser"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class AppUser(Base):
    __tablename__ = "app_user"
    __table_args__ = (
        Index("ix_app_user_user_uid", "user_uid"),
        {"comment": "Console user membership per app"},
    )

    app_uid: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("app.uid", ondelete="CASCADE"),
        primary_key=True,
        comment="App UID",
    )
    user_uid: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("user.uid", ondelete="CASCADE"),
        primary_key=True,
        comment="User UID",
    )
    is_admin: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("FALSE"),
        comment="Whether the user can manage app settings and admins",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="Created datetime",
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
        comment="Updated datetime",
    )

    app: Mapped[App] = relationship(back_populates="users")
    user: Mapped[User] = relationship(back_populates="apps")
