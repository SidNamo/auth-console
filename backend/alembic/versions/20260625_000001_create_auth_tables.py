"""create auth tables

Revision ID: 20260625_000001
Revises:
Create Date: 2026-06-25 00:00:00
"""

from typing import Sequence, Union
from pathlib import Path
import os

from alembic import op
import sqlalchemy as sa

revision: str = "20260625_000001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _seed_statements() -> list[str]:
    seed_path = Path(__file__).resolve().parents[1] / "seed-data"
    if not seed_path.exists():
        return []

    statements = []
    for statement in seed_path.read_text(encoding="utf-8").split(";"):
        statement = statement.strip()
        if statement:
            statements.append(statement)
    return statements


def upgrade() -> None:
    access_token_expire_minutes = _env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 5)
    refresh_token_expire_days = _env_int("REFRESH_TOKEN_EXPIRE_DAYS", 15)

    op.create_table(
        "app",
        sa.Column("uid", sa.BigInteger(), autoincrement=True, nullable=False, comment="앱 고유 PK"),
        sa.Column("name", sa.String(length=100), nullable=False, comment="앱 이름"),
        sa.Column("client_id", sa.String(length=64), nullable=False, comment="앱 식별 클라이언트 ID"),
        sa.Column("client_secret", sa.String(length=255), nullable=True, comment="앱 인증용 클라이언트 시크릿"),
        sa.Column("allowed_ips", sa.JSON(), nullable=True, comment="토큰 요청을 허용할 IP 목록(JSON 배열)"),
        sa.Column(
            "access_token_expire_minutes",
            sa.Integer(),
            server_default=sa.text(str(access_token_expire_minutes)),
            nullable=False,
            comment="앱별 access token 만료 시간(분)",
        ),
        sa.Column(
            "refresh_token_expire_days",
            sa.Integer(),
            server_default=sa.text(str(refresh_token_expire_days)),
            nullable=False,
            comment="앱별 refresh token 만료 시간(일)",
        ),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False, comment="생성 일시"),
        sa.Column("updated_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False, comment="수정 일시"),
        sa.PrimaryKeyConstraint("uid"),
        sa.UniqueConstraint("client_id", name="uq_app_client_id"),
        comment="인증 서버와 연동하는 앱 정보",
    )

    op.create_table(
        "app_key",
        sa.Column("app_uid", sa.BigInteger(), nullable=False, comment="키를 소유한 앱 UID"),
        sa.Column("kid", sa.String(length=128), nullable=False, comment="JWT key ID"),
        sa.Column("alg", sa.String(length=32), server_default=sa.text("'RS512'"), nullable=False, comment="JWT 서명 알고리즘"),
        sa.Column("use", sa.String(length=16), server_default=sa.text("'sig'"), nullable=False, comment="키 용도(sig 등)"),
        sa.Column("signing_enabled", sa.Boolean(), server_default=sa.text("TRUE"), nullable=False, comment="신규 토큰 서명 가능 여부"),
        sa.Column("public_key", sa.Text(), nullable=False, comment="PEM 형식 RSA public key"),
        sa.Column("private_key", sa.Text(), nullable=False, comment="PEM 형식 RSA private key"),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False, comment="생성 일시"),
        sa.Column("expired_at", sa.DateTime(), nullable=True, comment="키 만료 일시. NULL이면 만료 예약 없음"),
        sa.ForeignKeyConstraint(["app_uid"], ["app.uid"], name="fk_appkey_app", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("app_uid", "kid"),
        comment="앱별 JWT 서명 키 정보",
    )
    op.create_index("ix_appkey_app", "app_key", ["app_uid"])

    op.create_table(
        "token",
        sa.Column("app_uid", sa.BigInteger(), nullable=False, comment="토큰을 발급한 앱 UID"),
        sa.Column("typ", sa.String(length=16), nullable=False, comment="토큰 유형(access, refresh)"),
        sa.Column("unique_key", sa.String(length=128), nullable=False, comment="앱 기준 사용자 고유 식별값"),
        sa.Column("session_id", sa.String(length=255), server_default="", nullable=False, comment="로그인 세션 ID"),
        sa.Column("jti", sa.String(length=128), nullable=False, comment="토큰 고유 ID(JWT ID)"),
        sa.Column("token_hash", sa.String(length=255), nullable=False, comment="토큰 원문 대신 저장하는 SHA-512 hash"),
        sa.Column("meta", sa.JSON(), nullable=True, comment="IP, device, user_agent 등 부가 정보(JSON)"),
        sa.Column("revoked", sa.Boolean(), server_default=sa.text("FALSE"), nullable=False, comment="토큰 폐기 여부"),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False, comment="발급 일시"),
        sa.Column("expired_at", sa.DateTime(), nullable=False, comment="만료 일시"),
        sa.ForeignKeyConstraint(["app_uid"], ["app.uid"], name="fk_token_app", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("jti"),
        comment="앱별 사용자 토큰 발급 및 폐기 이력",
    )
    op.create_index(
        "ix_token_app_key_session_typ",
        "token",
        ["app_uid", "unique_key", "session_id", "typ"],
    )

    connection = op.get_bind()
    for statement in _seed_statements():
        connection.exec_driver_sql(statement)


def downgrade() -> None:
    op.drop_index("ix_token_app_key_session_typ", table_name="token")
    op.drop_table("token")
    op.drop_index("ix_appkey_app", table_name="app_key")
    op.drop_table("app_key")
    op.drop_table("app")
