"""backfill app token expiry defaults

Revision ID: 20260625_000002
Revises: 20260625_000001
Create Date: 2026-06-25 00:10:00
"""

from typing import Sequence, Union
import os

from alembic import op
import sqlalchemy as sa

revision: str = "20260625_000002"
down_revision: Union[str, Sequence[str], None] = "20260625_000001"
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


def upgrade() -> None:
    access_token_expire_minutes = _env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 5)
    refresh_token_expire_days = _env_int("REFRESH_TOKEN_EXPIRE_DAYS", 15)

    connection = op.get_bind()
    connection.execute(
        sa.text(
            """
            UPDATE app
               SET access_token_expire_minutes = :value
             WHERE access_token_expire_minutes IS NULL
            """
        ),
        {"value": access_token_expire_minutes},
    )
    connection.execute(
        sa.text(
            """
            UPDATE app
               SET refresh_token_expire_days = :value
             WHERE refresh_token_expire_days IS NULL
            """
        ),
        {"value": refresh_token_expire_days},
    )

    op.alter_column(
        "app",
        "access_token_expire_minutes",
        existing_type=sa.Integer(),
        nullable=False,
        server_default=sa.text(str(access_token_expire_minutes)),
        existing_comment="App-specific access token expiry minutes. NULL uses env default.",
    )
    op.alter_column(
        "app",
        "refresh_token_expire_days",
        existing_type=sa.Integer(),
        nullable=False,
        server_default=sa.text(str(refresh_token_expire_days)),
        existing_comment="App-specific refresh token expiry days. NULL uses env default.",
    )


def downgrade() -> None:
    op.alter_column(
        "app",
        "refresh_token_expire_days",
        existing_type=sa.Integer(),
        nullable=True,
        server_default=None,
    )
    op.alter_column(
        "app",
        "access_token_expire_minutes",
        existing_type=sa.Integer(),
        nullable=True,
        server_default=None,
    )
