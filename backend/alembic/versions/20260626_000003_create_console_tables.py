"""create console user tables

Revision ID: 20260626_000003
Revises: 20260625_000002
Create Date: 2026-06-26 00:00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20260626_000003"
down_revision: Union[str, Sequence[str], None] = "20260625_000002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(table_name: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table_name)


def _has_index(table_name: str, index_name: str) -> bool:
    if not _has_table(table_name):
        return False
    return any(
        index.get("name") == index_name
        for index in sa.inspect(op.get_bind()).get_indexes(table_name)
    )


def upgrade() -> None:
    if not _has_table("user"):
        op.create_table(
            "user",
            sa.Column(
                "uid",
                sa.BigInteger(),
                autoincrement=True,
                nullable=False,
                comment="User primary key",
            ),
            sa.Column("email", sa.String(length=255), nullable=False, comment="Login email"),
            sa.Column(
                "password_hash",
                sa.String(length=255),
                nullable=False,
                comment="Password hash",
            ),
            sa.Column("name", sa.String(length=100), nullable=True, comment="Display name"),
            sa.Column(
                "created_at",
                sa.DateTime(),
                server_default=sa.text("CURRENT_TIMESTAMP"),
                nullable=False,
                comment="Created datetime",
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(),
                server_default=sa.text("CURRENT_TIMESTAMP"),
                nullable=False,
                comment="Updated datetime",
            ),
            sa.PrimaryKeyConstraint("uid"),
            sa.UniqueConstraint("email", name="uq_user_email"),
            comment="Console user accounts",
        )

    if not _has_table("app_user"):
        op.create_table(
            "app_user",
            sa.Column("app_uid", sa.BigInteger(), nullable=False, comment="App UID"),
            sa.Column("user_uid", sa.BigInteger(), nullable=False, comment="User UID"),
            sa.Column(
                "is_admin",
                sa.Boolean(),
                server_default=sa.text("FALSE"),
                nullable=False,
                comment="Whether the user can manage app settings and admins",
            ),
            sa.Column(
                "created_at",
                sa.DateTime(),
                server_default=sa.text("CURRENT_TIMESTAMP"),
                nullable=False,
                comment="Created datetime",
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(),
                server_default=sa.text("CURRENT_TIMESTAMP"),
                nullable=False,
                comment="Updated datetime",
            ),
            sa.ForeignKeyConstraint(
                ["app_uid"],
                ["app.uid"],
                name="fk_app_user_app",
                ondelete="CASCADE",
            ),
            sa.ForeignKeyConstraint(
                ["user_uid"],
                ["user.uid"],
                name="fk_app_user_user",
                ondelete="CASCADE",
            ),
            sa.PrimaryKeyConstraint("app_uid", "user_uid"),
            comment="Console user membership per app",
        )

    if not _has_index("app_user", "ix_app_user_user_uid"):
        op.create_index("ix_app_user_user_uid", "app_user", ["user_uid"])


def downgrade() -> None:
    if _has_index("app_user", "ix_app_user_user_uid"):
        op.drop_index("ix_app_user_user_uid", table_name="app_user")
    if _has_table("app_user"):
        op.drop_table("app_user")
    if _has_table("user"):
        op.drop_table("user")
