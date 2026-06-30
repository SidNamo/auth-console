"""seed console admin user memberships

Revision ID: 20260629_000004
Revises: 20260626_000003
Create Date: 2026-06-29 00:00:00
"""

import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20260629_000004"
down_revision: Union[str, Sequence[str], None] = "20260626_000003"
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


def _admin_app_uids() -> list[int]:
    values = os.getenv("CONSOLE_ADMIN_APP_UIDS", "1,2")
    app_uids = []
    for value in values.split(","):
        value = value.strip()
        if not value:
            continue
        try:
            app_uids.append(int(value))
        except ValueError:
            continue
    return app_uids


def upgrade() -> None:
    admin_email = os.getenv("CONSOLE_ADMIN_EMAIL")
    admin_password_hash = os.getenv("CONSOLE_ADMIN_PASSWORD_HASH")
    if not admin_email or not admin_password_hash:
        return

    admin_user_id = _env_int("CONSOLE_ADMIN_USER_ID", 1)
    admin_name = os.getenv("CONSOLE_ADMIN_NAME")
    app_uids = _admin_app_uids()
    if not app_uids:
        return

    connection = op.get_bind()
    connection.execute(
        sa.text(
            """
            INSERT INTO `user`
                (uid, email, password_hash, name, created_at, updated_at)
            VALUES
                (:uid, :email, :password_hash, :name, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            ON DUPLICATE KEY UPDATE
                email = VALUES(email),
                password_hash = VALUES(password_hash),
                name = VALUES(name),
                updated_at = VALUES(updated_at)
            """
        ),
        {
            "uid": admin_user_id,
            "email": admin_email,
            "password_hash": admin_password_hash,
            "name": admin_name,
        },
    )
    for app_uid in app_uids:
        connection.execute(
            sa.text(
                """
                INSERT INTO app_user
                    (app_uid, user_uid, is_admin, created_at, updated_at)
                VALUES
                    (:app_uid, :user_uid, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON DUPLICATE KEY UPDATE
                    is_admin = TRUE,
                    updated_at = VALUES(updated_at)
                """
            ),
            {
                "app_uid": app_uid,
                "user_uid": admin_user_id,
            },
        )


def downgrade() -> None:
    admin_email = os.getenv("CONSOLE_ADMIN_EMAIL")
    if not admin_email:
        return

    admin_user_id = _env_int("CONSOLE_ADMIN_USER_ID", 1)
    app_uids = _admin_app_uids()
    if not app_uids:
        return

    connection = op.get_bind()
    for app_uid in app_uids:
        connection.execute(
            sa.text(
                """
                DELETE FROM app_user
                WHERE user_uid = :user_uid
                  AND app_uid = :app_uid
                """
            ),
            {
                "user_uid": admin_user_id,
                "app_uid": app_uid,
            },
        )
    connection.execute(
        sa.text(
            """
            DELETE FROM `user`
            WHERE uid = :uid
              AND email = :email
            """
        ),
        {"uid": admin_user_id, "email": admin_email},
    )
