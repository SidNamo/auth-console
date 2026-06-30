import asyncio
import logging
import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text, update

from db import AsyncSessionLocal, engine
from models import App, AppKey
from utils import generate_rsa_key_pair, timezone_server_now

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
BOOTSTRAP_LOCK_NAME = "auth_backend_bootstrap"


def _env_bool(name: str, default: bool = True) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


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


def _db_lock_wait_timeout_seconds() -> int:
    return _env_int("DB_LOCK_WAIT_TIMEOUT_SECONDS", 30)


def _alembic_config() -> Config:
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BASE_DIR / "alembic"))
    return config


async def run_migrations() -> None:
    logger.info("[BOOTSTRAP] Running Alembic migrations")
    await asyncio.to_thread(command.upgrade, _alembic_config(), "head")
    logger.info("[BOOTSTRAP] Alembic migrations completed")


def _seed_statements() -> list[str]:
    seed_path = BASE_DIR / "alembic" / "seed-data"
    if not seed_path.exists():
        logger.warning("[BOOTSTRAP] Seed file not found path=%s", seed_path)
        return []

    statements = []
    for statement in seed_path.read_text(encoding="utf-8").split(";"):
        statement = statement.strip()
        if statement:
            statements.append(statement)
    return statements


async def _seed_initial_data_if_apps_empty(session) -> int:
    result = await session.execute(select(func.count()).select_from(App))
    app_count = result.scalar_one()
    if app_count:
        return 0

    statements = _seed_statements()
    connection = await session.connection()
    for statement in statements:
        await connection.exec_driver_sql(statement)

    logger.info("[BOOTSTRAP] Seeded initial data count=%s", len(statements))
    return len(statements)


async def _ensure_app_expiry_defaults(session) -> int:
    updated_count = 0

    result = await session.execute(
        update(App)
        .where(App.access_token_expire_minutes.is_(None))
        .values(access_token_expire_minutes=_access_token_expire_minutes_default())
    )
    updated_count += result.rowcount or 0

    result = await session.execute(
        update(App)
        .where(App.refresh_token_expire_days.is_(None))
        .values(refresh_token_expire_days=_refresh_token_expire_days_default())
    )
    updated_count += result.rowcount or 0

    if updated_count:
        logger.info("[BOOTSTRAP] Filled app token expiry defaults count=%s", updated_count)
    return updated_count


async def _ensure_app_keys(session) -> int:
    result = await session.execute(select(App))
    apps = list(result.scalars().all())
    created_count = 0

    for app in apps:
        key_count_result = await session.execute(
            select(func.count()).select_from(AppKey).where(AppKey.app_uid == app.uid)
        )
        if key_count_result.scalar_one():
            continue

        now = timezone_server_now()
        private_key, public_key = generate_rsa_key_pair()
        app_key = AppKey(
            app_uid=app.uid,
            kid=f"{now.strftime('%Y%m%d')}-{uuid.uuid4()}",
            alg="RS512",
            use="sig",
            signing_enabled=True,
            public_key=public_key,
            private_key=private_key,
            created_at=now,
            expired_at=None,
        )
        session.add(app_key)
        created_count += 1

    if created_count:
        logger.info("[BOOTSTRAP] Generated app keys count=%s", created_count)
    return created_count


async def seed_database() -> None:
    async with AsyncSessionLocal() as session:
        async with session.begin():
            timeout = _db_lock_wait_timeout_seconds()
            await session.execute(text(f"SET SESSION lock_wait_timeout = {timeout}"))
            await session.execute(
                text(f"SET SESSION innodb_lock_wait_timeout = {timeout}")
            )
            seeded_count = await _seed_initial_data_if_apps_empty(session)
            defaulted_count = await _ensure_app_expiry_defaults(session)
            generated_key_count = await _ensure_app_keys(session)

    logger.info(
        "[BOOTSTRAP] Seed completed seeded_count=%s defaulted_count=%s generated_key_count=%s",
        seeded_count,
        defaulted_count,
        generated_key_count,
    )


@asynccontextmanager
async def _bootstrap_lock():
    if not _env_bool("DB_BOOTSTRAP_LOCK_ENABLED", True):
        yield
        return

    timeout = _env_int("DB_BOOTSTRAP_LOCK_TIMEOUT_SECONDS", 60)
    async with engine.connect() as connection:
        result = await connection.execute(
            text("SELECT GET_LOCK(:name, :timeout)"),
            {"name": BOOTSTRAP_LOCK_NAME, "timeout": timeout},
        )
        if result.scalar_one() != 1:
            raise RuntimeError("Could not acquire database bootstrap lock")

        try:
            yield
        finally:
            await connection.execute(
                text("SELECT RELEASE_LOCK(:name)"),
                {"name": BOOTSTRAP_LOCK_NAME},
            )


async def bootstrap_database() -> None:
    async with _bootstrap_lock():
        if _env_bool("DB_AUTO_MIGRATE", True):
            await run_migrations()

        if _env_bool("DB_AUTO_SEED", True):
            await seed_database()
