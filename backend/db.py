import logging
import os
from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from utils.logging_config import configure_logging

configure_logging()
logger = logging.getLogger(__name__)


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


def _database_url() -> str | URL:
    database_url = os.getenv("DATABASE_URL")
    if database_url:
        return database_url

    required = {
        "MYSQL_HOST": os.getenv("MYSQL_HOST"),
        "MYSQL_DATABASE": os.getenv("MYSQL_DATABASE"),
        "MYSQL_USER": os.getenv("MYSQL_USER"),
        "MYSQL_PASSWORD": os.getenv("MYSQL_PASSWORD"),
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        logger.error("[DB] Missing MySQL environment variables: %s", ", ".join(missing))
        raise RuntimeError(f"Missing MySQL environment variables: {', '.join(missing)}")

    return URL.create(
        drivername="mysql+asyncmy",
        username=required["MYSQL_USER"],
        password=required["MYSQL_PASSWORD"],
        host=required["MYSQL_HOST"],
        port=int(os.getenv("MYSQL_PORT", "3306")),
        database=required["MYSQL_DATABASE"],
        query={"charset": os.getenv("MYSQL_CHARSET", "utf8mb4")},
    )


def database_url_for_alembic() -> str:
    database_url = _database_url()
    if isinstance(database_url, URL):
        return database_url.render_as_string(hide_password=False)
    return database_url


logger.debug("[DB] Creating async engine")
engine = create_async_engine(
    _database_url(),
    echo=_env_bool("SQL_ECHO"),
    pool_pre_ping=True,
    pool_recycle=int(os.getenv("SQL_POOL_RECYCLE", "1800")),
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception as exc:
            logger.error("[DB] Session error: %s", exc)
            await session.rollback()
            raise


async def get_transactional_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            async with session.begin():
                yield session
        except Exception as exc:
            logger.error("[DB] Transaction error: %s", exc)
            raise


async def ping_db() -> bool:
    async with AsyncSessionLocal() as session:
        await session.execute(text("SELECT 1"))
    logger.debug("[DB] Ping succeeded")
    return True


async def close_db() -> None:
    await engine.dispose()
    logger.info("[DB] Engine disposed")
