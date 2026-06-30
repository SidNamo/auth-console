import os
from datetime import UTC, datetime
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@lru_cache
def get_timezone() -> ZoneInfo:
    timezone_name = os.getenv("TIMEZONE", "UTC")
    try:
        return ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        return ZoneInfo("UTC")


def timezone_now() -> datetime:
    return datetime.now(get_timezone())


def server_now() -> datetime:
    return timezone_now().replace(tzinfo=None)


def unix_now() -> int:
    return int(timezone_now().timestamp())


def unix_timestamp(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=get_timezone())
    return int(value.astimezone(UTC).timestamp())
