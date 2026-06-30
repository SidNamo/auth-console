from models import App
from utils import env_int


def _positive_int_or_default(value: int | None, default: int) -> int:
    if isinstance(value, int) and value > 0:
        return value
    return default


def get_access_token_expire_minutes(app: App) -> int:
    return _positive_int_or_default(
        app.access_token_expire_minutes,
        env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 5),
    )


def get_refresh_token_expire_days(app: App) -> int:
    return _positive_int_or_default(
        app.refresh_token_expire_days,
        env_int("REFRESH_TOKEN_EXPIRE_DAYS", 15),
    )
