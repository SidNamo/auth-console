import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from utils.timezone import get_timezone, timezone_now


DEFAULT_LOG_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"
_CONFIGURED = False


def _env_bool(name: str, default: bool) -> bool:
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


class TimezoneFormatter(logging.Formatter):
    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        value = datetime.fromtimestamp(record.created, get_timezone())
        if datefmt:
            return value.strftime(datefmt)
        return value.isoformat(timespec="milliseconds")


def _delete_old_files_by_retention(log_dir: Path, *, retention_days: int) -> None:
    if retention_days <= 0 or not log_dir.exists():
        return

    now = time.time()
    retention_seconds = retention_days * 24 * 60 * 60
    for path in log_dir.glob("*.log"):
        if not path.is_file():
            continue
        try:
            if now - path.stat().st_mtime > retention_seconds:
                path.unlink()
        except OSError:
            pass


def _delete_oldest_files_by_total_size(
    log_dir: Path,
    *,
    max_total_bytes: int,
    protected_path: Path | None = None,
) -> None:
    if max_total_bytes <= 0 or not log_dir.exists():
        return

    protected = protected_path.resolve() if protected_path else None
    files = sorted(
        [path for path in log_dir.glob("*.log") if path.is_file()],
        key=lambda path: path.stat().st_mtime,
    )
    total_size = sum(path.stat().st_size for path in files)

    for path in files:
        if total_size <= max_total_bytes:
            break
        try:
            if protected and path.resolve() == protected:
                continue
            size = path.stat().st_size
            path.unlink()
            total_size -= size
        except OSError:
            pass


class DailyFileHandler(logging.Handler):
    terminator = "\n"

    def __init__(
        self,
        *,
        log_dir: Path,
        retention_days: int,
        max_total_bytes: int,
        cleanup_interval_seconds: int = 3600,
    ):
        super().__init__()
        self.log_dir = log_dir
        self.retention_days = retention_days
        self.max_total_bytes = max_total_bytes
        self.cleanup_interval_seconds = cleanup_interval_seconds
        self.current_path: Path | None = None
        self.stream = None
        self.last_cleanup_at = 0.0

    def _log_path_for_today(self) -> Path:
        return self.log_dir / f"{timezone_now().date().isoformat()}.log"

    def _open_current_file(self) -> Path:
        path = self._log_path_for_today()
        if self.current_path == path and self.stream:
            return path

        if self.stream:
            self.stream.close()

        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.current_path = path
        self.stream = path.open("a", encoding="utf-8")
        self._cleanup(protected_path=path)
        return path

    def _cleanup(self, *, protected_path: Path | None = None) -> None:
        _delete_old_files_by_retention(
            self.log_dir,
            retention_days=self.retention_days,
        )
        _delete_oldest_files_by_total_size(
            self.log_dir,
            max_total_bytes=self.max_total_bytes,
            protected_path=protected_path,
        )

    def emit(self, record: logging.LogRecord) -> None:
        try:
            path = self._open_current_file()
            message = self.format(record)
            self.stream.write(message + self.terminator)
            self.flush()

            now = time.time()
            if now - self.last_cleanup_at >= self.cleanup_interval_seconds:
                self.last_cleanup_at = now
                self._cleanup(protected_path=path)
        except Exception:
            self.handleError(record)

    def flush(self) -> None:
        if self.stream and not self.stream.closed:
            self.stream.flush()

    def close(self) -> None:
        try:
            if self.stream:
                self.stream.close()
        finally:
            self.stream = None
            super().close()


def configure_logging() -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return

    level_name = os.getenv("LOGGING_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    formatter = TimezoneFormatter(DEFAULT_LOG_FORMAT)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)

    handlers: list[logging.Handler] = [stream_handler]

    if _env_bool("LOG_FILE_ENABLED", True):
        log_dir = Path(os.getenv("LOG_DIR", "logs"))
        retention_days = _env_int("LOG_FILE_RETENTION_DAYS", 14)
        max_total_bytes = _env_int("LOG_FILE_MAX_TOTAL_BYTES", 100 * 1024 * 1024)

        file_handler = DailyFileHandler(
            log_dir=log_dir,
            retention_days=retention_days,
            max_total_bytes=max_total_bytes,
        )
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    logging.basicConfig(level=level, handlers=handlers, force=True)
    logging.getLogger().setLevel(level)
    logging.getLogger("uvicorn").setLevel(level)
    logging.getLogger("uvicorn.access").setLevel(level)
    _CONFIGURED = True
