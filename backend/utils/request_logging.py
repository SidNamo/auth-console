import json
import logging
import time
from collections.abc import Callable
from typing import Any

from fastapi import Request, Response

logger = logging.getLogger(__name__)

SENSITIVE_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-signature",
    "signature",
    "password",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "token",
}


def _mask(value: Any) -> str:
    text = str(value)
    if len(text) <= 8:
        return "***"
    return f"{text[:4]}...{text[-4:]}"


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text.lower() in SENSITIVE_KEYS:
                sanitized[key_text] = _mask(item)
            else:
                sanitized[key_text] = _sanitize(item)
        return sanitized
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    return value


def _decode_body(body: bytes, content_type: str) -> Any:
    if not body:
        return None

    text = body.decode("utf-8", errors="replace")
    if "application/json" in content_type:
        try:
            return _sanitize(json.loads(text))
        except json.JSONDecodeError:
            pass

    return text


async def _restore_request_body(request: Request, body: bytes) -> None:
    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    request._receive = receive


async def log_requests(request: Request, call_next: Callable) -> Response:
    started_at = time.perf_counter()
    request_body = await request.body()
    await _restore_request_body(request, request_body)

    request_log = {
        "method": request.method,
        "path": request.url.path,
        "query": str(request.url.query),
        "client_ip": request.client.host if request.client else None,
        "headers": _sanitize(dict(request.headers)),
        "body": _decode_body(
            request_body,
            request.headers.get("content-type", ""),
        ),
    }

    try:
        response = await call_next(request)
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - started_at) * 1000, 2)
        logger.exception(
            "[HTTP] request failed elapsed_ms=%s request=%s error=%s",
            elapsed_ms,
            json.dumps(request_log, ensure_ascii=False, default=str),
            str(exc),
        )
        raise

    response_body = b""
    async for chunk in response.body_iterator:
        response_body += chunk

    response_log = {
        "status_code": response.status_code,
        "headers": _sanitize(dict(response.headers)),
        "body": _decode_body(
            response_body,
            response.headers.get("content-type", ""),
        ),
    }
    elapsed_ms = round((time.perf_counter() - started_at) * 1000, 2)

    logger.info(
        "[HTTP] request completed elapsed_ms=%s request=%s response=%s",
        elapsed_ms,
        json.dumps(request_log, ensure_ascii=False, default=str),
        json.dumps(response_log, ensure_ascii=False, default=str),
    )

    return Response(
        content=response_body,
        status_code=response.status_code,
        headers=dict(response.headers),
        media_type=response.media_type,
        background=response.background,
    )
