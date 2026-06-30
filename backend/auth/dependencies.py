import logging

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models import App
from utils import (
    get_request_ip,
    is_ip_allowed,
    is_timestamp_valid,
    parse_allowed_ips,
    verify_body_signature,
)

logger = logging.getLogger(__name__)


async def get_app_by_client_id(
    db: AsyncSession,
    *,
    client_id: str,
) -> App | None:
    result = await db.execute(select(App).where(App.client_id == client_id))
    return result.scalar_one_or_none()


async def authenticate_signed_request(
    *,
    request: Request,
    db: AsyncSession,
    x_client_id: str | None,
    x_signature: str | None,
    timestamp: int,
    unique_key: str | None = None,
) -> tuple[App, str | None]:
    if not x_client_id or not x_signature:
        logger.warning("[AUTH] Missing client authentication headers")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing client authentication headers",
        )

    app = await get_app_by_client_id(db, client_id=x_client_id)
    body = await request.body()
    if app is None or not verify_body_signature(
        body=body,
        signature=x_signature,
        secret=app.client_secret if app else None,
    ):
        logger.warning("[AUTH] Invalid request signature client_id=%s", x_client_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid request signature",
        )

    if not is_timestamp_valid(timestamp):
        logger.warning(
            "[AUTH] Request timestamp outside allowed window client_id=%s unique_key=%s",
            x_client_id,
            unique_key,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Request timestamp is outside the allowed window",
        )

    request_ip = get_request_ip(request)
    allowed_ips = parse_allowed_ips(app.allowed_ips)
    if allowed_ips and not is_ip_allowed(request_ip, allowed_ips):
        logger.warning(
            "[AUTH] Client IP is not allowed client_id=%s request_ip=%s",
            x_client_id,
            request_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Client IP is not allowed",
        )

    return app, request_ip
