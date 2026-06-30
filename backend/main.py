import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from auth.router import router as auth_router
from bootstrap import bootstrap_database
from console.router import router as console_router
from db import close_db, ping_db
from example import router as example_router
from utils.logging_config import configure_logging
from utils.request_logging import log_requests

configure_logging()
logger = logging.getLogger(__name__)

system = os.getenv("SYSTEM", "").lower()
docs_enabled = system in {"loc", "dev"}


def _cors_origins() -> list[str]:
    configured = os.getenv("CORS_ALLOWED_ORIGINS", "")
    origins = [origin.strip() for origin in configured.split(",") if origin.strip()]
    if origins:
        return origins
    if docs_enabled:
        return ["http://localhost:3000", "http://127.0.0.1:3000"]
    return []


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("[APP] Starting auth backend")
    await bootstrap_database()
    yield
    await close_db()
    logger.info("[APP] Stopped auth backend")


app = FastAPI(
    root_path=os.getenv("BACKEND_BASE_PATH", ""),
    docs_url="/docs" if docs_enabled else None,
    redoc_url="/redoc" if docs_enabled else None,
    openapi_url="/openapi.json" if docs_enabled else None,
    lifespan=lifespan,
)

cors_origins = _cors_origins()
if cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

app.middleware("http")(log_requests)
app.include_router(example_router)
app.include_router(auth_router)
app.include_router(console_router)


@app.get("/health")
async def health():
    return {"ok": True}


@app.get("/health/db")
async def health_db():
    await ping_db()
    return {"ok": True}
