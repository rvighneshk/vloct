from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.internal.triage import router as internal_triage_router
from app.api.internal.worker import router as internal_worker_router
from app.api.v1.ai_register import router as ai_register_router
from app.api.v1.auth import router as auth_router
from app.api.v1.feeds import router as feeds_router
from app.api.v1.findings import router as findings_router
from app.api.v1.reports import router as reports_router
from app.api.v1.scans import router as scans_router
from app.api.v1.scopes import router as scopes_router
from app.config import get_settings
from app.db.session import dispose_engine, get_engine, session_scope
from app.services.catalog_seed import seed_check_catalog

MAX_INTERNAL_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB


class _PayloadTooLargeError(Exception):
    pass


class InternalBodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int = MAX_INTERNAL_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope.get("path", "").startswith("/internal/"):
            await self.app(scope, receive, send)
            return

        for key, value in scope.get("headers", ()):
            if key.lower() == b"content-length":
                try:
                    if int(value.decode("ascii")) > self.max_bytes:
                        resp = JSONResponse(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            content={"detail": "Internal ingest payload exceeds 2 MiB limit"},
                        )
                        await resp(scope, receive, send)
                        return
                except ValueError:
                    resp = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Invalid Content-Length header"},
                    )
                    await resp(scope, receive, send)
                    return

        received_bytes = 0

        async def limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_bytes:
                    raise _PayloadTooLargeError()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _PayloadTooLargeError:
            resp = JSONResponse(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                content={"detail": "Internal ingest payload exceeds 2 MiB limit"},
            )
            await resp(scope, receive, send)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Validate runtime settings at startup (refuses DATABASE_OWNER_URL)
    get_settings()
    # Ensure Malaysian regulatory check_catalog is idempotently seeded on startup
    async with session_scope() as session:
        await seed_check_catalog(session)
    yield
    await dispose_engine()


app = FastAPI(
    title="VLOCT — Sovereign Cybersecurity & AI Governance Platform",
    version="1.0.0-m4",
    lifespan=lifespan,
)
app.add_middleware(InternalBodySizeLimitMiddleware)


async def _health_check() -> dict[str, str]:
    engine = get_engine()
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/healthz", tags=["health"])
async def healthz() -> dict[str, str]:
    return await _health_check()


@app.get("/api/v1/healthz", tags=["health"])
async def api_v1_healthz() -> dict[str, str]:
    return await _health_check()


app.include_router(auth_router)
app.include_router(scopes_router)
app.include_router(scans_router)
app.include_router(findings_router)
app.include_router(feeds_router)
app.include_router(ai_register_router)
app.include_router(reports_router)
app.include_router(internal_worker_router)
app.include_router(internal_triage_router)
