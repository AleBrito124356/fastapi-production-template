"""Application factory and lifespan.

``create_app`` builds a fully wired FastAPI instance. The lifespan context manager
owns the expensive, process-wide resources — the async database engine and the
Redis client — creating them on startup and disposing them cleanly on shutdown.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator

import structlog
from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware

from app import __version__
from app.core.config import settings
from app.core.logging import RequestContextMiddleware, configure_logging
from app.core.redis import close_redis, init_redis
from app.db.session import dispose_engine, init_engine
from app.features.health.router import router as health_router
from app.features.users.router import auth_router, users_router
from app.middleware.exception_handlers import register_exception_handlers
from app.middleware.rate_limit import RateLimitMiddleware

logger = structlog.get_logger("api.lifespan")


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    init_engine()
    await init_redis()
    logger.info(
        "startup_complete",
        environment=settings.environment,
        version=__version__,
    )
    try:
        yield
    finally:
        await close_redis()
        await dispose_engine()
        logger.info("shutdown_complete")


def create_app() -> FastAPI:
    configure_logging()

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        debug=settings.debug,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # Middleware executes in reverse registration order, so the request-context
    # middleware added last runs first and its request id is available everywhere.
    app.add_middleware(RateLimitMiddleware)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=["X-Request-ID", "X-RateLimit-Remaining"],
        )
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)

    app.include_router(health_router)
    app.include_router(auth_router, prefix=settings.api_v1_prefix)
    app.include_router(users_router, prefix=settings.api_v1_prefix)

    return app


app = create_app()
