"""Async engine and session management.

The engine and sessionmaker are process-level singletons created during the
application lifespan. ``get_db`` is the FastAPI dependency every request uses to
obtain a session; it rolls back and closes automatically. Committing is left to
the service layer so transaction boundaries stay explicit.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import settings

_engine: AsyncEngine | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def _engine_kwargs() -> dict[str, object]:
    # SQLite (used in tests) does not support connection pool sizing arguments.
    if settings.database.is_sqlite:
        return {"echo": settings.database.echo}
    return {
        "echo": settings.database.echo,
        "pool_pre_ping": True,
        "pool_size": settings.database.pool_size,
        "max_overflow": settings.database.max_overflow,
        "pool_timeout": settings.database.pool_timeout,
        "pool_recycle": settings.database.pool_recycle,
    }


def init_engine() -> AsyncEngine:
    """Create the engine and sessionmaker. Idempotent within a process."""

    global _engine, _sessionmaker
    if _engine is None:
        _engine = create_async_engine(settings.database.url, **_engine_kwargs())
        _sessionmaker = async_sessionmaker(
            _engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _engine


def get_engine() -> AsyncEngine:
    if _engine is None:
        raise RuntimeError("Engine is not initialised. Call init_engine() first.")
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    if _sessionmaker is None:
        raise RuntimeError("Sessionmaker is not initialised. Call init_engine() first.")
    return _sessionmaker


def set_sessionmaker(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    """Install a sessionmaker directly. Used by the test suite."""

    global _sessionmaker
    _sessionmaker = sessionmaker


async def dispose_engine() -> None:
    """Dispose the engine's connection pool on shutdown."""

    global _engine, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _sessionmaker = None


async def get_db() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a session with automatic rollback on error."""

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
