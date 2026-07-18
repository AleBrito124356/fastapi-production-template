"""Shared async Redis client.

The client is a module-level singleton initialised during application startup
(see ``app/main.py``). Middleware, the cache decorator and the token-revocation
helpers all reach it through :func:`get_redis`, so tests can swap in an in-memory
fake by assigning to :func:`set_redis`.
"""

from __future__ import annotations

from redis.asyncio import Redis

from app.core.config import settings

_redis: Redis | None = None


async def init_redis() -> Redis:
    """Create the shared client and verify connectivity with a PING."""

    global _redis
    client: Redis = Redis.from_url(
        settings.redis.url,
        encoding="utf-8",
        decode_responses=True,
        health_check_interval=30,
    )
    await client.ping()
    _redis = client
    return client


def set_redis(client: Redis) -> None:
    """Install a Redis client directly. Used by the test suite with fakeredis."""

    global _redis
    _redis = client


def get_redis() -> Redis:
    """Return the initialised client or raise if startup has not run."""

    if _redis is None:
        raise RuntimeError(
            "Redis client is not initialised. Ensure the application lifespan ran "
            "or call set_redis() in tests."
        )
    return _redis


async def close_redis() -> None:
    """Close the client and drop the reference."""

    global _redis
    if _redis is not None:
        await _redis.aclose()
        _redis = None


def prefixed(*parts: str) -> str:
    """Build a namespaced Redis key: ``<prefix>:<parts...>``."""

    return ":".join((settings.redis.key_prefix, *parts))
