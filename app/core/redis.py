"""Shared async Redis client.

The client is a module-level singleton initialised during application startup
(see ``app/main.py``). Middleware, the cache decorator and the token-revocation
helpers all reach it through :func:`get_redis`, so tests can swap in an in-memory
fake by assigning to :func:`set_redis`.

``REDIS__URL=memory://`` selects an in-process fake (``fakeredis``, from the
``local`` extra or requirements-dev.txt) so the app runs without a Redis server:
that is what ``python -m app run --local`` uses. Its state lives in one process
and is lost on restart, so the settings refuse it in staging and production.
"""

from __future__ import annotations

import structlog
from redis.asyncio import Redis

from app.core.config import MEMORY_REDIS_SCHEME, settings

logger = structlog.get_logger("api.redis")

_redis: Redis | None = None


def create_client(url: str) -> Redis:
    """Build a client for ``url`` without connecting."""

    if url.startswith(MEMORY_REDIS_SCHEME):
        try:
            from fakeredis import aioredis as fake_aioredis
        except ImportError as exc:  # pragma: no cover - exercised via sys.modules in tests
            raise RuntimeError(
                "REDIS__URL=memory:// needs the optional 'fakeredis' package. Install it "
                'with: pip install -e ".[local]"  (or pip install -r requirements-dev.txt)'
            ) from exc
        logger.warning(
            "redis_in_memory",
            detail="state is per process and lost on restart; for local development only",
        )
        client: Redis = fake_aioredis.FakeRedis(decode_responses=True)
        return client
    return Redis.from_url(
        url,
        encoding="utf-8",
        decode_responses=True,
        health_check_interval=30,
    )


async def init_redis() -> Redis:
    """Create the shared client and verify connectivity with a PING."""

    global _redis
    client = create_client(settings.redis.url)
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
