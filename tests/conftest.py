"""Shared pytest fixtures.

Database backend auto-detection
-------------------------------
By default tests run against an in-memory SQLite database (``aiosqlite``) using a
``StaticPool`` so every session shares one connection. Set ``TEST_DATABASE_URL`` to
a Postgres DSN (e.g. from a docker-compose or testcontainers Postgres) to run the
exact engine you use in production::

    TEST_DATABASE_URL=postgresql+asyncpg://postgres:postgres@localhost:5432/test

Redis is replaced with an in-memory ``fakeredis`` instance, so the suite needs no
running Redis server.
"""

from __future__ import annotations

import asyncio
import os

# Configure the environment BEFORE importing anything that builds Settings.
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("LOG_JSON", "false")
os.environ.setdefault("LOG_LEVEL", "WARNING")
os.environ.setdefault("JWT__SECRET_KEY", "test-secret-key-that-is-at-least-32-characters")
os.environ.setdefault("RATE_LIMIT__MAX_REQUESTS", "1000")
# Per-route policies (10 logins/minute...) are exercised by their own tests.
os.environ.setdefault("RATE_LIMIT__ROUTE_LIMITS", "{}")

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("DATABASE__URL", TEST_DATABASE_URL)

# Import model modules so their tables register on Base.metadata.
import app.features.users.models  # noqa: E402,F401
import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from app.core.redis import set_redis  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import set_sessionmaker  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from redis.exceptions import ConnectionError as RedisConnectionError  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool  # noqa: E402


@pytest_asyncio.fixture
async def engine():
    is_sqlite = TEST_DATABASE_URL.startswith("sqlite")
    if is_sqlite:
        eng = create_async_engine(
            TEST_DATABASE_URL,
            poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
    else:
        eng = create_async_engine(TEST_DATABASE_URL)

    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    try:
        yield eng
    finally:
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await eng.dispose()


@pytest_asyncio.fixture
async def sessionmaker(engine):
    sm = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    set_sessionmaker(sm)
    return sm


@pytest_asyncio.fixture
async def session(sessionmaker):
    async with sessionmaker() as sess:
        yield sess


class LatencyRedis(fakeredis.aioredis.FakeRedis):
    """fakeredis that yields to the event loop on every command.

    A real Redis is a network round trip away, so concurrent requests interleave
    between commands. Plain fakeredis answers synchronously and hides races such
    as check-then-set; this subclass exposes them.
    """

    delay = 0.001

    async def execute_command(self, *args, **options):
        await asyncio.sleep(self.delay)
        return await super().execute_command(*args, **options)


class _UnreachablePipeline:
    """Buffers commands like a real pipeline; fails on execute, as a real one would."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    def __getattr__(self, _name):
        return lambda *args, **kwargs: self

    async def execute(self, *args, **kwargs):
        raise RedisConnectionError("Error 111 connecting to redis:6379. Connection refused.")


class DownRedis(fakeredis.aioredis.FakeRedis):
    """A Redis client whose server is unreachable: every command raises."""

    async def execute_command(self, *args, **options):
        raise RedisConnectionError("Error 111 connecting to redis:6379. Connection refused.")

    def pipeline(self, transaction=True, shard_hint=None):
        return _UnreachablePipeline()


@pytest.fixture
def redis_down(redis_client):
    """Swap in an unreachable Redis for the rest of the test (after redis_client)."""

    client = DownRedis(decode_responses=True)
    set_redis(client)
    return client


@pytest_asyncio.fixture
async def redis_client():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    set_redis(client)
    try:
        yield client
    finally:
        await client.flushall()
        await client.aclose()


@pytest_asyncio.fixture
async def client(sessionmaker, redis_client):
    # Import here so the app is built after settings/fixtures are configured.
    from app.main import create_app

    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
