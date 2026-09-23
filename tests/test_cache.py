"""The @cached decorator: typed keys, invalidation, failure policy, value safety."""

from __future__ import annotations

import asyncio
import dataclasses
import datetime as dt
import enum
import uuid
from decimal import Decimal

import pytest
from app.cache import (
    CacheKeyError,
    bypass_cache,
    cache_key,
    cached,
    invalidate,
    invalidate_function,
    invalidate_namespace,
    refresh,
)
from app.core.config import settings
from app.core.redis import set_redis
from pydantic import BaseModel

from tests.conftest import DownRedis


class Calls:
    """Counts how often the wrapped function really ran."""

    def __init__(self) -> None:
        self.count = 0


@pytest.fixture
def calls() -> Calls:
    return Calls()


async def _cache_keys(redis_client, pattern: str = "*:cache:*") -> list[str]:
    return sorted([key async for key in redis_client.scan_iter(match=pattern)])


# --------------------------------------------------------------------------- #
# Hits, misses, TTL
# --------------------------------------------------------------------------- #
async def test_second_call_is_served_from_redis(redis_client, calls):
    @cached(ttl=30, namespace="t-hit")
    async def square(x: int) -> int:
        calls.count += 1
        return x * x

    assert await square(4) == 16
    assert await square(4) == 16
    assert calls.count == 1
    assert await square(5) == 25
    assert calls.count == 2

    key = cache_key(square, 4)
    assert key.startswith(f"{settings.redis.key_prefix}:cache:t-hit:tests.test_cache.")
    assert 0 < await redis_client.ttl(key) <= 30


async def test_entries_expire_after_their_ttl(redis_client, calls):
    @cached(ttl=1, namespace="t-ttl")
    async def now_ish() -> int:
        calls.count += 1
        return calls.count

    assert await now_ish() == 1
    assert await now_ish() == 1
    await asyncio.sleep(1.2)
    assert await now_ish() == 2


async def test_none_results_are_cached_too(redis_client, calls):
    @cached(ttl=30, namespace="t-none")
    async def maybe(x: int) -> None:
        calls.count += 1

    assert await maybe(1) is None
    assert await maybe(1) is None
    assert calls.count == 1


# --------------------------------------------------------------------------- #
# Keys
# --------------------------------------------------------------------------- #
async def test_arguments_of_different_types_never_collide(redis_client, calls):
    @cached(ttl=30, namespace="t-types")
    async def lookup(arg):
        calls.count += 1
        return {"arg": arg, "type": type(arg).__name__}

    values = [1, "1", 1.0, True, None, "None"]
    for value in values:
        result = await lookup(value)
        assert result == {"arg": value, "type": type(value).__name__}
    assert calls.count == len(values)

    # And every one of them is now a hit returning its own result.
    for value in values:
        assert (await lookup(value))["type"] == type(value).__name__
    assert calls.count == len(values)


async def test_containers_keep_their_type_in_the_key(redis_client, calls):
    @cached(ttl=30, namespace="t-containers")
    async def echo(value) -> str:
        calls.count += 1
        return type(value).__name__

    for value in ([1, 2], (1, 2), {1: "a"}, {"1": "a"}, {1, 2}, b"12", "12"):
        await echo(value)
    assert calls.count == 7
    # Dict ordering and set ordering do not change the key.
    assert cache_key(echo, {"a": 1, "b": 2}) == cache_key(echo, {"b": 2, "a": 1})
    assert cache_key(echo, {3, 1, 2}) == cache_key(echo, frozenset({2, 3, 1}))


async def test_positional_keyword_and_default_calls_share_an_entry(redis_client, calls):
    @cached(ttl=30, namespace="t-bind")
    async def page(user_id: str, limit: int = 20) -> list[int]:
        calls.count += 1
        return list(range(limit))

    await page("u1")
    await page("u1", 20)
    await page(user_id="u1", limit=20)
    await page("u1", limit=20)
    assert calls.count == 1
    await page("u1", 5)
    assert calls.count == 2


class Color(enum.Enum):
    RED = 1


class Query(BaseModel):
    term: str
    limit: int = 10


@dataclasses.dataclass
class Point:
    x: int
    y: int


async def test_rich_argument_types_produce_stable_keys(redis_client, calls):
    @cached(ttl=30, namespace="t-rich")
    async def describe(value) -> str:
        calls.count += 1
        return repr(value)

    samples = [
        uuid.UUID("12345678-1234-5678-1234-567812345678"),
        Decimal("1.10"),
        dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC),
        dt.date(2026, 1, 2),
        dt.time(3, 4, 5),
        dt.timedelta(minutes=5),
        Color.RED,
        Query(term="fastapi"),
        Point(1, 2),
    ]
    for sample in samples:
        await describe(sample)
        await describe(sample)
    assert calls.count == len(samples)
    # Equal models give equal keys; the enum is not confused with its value.
    assert cache_key(describe, Query(term="fastapi")) == cache_key(describe, Query(term="fastapi"))
    assert cache_key(describe, Color.RED) != cache_key(describe, 1)


async def test_unsupported_arguments_raise_instead_of_never_matching(redis_client):
    @cached(ttl=30, namespace="t-bad")
    async def use(conn) -> int:
        return 1

    with pytest.raises(CacheKeyError, match="argument 'conn' of type object"):
        await use(object())


async def test_excluded_parameters_are_left_out_of_the_key(redis_client, calls):
    @cached(ttl=30, namespace="t-exclude", exclude=("session",))
    async def count_orders(customer_id: int, session: object) -> int:
        calls.count += 1
        return 3

    assert await count_orders(7, object()) == 3
    assert await count_orders(7, session=object()) == 3
    assert calls.count == 1

    with pytest.raises(ValueError, match="unknown parameters"):
        cached(exclude=("nope",))(count_orders.__wrapped__)


async def test_methods_share_entries_across_instances(redis_client, calls):
    class Reports:
        @cached(ttl=30, namespace="t-method", drop_first_arg=True)
        async def summary(self, user_id: str) -> dict[str, str]:
            calls.count += 1
            return {"user": user_id}

    assert await Reports().summary("u1") == {"user": "u1"}
    assert await Reports().summary("u1") == {"user": "u1"}
    assert calls.count == 1
    assert cache_key(Reports().summary, "u1") == cache_key(Reports.summary, None, "u1")

    # Invalidate by name without an instance.
    qualname = Reports.summary.__qualname__
    assert await invalidate("t-method", qualname, "u1") is True
    await Reports().summary("u1")
    assert calls.count == 2


# --------------------------------------------------------------------------- #
# Invalidation, refresh, bypass
# --------------------------------------------------------------------------- #
async def test_invalidate_one_entry(redis_client, calls):
    @cached(ttl=30, namespace="t-inv")
    async def total(tenant: str) -> int:
        calls.count += 1
        return calls.count

    await total("a")
    await total("b")
    assert await invalidate("t-inv", total.__qualname__, "a") is True
    assert await invalidate("t-inv", total.__qualname__, tenant="a") is False  # already gone
    assert await total("a") == 3  # recomputed
    assert await total("b") == 2  # untouched

    with pytest.raises(LookupError):
        await invalidate("t-inv", "does_not_exist", "a")


async def test_invalidate_namespace_and_function(redis_client, calls):
    @cached(ttl=30, namespace="t-ns")
    async def one(x: int) -> int:
        return x

    @cached(ttl=30, namespace="t-ns")
    async def two(x: int) -> int:
        return x

    @cached(ttl=30, namespace="t-ns-other")
    async def three(x: int) -> int:
        return x

    for x in range(3):
        await one(x)
        await two(x)
        await three(x)

    assert await invalidate_function(one) == 3
    assert len(await _cache_keys(redis_client, "*:cache:t-ns:*")) == 3  # two() remains
    assert await invalidate_namespace("t-ns") == 3
    assert await _cache_keys(redis_client, "*:cache:t-ns:*") == []
    assert len(await _cache_keys(redis_client, "*:cache:t-ns-other:*")) == 3


async def test_namespace_wildcards_are_matched_literally(redis_client):
    @cached(ttl=30, namespace="a*")
    async def star(x: int) -> int:
        return x

    @cached(ttl=30, namespace="ab")
    async def plain(x: int) -> int:
        return x

    await star(1)
    await plain(1)
    assert await invalidate_namespace("a*") == 1
    assert len(await _cache_keys(redis_client, "*:cache:ab:*")) == 1


async def test_refresh_recomputes_and_stores(redis_client, calls):
    @cached(ttl=30, namespace="t-refresh")
    async def version(name: str) -> int:
        calls.count += 1
        return calls.count

    assert await version("x") == 1
    assert await refresh(version, "x") == 2
    assert await version("x") == 2  # served from the refreshed entry
    assert calls.count == 2


async def test_bypass_skips_reads_and_writes(redis_client, calls):
    @cached(ttl=30, namespace="t-bypass")
    async def value() -> int:
        calls.count += 1
        return calls.count

    with bypass_cache():
        assert await value() == 1
        assert await value() == 2
    assert await _cache_keys(redis_client, "*:cache:t-bypass:*") == []
    assert await value() == 3
    assert await value() == 3


async def test_global_switch_disables_caching(redis_client, calls, monkeypatch):
    monkeypatch.setattr(settings.cache, "enabled", False)

    @cached(ttl=30, namespace="t-off")
    async def value() -> int:
        calls.count += 1
        return calls.count

    assert [await value(), await value()] == [1, 2]
    assert await _cache_keys(redis_client, "*:cache:t-off:*") == []


# --------------------------------------------------------------------------- #
# Failure policy and value safety
# --------------------------------------------------------------------------- #
class RecordingLogger:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, object]]] = []

    def warning(self, event: str, **fields: object) -> None:
        self.events.append((event, fields))


async def test_redis_down_means_the_function_still_runs(redis_client, calls, monkeypatch):
    import app.cache

    recorder = RecordingLogger()
    monkeypatch.setattr(app.cache, "logger", recorder)

    @cached(ttl=30, namespace="t-down")
    async def compute(x: int) -> int:
        calls.count += 1
        return x + 1

    set_redis(DownRedis(decode_responses=True))
    assert await compute(1) == 2
    assert await compute(1) == 2
    assert calls.count == 2
    assert [event for event, _ in recorder.events] == ["cache_backend_unavailable"] * 2
    assert recorder.events[0][1]["operation"] == "get"


async def test_redis_failing_on_write_still_returns_the_result(redis_client, calls):
    class ReadOnlyRedis(type(redis_client)):
        async def set(self, *args, **kwargs):
            from redis.exceptions import ConnectionError as RedisConnectionError

            raise RedisConnectionError("write failed")

    @cached(ttl=30, namespace="t-write")
    async def compute() -> str:
        calls.count += 1
        return "ok"

    set_redis(ReadOnlyRedis(decode_responses=True))
    assert await compute() == "ok"
    assert calls.count == 1


async def test_corrupt_entries_are_recomputed(redis_client, calls):
    @cached(ttl=30, namespace="t-corrupt")
    async def compute() -> list[int]:
        calls.count += 1
        return [1, 2]

    await redis_client.set(cache_key(compute), "{not json")
    assert await compute() == [1, 2]
    assert await compute() == [1, 2]
    assert calls.count == 1


@pytest.mark.parametrize(
    "result",
    [dt.datetime(2026, 1, 1, tzinfo=dt.UTC), (1, 2), {1: "a"}, uuid.uuid4(), float("nan")],
)
async def test_values_that_change_type_through_json_are_refused(redis_client, result):
    @cached(ttl=30, namespace="t-values")
    async def produce():
        return result

    with pytest.raises(TypeError, match="JSON round trip"):
        await produce()


def test_only_async_functions_can_be_decorated():
    with pytest.raises(TypeError, match="async"):

        @cached(ttl=30)
        def sync(x: int) -> int:
            return x

    with pytest.raises(ValueError, match="ttl"):
        cached(ttl=0)
