"""Redis-backed memoisation for async functions, with explicit invalidation.

Usage
-----
::

    from app.cache import cached, invalidate, invalidate_namespace

    @cached(ttl=30, namespace="stats")
    async def active_user_count(tenant_id: str) -> int:
        ...

    # When the underlying data changes:
    await invalidate("stats", "active_user_count", tenant_id)   # one entry
    await invalidate_namespace("stats")                          # the whole namespace

Also available: ``refresh(fn, *args)`` recomputes and stores an entry now,
``invalidate_function(fn)`` drops every entry of one function, ``cache_key(fn,
*args)`` shows the key a call maps to, and ``with bypass_cache(): ...`` runs the
calls inside the block uncached (nothing read, nothing written).
``CACHE__ENABLED=false`` turns every ``@cached`` function into a pass-through.

For methods pass ``drop_first_arg=True`` so ``self`` is not part of the key, and
list any other parameter that must not be part of the key (a database session,
a logger) in ``exclude``::

    @cached(ttl=30, namespace="users", drop_first_arg=True, exclude=("session",))
    async def get_summary(self, user_id: str, session: AsyncSession) -> dict: ...

Keys
----
Arguments are first bound to the function signature, so ``f(1)``, ``f(x=1)`` and
``f()`` with a default of 1 share one entry. Each value is then encoded together
with its type: ``1``, ``"1"``, ``1.0``, ``True`` and ``None`` produce five
different keys, as do a list and a tuple, or ``{1: ...}`` and ``{"1": ...}``.
Supported argument types: None, bool, int, float, str, bytes, list, tuple, dict,
set/frozenset, UUID, Decimal, datetime/date/time/timedelta, Enum, dataclasses
and Pydantic models. Anything else raises :class:`CacheKeyError` (a
``TypeError``) instead of silently producing a key that can never match again,
such as a default ``repr`` with a memory address in it. The Redis key is
``<prefix>:cache:<namespace>:<module.qualname>:<sha256>``.

Values
------
Results are stored as JSON and must survive a JSON round trip unchanged, or a
cache hit would hand back something different from a miss (a ``datetime`` would
come back as a ``str``, a tuple as a list). Anything else raises ``TypeError`` on
the first call; return ``model.model_dump(mode="json")`` for Pydantic models.

Failure policy
--------------
The cache is an optimisation, never a dependency: if Redis fails, the function
runs uncached and ``cache_backend_unavailable`` is logged.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import enum
import functools
import hashlib
import inspect
import json
import uuid
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextvars import ContextVar
from decimal import Decimal
from typing import Any, TypeVar, cast

import structlog
from pydantic import BaseModel
from redis.exceptions import RedisError

from app.core.config import settings
from app.core.redis import get_redis, prefixed

F = TypeVar("F", bound=Callable[..., Awaitable[Any]])

logger = structlog.get_logger("api.cache")

_META_ATTR = "__cached_meta__"
_bypass: ContextVar[bool] = ContextVar("cache_bypass", default=False)


class CacheKeyError(TypeError):
    """An argument cannot be turned into a stable cache key."""


# --------------------------------------------------------------------------- #
# Key construction
# --------------------------------------------------------------------------- #
def _qualified(obj: type) -> str:
    return f"{obj.__module__}.{obj.__qualname__}"


def _canonical(value: Any) -> Any:
    """Encode a value as JSON-compatible data that keeps its type.

    JSON scalars already distinguish null, booleans, integers, floats and strings.
    Everything else becomes an object with a single tag key; plain dicts are
    encoded as tagged pair lists, so no user value can imitate a tag.
    """

    if value is None or type(value) in (bool, int, float, str):
        return value
    if isinstance(value, enum.Enum):
        return {"__enum__": _qualified(type(value)), "value": _canonical(value.value)}
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, bytes | bytearray):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    if isinstance(value, tuple):
        return {"__tuple__": [_canonical(item) for item in value]}
    if isinstance(value, dict):
        pairs = [[_canonical(k), _canonical(v)] for k, v in value.items()]
        return {"__dict__": sorted(pairs, key=lambda pair: _dumps(pair[0]))}
    if isinstance(value, set | frozenset):
        return {"__set__": sorted(_dumps(_canonical(item)) for item in value)}
    if isinstance(value, uuid.UUID):
        return {"__uuid__": str(value)}
    if isinstance(value, Decimal):
        return {"__decimal__": str(value)}
    if isinstance(value, dt.datetime):  # before date: datetime is a date subclass
        return {"__datetime__": value.isoformat()}
    if isinstance(value, dt.date):
        return {"__date__": value.isoformat()}
    if isinstance(value, dt.time):
        return {"__time__": value.isoformat()}
    if isinstance(value, dt.timedelta):
        return {"__timedelta__": value.total_seconds()}
    if isinstance(value, BaseModel):
        return {
            "__model__": _qualified(type(value)),
            "data": _canonical(value.model_dump(mode="json")),
        }
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            "__dataclass__": _qualified(type(value)),
            "data": _canonical(dataclasses.asdict(value)),
        }
    raise CacheKeyError(type(value).__qualname__)


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _glob_escape(text: str) -> str:
    """Escape Redis SCAN MATCH wildcards so a namespace matches literally."""

    for char in ("\\", "*", "?", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text


@dataclasses.dataclass(frozen=True)
class _CachedFunction:
    func: Callable[..., Awaitable[Any]]
    signature: inspect.Signature
    namespace: str
    name: str
    ttl: int
    drop_first_arg: bool
    exclude: frozenset[str]

    def key_for(
        self,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        first_arg_given: bool = True,
    ) -> str:
        """Build the key for a call. Raises ``TypeError`` if the call does not fit."""

        if self.drop_first_arg and not first_arg_given:
            args = (None, *args)  # stand-in for ``self``; it is dropped below
        bound = self.signature.bind(*args, **kwargs)
        bound.apply_defaults()
        arguments = list(bound.arguments.items())
        if self.drop_first_arg:
            arguments = arguments[1:]

        encoded: dict[str, Any] = {}
        for param, value in arguments:
            if param in self.exclude:
                continue
            try:
                encoded[param] = _canonical(value)
            except CacheKeyError as exc:
                raise CacheKeyError(
                    f"@cached {self.name}: cannot build a cache key from argument "
                    f"{param!r} of type {exc}; pass a JSON-friendly value or add it "
                    f"to exclude=(...)"
                ) from None
        digest = hashlib.sha256(_dumps(encoded).encode("utf-8")).hexdigest()[:40]
        return prefixed("cache", self.namespace, self.name, digest)

    def encode_result(self, result: Any) -> str:
        try:
            payload = json.dumps(result, allow_nan=False)
            round_trips = json.loads(payload) == result
        except (TypeError, ValueError):
            round_trips = False
        if not round_trips:
            raise TypeError(
                f"@cached {self.name} returned a {type(result).__qualname__} that does not "
                "survive a JSON round trip unchanged; return JSON-native data "
                "(e.g. model.model_dump(mode='json'))"
            )
        return payload

    async def store(self, key: str, result: Any) -> None:
        payload = self.encode_result(result)
        try:
            await get_redis().set(key, payload, ex=self.ttl)
        except RedisError as exc:
            _log_unavailable("set", self, exc)


_REGISTRY: dict[tuple[str, str], _CachedFunction] = {}


def _log_unavailable(operation: str, meta: _CachedFunction, exc: Exception) -> None:
    logger.warning(
        "cache_backend_unavailable",
        operation=operation,
        function=meta.name,
        namespace=meta.namespace,
        error=str(exc),
    )


# --------------------------------------------------------------------------- #
# Decorator
# --------------------------------------------------------------------------- #
def cached(
    ttl: int = 60,
    *,
    namespace: str = "default",
    drop_first_arg: bool = False,
    exclude: Iterable[str] = (),
) -> Callable[[F], F]:
    """Cache an async function's JSON-serialisable result in Redis for ``ttl`` seconds."""

    if ttl <= 0:
        raise ValueError("ttl must be a positive number of seconds")

    def decorator(func: F) -> F:
        if not inspect.iscoroutinefunction(func):
            raise TypeError("@cached can only decorate async functions")
        signature = inspect.signature(func)
        excluded = frozenset(exclude)
        unknown = excluded - set(signature.parameters)
        if unknown:
            raise ValueError(f"exclude names unknown parameters: {sorted(unknown)}")

        meta = _CachedFunction(
            func=func,
            signature=signature,
            namespace=namespace,
            name=f"{func.__module__}.{func.__qualname__}",
            ttl=ttl,
            drop_first_arg=drop_first_arg,
            exclude=excluded,
        )
        _REGISTRY[(namespace, func.__qualname__)] = meta
        _REGISTRY[(namespace, meta.name)] = meta

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not settings.cache.enabled or _bypass.get():
                return await func(*args, **kwargs)
            try:
                key = meta.key_for(args, kwargs)
            except CacheKeyError:
                raise
            except TypeError:
                # The call does not match the signature: let the function raise.
                return await func(*args, **kwargs)

            try:
                hit = await get_redis().get(key)
            except RedisError as exc:
                _log_unavailable("get", meta, exc)
                return await func(*args, **kwargs)
            if hit is not None:
                try:
                    return json.loads(hit)
                except ValueError:
                    logger.warning("cache_entry_corrupt", function=meta.name, key=key)

            result = await func(*args, **kwargs)
            await meta.store(key, result)
            return result

        setattr(wrapper, _META_ATTR, meta)
        return cast(F, wrapper)

    return decorator


def _meta_of(fn: Callable[..., Any]) -> _CachedFunction:
    meta = getattr(fn, _META_ATTR, None)
    if not isinstance(meta, _CachedFunction):
        raise TypeError(f"{fn!r} is not decorated with @cached")
    return meta


def _bound_args(fn: Callable[..., Any], args: tuple[Any, ...]) -> tuple[Any, ...]:
    """Prepend ``self`` when ``fn`` is a bound method, like a normal call would."""

    return (fn.__self__, *args) if inspect.ismethod(fn) else args


# --------------------------------------------------------------------------- #
# Invalidation and helpers
# --------------------------------------------------------------------------- #
async def invalidate(namespace: str, name: str, *args: Any, **kwargs: Any) -> bool:
    """Delete the entry for one call signature. Returns True if it existed.

    ``name`` is the function's ``__qualname__`` (or ``module.qualname``); for
    ``drop_first_arg`` functions leave ``self`` out of ``args``. The defining
    module must have been imported, since the key depends on the signature.
    """

    meta = _REGISTRY.get((namespace, name))
    if meta is None:
        raise LookupError(
            f"no @cached function {name!r} in namespace {namespace!r}; import the "
            "module that defines it first"
        )
    key = meta.key_for(args, kwargs, first_arg_given=False)
    return bool(await get_redis().delete(key))


async def invalidate_function(fn: Callable[..., Any]) -> int:
    """Delete every cached entry of one function. Returns the number removed."""

    meta = _meta_of(fn)
    return await _delete_matching(_glob_escape(prefixed("cache", meta.namespace, meta.name)))


async def invalidate_namespace(namespace: str) -> int:
    """Delete every cache entry in a namespace. Returns the number removed."""

    return await _delete_matching(_glob_escape(prefixed("cache", namespace)))


async def _delete_matching(escaped_prefix: str) -> int:
    redis = get_redis()
    removed = 0
    batch: list[Any] = []
    async for key in redis.scan_iter(match=f"{escaped_prefix}:*", count=500):
        batch.append(key)
        if len(batch) >= 500:
            removed += await redis.delete(*batch)
            batch.clear()
    if batch:
        removed += await redis.delete(*batch)
    return removed


async def refresh(fn: Callable[..., Awaitable[Any]], *args: Any, **kwargs: Any) -> Any:
    """Recompute ``fn(*args, **kwargs)``, store the result and return it."""

    meta = _meta_of(fn)
    call_args = _bound_args(fn, args)
    result = await meta.func(*call_args, **kwargs)
    await meta.store(meta.key_for(call_args, kwargs), result)
    return result


def cache_key(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> str:
    """Return the Redis key a call of ``fn`` maps to."""

    return _meta_of(fn).key_for(_bound_args(fn, args), kwargs)


@contextlib.contextmanager
def bypass_cache() -> Iterator[None]:
    """Run ``@cached`` calls inside the block uncached (no read, no write)."""

    token = _bypass.set(True)
    try:
        yield
    finally:
        _bypass.reset(token)
