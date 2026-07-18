"""A small Redis cache decorator with explicit invalidation.

Usage
-----
Decorate an async function whose arguments are JSON-serialisable scalars::

    from app.cache import cached, invalidate

    @cached(ttl=30, namespace="stats")
    async def active_user_count(tenant_id: str) -> int:
        ...

    # Later, when the underlying data changes:
    await invalidate("stats", "active_user_count", tenant_id)

For methods, pass ``drop_first_arg=True`` so ``self`` is excluded from the key::

    @cached(ttl=30, namespace="users", drop_first_arg=True)
    async def get_summary(self, user_id: str) -> dict: ...

The cached value is JSON-encoded, so return primitives, lists and dicts (Pydantic
models should be dumped with ``.model_dump()`` before returning).
"""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar, cast

from app.core.redis import get_redis, prefixed

F = TypeVar("F", bound=Callable[..., Awaitable[Any]])


def _stable(value: Any) -> str:
    """Render an argument into a stable string for key construction."""

    if isinstance(value, (str, int, float, bool)) or value is None:
        return str(value)
    return repr(value)


def _build_key(namespace: str, name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    parts = [name]
    parts.extend(_stable(a) for a in args)
    parts.extend(f"{k}={_stable(v)}" for k, v in sorted(kwargs.items()))
    raw = "|".join(parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return prefixed("cache", namespace, digest)


def cached(
    ttl: int = 60,
    *,
    namespace: str = "default",
    drop_first_arg: bool = False,
) -> Callable[[F], F]:
    """Cache an async function's return value in Redis for ``ttl`` seconds."""

    def decorator(func: F) -> F:
        name = func.__qualname__

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            redis = get_redis()
            key_args = args[1:] if drop_first_arg else args
            key = _build_key(namespace, name, key_args, kwargs)

            hit = await redis.get(key)
            if hit is not None:
                return json.loads(hit)

            result = await func(*args, **kwargs)
            await redis.set(key, json.dumps(result, default=str), ex=ttl)
            return result

        return cast(F, wrapper)

    return decorator


async def invalidate(namespace: str, name: str, *args: Any, **kwargs: Any) -> None:
    """Delete the exact cache entry produced by the given call signature."""

    key = _build_key(namespace, name, args, kwargs)
    await get_redis().delete(key)


async def invalidate_namespace(namespace: str) -> int:
    """Delete every cache entry in a namespace. Returns the number removed."""

    redis = get_redis()
    pattern = prefixed("cache", namespace, "*")
    removed = 0
    async for key in redis.scan_iter(match=pattern, count=100):
        removed += await redis.delete(key)
    return removed
