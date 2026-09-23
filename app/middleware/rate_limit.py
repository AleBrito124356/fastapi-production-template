"""Redis sliding-window rate limiting per client IP.

Each request records a timestamped member in one or more Redis sorted sets
("buckets"). Old entries outside the window are trimmed atomically in the same
pipeline, so the count reflects a true sliding window rather than a fixed bucket
that resets on a boundary.

Buckets
-------
* **Default bucket** per client IP, HTTP method and *route template*
  (``/api/v1/users/{user_id}``), limited by ``RATE_LIMIT__MAX_REQUESTS`` per
  ``RATE_LIMIT__WINDOW_SECONDS``. Keying on the template rather than the raw
  path means path parameters and random 404 paths cannot mint fresh buckets
  (and an unbounded number of Redis keys); every unmatched path shares one.
* **Route policies** (``RATE_LIMIT__ROUTE_LIMITS``): a request whose path starts
  with a configured prefix also counts against that policy's own bucket per
  client IP. By default login and register allow 10/minute and refresh
  30/minute per client, on top of the default bucket.

A request is rejected when any of its buckets is full. Standard
``X-RateLimit-*`` headers describe the most restrictive bucket; a rejection is a
429 problem+json with ``Retry-After``.

If Redis is unreachable the middleware follows ``settings.limiter_fail_open``:
log ``rate_limit_backend_unavailable`` and serve the request (fail open), or
answer 503 (fail closed). It never turns an outage into a 500.
"""

from __future__ import annotations

import ipaddress
import math
import time
import uuid
from dataclasses import dataclass
from functools import lru_cache

import structlog
from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Match

from app.core.config import parse_rate, settings
from app.core.exceptions import ServiceUnavailableError
from app.core.logging import current_request_id
from app.core.redis import get_redis, prefixed
from app.middleware.problem import problem_response

logger = structlog.get_logger("api.ratelimit")

UNMATCHED_ROUTE = "<unmatched>"


@dataclass(frozen=True)
class Bucket:
    key: str
    limit: int
    window: int


@dataclass(frozen=True)
class Decision:
    allowed: bool
    limit: int
    remaining: int
    reset: int
    retry_after: int = 0
    window: int = 0


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        limit_cfg = settings.rate_limit
        path = request.url.path

        if not limit_cfg.enabled or path in limit_cfg.exempt_paths:
            return await call_next(request)

        buckets = _buckets_for(request, _client_ip(request))
        try:
            decision = await _consume(buckets)
        except RedisError as exc:
            fail_open = settings.limiter_fail_open
            logger.warning(
                "rate_limit_backend_unavailable",
                path=path,
                error=str(exc),
                fail_open=fail_open,
            )
            if fail_open:
                return await call_next(request)
            unavailable = ServiceUnavailableError("Rate limiting is temporarily unavailable")
            return problem_response(
                status_code=unavailable.status_code,
                title=unavailable.title,
                detail=unavailable.detail,
                error_type=unavailable.error_type,
                instance=path,
                request_id=current_request_id(),
                headers=unavailable.headers,
            )

        if not decision.allowed:
            rejected = problem_response(
                status_code=429,
                title="Too Many Requests",
                detail=f"Rate limit of {decision.limit} requests per {decision.window}s exceeded",
                error_type="https://errors.example.com/rate-limit-exceeded",
                instance=path,
                request_id=current_request_id(),
                headers={"Retry-After": str(decision.retry_after)},
            )
            _set_headers(rejected, decision)
            return rejected

        response = await call_next(request)
        _set_headers(response, decision)
        return response


def _buckets_for(request: Request, client_ip: str) -> list[Bucket]:
    cfg = settings.rate_limit
    buckets = [
        Bucket(
            key=prefixed("ratelimit", client_ip, request.method, _route_template(request)),
            limit=cfg.max_requests,
            window=cfg.window_seconds,
        )
    ]
    policy = _matching_policy(request.url.path, cfg.route_limits or {})
    if policy is not None:
        prefix, spec = policy
        limit, window = parse_rate_cached(spec)
        key = prefixed("ratelimit", "policy", prefix, client_ip)
        buckets.append(Bucket(key=key, limit=limit, window=window))
    return buckets


@lru_cache(maxsize=256)
def parse_rate_cached(spec: str) -> tuple[int, int]:
    return parse_rate(spec)


def _matching_policy(path: str, policies: dict[str, str]) -> tuple[str, str] | None:
    """Longest configured prefix that matches ``path`` on a segment boundary."""

    best: tuple[str, str] | None = None
    for prefix, spec in policies.items():
        base = prefix.rstrip("/") or "/"
        if (path == base or path.startswith(base.rstrip("/") + "/")) and (
            best is None or len(base) > len(best[0])
        ):
            best = (base, spec)
    return best


def _route_template(request: Request) -> str:
    """The path template of the route that will handle the request.

    The middleware runs before routing, so match the app's routes the same way
    the router will. A method mismatch (405) still resolves to the template.
    """

    app = request.scope.get("app")
    routes = getattr(getattr(app, "router", None), "routes", ())
    partial: str | None = None
    for route in routes:
        match, _ = route.matches(request.scope)
        if match is Match.FULL:
            return str(getattr(route, "path", UNMATCHED_ROUTE))
        if match is Match.PARTIAL and partial is None:
            partial = str(getattr(route, "path", UNMATCHED_ROUTE))
    return partial or UNMATCHED_ROUTE


async def _consume(buckets: list[Bucket]) -> Decision:
    """Record the request in every bucket and decide, in one MULTI/EXEC."""

    now = time.time()
    member = f"{now}:{uuid.uuid4().hex}"
    redis = get_redis()

    async with redis.pipeline(transaction=True) as pipe:
        for bucket in buckets:
            pipe.zremrangebyscore(bucket.key, 0, now - bucket.window)
            pipe.zadd(bucket.key, {member: now})
            pipe.zcard(bucket.key)
            pipe.expire(bucket.key, bucket.window)
        results = await pipe.execute()
    counts = [int(results[index * 4 + 2]) for index in range(len(buckets))]

    full = [(b, c) for b, c in zip(buckets, counts, strict=True) if c > b.limit]
    if not full:
        # Report the bucket closest to its limit.
        bucket, count = min(
            zip(buckets, counts, strict=True), key=lambda item: item[0].limit - item[1]
        )
        return Decision(
            allowed=True,
            limit=bucket.limit,
            remaining=max(0, bucket.limit - count),
            reset=int(now + bucket.window),
            window=bucket.window,
        )

    # Rejected: undo our record everywhere so a client hammering a full bucket
    # does not keep it saturated, and compute when the fullest bucket frees up.
    async with redis.pipeline(transaction=False) as pipe:
        for bucket in buckets:
            pipe.zrem(bucket.key, member)
        for bucket, _ in full:
            pipe.zrange(bucket.key, 0, 0, withscores=True)
        cleanup = await pipe.execute()
    oldest_entries = cleanup[len(buckets) :]

    waits = [
        (
            max(1, math.ceil(float(oldest[0][1]) + bucket.window - now))
            if oldest
            else bucket.window,
            bucket,
        )
        for (bucket, _), oldest in zip(full, oldest_entries, strict=True)
    ]
    retry_after, blocking = max(waits, key=lambda item: item[0])
    return Decision(
        allowed=False,
        limit=blocking.limit,
        remaining=0,
        reset=int(now + retry_after),
        retry_after=retry_after,
        window=blocking.window,
    )


def _client_ip(request: Request) -> str:
    """Return the address to rate-limit on.

    With ``N = trusted_proxy_count`` proxies in front of the app, each proxy
    appends the address it received the request from to ``X-Forwarded-For``. The
    Nth entry from the right was therefore written by the outermost trusted proxy
    and is the real client; everything to its left came from the client and may
    be forged. Too few entries (a request that bypassed the proxies) or an entry
    that is not an IP address falls back to the socket peer.
    """

    peer = request.client.host if request.client is not None else "unknown"
    hops = settings.rate_limit.proxy_hops
    if hops <= 0:
        return peer

    # Repeated X-Forwarded-For headers are equivalent to one comma-joined header.
    chain = [
        part.strip()
        for header in request.headers.getlist("x-forwarded-for")
        for part in header.split(",")
        if part.strip()
    ]
    if len(chain) < hops:
        return peer
    return _parse_ip(chain[-hops]) or peer


def _parse_ip(value: str) -> str | None:
    """Normalise an X-Forwarded-For entry to an IP address, or None if invalid."""

    candidate = value.strip()
    if candidate.startswith("["):  # "[2001:db8::1]:443"
        candidate = candidate[1 : candidate.find("]")] if "]" in candidate else ""
    elif candidate.count(":") == 1:  # "203.0.113.9:51234"
        candidate = candidate.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _set_headers(response: Response, decision: Decision) -> None:
    response.headers["X-RateLimit-Limit"] = str(decision.limit)
    response.headers["X-RateLimit-Remaining"] = str(decision.remaining)
    response.headers["X-RateLimit-Reset"] = str(decision.reset)
