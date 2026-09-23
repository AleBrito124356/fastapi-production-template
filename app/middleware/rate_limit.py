"""Redis sliding-window rate limiting per client IP and route.

Each request records a timestamped member in a Redis sorted set keyed by
``<ip>:<method>:<path>``. Old entries outside the window are trimmed atomically in
the same pipeline, so the count reflects a true sliding window rather than a fixed
bucket that resets on a boundary. Standard ``X-RateLimit-*`` headers are added to
every response; exceeding the limit returns a 429 problem+json with ``Retry-After``.
"""

from __future__ import annotations

import ipaddress
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.config import settings
from app.core.logging import current_request_id
from app.core.redis import get_redis, prefixed
from app.middleware.problem import problem_response


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        limit_cfg = settings.rate_limit
        path = request.url.path

        if not limit_cfg.enabled or path in limit_cfg.exempt_paths:
            return await call_next(request)

        limit = limit_cfg.max_requests
        window = limit_cfg.window_seconds
        client_ip = _client_ip(request)
        key = prefixed("ratelimit", client_ip, request.method, path)

        now = time.time()
        window_start = now - window
        member = f"{now}:{uuid.uuid4().hex}"

        redis = get_redis()
        async with redis.pipeline(transaction=True) as pipe:
            pipe.zremrangebyscore(key, 0, window_start)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, window)
            results = await pipe.execute()

        count = int(results[2])
        remaining = max(0, limit - count)
        reset = int(now + window)

        if count > limit:
            # Best-effort: undo our own record so a rejected request does not keep
            # the window saturated, and compute a precise Retry-After.
            await redis.zrem(key, member)
            oldest = await redis.zrange(key, 0, 0, withscores=True)
            retry_after = max(1, int(float(oldest[0][1]) + window - now)) if oldest else window
            reset = int(now + retry_after)

            rejected = problem_response(
                status_code=429,
                title="Too Many Requests",
                detail=f"Rate limit of {limit} requests per {window}s exceeded",
                error_type="https://errors.example.com/rate-limit-exceeded",
                instance=path,
                request_id=current_request_id(),
                headers={"Retry-After": str(retry_after)},
            )
            _set_headers(rejected, limit, 0, reset)
            return rejected

        response = await call_next(request)
        _set_headers(response, limit, remaining, reset)
        return response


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


def _set_headers(response: Response, limit: int, remaining: int, reset: int) -> None:
    response.headers["X-RateLimit-Limit"] = str(limit)
    response.headers["X-RateLimit-Remaining"] = str(remaining)
    response.headers["X-RateLimit-Reset"] = str(reset)
