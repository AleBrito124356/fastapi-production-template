"""Redis sliding-window rate limiting per client IP and route.

Each request records a timestamped member in a Redis sorted set keyed by
``<ip>:<method>:<path>``. Old entries outside the window are trimmed atomically in
the same pipeline, so the count reflects a true sliding window rather than a fixed
bucket that resets on a boundary. Standard ``X-RateLimit-*`` headers are added to
every response; exceeding the limit returns a 429 problem+json with ``Retry-After``.
"""

from __future__ import annotations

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
    if settings.rate_limit.trust_forwarded_for:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    if request.client is not None:
        return request.client.host
    return "unknown"


def _set_headers(response: Response, limit: int, remaining: int, reset: int) -> None:
    response.headers["X-RateLimit-Limit"] = str(limit)
    response.headers["X-RateLimit-Remaining"] = str(remaining)
    response.headers["X-RateLimit-Reset"] = str(reset)
