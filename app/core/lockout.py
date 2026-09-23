"""Per-account login lockout: brute-force protection that survives IP rotation.

The rate limiter counts requests per client IP, which an attacker with a botnet
or a pool of proxies sidesteps by spreading guesses over many addresses. This
module counts *failed password checks per account* instead:

* each failure increments ``login_failures:<sha256(email)>``; the counter lives
  for ``window_seconds`` from the first failure (fixed window);
* once ``max_attempts`` failures are recorded, every further attempt for that
  account gets 429 + ``Retry-After`` until the window expires, whether or not
  the password is right, and without spending an Argon2 verification on it;
* a successful login resets the counter.

Emails are hashed so no address is stored in Redis keys, and unknown emails are
counted like real ones, so the lockout does not reveal which accounts exist.

Trade-off: anyone who knows an email can lock that account for one window.
That is the usual price of per-account lockout; keep the window short.

If Redis is unreachable the lockout follows ``settings.limiter_fail_open``:
skip the check and log (fail open), or answer 503 (fail closed).
"""

from __future__ import annotations

import hashlib

import structlog
from redis.exceptions import RedisError

from app.core.config import settings
from app.core.exceptions import LoginLockedError, ServiceUnavailableError
from app.core.redis import get_redis, prefixed

logger = structlog.get_logger("api.lockout")


def _key(email: str) -> str:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:32]
    return prefixed("login_failures", digest)


def _backend_unavailable(exc: RedisError, operation: str) -> None:
    fail_open = settings.limiter_fail_open
    logger.warning(
        "login_lockout_backend_unavailable",
        operation=operation,
        error=str(exc),
        fail_open=fail_open,
    )
    if not fail_open:
        raise ServiceUnavailableError() from exc


async def ensure_not_locked(email: str) -> None:
    """Raise :class:`LoginLockedError` if the account is locked out."""

    cfg = settings.login_lockout
    if not cfg.enabled:
        return
    key = _key(email)
    try:
        async with get_redis().pipeline(transaction=True) as pipe:
            pipe.get(key)
            pipe.ttl(key)
            failures, ttl = await pipe.execute()
    except RedisError as exc:
        _backend_unavailable(exc, "check")
        return

    if failures is not None and int(failures) >= cfg.max_attempts:
        retry_after = int(ttl) if ttl is not None and int(ttl) > 0 else cfg.window_seconds
        raise LoginLockedError(retry_after=retry_after)


async def register_failure(email: str) -> int:
    """Record one failed password check. Returns the failures in this window."""

    cfg = settings.login_lockout
    if not cfg.enabled:
        return 0
    key = _key(email)
    try:
        async with get_redis().pipeline(transaction=True) as pipe:
            # Start the window on the first failure only; INCR keeps the TTL.
            pipe.set(key, 0, ex=cfg.window_seconds, nx=True)
            pipe.incr(key)
            _, failures = await pipe.execute()
    except RedisError as exc:
        _backend_unavailable(exc, "record")
        return 0

    failures = int(failures)
    if failures == cfg.max_attempts:
        logger.warning("login_lockout_engaged", account=key.rsplit(":", 1)[-1])
    return failures


async def reset(email: str) -> None:
    """Forget the failures of an account after a successful authentication."""

    if not settings.login_lockout.enabled:
        return
    try:
        await get_redis().delete(_key(email))
    except RedisError as exc:
        # The password was already verified; never fail the login over this. The
        # counter expires on its own at the end of the window.
        logger.warning("login_lockout_reset_failed", error=str(exc))
