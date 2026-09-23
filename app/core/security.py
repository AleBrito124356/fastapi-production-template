"""Password hashing and JWT issuance, rotation and revocation.

Design notes
------------
* Passwords are hashed with Argon2id (the current OWASP recommendation) through
  ``argon2-cffi``'s ``PasswordHasher``. Hashes are standard PHC strings, so hashes
  written earlier by passlib's argon2 handler verify unchanged, and hashes with
  outdated parameters are upgraded on the next successful login.
* Access tokens are short-lived (minutes); refresh tokens are long-lived (days).
  Both carry ``sub``, ``type``, ``jti``, ``fam``, ``iat``, ``nbf``, ``exp``,
  ``aud`` and ``iss``.
* ``fam`` is the token *family*: one id minted at login and carried through every
  refresh rotation and into every access token of that login session. It is the
  unit that logout and reuse detection revoke.
* Rotation is atomic. Redeeming a refresh token claims its ``jti`` with a single
  ``SET <jti> NX``, so of N concurrent requests presenting the same token exactly
  one wins. A losing claim means the token was already redeemed: that is a replay
  (a stolen token, or a client bug), so the whole family is revoked. The thief's
  already-rotated tokens and the victim's session die together, as the OAuth 2.0
  Security BCP recommends for refresh token rotation.
* ``tokens_valid_after:<user_id>`` is a per-user watermark. Any token issued
  before it is rejected; bumping it logs a user out everywhere (``logout-all``
  and password change). ``iat`` carries sub-second precision (RFC 7519 allows a
  non-integer NumericDate) so a token minted right after the bump stays valid.
* Every revocation key has a TTL no longer than the lifetime of the tokens it
  covers, so the revocation state garbage-collects itself.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any, Final

import jwt
import structlog
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import settings
from app.core.exceptions import AuthError, TokenExpiredError
from app.core.redis import get_redis, prefixed

ACCESS_TOKEN_TYPE: Final = "access"
REFRESH_TOKEN_TYPE: Final = "refresh"
REQUIRED_CLAIMS: Final = ("exp", "iat", "sub", "jti", "fam", "type", "aud", "iss")

logger = structlog.get_logger("api.security")

# RFC 9106 "low memory" profile: Argon2id, t=3, m=64 MiB, p=4.
_hasher = PasswordHasher()


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    """Hash a plaintext password with Argon2id."""

    return _hasher.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    """Verify a plaintext password against a stored hash. Never raises."""

    try:
        return _hasher.verify(hashed, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(hashed: str) -> bool:
    """Return True if the stored hash uses outdated parameters."""

    try:
        return _hasher.check_needs_rehash(hashed)
    except InvalidHashError:
        return True


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return _hasher.hash("timing-attack-mitigation")


def burn_password_check(password: str) -> None:
    """Spend the time of a real verification when there is no user to check.

    Keeps the unknown-email path as slow as the wrong-password path so response
    times do not reveal which emails are registered.
    """

    verify_password(password, _dummy_hash())


# --------------------------------------------------------------------------- #
# Token issuance
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class TokenPair:
    """A freshly minted access + refresh token pair."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"


def _now() -> datetime:
    return datetime.now(UTC)


def new_family_id() -> str:
    return uuid.uuid4().hex


def _encode(subject: str, token_type: str, expires_delta: timedelta, family: str) -> str:
    now = _now()
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "jti": uuid.uuid4().hex,
        "fam": family,
        # Sub-second precision so the per-user watermark can tell apart tokens
        # issued within the same second (see module docstring).
        "iat": now.timestamp(),
        "nbf": now,
        "exp": now + expires_delta,
        "aud": settings.jwt.audience,
        "iss": settings.jwt.issuer,
    }
    return jwt.encode(payload, settings.jwt.secret_key, algorithm=settings.jwt.algorithm)


def create_access_token(subject: str, family: str | None = None) -> str:
    return _encode(
        subject,
        ACCESS_TOKEN_TYPE,
        timedelta(minutes=settings.jwt.access_token_expire_minutes),
        family or new_family_id(),
    )


def create_refresh_token(subject: str, family: str | None = None) -> str:
    return _encode(
        subject,
        REFRESH_TOKEN_TYPE,
        timedelta(days=settings.jwt.refresh_token_expire_days),
        family or new_family_id(),
    )


def create_token_pair(subject: str, family: str | None = None) -> TokenPair:
    """Issue an access + refresh pair for a subject (user id).

    Without ``family`` a new login session (token family) starts; rotation passes
    the family of the refresh token being redeemed.
    """

    family = family or new_family_id()
    return TokenPair(
        access_token=create_access_token(subject, family),
        refresh_token=create_refresh_token(subject, family),
    )


# --------------------------------------------------------------------------- #
# Token verification
# --------------------------------------------------------------------------- #
def decode_token(token: str, expected_type: str) -> dict[str, Any]:
    """Decode and fully validate a token's signature and claims.

    Validates signature, expiry, ``aud`` and ``iss``, requires every claim this
    module issues, then asserts the ``type`` claim matches ``expected_type`` (so a
    refresh token can never be used where an access token is required, and vice
    versa). Raises :class:`AuthError` / :class:`TokenExpiredError` on any failure.
    This is the stateless half; :func:`ensure_token_active` checks revocation.
    """

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.jwt.secret_key,
            algorithms=[settings.jwt.algorithm],
            audience=settings.jwt.audience,
            issuer=settings.jwt.issuer,
            options={"require": list(REQUIRED_CLAIMS)},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError() from exc
    except jwt.InvalidAudienceError as exc:
        raise AuthError("Invalid token audience") from exc
    except jwt.InvalidIssuerError as exc:
        raise AuthError("Invalid token issuer") from exc
    except jwt.MissingRequiredClaimError as exc:
        raise AuthError("Token is missing required claims") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthError("Invalid token") from exc

    if payload.get("type") != expected_type:
        raise AuthError(f"Expected a {expected_type} token")

    return payload


# --------------------------------------------------------------------------- #
# Revocation state (Redis)
# --------------------------------------------------------------------------- #
def _jti_key(jti: str) -> str:
    return prefixed("revoked", jti)


def _family_key(family: str) -> str:
    return prefixed("revoked_family", family)


def _watermark_key(user_id: str) -> str:
    return prefixed("tokens_valid_after", user_id)


async def ensure_token_active(payload: dict[str, Any], *, check_jti: bool = True) -> None:
    """Reject a decoded token whose family, user sessions or jti were revoked.

    One ``MGET`` round trip covers all three checks. Redis errors propagate on
    purpose: when revocation cannot be checked the token cannot be trusted, and
    the global handler answers 503.
    """

    keys = [_family_key(str(payload["fam"])), _watermark_key(str(payload["sub"]))]
    if check_jti:
        keys.append(_jti_key(str(payload["jti"])))
    values = await get_redis().mget(keys)

    family_revoked, valid_after = values[0], values[1]
    if family_revoked is not None:
        raise AuthError("Token has been revoked")
    if valid_after is not None and float(payload["iat"]) < float(valid_after):
        raise AuthError("Token has been revoked")
    if check_jti and values[2] is not None:
        raise AuthError("Token has been revoked")


async def authenticate_access_token(token: str) -> dict[str, Any]:
    """Decode an access token and check it has not been revoked."""

    payload = decode_token(token, ACCESS_TOKEN_TYPE)
    await ensure_token_active(payload)
    return payload


async def revoke_family(family: str) -> None:
    """Revoke every access and refresh token of one login session."""

    # Every token of the family was issued before now, so none can outlive a TTL
    # of one refresh lifetime.
    await get_redis().set(_family_key(family), "1", ex=settings.jwt.refresh_lifetime_seconds)


async def revoke_all_sessions(user_id: str) -> float:
    """Invalidate every token issued to ``user_id`` up to this instant.

    Returns the watermark. Tokens issued afterwards (e.g. the fresh pair returned
    by a password change) are unaffected.
    """

    watermark = _now().timestamp()
    await get_redis().set(
        _watermark_key(user_id),
        repr(watermark),
        ex=settings.jwt.refresh_lifetime_seconds,
    )
    return watermark


async def revoke_jti(jti: str, expires_at: datetime) -> None:
    """Add a single token id to the revocation list until it would expire anyway.

    The TTL is set to the token's remaining lifetime, so revoked entries clean
    themselves up and the list never grows unbounded.
    """

    ttl = int((expires_at - _now()).total_seconds())
    if ttl <= 0:
        return
    await get_redis().set(_jti_key(jti), "1", ex=ttl)


async def is_revoked(jti: str) -> bool:
    """Return True if a single token id has been revoked (or redeemed)."""

    return await get_redis().exists(_jti_key(jti)) == 1


async def claim_refresh_token(refresh_token: str) -> dict[str, Any]:
    """Validate a refresh token and atomically mark it as redeemed.

    Returns the token's claims. Raises :class:`AuthError` if the token is invalid,
    its session was revoked, or it was already redeemed. The last case is a replay:
    the whole token family is revoked before raising.
    """

    payload = decode_token(refresh_token, REFRESH_TOKEN_TYPE)
    await ensure_token_active(payload, check_jti=False)

    redis = get_redis()
    key = _jti_key(str(payload["jti"]))
    now = _now().timestamp()
    ttl = max(1, int(payload["exp"]) - int(now))
    # One atomic command decides the winner; the value records when it happened.
    claimed = await redis.set(key, repr(now), ex=ttl, nx=True)
    if not claimed:
        grace = settings.jwt.refresh_reuse_grace_seconds
        if grace and _redeemed_within(await redis.get(key), now, grace):
            raise AuthError(
                "Refresh token was already redeemed moments ago; use the tokens "
                "returned by that request"
            )
        await revoke_family(str(payload["fam"]))
        logger.warning(
            "refresh_token_reuse_detected",
            user_id=str(payload["sub"]),
            family=str(payload["fam"]),
        )
        raise AuthError("Refresh token reuse detected; this session has been revoked")
    return payload


def _redeemed_within(stored: str | bytes | None, now: float, grace: int) -> bool:
    """True if a claim value records a redemption less than ``grace`` seconds ago."""

    try:
        redeemed_at = float(stored) if stored is not None else None
    except ValueError:
        return False
    # Explicit revocations (revoke_jti) store "1", i.e. 1970: never within grace.
    return redeemed_at is not None and 0 <= now - redeemed_at <= grace


async def rotate_refresh_token(refresh_token: str) -> TokenPair:
    """Exchange a refresh token for a new pair in the same family.

    Prefer ``UserService.refresh`` in request handlers: it also checks that the
    user still exists and is active before minting new tokens.
    """

    payload = await claim_refresh_token(refresh_token)
    return create_token_pair(str(payload["sub"]), family=str(payload["fam"]))


async def revoke_token(token: str, expected_type: str = REFRESH_TOKEN_TYPE) -> None:
    """Revoke a single token by its ``jti``.

    Logout revokes the whole family instead (:func:`revoke_family`); this remains
    for callers that need to kill exactly one token.
    """

    payload = decode_token(token, expected_type)
    expires_at = datetime.fromtimestamp(int(payload["exp"]), tz=UTC)
    await revoke_jti(str(payload["jti"]), expires_at)
