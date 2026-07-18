"""Password hashing and JWT issuance, rotation and revocation.

Design notes
------------
* Passwords are hashed with Argon2id (the current OWASP recommendation) via
  passlib's ``CryptContext``.
* Access tokens are short-lived (minutes); refresh tokens are long-lived (days).
  Both carry ``sub``, ``type``, ``jti``, ``iat``, ``exp``, ``aud`` and ``iss``.
* Refresh rotation: every time a refresh token is exchanged, its ``jti`` is added
  to a Redis revocation list for the remainder of its lifetime and a brand-new
  pair is issued. Presenting a rotated (already-used) refresh token is therefore
  detected as reuse and rejected — this catches stolen-token replay.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import jwt
from passlib.context import CryptContext

from app.core.config import settings
from app.core.exceptions import AuthError, TokenExpiredError
from app.core.redis import get_redis, prefixed

ACCESS_TOKEN_TYPE: Final = "access"
REFRESH_TOKEN_TYPE: Final = "refresh"

_pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    """Hash a plaintext password with Argon2id."""

    return _pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    """Verify a plaintext password against a stored hash."""

    return _pwd_context.verify(password, hashed)


def needs_rehash(hashed: str) -> bool:
    """Return True if the stored hash uses outdated parameters."""

    return _pwd_context.needs_update(hashed)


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


def _encode(subject: str, token_type: str, expires_delta: timedelta) -> str:
    now = _now()
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + expires_delta,
        "aud": settings.jwt.audience,
        "iss": settings.jwt.issuer,
    }
    return jwt.encode(payload, settings.jwt.secret_key, algorithm=settings.jwt.algorithm)


def create_access_token(subject: str) -> str:
    return _encode(
        subject,
        ACCESS_TOKEN_TYPE,
        timedelta(minutes=settings.jwt.access_token_expire_minutes),
    )


def create_refresh_token(subject: str) -> str:
    return _encode(
        subject,
        REFRESH_TOKEN_TYPE,
        timedelta(days=settings.jwt.refresh_token_expire_days),
    )


def create_token_pair(subject: str) -> TokenPair:
    """Issue a matching access + refresh token pair for a subject (user id)."""

    return TokenPair(
        access_token=create_access_token(subject),
        refresh_token=create_refresh_token(subject),
    )


# --------------------------------------------------------------------------- #
# Token verification
# --------------------------------------------------------------------------- #
def decode_token(token: str, expected_type: str) -> dict[str, Any]:
    """Decode and fully validate a token.

    Validates signature, expiry, ``aud`` and ``iss``, then asserts the ``type``
    claim matches ``expected_type`` (so a refresh token can never be used where an
    access token is required, and vice versa). Raises :class:`AuthError` /
    :class:`TokenExpiredError` on any failure.
    """

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.jwt.secret_key,
            algorithms=[settings.jwt.algorithm],
            audience=settings.jwt.audience,
            issuer=settings.jwt.issuer,
            options={"require": ["exp", "iat", "sub", "jti", "aud", "iss"]},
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
# Revocation list (Redis)
# --------------------------------------------------------------------------- #
def _revoke_key(jti: str) -> str:
    return prefixed("revoked", jti)


async def revoke_jti(jti: str, expires_at: datetime) -> None:
    """Add a token id to the revocation list until it would expire anyway.

    The TTL is set to the token's remaining lifetime, so revoked entries clean
    themselves up and the list never grows unbounded.
    """

    ttl = int((expires_at - _now()).total_seconds())
    if ttl <= 0:
        return
    await get_redis().set(_revoke_key(jti), "1", ex=ttl)


async def is_revoked(jti: str) -> bool:
    """Return True if a token id has been revoked."""

    return await get_redis().exists(_revoke_key(jti)) == 1


async def rotate_refresh_token(refresh_token: str) -> TokenPair:
    """Exchange a refresh token for a new pair, revoking the presented one.

    Raises :class:`AuthError` if the token has already been rotated/revoked, which
    is the signal of a replayed or stolen refresh token.
    """

    payload = decode_token(refresh_token, REFRESH_TOKEN_TYPE)
    jti = payload["jti"]

    if await is_revoked(jti):
        raise AuthError("Refresh token has already been used or revoked")

    expires_at = datetime.fromtimestamp(int(payload["exp"]), tz=UTC)
    await revoke_jti(jti, expires_at)

    return create_token_pair(str(payload["sub"]))


async def revoke_token(token: str, expected_type: str = REFRESH_TOKEN_TYPE) -> None:
    """Revoke a single token (used by logout)."""

    payload = decode_token(token, expected_type)
    expires_at = datetime.fromtimestamp(int(payload["exp"]), tz=UTC)
    await revoke_jti(payload["jti"], expires_at)
