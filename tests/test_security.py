"""The auth edge cases people forget: expiry, wrong audience, token confusion, tampering."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import jwt
from app.core.config import settings
from app.core.security import (
    ACCESS_TOKEN_TYPE,
    REFRESH_TOKEN_TYPE,
    create_access_token,
    hash_password,
    verify_password,
)

from tests.factories import auth_header, login, register


def _make_token(
    *,
    subject: str | None = None,
    token_type: str = ACCESS_TOKEN_TYPE,
    audience: str | None = None,
    issuer: str | None = None,
    expires_delta: timedelta = timedelta(minutes=5),
    secret: str | None = None,
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": subject or uuid.uuid4().hex,
        "type": token_type,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + expires_delta,
        "aud": audience or settings.jwt.audience,
        "iss": issuer or settings.jwt.issuer,
    }
    return jwt.encode(
        payload,
        secret or settings.jwt.secret_key,
        algorithm=settings.jwt.algorithm,
    )


def test_password_hash_roundtrip():
    hashed = hash_password("s3cret-password")
    assert hashed != "s3cret-password"
    assert hashed.startswith("$argon2")
    assert verify_password("s3cret-password", hashed)
    assert not verify_password("wrong", hashed)


async def test_expired_access_token_is_rejected(client):
    token = _make_token(expires_delta=timedelta(minutes=-1))
    response = await client.get("/api/v1/users/me", headers=auth_header(token))
    assert response.status_code == 401


async def test_wrong_audience_is_rejected(client):
    token = _make_token(audience="some-other-service")
    response = await client.get("/api/v1/users/me", headers=auth_header(token))
    assert response.status_code == 401


async def test_wrong_issuer_is_rejected(client):
    token = _make_token(issuer="attacker")
    response = await client.get("/api/v1/users/me", headers=auth_header(token))
    assert response.status_code == 401


async def test_refresh_token_cannot_be_used_as_access_token(client):
    # A valid refresh token must not authenticate a protected endpoint.
    token = _make_token(token_type=REFRESH_TOKEN_TYPE)
    response = await client.get("/api/v1/users/me", headers=auth_header(token))
    assert response.status_code == 401


async def test_access_token_cannot_be_used_to_refresh(client):
    token = _make_token(token_type=ACCESS_TOKEN_TYPE)
    response = await client.post("/api/v1/auth/refresh", json={"refresh_token": token})
    assert response.status_code == 401


async def test_token_signed_with_wrong_secret_is_rejected(client):
    token = _make_token(secret="a-different-secret-that-is-32-chars-xx")
    response = await client.get("/api/v1/users/me", headers=auth_header(token))
    assert response.status_code == 401


async def test_tampered_token_is_rejected(client):
    await register(client, email="tamper@example.com")
    tokens = await login(client, email="tamper@example.com")
    tampered = tokens["access_token"][:-3] + "abc"
    response = await client.get("/api/v1/users/me", headers=auth_header(tampered))
    assert response.status_code == 401


async def test_missing_authorization_returns_401(client):
    response = await client.get("/api/v1/users/me")
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


async def test_token_for_nonexistent_user_is_rejected(client):
    # A perfectly valid, correctly-signed token whose subject is not a real user
    # must not authenticate.
    token = create_access_token(str(uuid.uuid4()))
    response = await client.get("/api/v1/users/me", headers=auth_header(token))
    assert response.status_code == 401
