"""End-to-end authentication flow: register -> login -> refresh -> reuse -> logout."""

from __future__ import annotations

import pytest

from tests.factories import auth_header, login, register

pytestmark = pytest.mark.asyncio


async def test_register_returns_public_user(client):
    body = await register(client, email="alice@example.com")
    assert body["email"] == "alice@example.com"
    assert body["is_active"] is True
    assert body["is_superuser"] is False
    assert "hashed_password" not in body
    assert "password" not in body


async def test_login_returns_token_pair(client):
    await register(client, email="bob@example.com")
    tokens = await login(client, email="bob@example.com")
    assert tokens["access_token"]
    assert tokens["refresh_token"]
    assert tokens["token_type"] == "bearer"


async def test_me_requires_and_accepts_access_token(client):
    await register(client, email="carol@example.com")
    tokens = await login(client, email="carol@example.com")

    unauth = await client.get("/api/v1/users/me")
    assert unauth.status_code == 401

    me = await client.get("/api/v1/users/me", headers=auth_header(tokens["access_token"]))
    assert me.status_code == 200
    assert me.json()["email"] == "carol@example.com"


async def test_refresh_rotates_and_detects_reuse(client):
    await register(client, email="dave@example.com")
    tokens = await login(client, email="dave@example.com")
    original_refresh = tokens["refresh_token"]

    # First rotation succeeds and returns a brand-new pair.
    first = await client.post("/api/v1/auth/refresh", json={"refresh_token": original_refresh})
    assert first.status_code == 200
    rotated = first.json()
    assert rotated["refresh_token"] != original_refresh

    # Re-using the now-rotated original refresh token is rejected as reuse.
    reuse = await client.post("/api/v1/auth/refresh", json={"refresh_token": original_refresh})
    assert reuse.status_code == 401
    assert reuse.headers["content-type"].startswith("application/problem+json")

    # The freshly issued refresh token still works.
    second = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": rotated["refresh_token"]}
    )
    assert second.status_code == 200


async def test_logout_revokes_refresh_token(client):
    await register(client, email="erin@example.com")
    tokens = await login(client, email="erin@example.com")

    logout = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=auth_header(tokens["access_token"]),
    )
    assert logout.status_code == 200

    # A revoked refresh token can no longer be exchanged.
    after = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert after.status_code == 401
