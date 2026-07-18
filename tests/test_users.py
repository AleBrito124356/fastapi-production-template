"""User management: duplicate registration, profile update, admin listing."""

from __future__ import annotations

import pytest

from tests.factories import DEFAULT_PASSWORD, auth_header, create_user, login, register

pytestmark = pytest.mark.asyncio


async def test_duplicate_email_conflicts(client):
    await register(client, email="dup@example.com")
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "dup@example.com", "password": DEFAULT_PASSWORD, "full_name": "X"},
    )
    assert response.status_code == 409
    assert response.headers["content-type"].startswith("application/problem+json")


async def test_register_rejects_short_password(client):
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "short@example.com", "password": "123", "full_name": "X"},
    )
    assert response.status_code == 422
    body = response.json()
    assert body["title"] == "Unprocessable Entity"
    assert any(err["field"].endswith("password") for err in body["errors"])


async def test_update_me_changes_name_and_password(client):
    await register(client, email="update@example.com")
    tokens = await login(client, email="update@example.com")

    patched = await client.patch(
        "/api/v1/users/me",
        json={"full_name": "New Name", "password": "BrandNewPass1!"},
        headers=auth_header(tokens["access_token"]),
    )
    assert patched.status_code == 200
    assert patched.json()["full_name"] == "New Name"

    # Old password no longer works; the new one does.
    old = await client.post(
        "/api/v1/auth/login",
        json={"email": "update@example.com", "password": DEFAULT_PASSWORD},
    )
    assert old.status_code == 401
    new = await client.post(
        "/api/v1/auth/login",
        json={"email": "update@example.com", "password": "BrandNewPass1!"},
    )
    assert new.status_code == 200


async def test_admin_list_requires_superuser(client, session):
    await register(client, email="regular@example.com")
    tokens = await login(client, email="regular@example.com")

    forbidden = await client.get("/api/v1/users", headers=auth_header(tokens["access_token"]))
    assert forbidden.status_code == 403


async def test_admin_list_paginates(client, session):
    await create_user(session, email="admin@example.com", is_superuser=True)
    for i in range(5):
        await create_user(session, email=f"member{i}@example.com")

    tokens = await login(client, email="admin@example.com")
    response = await client.get(
        "/api/v1/users",
        params={"limit": 2, "offset": 0},
        headers=auth_header(tokens["access_token"]),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 6  # admin + 5 members
    assert len(body["items"]) == 2
    assert body["limit"] == 2
    assert body["offset"] == 0
