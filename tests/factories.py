"""Test data factories and helpers.

These keep tests readable: create a user directly in the database (including the
admin flag the public API does not expose) or drive the real register/login
endpoints through the HTTP client.
"""

from __future__ import annotations

from typing import Any

from app.core.security import hash_password
from app.features.users.models import User
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

DEFAULT_PASSWORD = "Password123!"


async def create_user(
    session: AsyncSession,
    *,
    email: str = "user@example.com",
    password: str = DEFAULT_PASSWORD,
    full_name: str | None = "Test User",
    is_active: bool = True,
    is_superuser: bool = False,
) -> User:
    user = User(
        email=email,
        hashed_password=hash_password(password),
        full_name=full_name,
        is_active=is_active,
        is_superuser=is_superuser,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


async def register(
    client: AsyncClient,
    *,
    email: str = "user@example.com",
    password: str = DEFAULT_PASSWORD,
    full_name: str | None = "Test User",
) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    response.raise_for_status()
    return response.json()


async def login(
    client: AsyncClient,
    *,
    email: str = "user@example.com",
    password: str = DEFAULT_PASSWORD,
) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    response.raise_for_status()
    return response.json()


def auth_header(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}"}
