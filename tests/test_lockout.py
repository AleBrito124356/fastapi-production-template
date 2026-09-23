"""Per-account login lockout: survives IP rotation, resets on success, leaks nothing."""

from __future__ import annotations

import asyncio

import pytest
from app.core.config import settings

from tests.factories import DEFAULT_PASSWORD, auth_header, login, register

WRONG = "definitely-not-it"


@pytest.fixture(autouse=True)
def _behind_one_proxy(monkeypatch):
    # Each attempt below comes from a different (spoofable) client address, so the
    # per-IP rate limit never sees two requests from the same client.
    monkeypatch.setattr(settings.rate_limit, "trusted_proxy_count", 1)


async def _attempt(client, email: str, password: str, n: int):
    return await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={"X-Forwarded-For": f"198.51.100.{n}"},
    )


async def test_sixth_attempt_is_locked_even_from_new_ips(client):
    await register(client, email="target@example.com")

    statuses = [
        (await _attempt(client, "target@example.com", WRONG, n)).status_code for n in range(1, 7)
    ]
    assert statuses == [401, 401, 401, 401, 401, 429]


async def test_correct_password_is_refused_during_lockout(client):
    await register(client, email="locked@example.com")
    for n in range(5):
        await _attempt(client, "locked@example.com", WRONG, n)

    response = await _attempt(client, "locked@example.com", DEFAULT_PASSWORD, 99)
    assert response.status_code == 429
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["type"].endswith("/too-many-login-attempts")
    retry_after = int(response.headers["retry-after"])
    assert 0 < retry_after <= settings.login_lockout.window_seconds


async def test_success_resets_the_counter(client):
    await register(client, email="reset@example.com")
    for n in range(4):
        assert (await _attempt(client, "reset@example.com", WRONG, n)).status_code == 401
    assert (await _attempt(client, "reset@example.com", DEFAULT_PASSWORD, 10)).status_code == 200

    # A fresh budget of five failures, then the lock.
    statuses = [
        (await _attempt(client, "reset@example.com", WRONG, n)).status_code for n in range(20, 26)
    ]
    assert statuses == [401, 401, 401, 401, 401, 429]


async def test_unknown_emails_lock_the_same_way(client):
    # Identical behaviour for unregistered emails: the lockout reveals nothing.
    statuses = [
        (await _attempt(client, "ghost@example.com", WRONG, n)).status_code for n in range(6)
    ]
    assert statuses == [401, 401, 401, 401, 401, 429]


async def test_email_case_does_not_give_a_new_budget(client):
    await register(client, email="case@example.com")
    for n, email in enumerate(["case@example.com", "CASE@example.com", "Case@Example.com"] * 2):
        last = await _attempt(client, email, WRONG, n)
    assert last.status_code == 429


async def test_lockout_expires_with_its_window(client, monkeypatch):
    monkeypatch.setattr(settings.login_lockout, "window_seconds", 1)
    await register(client, email="short@example.com")
    for n in range(5):
        await _attempt(client, "short@example.com", WRONG, n)
    assert (await _attempt(client, "short@example.com", DEFAULT_PASSWORD, 7)).status_code == 429

    await asyncio.sleep(1.2)
    assert (await _attempt(client, "short@example.com", DEFAULT_PASSWORD, 8)).status_code == 200


async def test_redis_keys_do_not_contain_emails(client, redis_client):
    await _attempt(client, "private@example.com", WRONG, 1)
    keys = [key async for key in redis_client.scan_iter(match="*login_failures*")]
    assert len(keys) == 1
    assert "private" not in keys[0]
    assert await redis_client.get(keys[0]) == "1"


async def test_wrong_current_password_counts_towards_the_lockout(client):
    await register(client, email="pwguess@example.com")
    tokens = await login(client, email="pwguess@example.com")
    headers = auth_header(tokens["access_token"])

    statuses = []
    for _ in range(6):
        response = await client.post(
            "/api/v1/users/me/password",
            json={"current_password": WRONG, "new_password": "BrandNewPass1!"},
            headers=headers,
        )
        statuses.append(response.status_code)
    assert statuses == [403, 403, 403, 403, 403, 429]

    # The right password is refused too until the window ends.
    locked = await client.post(
        "/api/v1/users/me/password",
        json={"current_password": DEFAULT_PASSWORD, "new_password": "BrandNewPass1!"},
        headers=headers,
    )
    assert locked.status_code == 429


async def test_lockout_can_be_disabled(client, monkeypatch):
    monkeypatch.setattr(settings.login_lockout, "enabled", False)
    statuses = [
        (await _attempt(client, "free@example.com", WRONG, n)).status_code for n in range(8)
    ]
    assert statuses == [401] * 8
