"""What the API does when Redis is unreachable.

* Rate limiting and login lockout follow ``RATE_LIMIT__FAIL_OPEN``.
* Token revocation is always fail-closed: a token that cannot be checked is not
  trusted. The client gets a retryable 503 problem+json, never a 500.
"""

from __future__ import annotations

from app.core.config import settings
from app.core.redis import set_redis

from tests.factories import auth_header, login, register


def _assert_503(response) -> None:
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")
    assert int(response.headers["retry-after"]) > 0
    assert response.json()["status"] == 503


async def test_authenticated_request_fails_closed_with_503(client, monkeypatch, redis_client):
    monkeypatch.setattr(settings.rate_limit, "fail_open", True)
    await register(client, email="outage@example.com")
    tokens = await login(client, email="outage@example.com")

    from tests.conftest import DownRedis

    set_redis(DownRedis(decode_responses=True))
    _assert_503(await client.get("/api/v1/users/me", headers=auth_header(tokens["access_token"])))
    _assert_503(
        await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    )


async def test_login_still_works_when_abuse_protection_fails_open(
    client, monkeypatch, redis_client
):
    monkeypatch.setattr(settings.rate_limit, "fail_open", True)
    await register(client, email="open@example.com")

    from tests.conftest import DownRedis

    set_redis(DownRedis(decode_responses=True))
    response = await client.post(
        "/api/v1/auth/login", json={"email": "open@example.com", "password": "Password123!"}
    )
    assert response.status_code == 200
    wrong = await client.post(
        "/api/v1/auth/login", json={"email": "open@example.com", "password": "nope"}
    )
    assert wrong.status_code == 401


async def test_login_lockout_fails_closed_when_configured(client, monkeypatch, redis_down):
    monkeypatch.setattr(settings.rate_limit, "fail_open", False)
    monkeypatch.setattr(settings.rate_limit, "enabled", False)  # isolate the lockout

    response = await client.post(
        "/api/v1/auth/login", json={"email": "closed@example.com", "password": "Password123!"}
    )
    _assert_503(response)
    assert response.json()["type"].endswith("/service-unavailable")


async def test_middleware_fails_closed_before_the_endpoint(client, monkeypatch, redis_down):
    monkeypatch.setattr(settings.rate_limit, "fail_open", False)

    response = await client.post(
        "/api/v1/auth/login", json={"email": "x@example.com", "password": "Password123!"}
    )
    _assert_503(response)
    assert response.json()["detail"] == "Rate limiting is temporarily unavailable"
