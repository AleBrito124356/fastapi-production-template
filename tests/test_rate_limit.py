"""Rate limiting behaviour and headers."""

from __future__ import annotations

import pytest
from app.core.config import settings

pytestmark = pytest.mark.asyncio


async def test_rate_limit_headers_present(client):
    response = await client.get("/api/v1/users/me")
    # Even an unauthenticated request passes through the limiter first.
    assert "x-ratelimit-limit" in response.headers
    assert "x-ratelimit-remaining" in response.headers
    assert "x-ratelimit-reset" in response.headers


async def test_requests_over_limit_get_429(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 3)
    monkeypatch.setattr(settings.rate_limit, "window_seconds", 60)

    statuses = []
    for _ in range(6):
        resp = await client.get("/api/v1/users/me")
        statuses.append(resp.status_code)

    assert 429 in statuses
    # The first few requests are allowed (they return 401 for missing auth,
    # not 429), proving the limiter only trips after the threshold.
    assert statuses[0] != 429


async def test_429_response_is_problem_json_with_retry_after(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 1)
    monkeypatch.setattr(settings.rate_limit, "window_seconds", 60)

    limited = None
    for _ in range(5):
        resp = await client.get("/api/v1/users/me")
        if resp.status_code == 429:
            limited = resp
            break

    assert limited is not None
    assert limited.headers["content-type"].startswith("application/problem+json")
    assert int(limited.headers["retry-after"]) >= 1
    assert limited.headers["x-ratelimit-remaining"] == "0"
    body = limited.json()
    assert body["status"] == 429
    assert body["title"] == "Too Many Requests"


async def test_exempt_paths_are_not_limited(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 1)
    monkeypatch.setattr(settings.rate_limit, "window_seconds", 60)

    for _ in range(5):
        resp = await client.get("/health/live")
        assert resp.status_code == 200
