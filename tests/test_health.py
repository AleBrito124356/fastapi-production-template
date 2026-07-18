"""Health probe tests."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.asyncio


async def test_liveness_is_ok(client):
    response = await client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_readiness_reports_dependencies(client):
    response = await client.get("/health/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["checks"] == {"database": "ok", "redis": "ok"}


async def test_request_id_header_is_echoed(client):
    response = await client.get("/health/live")
    assert response.headers.get("x-request-id")


async def test_incoming_request_id_is_preserved(client):
    response = await client.get("/health/live", headers={"X-Request-ID": "abc-123"})
    assert response.headers.get("x-request-id") == "abc-123"
