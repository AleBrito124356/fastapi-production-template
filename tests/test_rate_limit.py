"""Rate limiting behaviour and headers."""

from __future__ import annotations

import pytest
from app.core.config import settings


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


# --------------------------------------------------------------------------- #
# Client IP behind reverse proxies
# --------------------------------------------------------------------------- #
async def _statuses(client, forwarded_for: list[str], path: str = "/api/v1/users/me") -> list[int]:
    statuses = []
    for value in forwarded_for:
        response = await client.get(path, headers={"X-Forwarded-For": value})
        statuses.append(response.status_code)
    return statuses


async def test_spoofed_forwarded_for_prefix_cannot_bypass_the_limit(client, monkeypatch):
    # nginx's $proxy_add_x_forwarded_for appends the real peer to whatever the
    # client sent, so only the last hop can be trusted with one proxy.
    monkeypatch.setattr(settings.rate_limit, "max_requests", 3)
    monkeypatch.setattr(settings.rate_limit, "trusted_proxy_count", 1)

    statuses = await _statuses(client, [f"6.6.6.{i}, 203.0.113.9" for i in range(20)])

    assert statuses[:3] == [401, 401, 401]
    assert statuses[3:] == [429] * 17


async def test_distinct_real_clients_get_separate_buckets(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 3)
    monkeypatch.setattr(settings.rate_limit, "trusted_proxy_count", 1)

    first = await _statuses(client, ["1.1.1.1, 198.51.100.1"] * 3)
    second = await _statuses(client, ["2.2.2.2, 198.51.100.2"] * 3)
    over = await _statuses(client, ["3.3.3.3, 198.51.100.1"])

    assert 429 not in first + second
    assert over == [429]


async def test_two_proxies_use_the_second_entry_from_the_right(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 2)
    monkeypatch.setattr(settings.rate_limit, "trusted_proxy_count", 2)

    # client-forged, real client, first proxy
    statuses = await _statuses(client, [f"9.9.9.{i}, 198.51.100.7, 10.0.0.2" for i in range(4)])
    assert statuses == [401, 401, 429, 429]


async def test_header_is_ignored_without_trusted_proxies(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 2)
    assert settings.rate_limit.proxy_hops == 0

    statuses = await _statuses(client, [f"198.51.100.{i}" for i in range(4)])
    assert statuses == [401, 401, 429, 429]  # every request is the same socket peer


async def test_legacy_trust_forwarded_for_means_one_proxy(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 2)
    monkeypatch.setattr(settings.rate_limit, "trust_forwarded_for", True)

    statuses = await _statuses(client, [f"6.6.6.{i}, 203.0.113.50" for i in range(4)])
    assert statuses == [401, 401, 429, 429]


async def test_missing_hops_or_garbage_fall_back_to_the_peer(client, monkeypatch):
    monkeypatch.setattr(settings.rate_limit, "max_requests", 2)
    monkeypatch.setattr(settings.rate_limit, "trusted_proxy_count", 2)

    # One entry with two trusted proxies means the request did not come through
    # them; a non-IP entry cannot be a proxy-written address. Both count as the peer.
    statuses = await _statuses(client, ["198.51.100.1", "evil, 10.0.0.2", "198.51.100.3"])
    assert statuses == [401, 401, 429]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.9", "203.0.113.9"),
        (" 203.0.113.9:51234 ", "203.0.113.9"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:DB8:0:0::1", "2001:db8::1"),
        ("unknown", None),
        ("", None),
    ],
)
def test_forwarded_entries_are_normalised(raw, expected):
    from app.middleware.rate_limit import _parse_ip

    assert _parse_ip(raw) == expected
