"""Token families: atomic rotation, reuse revocation, logout scope, password change.

Every test here failed against the original implementation (check-then-set
rotation, no family revocation, access tokens alive after logout, password change
without the current password, cross-user logout).
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from app.core.config import settings
from app.core.exceptions import AuthError
from app.core.redis import set_redis
from app.core.security import (
    ACCESS_TOKEN_TYPE,
    claim_refresh_token,
    create_token_pair,
    decode_token,
    hash_password,
    needs_rehash,
    verify_password,
)
from app.features.users.models import User
from argon2 import PasswordHasher
from sqlalchemy import select

from tests.conftest import LatencyRedis
from tests.factories import DEFAULT_PASSWORD, auth_header, create_user, login, register

# Recorded with passlib 1.7.4 (CryptContext(schemes=["argon2"])) before passlib was
# removed, so upgrades keep every stored password working.
PASSLIB_ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$WquVkpLyXiuFsJZSyvn/vw"
    "$HLuKS9FSsStSk8Y9QRHFwniWUpzO00KPHNHeLcVxv0g"
)
PASSLIB_PASSWORD = "Legacy-Passw0rd!"


async def _refresh(client, refresh_token: str):
    return await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})


async def _me(client, access_token: str):
    return await client.get("/api/v1/users/me", headers=auth_header(access_token))


# --------------------------------------------------------------------------- #
# Atomic rotation
# --------------------------------------------------------------------------- #
async def test_concurrent_refreshes_redeem_a_token_exactly_once(client):
    await register(client, email="race@example.com")
    tokens = await login(client, email="race@example.com")

    # Every Redis command now costs a round trip, as on a real network.
    set_redis(LatencyRedis(decode_responses=True))
    responses = await asyncio.gather(*[_refresh(client, tokens["refresh_token"]) for _ in range(5)])

    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200, 401, 401, 401, 401]
    # The four losers are replays of a redeemed token, so the session is revoked:
    # not even the winner's fresh pair may outlive a detected replay.
    winner = next(r for r in responses if r.status_code == 200).json()
    assert (await _refresh(client, winner["refresh_token"])).status_code == 401


async def test_claim_is_atomic_at_the_security_layer(redis_client):
    set_redis(LatencyRedis(decode_responses=True))
    pair = create_token_pair(str(uuid.uuid4()))

    results = await asyncio.gather(
        *[claim_refresh_token(pair.refresh_token) for _ in range(10)],
        return_exceptions=True,
    )
    assert sum(isinstance(r, dict) for r in results) == 1
    assert sum(isinstance(r, AuthError) for r in results) == 9


# --------------------------------------------------------------------------- #
# Reuse detection revokes the family, and only the family
# --------------------------------------------------------------------------- #
async def test_reuse_revokes_the_attackers_rotated_tokens(client):
    await register(client, email="victim@example.com")
    stolen = await login(client, email="victim@example.com")

    # The attacker redeems the stolen refresh token first.
    attacker = (await _refresh(client, stolen["refresh_token"])).json()
    assert (await _me(client, attacker["access_token"])).status_code == 200

    # The victim's client later presents the same (already redeemed) token.
    victim = await _refresh(client, stolen["refresh_token"])
    assert victim.status_code == 401

    # Everything in that family is dead now, including the attacker's pair.
    assert (await _refresh(client, attacker["refresh_token"])).status_code == 401
    assert (await _me(client, attacker["access_token"])).status_code == 401
    assert (await _me(client, stolen["access_token"])).status_code == 401


async def test_reuse_does_not_touch_other_sessions(client):
    await register(client, email="multi@example.com")
    laptop = await login(client, email="multi@example.com")
    phone = await login(client, email="multi@example.com")

    await _refresh(client, laptop["refresh_token"])
    assert (await _refresh(client, laptop["refresh_token"])).status_code == 401  # reuse

    assert (await _me(client, phone["access_token"])).status_code == 200
    assert (await _refresh(client, phone["refresh_token"])).status_code == 200


async def test_grace_window_tolerates_a_duplicate_without_revoking(client, monkeypatch):
    monkeypatch.setattr(settings.jwt, "refresh_reuse_grace_seconds", 10)
    await register(client, email="tabs@example.com")
    tokens = await login(client, email="tabs@example.com")

    first = await _refresh(client, tokens["refresh_token"])
    duplicate = await _refresh(client, tokens["refresh_token"])  # second tab, same instant

    assert first.status_code == 200
    assert duplicate.status_code == 401  # never mints a second pair
    assert "moments ago" in duplicate.json()["detail"]
    # ...but the session survives, so the first tab keeps working.
    assert (await _refresh(client, first.json()["refresh_token"])).status_code == 200


async def test_reuse_outside_the_grace_window_still_revokes(client, monkeypatch, redis_client):
    monkeypatch.setattr(settings.jwt, "refresh_reuse_grace_seconds", 10)
    await register(client, email="late@example.com")
    tokens = await login(client, email="late@example.com")
    rotated = (await _refresh(client, tokens["refresh_token"])).json()

    # Pretend the first redemption happened a minute ago.
    claims = decode_token(tokens["refresh_token"], "refresh")
    key = f"{settings.redis.key_prefix}:revoked:{claims['jti']}"
    await redis_client.set(key, repr(datetime.now(UTC).timestamp() - 60), keepttl=True)

    assert (await _refresh(client, tokens["refresh_token"])).status_code == 401
    assert (await _refresh(client, rotated["refresh_token"])).status_code == 401


# --------------------------------------------------------------------------- #
# Logout
# --------------------------------------------------------------------------- #
async def test_access_token_is_rejected_right_after_logout(client):
    await register(client, email="bye@example.com")
    tokens = await login(client, email="bye@example.com")
    assert (await _me(client, tokens["access_token"])).status_code == 200

    logout = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=auth_header(tokens["access_token"]),
    )
    assert logout.status_code == 200
    assert (await _me(client, tokens["access_token"])).status_code == 401


async def test_logout_with_another_users_refresh_token_is_forbidden(client):
    await register(client, email="alice2@example.com")
    await register(client, email="bob2@example.com")
    alice = await login(client, email="alice2@example.com")
    bob = await login(client, email="bob2@example.com")

    response = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": bob["refresh_token"]},
        headers=auth_header(alice["access_token"]),
    )
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("application/problem+json")

    # Nothing was revoked: neither Bob's session nor Alice's.
    assert (await _refresh(client, bob["refresh_token"])).status_code == 200
    assert (await _me(client, alice["access_token"])).status_code == 200


async def test_logout_all_ends_every_session(client):
    await register(client, email="everywhere@example.com")
    laptop = await login(client, email="everywhere@example.com")
    phone = await login(client, email="everywhere@example.com")

    response = await client.post(
        "/api/v1/auth/logout-all", headers=auth_header(laptop["access_token"])
    )
    assert response.status_code == 200

    for session in (laptop, phone):
        assert (await _me(client, session["access_token"])).status_code == 401
        assert (await _refresh(client, session["refresh_token"])).status_code == 401

    # Logging in again starts a fresh, valid session.
    fresh = await login(client, email="everywhere@example.com")
    assert (await _me(client, fresh["access_token"])).status_code == 200


# --------------------------------------------------------------------------- #
# Password change
# --------------------------------------------------------------------------- #
async def test_password_change_requires_the_current_password(client):
    await register(client, email="pw@example.com")
    tokens = await login(client, email="pw@example.com")
    headers = auth_header(tokens["access_token"])

    missing = await client.post(
        "/api/v1/users/me/password", json={"new_password": "BrandNewPass1!"}, headers=headers
    )
    assert missing.status_code == 422

    wrong = await client.post(
        "/api/v1/users/me/password",
        json={"current_password": "not-my-password", "new_password": "BrandNewPass1!"},
        headers=headers,
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == "Current password is incorrect"

    same = await client.post(
        "/api/v1/users/me/password",
        json={"current_password": DEFAULT_PASSWORD, "new_password": DEFAULT_PASSWORD},
        headers=headers,
    )
    assert same.status_code == 400

    # None of the failed attempts changed anything.
    assert (await _me(client, tokens["access_token"])).status_code == 200


async def test_password_change_revokes_old_sessions_and_returns_a_new_one(client):
    await register(client, email="rotate-pw@example.com")
    stolen = await login(client, email="rotate-pw@example.com")
    mine = await login(client, email="rotate-pw@example.com")

    response = await client.post(
        "/api/v1/users/me/password",
        json={"current_password": DEFAULT_PASSWORD, "new_password": "BrandNewPass1!"},
        headers=auth_header(mine["access_token"]),
    )
    assert response.status_code == 200
    fresh = response.json()

    # Every token issued before the change is dead, on every device.
    for old in (stolen, mine):
        assert (await _me(client, old["access_token"])).status_code == 401
        assert (await _refresh(client, old["refresh_token"])).status_code == 401

    # The pair returned by the change works, and so does the new password.
    assert (await _me(client, fresh["access_token"])).status_code == 200
    assert (await _refresh(client, fresh["refresh_token"])).status_code == 200
    old_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "rotate-pw@example.com", "password": DEFAULT_PASSWORD},
    )
    assert old_login.status_code == 401
    await login(client, email="rotate-pw@example.com", password="BrandNewPass1!")


# --------------------------------------------------------------------------- #
# Refresh checks the user, token claims, hashing
# --------------------------------------------------------------------------- #
async def test_disabled_user_cannot_refresh(client, session):
    await register(client, email="disabled@example.com")
    tokens = await login(client, email="disabled@example.com")

    user = (
        await session.execute(select(User).where(User.email == "disabled@example.com"))
    ).scalar_one()
    user.is_active = False
    await session.commit()

    response = await _refresh(client, tokens["refresh_token"])
    assert response.status_code == 403


async def test_tokens_without_a_family_claim_are_rejected(client):
    # Tokens minted before token families existed carry no ``fam`` claim, so they
    # cannot be revoked by logout; they are refused even for a real, active user.
    user = await register(client, email="nofam@example.com")
    now = datetime.now(UTC)
    legacy = jwt.encode(
        {
            "sub": user["id"],
            "type": ACCESS_TOKEN_TYPE,
            "jti": uuid.uuid4().hex,
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=5),
            "aud": settings.jwt.audience,
            "iss": settings.jwt.issuer,
        },
        settings.jwt.secret_key,
        algorithm=settings.jwt.algorithm,
    )
    assert (await _me(client, legacy)).status_code == 401


def test_hashes_written_by_passlib_still_verify():
    assert verify_password(PASSLIB_PASSWORD, PASSLIB_ARGON2_HASH)
    assert not verify_password("wrong", PASSLIB_ARGON2_HASH)
    assert not needs_rehash(PASSLIB_ARGON2_HASH)


def test_verify_password_never_raises_on_garbage():
    assert verify_password("x", "not-a-hash") is False
    assert verify_password("x", "$argon2id$v=19$m=65536,t=3,p=4$broken") is False
    assert needs_rehash("not-a-hash") is True


async def test_login_with_a_passlib_hash_works(client, session):
    await create_user(session, email="legacy@example.com")
    user = (
        await session.execute(select(User).where(User.email == "legacy@example.com"))
    ).scalar_one()
    user.hashed_password = PASSLIB_ARGON2_HASH
    await session.commit()

    await login(client, email="legacy@example.com", password=PASSLIB_PASSWORD)


async def test_outdated_hash_parameters_are_upgraded_on_login(client, session):
    weak = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(DEFAULT_PASSWORD)
    assert needs_rehash(weak)
    await create_user(session, email="upgrade@example.com")
    user = (
        await session.execute(select(User).where(User.email == "upgrade@example.com"))
    ).scalar_one()
    user.hashed_password = weak
    await session.commit()

    await login(client, email="upgrade@example.com")

    await session.refresh(user)
    assert user.hashed_password != weak
    assert not needs_rehash(user.hashed_password)
    assert verify_password(DEFAULT_PASSWORD, user.hashed_password)
    assert hash_password(DEFAULT_PASSWORD).startswith("$argon2id$")
