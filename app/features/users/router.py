"""HTTP routes for authentication and user management.

Two routers are exported:

* ``auth_router``  — register, login, refresh, logout, logout-all (mounted at ``/auth``)
* ``users_router`` — me, update-me, change password, admin list (mounted at ``/users``)

This is the vertical slice to copy when adding a new feature: models -> schemas ->
repository -> service -> dependencies -> router.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query, status

from app.core.security import TokenPair
from app.features.users.dependencies import (
    CurrentPrincipal,
    CurrentSuperuser,
    CurrentUser,
    UserServiceDep,
)
from app.features.users.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    Message,
    Page,
    RefreshRequest,
    TokenResponse,
    UserCreate,
    UserRead,
    UserUpdate,
)

auth_router = APIRouter(prefix="/auth", tags=["auth"])
users_router = APIRouter(prefix="/users", tags=["users"])

_PROBLEM: dict[str, Any] = {"content": {"application/problem+json": {}}}


def _problems(*codes: int) -> dict[int | str, dict[str, Any]]:
    descriptions = {
        400: "Bad request",
        401: "Missing, invalid, expired or revoked credentials",
        403: "Authenticated but not allowed",
        409: "Conflict",
        429: "Too many requests (rate limit or login lockout); see Retry-After",
        503: "Redis is unreachable, so tokens or limits cannot be checked",
    }
    return {code: {"description": descriptions[code], **_PROBLEM} for code in codes}


def _token_response(pair: TokenPair) -> TokenResponse:
    return TokenResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        token_type=pair.token_type,
    )


@auth_router.post(
    "/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    responses=_problems(409, 429),
)
async def register(data: UserCreate, service: UserServiceDep) -> UserRead:
    user = await service.register(data)
    return UserRead.model_validate(user)


@auth_router.post(
    "/login",
    response_model=TokenResponse,
    summary="Log in and start a new session",
    responses=_problems(401, 403, 429, 503),
)
async def login(data: LoginRequest, service: UserServiceDep) -> TokenResponse:
    return _token_response(await service.authenticate(data.email, data.password))


@auth_router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate a refresh token for a new pair",
    description=(
        "Each refresh token can be redeemed exactly once. Presenting one that was "
        "already redeemed is treated as a replay and revokes the whole session, "
        "including the tokens issued by the earlier rotation."
    ),
    responses=_problems(401, 403, 429, 503),
)
async def refresh(data: RefreshRequest, service: UserServiceDep) -> TokenResponse:
    return _token_response(await service.refresh(data.refresh_token))


@auth_router.post(
    "/logout",
    response_model=Message,
    summary="End the current session",
    description=(
        "Revokes the session (token family) of the access token used, which kills "
        "that access token and its refresh token immediately. If `refresh_token` is "
        "given, its session is ended too; it must belong to the caller (else 403)."
    ),
    responses=_problems(401, 403, 503),
)
async def logout(
    principal: CurrentPrincipal,
    service: UserServiceDep,
    data: LogoutRequest | None = None,
) -> Message:
    await service.logout(
        principal.user,
        principal.family,
        data.refresh_token if data is not None else None,
    )
    return Message(detail="Logged out")


@auth_router.post(
    "/logout-all",
    response_model=Message,
    summary="End every session of the current user",
    responses=_problems(401, 503),
)
async def logout_all(user: CurrentUser, service: UserServiceDep) -> Message:
    await service.logout_everywhere(user)
    return Message(detail="Logged out of all sessions")


@users_router.get(
    "/me",
    response_model=UserRead,
    summary="Get the current user",
    responses=_problems(401, 403, 503),
)
async def read_me(user: CurrentUser) -> UserRead:
    return UserRead.model_validate(user)


@users_router.patch(
    "/me",
    response_model=UserRead,
    summary="Update the current user's profile",
    responses=_problems(401, 403),
)
async def update_me(
    data: UserUpdate,
    user: CurrentUser,
    service: UserServiceDep,
) -> UserRead:
    updated = await service.update_profile(user, data)
    return UserRead.model_validate(updated)


@users_router.post(
    "/me/password",
    response_model=TokenResponse,
    summary="Change the password (requires the current password)",
    description=(
        "Verifies `current_password`, stores the new hash, revokes every token issued "
        "to the user so far (all devices), and returns a fresh token pair. A wrong "
        "current password is a 403, not a 401, so client refresh-on-401 logic does "
        "not loop."
    ),
    responses=_problems(400, 401, 403, 429, 503),
)
async def change_password(
    data: ChangePasswordRequest,
    user: CurrentUser,
    service: UserServiceDep,
) -> TokenResponse:
    pair = await service.change_password(user, data.current_password, data.new_password)
    return _token_response(pair)


@users_router.get(
    "",
    response_model=Page[UserRead],
    summary="List users (admin only)",
    responses=_problems(401, 403),
)
async def list_users(
    _admin: CurrentSuperuser,
    service: UserServiceDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[UserRead]:
    users, total = await service.list_users(limit=limit, offset=offset)
    return Page[UserRead](
        items=[UserRead.model_validate(u) for u in users],
        total=total,
        limit=limit,
        offset=offset,
    )
