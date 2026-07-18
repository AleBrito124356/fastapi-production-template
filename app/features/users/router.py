"""HTTP routes for authentication and user management.

Two routers are exported:

* ``auth_router``  — register, login, refresh, logout (mounted at ``/auth``)
* ``users_router`` — me, update-me, admin list (mounted at ``/users``)

This is the vertical slice to copy when adding a new feature: models -> schemas ->
repository -> service -> dependencies -> router.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, status

from app.core.security import revoke_token, rotate_refresh_token
from app.features.users.dependencies import (
    CurrentSuperuser,
    CurrentUser,
    UserServiceDep,
)
from app.features.users.schemas import (
    LoginRequest,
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


@auth_router.post(
    "/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
)
async def register(data: UserCreate, service: UserServiceDep) -> UserRead:
    user = await service.register(data)
    return UserRead.model_validate(user)


@auth_router.post("/login", response_model=TokenResponse, summary="Log in")
async def login(data: LoginRequest, service: UserServiceDep) -> TokenResponse:
    pair = await service.authenticate(data.email, data.password)
    return TokenResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        token_type=pair.token_type,
    )


@auth_router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate a refresh token for a new pair",
)
async def refresh(data: RefreshRequest) -> TokenResponse:
    pair = await rotate_refresh_token(data.refresh_token)
    return TokenResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        token_type=pair.token_type,
    )


@auth_router.post("/logout", response_model=Message, summary="Revoke a refresh token")
async def logout(data: RefreshRequest, _user: CurrentUser) -> Message:
    await revoke_token(data.refresh_token)
    return Message(detail="Logged out")


@users_router.get("/me", response_model=UserRead, summary="Get the current user")
async def read_me(user: CurrentUser) -> UserRead:
    return UserRead.model_validate(user)


@users_router.patch("/me", response_model=UserRead, summary="Update the current user")
async def update_me(
    data: UserUpdate,
    user: CurrentUser,
    service: UserServiceDep,
) -> UserRead:
    updated = await service.update_profile(user, data)
    return UserRead.model_validate(updated)


@users_router.get(
    "",
    response_model=Page[UserRead],
    summary="List users (admin only)",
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
