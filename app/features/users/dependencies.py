"""FastAPI dependencies for the users feature: service wiring and auth guards."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthError, ForbiddenError
from app.core.security import ACCESS_TOKEN_TYPE, decode_token, is_revoked
from app.db.session import get_db
from app.features.users.models import User
from app.features.users.repository import UserRepository
from app.features.users.service import UserService

# ``auto_error=False`` lets us raise our own problem+json 401 instead of the
# default FastAPI error shape when the header is missing.
_bearer = HTTPBearer(auto_error=False, description="JWT access token")


def get_user_service(session: Annotated[AsyncSession, Depends(get_db)]) -> UserService:
    return UserService(session)


async def get_current_user(
    session: Annotated[AsyncSession, Depends(get_db)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)] = None,
) -> User:
    if credentials is None or not credentials.credentials:
        raise AuthError("Not authenticated")

    payload = decode_token(credentials.credentials, ACCESS_TOKEN_TYPE)

    if await is_revoked(payload["jti"]):
        raise AuthError("Token has been revoked")

    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise AuthError("Invalid token subject") from exc

    user = await UserRepository(session).get_by_id(user_id)
    if user is None:
        raise AuthError("User no longer exists")
    if not user.is_active:
        raise ForbiddenError("This account is disabled")
    return user


async def get_current_superuser(
    user: Annotated[User, Depends(get_current_user)],
) -> User:
    if not user.is_superuser:
        raise ForbiddenError("This action requires administrator privileges")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
CurrentSuperuser = Annotated[User, Depends(get_current_superuser)]
UserServiceDep = Annotated[UserService, Depends(get_user_service)]
