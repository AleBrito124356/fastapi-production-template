"""FastAPI dependencies for the users feature: service wiring and auth guards."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthError, ForbiddenError
from app.core.security import authenticate_access_token
from app.db.session import get_db
from app.features.users.models import User
from app.features.users.repository import UserRepository
from app.features.users.service import UserService

# ``auto_error=False`` lets us raise our own problem+json 401 instead of the
# default FastAPI error shape when the header is missing.
_bearer = HTTPBearer(auto_error=False, description="JWT access token")


@dataclass(frozen=True)
class Principal:
    """The authenticated user plus the verified claims of the access token used."""

    user: User
    claims: dict[str, Any]

    @property
    def family(self) -> str:
        """Token family (login session) the access token belongs to."""

        return str(self.claims["fam"])


def get_user_service(session: Annotated[AsyncSession, Depends(get_db)]) -> UserService:
    return UserService(session)


async def get_current_principal(
    session: Annotated[AsyncSession, Depends(get_db)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)] = None,
) -> Principal:
    if credentials is None or not credentials.credentials:
        raise AuthError("Not authenticated")

    # Signature, claims, and revocation (jti, token family, per-user watermark).
    payload = await authenticate_access_token(credentials.credentials)

    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise AuthError("Invalid token subject") from exc

    user = await UserRepository(session).get_by_id(user_id)
    if user is None:
        raise AuthError("User no longer exists")
    if not user.is_active:
        raise ForbiddenError("This account is disabled")
    return Principal(user=user, claims=payload)


async def get_current_user(
    principal: Annotated[Principal, Depends(get_current_principal)],
) -> User:
    return principal.user


async def get_current_superuser(
    user: Annotated[User, Depends(get_current_user)],
) -> User:
    if not user.is_superuser:
        raise ForbiddenError("This action requires administrator privileges")
    return user


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]
CurrentUser = Annotated[User, Depends(get_current_user)]
CurrentSuperuser = Annotated[User, Depends(get_current_superuser)]
UserServiceDep = Annotated[UserService, Depends(get_user_service)]
