"""Business logic for users.

The service orchestrates the repository, password hashing and transaction commits.
Routers stay thin: they validate input with schemas, call a service method and
serialise the result.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, ForbiddenError, NotFoundError
from app.core.security import (
    TokenPair,
    create_token_pair,
    hash_password,
    needs_rehash,
    verify_password,
)
from app.features.users.models import User
from app.features.users.repository import UserRepository
from app.features.users.schemas import UserCreate, UserUpdate


class UserService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.repo = UserRepository(session)

    async def register(self, data: UserCreate) -> User:
        existing = await self.repo.get_by_email(data.email)
        if existing is not None:
            raise ConflictError("A user with this email already exists")

        user = await self.repo.create(
            email=data.email,
            hashed_password=hash_password(data.password),
            full_name=data.full_name,
        )
        await self.session.commit()
        await self.session.refresh(user)
        return user

    async def authenticate(self, email: str, password: str) -> TokenPair:
        user = await self.repo.get_by_email(email)

        # Verify against a stored hash when the user exists, otherwise run the
        # verify anyway against a dummy value. This keeps the response time roughly
        # constant and avoids leaking which emails are registered.
        if user is None:
            hash_password("timing-attack-mitigation")
            raise self._invalid_credentials()

        if not verify_password(password, user.hashed_password):
            raise self._invalid_credentials()

        if not user.is_active:
            raise ForbiddenError("This account is disabled")

        # Transparently upgrade the hash if Argon2 parameters have changed.
        if needs_rehash(user.hashed_password):
            await self.repo.update(user, hashed_password=hash_password(password))
            await self.session.commit()

        return create_token_pair(str(user.id))

    async def get_by_id(self, user_id: uuid.UUID) -> User:
        user = await self.repo.get_by_id(user_id)
        if user is None:
            raise NotFoundError("User not found")
        return user

    async def update_profile(self, user: User, data: UserUpdate) -> User:
        fields: dict[str, object] = {}
        if data.full_name is not None:
            fields["full_name"] = data.full_name
        if data.password is not None:
            fields["hashed_password"] = hash_password(data.password)

        if fields:
            await self.repo.update(user, **fields)
            await self.session.commit()
            await self.session.refresh(user)
        return user

    async def list_users(self, *, limit: int, offset: int) -> tuple[Sequence[User], int]:
        users = await self.repo.list(limit=limit, offset=offset)
        total = await self.repo.count()
        return users, total

    @staticmethod
    def _invalid_credentials() -> Exception:
        from app.core.exceptions import AuthError

        return AuthError("Incorrect email or password")
