"""Business logic for users.

The service orchestrates the repository, password hashing, token sessions and
transaction commits. Routers stay thin: they validate input with schemas, call a
service method and serialise the result.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.core import lockout
from app.core.exceptions import (
    AuthError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)
from app.core.security import (
    REFRESH_TOKEN_TYPE,
    TokenPair,
    burn_password_check,
    claim_refresh_token,
    create_token_pair,
    decode_token,
    hash_password,
    needs_rehash,
    revoke_all_sessions,
    revoke_family,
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
        """Check credentials and start a new login session (token family).

        Failed checks count towards the per-account lockout (``app/core/lockout``),
        which also applies to emails that are not registered.
        """

        await lockout.ensure_not_locked(email)
        user = await self.repo.get_by_email(email)

        # Verify against a stored hash when the user exists, otherwise burn the
        # same amount of time against a dummy hash. This keeps the response time
        # roughly constant and avoids leaking which emails are registered.
        if user is None:
            burn_password_check(password)
            await lockout.register_failure(email)
            raise _invalid_credentials()

        if not verify_password(password, user.hashed_password):
            await lockout.register_failure(email)
            raise _invalid_credentials()

        await lockout.reset(email)
        if not user.is_active:
            raise ForbiddenError("This account is disabled")

        # Transparently upgrade the hash if Argon2 parameters have changed.
        if needs_rehash(user.hashed_password):
            await self.repo.update(user, hashed_password=hash_password(password))
            await self.session.commit()

        return create_token_pair(str(user.id))

    async def refresh(self, refresh_token: str) -> TokenPair:
        """Redeem a refresh token for a new pair in the same session.

        The token is claimed atomically (a replay revokes the whole session), and
        a deleted or disabled user cannot mint new tokens.
        """

        payload = await claim_refresh_token(refresh_token)
        try:
            user_id = uuid.UUID(str(payload["sub"]))
        except ValueError as exc:
            raise AuthError("Invalid token subject") from exc

        user = await self.repo.get_by_id(user_id)
        if user is None:
            raise AuthError("User no longer exists")
        if not user.is_active:
            raise ForbiddenError("This account is disabled")
        return create_token_pair(str(user.id), family=str(payload["fam"]))

    async def logout(
        self,
        user: User,
        current_family: str,
        refresh_token: str | None = None,
    ) -> None:
        """End the caller's session, and the session of ``refresh_token`` if given.

        A refresh token that belongs to somebody else is refused (403) before
        anything is revoked, so one user cannot log another out.
        """

        families = {current_family}
        if refresh_token is not None:
            payload = decode_token(refresh_token, REFRESH_TOKEN_TYPE)
            if str(payload["sub"]) != str(user.id):
                raise ForbiddenError("This refresh token belongs to a different user")
            families.add(str(payload["fam"]))

        for family in families:
            await revoke_family(family)

    async def logout_everywhere(self, user: User) -> None:
        """Invalidate every access and refresh token issued to ``user`` so far."""

        await revoke_all_sessions(str(user.id))

    async def change_password(
        self,
        user: User,
        current_password: str,
        new_password: str,
    ) -> TokenPair:
        """Change the password after re-authentication and end every other session.

        Returns a fresh token pair (a new session) so the caller stays logged in.
        Wrong current passwords count towards the same per-account lockout as
        logins, so a stolen access token cannot brute-force the password here.
        """

        await lockout.ensure_not_locked(user.email)
        if not verify_password(current_password, user.hashed_password):
            await lockout.register_failure(user.email)
            raise ForbiddenError("Current password is incorrect")
        await lockout.reset(user.email)
        if new_password == current_password:
            raise BadRequestError("The new password must be different from the current one")

        # Revoke first: if the commit below then fails, the user is logged out with
        # the old password intact (safe). The reverse order could leave an
        # attacker's session alive after the password change.
        await revoke_all_sessions(str(user.id))
        await self.repo.update(user, hashed_password=hash_password(new_password))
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

        if fields:
            await self.repo.update(user, **fields)
            await self.session.commit()
            await self.session.refresh(user)
        return user

    async def list_users(self, *, limit: int, offset: int) -> tuple[Sequence[User], int]:
        users = await self.repo.list(limit=limit, offset=offset)
        total = await self.repo.count()
        return users, total


def _invalid_credentials() -> AuthError:
    return AuthError("Incorrect email or password")
