"""Pydantic v2 request/response schemas for the users feature."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator

T = TypeVar("T")


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str | None = Field(default=None, max_length=255)


class UserUpdate(BaseModel):
    """Profile fields a user may change with just an access token."""

    full_name: str | None = Field(default=None, max_length=255)

    @model_validator(mode="before")
    @classmethod
    def _password_changes_need_reauthentication(cls, data: Any) -> Any:
        # Refuse loudly instead of silently ignoring the field: a client that still
        # sends ``password`` here must not believe the password was changed.
        if isinstance(data, dict) and "password" in data:
            raise ValueError(
                "password cannot be changed here; use POST /users/me/password with "
                "current_password and new_password"
            )
        return data


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str | None
    is_active: bool
    is_superuser: bool
    created_at: datetime
    updated_at: datetime


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=1)


class LogoutRequest(BaseModel):
    """Optionally name the refresh token of the session to end.

    Without it, logout ends the session of the access token used to call it.
    """

    refresh_token: str | None = Field(default=None, min_length=1)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class Message(BaseModel):
    detail: str


class Page(BaseModel, Generic[T]):
    """A page of results plus pagination metadata."""

    items: list[T]
    total: int
    limit: int
    offset: int
