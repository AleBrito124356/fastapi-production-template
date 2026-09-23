"""Domain exceptions and their RFC 9457 problem+json representation.

Raising one of these anywhere in the app produces a consistent, safe error body
(see ``app/middleware/exception_handlers.py``). Business code never has to build a
response by hand or worry about leaking stack traces to clients.
"""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    """Base class for expected, client-facing errors.

    Subclasses set ``status_code``, ``title`` and ``error_type``. ``detail`` is a
    human-readable, safe-to-expose message. ``extra`` carries additional members to
    merge into the problem document (e.g. field validation errors).
    """

    status_code: int = 500
    title: str = "Internal Server Error"
    error_type: str = "about:blank"

    def __init__(
        self,
        detail: str | None = None,
        *,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.detail = detail or self.title
        self.extra = extra or {}
        self.headers = headers or {}
        super().__init__(self.detail)


class BadRequestError(AppError):
    status_code = 400
    title = "Bad Request"
    error_type = "https://errors.example.com/bad-request"


class AuthError(AppError):
    status_code = 401
    title = "Unauthorized"
    error_type = "https://errors.example.com/unauthorized"

    def __init__(
        self,
        detail: str | None = None,
        *,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        merged = {"WWW-Authenticate": "Bearer"}
        if headers:
            merged.update(headers)
        super().__init__(detail, extra=extra, headers=merged)


class TokenExpiredError(AuthError):
    error_type = "https://errors.example.com/token-expired"

    def __init__(self, detail: str = "Token has expired") -> None:
        super().__init__(detail)


class ForbiddenError(AppError):
    status_code = 403
    title = "Forbidden"
    error_type = "https://errors.example.com/forbidden"


class NotFoundError(AppError):
    status_code = 404
    title = "Not Found"
    error_type = "https://errors.example.com/not-found"


class ConflictError(AppError):
    status_code = 409
    title = "Conflict"
    error_type = "https://errors.example.com/conflict"


class RateLimitError(AppError):
    status_code = 429
    title = "Too Many Requests"
    error_type = "https://errors.example.com/rate-limit-exceeded"

    def __init__(self, detail: str = "Rate limit exceeded", *, retry_after: int = 1) -> None:
        super().__init__(detail, headers={"Retry-After": str(retry_after)})
        self.retry_after = retry_after


class LoginLockedError(RateLimitError):
    """Too many failed logins for one account; see ``app/core/lockout.py``."""

    error_type = "https://errors.example.com/too-many-login-attempts"

    def __init__(self, *, retry_after: int) -> None:
        super().__init__(
            "Too many failed login attempts for this account; try again later",
            retry_after=retry_after,
        )


class ServiceUnavailableError(AppError):
    """A backing service (Redis) cannot be reached right now."""

    status_code = 503
    title = "Service Unavailable"
    error_type = "https://errors.example.com/service-unavailable"

    def __init__(
        self,
        detail: str = "A backing service is temporarily unavailable",
        *,
        retry_after: int = 5,
    ) -> None:
        super().__init__(detail, headers={"Retry-After": str(retry_after)})
