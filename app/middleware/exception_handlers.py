"""Global exception handlers.

Every error leaves the app as ``application/problem+json`` with a consistent
shape and the request id attached. Unexpected exceptions are logged in full
server-side but the client only ever sees a generic 500 — no stack traces, no
internal messages. Losing the connection to Redis is not a bug in the request,
so it is reported as a retryable 503 instead of a 500.
"""

from __future__ import annotations

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import JSONResponse

from app.core.exceptions import AppError, ServiceUnavailableError
from app.core.logging import current_request_id
from app.middleware.problem import problem_response

logger = structlog.get_logger("api.error")

# Map bare HTTP status codes to human titles for Starlette HTTPExceptions.
_HTTP_TITLES = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    422: "Unprocessable Entity",
    429: "Too Many Requests",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    if exc.status_code >= 500:
        logger.error("app_error", detail=exc.detail, status_code=exc.status_code)
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=exc.detail,
        error_type=exc.error_type,
        instance=request.url.path,
        request_id=current_request_id(),
        extra=exc.extra or None,
        headers=exc.headers or None,
    )


async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = [
        {
            "field": ".".join(str(part) for part in err.get("loc", [])),
            "message": err.get("msg", ""),
            "type": err.get("type", ""),
        }
        for err in exc.errors()
    ]
    return problem_response(
        status_code=422,
        title="Unprocessable Entity",
        detail="Request validation failed",
        error_type="https://errors.example.com/validation-error",
        instance=request.url.path,
        request_id=current_request_id(),
        extra={"errors": errors},
    )


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    title = _HTTP_TITLES.get(exc.status_code, "Error")
    detail = exc.detail if isinstance(exc.detail, str) else title
    headers = dict(exc.headers) if exc.headers else None
    return problem_response(
        status_code=exc.status_code,
        title=title,
        detail=detail,
        instance=request.url.path,
        request_id=current_request_id(),
        headers=headers,
    )


async def backend_unavailable_handler(request: Request, exc: Exception) -> JSONResponse:
    # Token revocation cannot be checked without Redis, so authenticated requests
    # fail closed; a 503 with Retry-After tells clients and load balancers to retry.
    logger.error("backend_unavailable", path=request.url.path, error=str(exc))
    unavailable = ServiceUnavailableError()
    return problem_response(
        status_code=unavailable.status_code,
        title=unavailable.title,
        detail=unavailable.detail,
        error_type=unavailable.error_type,
        instance=request.url.path,
        request_id=current_request_id(),
        headers=unavailable.headers,
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    # Full traceback to logs; opaque message to the client.
    logger.exception("unhandled_exception", path=request.url.path)
    return problem_response(
        status_code=500,
        title="Internal Server Error",
        detail="An unexpected error occurred",
        instance=request.url.path,
        request_id=current_request_id(),
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, app_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RedisConnectionError, backend_unavailable_handler)
    app.add_exception_handler(RedisTimeoutError, backend_unavailable_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
