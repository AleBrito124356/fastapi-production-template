"""Application configuration.

Settings are loaded from environment variables and an optional ``.env`` file.
Nested settings use a double-underscore delimiter, e.g. ``DATABASE__URL`` maps to
``settings.database.url``. See ``.env.example`` for the full list.

Production guardrails
---------------------
When ``ENVIRONMENT`` is ``staging`` or ``production`` the settings object refuses
to build (and therefore the app refuses to start) if the configuration is unsafe:
a public or guessable JWT secret, ``DEBUG=true``, a wildcard CORS origin, or the
in-process ``memory://`` Redis. ``python -m app check-config`` prints the same
report without starting anything.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("app.config")

PLACEHOLDER_JWT_SECRET = "CHANGE_ME_TO_A_LONG_RANDOM_SECRET_AT_LEAST_32_CHARS"
GENERATE_SECRET_HINT = 'python -c "import secrets; print(secrets.token_urlsafe(64))"'

# Secrets that are published in this repository (docs, CI, tests) and so must be
# treated as known to attackers: a token signed with any of them is forgeable.
KNOWN_PUBLIC_SECRETS = frozenset(
    {
        PLACEHOLDER_JWT_SECRET,
        "test-secret-key-that-is-at-least-32-characters",
        "ci-secret-key-that-is-at-least-32-characters-long",
    }
)
DEPLOYED_ENVIRONMENTS = frozenset({"staging", "production"})
MEMORY_REDIS_SCHEME = "memory://"

_RATE_RE = re.compile(r"^\s*(\d+)\s*/\s*(\d+)?\s*([a-zA-Z]+)?\s*$")
_RATE_UNITS = {
    "s": 1,
    "sec": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hour": 3600,
    "hours": 3600,
    "d": 86400,
    "day": 86400,
    "days": 86400,
}


def parse_rate(spec: str) -> tuple[int, int]:
    """Parse a rate such as ``"10/minute"``, ``"5/30s"`` or ``"100/1h"``.

    Returns ``(max_requests, window_seconds)``. A bare number after the slash is a
    number of seconds (``"10/60"``).
    """

    match = _RATE_RE.match(spec)
    if match is None or (match[2] is None and match[3] is None):
        raise ValueError(f"invalid rate {spec!r}; expected e.g. '10/minute', '5/30s' or '100/1h'")
    count = int(match[1])
    quantity = int(match[2]) if match[2] else 1
    unit = (match[3] or "s").lower()
    if unit not in _RATE_UNITS:
        raise ValueError(f"invalid rate unit {unit!r} in {spec!r}; use s, m, h or d")
    window = quantity * _RATE_UNITS[unit]
    if count < 1 or window < 1:
        raise ValueError(f"rate {spec!r} must allow at least 1 request per at least 1 second")
    return count, window


def default_route_limits(api_prefix: str) -> dict[str, str]:
    """Stricter per-client limits for the credential-handling endpoints."""

    return {
        f"{api_prefix}/auth/login": "10/minute",
        f"{api_prefix}/auth/register": "10/minute",
        f"{api_prefix}/auth/refresh": "30/minute",
    }


class DatabaseSettings(BaseModel):
    """Async SQLAlchemy database configuration."""

    # asyncpg for Postgres in production; aiosqlite for tests and local mode.
    url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/app"
    echo: bool = False
    pool_size: int = 10
    max_overflow: int = 20
    pool_timeout: int = 30
    pool_recycle: int = 1800

    @property
    def is_sqlite(self) -> bool:
        return self.url.startswith("sqlite")


class RedisSettings(BaseModel):
    """Redis configuration used for caching, rate limiting and token revocation."""

    # ``memory://`` selects an in-process fake (fakeredis) for local mode. It is
    # refused in staging/production: its state is per process and lost on restart.
    url: str = "redis://localhost:6379/0"
    # Prefix applied to every key this application writes, so a shared Redis can be
    # namespaced per service.
    key_prefix: str = "app"

    @property
    def is_memory(self) -> bool:
        return self.url.startswith(MEMORY_REDIS_SCHEME)


class JWTSettings(BaseModel):
    """JSON Web Token configuration for the auth subsystem."""

    # Generate one with: python -c "import secrets; print(secrets.token_urlsafe(64))"
    # The default placeholder is accepted only outside staging/production.
    secret_key: str = PLACEHOLDER_JWT_SECRET
    # Only HMAC algorithms make sense with a shared secret.
    algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1)
    refresh_token_expire_days: int = Field(default=7, ge=1)
    # ``aud`` and ``iss`` claims. Validating both prevents a token minted for one
    # audience or issuer from being accepted by another.
    audience: str = "fastapi-production-template"
    issuer: str = "fastapi-production-template"
    # Presenting an already-redeemed refresh token revokes its whole session. With
    # a grace period, a duplicate redemption within N seconds of the first (two
    # browser tabs refreshing at once) is refused with 401 but does NOT revoke the
    # session; it still never mints tokens. 0 = strict (OAuth 2.0 Security BCP).
    refresh_reuse_grace_seconds: int = Field(default=0, ge=0, le=60)

    @field_validator("secret_key")
    @classmethod
    def _min_length(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError(
                "JWT secret_key must be at least 32 characters. "
                f"Generate one with: {GENERATE_SECRET_HINT}"
            )
        return value

    @property
    def refresh_lifetime_seconds(self) -> int:
        """Upper bound on how long any token issued right now can stay valid."""

        return self.refresh_token_expire_days * 86400


class RateLimitSettings(BaseModel):
    """Sliding-window rate limits applied per client IP.

    Every request counts against a default bucket per client, method and *route
    template* (``/api/v1/users/{user_id}``, not the raw path), so path parameters
    and random 404 paths cannot mint fresh buckets. Requests whose path starts
    with a key of ``route_limits`` also count against that stricter policy.
    """

    enabled: bool = True
    max_requests: int = Field(default=100, ge=1)
    window_seconds: int = Field(default=60, ge=1)
    # Path prefix -> rate, e.g. {"/api/v1/auth/login": "10/minute"}. Left unset,
    # it defaults to ``default_route_limits(API_V1_PREFIX)``; ``{}`` disables the
    # per-route policies. As an env var it is JSON:
    #   RATE_LIMIT__ROUTE_LIMITS='{"/api/v1/auth/login": "5/minute"}'
    route_limits: dict[str, str] | None = None
    # Paths that are never rate limited (health checks, docs, openapi schema).
    exempt_paths: tuple[str, ...] = (
        "/health/live",
        "/health/ready",
        "/docs",
        "/redoc",
        "/openapi.json",
    )
    # Number of trusted reverse proxies in front of the app. The client address is
    # the Nth entry from the RIGHT of X-Forwarded-For (each proxy appends the peer
    # it saw), so whatever the client itself put in the header is ignored.
    # 0 = use the socket peer address and ignore the header entirely.
    trusted_proxy_count: int = Field(default=0, ge=0)
    # Deprecated: kept for backwards compatibility, equivalent to
    # ``trusted_proxy_count=1`` when that is left at 0.
    trust_forwarded_for: bool = False
    # What to do when Redis is unreachable: serve the request unthrottled (True)
    # or answer 503 (False). Unset means fail open everywhere except production.
    # The per-account login lockout follows the same policy.
    fail_open: bool | None = None

    @field_validator("route_limits")
    @classmethod
    def _validate_route_limits(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return value
        for path, spec in value.items():
            if not path.startswith("/"):
                raise ValueError(f"route_limits key {path!r} must be a path starting with '/'")
            parse_rate(spec)
        return value

    @property
    def proxy_hops(self) -> int:
        if self.trusted_proxy_count:
            return self.trusted_proxy_count
        return 1 if self.trust_forwarded_for else 0


class LoginLockoutSettings(BaseModel):
    """Per-account brute-force protection, independent of the client IP."""

    enabled: bool = True
    # Failed logins allowed per account within the window. The next attempt, with
    # or without the right password, gets 429 until the window expires.
    max_attempts: int = Field(default=5, ge=1)
    window_seconds: int = Field(default=900, ge=1)


class CacheSettings(BaseModel):
    """Global switch for the ``@cached`` decorator in ``app/cache.py``."""

    enabled: bool = True


class Settings(BaseSettings):
    """Root settings object. Import the shared ``settings`` singleton below."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "FastAPI Production Template"
    environment: Literal["local", "test", "staging", "production"] = "local"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # Emit machine-readable JSON logs (recommended in production). Set to false for
    # colourised console logs during local development.
    log_json: bool = True
    log_level: str = "INFO"

    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    jwt: JWTSettings = Field(default_factory=JWTSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    login_lockout: LoginLockoutSettings = Field(default_factory=LoginLockoutSettings)
    cache: CacheSettings = Field(default_factory=CacheSettings)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def is_deployed(self) -> bool:
        return self.environment in DEPLOYED_ENVIRONMENTS

    @property
    def limiter_fail_open(self) -> bool:
        """Whether rate limiting and login lockout let requests through without Redis."""

        if self.rate_limit.fail_open is not None:
            return self.rate_limit.fail_open
        return not self.is_production

    def deployment_problems(self) -> list[str]:
        """Return every reason this configuration is unsafe to deploy.

        Enforced for staging/production; only reported elsewhere.
        """

        problems: list[str] = []
        secret = self.jwt.secret_key
        if secret in KNOWN_PUBLIC_SECRETS or "change_me" in secret.lower().replace("-", "_"):
            problems.append(
                "JWT__SECRET_KEY is a placeholder published in this repository, so anyone "
                f"can forge tokens. Generate a real one with: {GENERATE_SECRET_HINT}"
            )
        elif len(set(secret)) < 8:
            problems.append(
                "JWT__SECRET_KEY has fewer than 8 distinct characters and is guessable. "
                f"Generate a real one with: {GENERATE_SECRET_HINT}"
            )
        if self.debug:
            problems.append("DEBUG=true must not be used outside local development.")
        if "*" in self.cors_origins:
            problems.append(
                'CORS_ORIGINS contains "*" while credentials are allowed; list the exact '
                "origins of your frontends instead."
            )
        if self.redis.is_memory:
            problems.append(
                "REDIS__URL=memory:// keeps revocations and rate limits inside one process "
                "and loses them on restart; point it at a real Redis."
            )
        return problems

    @model_validator(mode="after")
    def _defaults_and_guardrails(self) -> Settings:
        if self.rate_limit.route_limits is None:
            self.rate_limit.route_limits = default_route_limits(self.api_v1_prefix)

        problems = self.deployment_problems()
        if problems and self.is_deployed:
            bullet_list = "\n".join(f"  - {problem}" for problem in problems)
            raise ValueError(
                f"refusing to start with an unsafe configuration for "
                f"ENVIRONMENT={self.environment}:\n{bullet_list}"
            )
        if self.jwt.secret_key == PLACEHOLDER_JWT_SECRET and self.environment == "local":
            logger.warning(
                "JWT__SECRET_KEY is the public placeholder; fine for local development, "
                "refused in staging/production."
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached settings singleton.

    Using an ``lru_cache`` means the ``.env`` file and environment are read exactly
    once per process, which keeps configuration deterministic across requests.
    """

    return Settings()


settings: Settings = get_settings()
