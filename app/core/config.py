"""Application configuration.

Settings are loaded from environment variables and an optional ``.env`` file.
Nested settings use a double-underscore delimiter, e.g. ``DATABASE__URL`` maps to
``settings.database.url``. See ``.env.example`` for the full list.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseModel):
    """Async SQLAlchemy database configuration."""

    # asyncpg for Postgres in production; aiosqlite is used as a test fallback.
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

    url: str = "redis://localhost:6379/0"
    # Prefix applied to every key this application writes, so a shared Redis can be
    # namespaced per service.
    key_prefix: str = "app"


class JWTSettings(BaseModel):
    """JSON Web Token configuration for the auth subsystem."""

    # Generate one with: python -c "import secrets; print(secrets.token_urlsafe(64))"
    secret_key: str = "CHANGE_ME_TO_A_LONG_RANDOM_SECRET_AT_LEAST_32_CHARS"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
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
            raise ValueError("JWT secret_key must be at least 32 characters")
        return value

    @property
    def refresh_lifetime_seconds(self) -> int:
        """Upper bound on how long any token issued right now can stay valid."""

        return self.refresh_token_expire_days * 86400


class RateLimitSettings(BaseModel):
    """Sliding-window rate limit applied per client IP and route."""

    enabled: bool = True
    max_requests: int = 100
    window_seconds: int = 60
    # Paths that are never rate limited (health checks, docs, openapi schema).
    exempt_paths: tuple[str, ...] = (
        "/health/live",
        "/health/ready",
        "/docs",
        "/redoc",
        "/openapi.json",
    )
    # When true, read the client IP from the first hop of X-Forwarded-For. Only
    # enable this when the app is behind a trusted proxy that sets the header.
    trust_forwarded_for: bool = False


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

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached settings singleton.

    Using an ``lru_cache`` means the ``.env`` file and environment are read exactly
    once per process, which keeps configuration deterministic across requests.
    """

    return Settings()


settings: Settings = get_settings()
