"""Production guardrails: unsafe configurations must refuse to start."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest
from app.core.config import PLACEHOLDER_JWT_SECRET, Settings
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parent.parent
GOOD_SECRET = "Zq3v8p-K1mN0xR7tY2uW5aB9cD4eF6gH8jL0nP3sT5vX7zA9bC1dE3fG5hJ7kL9m"
_MANAGED_PREFIXES = ("ENVIRONMENT", "DEBUG", "CORS_ORIGINS", "JWT__", "RATE_LIMIT__", "REDIS__")


def build(monkeypatch: pytest.MonkeyPatch, **env: str) -> Settings:
    """Build Settings from exactly these environment variables (no .env file)."""

    for key in list(os.environ):
        if key.upper().startswith(_MANAGED_PREFIXES):
            monkeypatch.delenv(key)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return Settings(_env_file=None)


@pytest.mark.parametrize("environment", ["production", "staging"])
def test_deployed_environment_refuses_the_placeholder_secret(monkeypatch, environment):
    with pytest.raises(ValidationError) as excinfo:
        build(monkeypatch, ENVIRONMENT=environment)  # secret left at its default
    message = str(excinfo.value)
    assert "refusing to start" in message
    assert "JWT__SECRET_KEY" in message
    assert "secrets.token_urlsafe(64)" in message  # tells the user how to fix it


@pytest.mark.parametrize(
    "secret",
    [
        PLACEHOLDER_JWT_SECRET,
        "test-secret-key-that-is-at-least-32-characters",  # tests/conftest.py
        "ci-secret-key-that-is-at-least-32-characters-long",  # .github/workflows/ci.yml
        "please-change-me-before-going-live-thanks",
        "a" * 64,  # long but guessable
    ],
)
def test_production_refuses_public_or_guessable_secrets(monkeypatch, secret):
    with pytest.raises(ValidationError, match="JWT__SECRET_KEY"):
        build(monkeypatch, ENVIRONMENT="production", JWT__SECRET_KEY=secret)


def test_production_refuses_debug(monkeypatch):
    with pytest.raises(ValidationError, match="DEBUG=true"):
        build(monkeypatch, ENVIRONMENT="production", JWT__SECRET_KEY=GOOD_SECRET, DEBUG="true")


def test_production_refuses_wildcard_cors(monkeypatch):
    with pytest.raises(ValidationError, match="CORS_ORIGINS"):
        build(
            monkeypatch,
            ENVIRONMENT="production",
            JWT__SECRET_KEY=GOOD_SECRET,
            CORS_ORIGINS='["https://app.example.com", "*"]',
        )


def test_every_problem_is_reported_at_once(monkeypatch):
    with pytest.raises(ValidationError) as excinfo:
        build(monkeypatch, ENVIRONMENT="production", DEBUG="true", CORS_ORIGINS='["*"]')
    message = str(excinfo.value)
    assert "JWT__SECRET_KEY" in message
    assert "DEBUG=true" in message
    assert "CORS_ORIGINS" in message


def test_safe_production_configuration_is_accepted(monkeypatch):
    settings = build(
        monkeypatch,
        ENVIRONMENT="production",
        JWT__SECRET_KEY=GOOD_SECRET,
        CORS_ORIGINS='["https://app.example.com"]',
    )
    assert settings.is_production
    assert settings.deployment_problems() == []


def test_local_placeholder_is_allowed_with_a_warning(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="app.config"):
        settings = build(monkeypatch, ENVIRONMENT="local", DEBUG="true", CORS_ORIGINS='["*"]')
    assert settings.jwt.secret_key == PLACEHOLDER_JWT_SECRET
    assert "public placeholder" in caplog.text
    # Still reported, so `check-config` can show what would block a deploy.
    assert len(settings.deployment_problems()) == 3


def test_short_secret_error_explains_how_to_generate_one(monkeypatch):
    with pytest.raises(ValidationError, match=r"secrets\.token_urlsafe"):
        build(monkeypatch, JWT__SECRET_KEY="too-short")


def test_only_hmac_algorithms_are_accepted(monkeypatch):
    with pytest.raises(ValidationError):
        build(monkeypatch, JWT__SECRET_KEY=GOOD_SECRET, JWT__ALGORITHM="none")
    assert build(monkeypatch, JWT__ALGORITHM="HS512").jwt.algorithm == "HS512"


def test_trusted_proxy_count_and_legacy_flag(monkeypatch):
    assert build(monkeypatch).rate_limit.proxy_hops == 0
    assert build(monkeypatch, RATE_LIMIT__TRUST_FORWARDED_FOR="true").rate_limit.proxy_hops == 1
    assert build(monkeypatch, RATE_LIMIT__TRUSTED_PROXY_COUNT="2").rate_limit.proxy_hops == 2


def test_the_app_itself_refuses_to_start_with_the_placeholder_in_production():
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(_MANAGED_PREFIXES)
    }
    env.update({"ENVIRONMENT": "production", "DEBUG": "true", "PYTHONIOENCODING": "utf-8"})
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode != 0
    assert "refusing to start with an unsafe configuration" in result.stderr
    assert "DEBUG=true" in result.stderr
