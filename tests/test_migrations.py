"""Alembic runs as a subprocess, exactly as a release step would run it."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _alembic(*args: str, database_url: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DATABASE__URL": database_url, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_percent_encoded_password_does_not_crash_alembic():
    # "p@ss" must be written "p%40ss" in a URL; configparser interpolation used
    # to reject the "%" with "ValueError: invalid interpolation syntax".
    result = _alembic(
        "upgrade",
        "head",
        "--sql",
        database_url="postgresql+asyncpg://user:p%40ss@db.internal:5432/app",
    )
    assert result.returncode == 0, result.stderr
    assert "CREATE TABLE users" in result.stdout


def test_migrations_apply_and_match_the_models(tmp_path):
    url = f"sqlite+aiosqlite:///{(tmp_path / 'migrations.db').as_posix()}"

    upgrade = _alembic("upgrade", "head", database_url=url)
    assert upgrade.returncode == 0, upgrade.stderr

    # Fails if a model changed without a matching migration.
    check = _alembic("check", database_url=url)
    assert check.returncode == 0, check.stdout + check.stderr
    assert "No new upgrade operations detected" in check.stdout + check.stderr
