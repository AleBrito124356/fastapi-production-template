"""Management commands: ``python -m app <command>``.

Commands
--------
``run``               Start the API with uvicorn. ``--local`` needs no services at all:
                      SQLite file + in-process Redis + an ephemeral JWT secret, with
                      migrations applied first.
``create-superuser``  Create an administrator, or promote an existing user.
``check-config``      Print the effective settings (secrets redacted) and whether they
                      would be accepted in staging/production.
``openapi``           Export the OpenAPI schema as JSON.

Only the standard library is imported at module level: settings are read from the
environment the first time ``app.core.config`` is imported, so ``--local`` must
set its environment variables before any application module is loaded.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import secrets
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

if TYPE_CHECKING:
    from pydantic import ValidationError

    from app.core.config import Settings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCAL_DB = "local.db"
RESERVED_PORTS = frozenset({8765, 9876})

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


# --------------------------------------------------------------------------- #
# Local mode
# --------------------------------------------------------------------------- #
def apply_local_environment(db_path: str) -> dict[str, str]:
    """Point the app at a SQLite file and an in-process Redis. Returns what was set."""

    database = Path(db_path).expanduser().resolve()
    values = {
        "ENVIRONMENT": "local",
        "DATABASE__URL": f"sqlite+aiosqlite:///{database.as_posix()}",
        "REDIS__URL": "memory://",
    }
    os.environ.update(values)
    os.environ.setdefault("LOG_JSON", "false")
    if not os.environ.get("JWT__SECRET_KEY"):
        # The revocation state lives in process memory, so tokens should not outlive
        # the process either: a fresh secret per run guarantees it.
        os.environ["JWT__SECRET_KEY"] = secrets.token_urlsafe(64)
        values["JWT__SECRET_KEY"] = "<ephemeral, regenerated on every start>"
    return values


def run_migrations() -> None:
    """``alembic upgrade head`` in-process, without touching the app's logging."""

    from alembic import command
    from alembic.config import Config

    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(PROJECT_ROOT / "app" / "db" / "alembic"))
    config.attributes["configure_logger"] = False
    command.upgrade(config, "head")


# --------------------------------------------------------------------------- #
# run
# --------------------------------------------------------------------------- #
def cmd_run(args: argparse.Namespace) -> int:
    if args.port in RESERVED_PORTS:
        print(f"Port {args.port} is reserved on this machine; pick another one.", file=sys.stderr)
        return EXIT_USAGE

    if args.local:
        applied = apply_local_environment(args.db)
        print("Local mode (no Docker, no services):")
        print(f"  database   {applied['DATABASE__URL']}")
        print("  redis      memory:// (in-process fakeredis; state resets on restart)")
        if "JWT__SECRET_KEY" in applied:
            print(f"  jwt secret {applied['JWT__SECRET_KEY']}")
        run_migrations()
        print("  migrations applied (alembic upgrade head)")

    try:
        from app.core.config import get_settings

        get_settings()
    except Exception as exc:  # noqa: BLE001 - show config errors without a traceback
        print(f"Cannot start: {exc}", file=sys.stderr)
        return EXIT_FAILURE

    import uvicorn

    print(f"  docs       http://{args.host}:{args.port}/docs")
    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_config=None,  # the app configures structlog itself
    )
    return EXIT_OK


# --------------------------------------------------------------------------- #
# create-superuser
# --------------------------------------------------------------------------- #
def _read_password(args: argparse.Namespace) -> str | None:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    if args.password is not None:
        return str(args.password)
    return None


def _prompt_password() -> str | None:
    if not sys.stdin.isatty():
        return None
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Password (again): ")
    if first != second:
        print("Passwords do not match.", file=sys.stderr)
        return None
    return first


def _first_error(exc: ValidationError) -> str:
    error = exc.errors()[0]
    field = ".".join(str(part) for part in error.get("loc", ())) or "value"
    return f"{field}: {error.get('msg', 'invalid')}"


def cmd_create_superuser(args: argparse.Namespace) -> int:
    if args.local:
        apply_local_environment(args.db)
        run_migrations()

    from pydantic import EmailStr, TypeAdapter, ValidationError

    try:
        email = TypeAdapter(EmailStr).validate_python(args.email)
    except ValidationError as exc:
        print(f"Invalid email: {_first_error(exc)}", file=sys.stderr)
        return EXIT_USAGE

    return asyncio.run(_create_superuser(email, _read_password(args), args.full_name))


async def _create_superuser(email: str, password: str | None, full_name: str | None) -> int:
    from pydantic import ValidationError
    from sqlalchemy.exc import OperationalError

    from app.core.security import hash_password
    from app.db.session import dispose_engine, get_sessionmaker, init_engine
    from app.features.users.repository import UserRepository
    from app.features.users.schemas import UserCreate

    init_engine()
    try:
        async with get_sessionmaker()() as session:
            repo = UserRepository(session)
            user = await repo.get_by_email(email)

            if user is not None:
                if user.is_superuser and user.is_active:
                    print(f"{user.email} is already an active superuser; nothing to do.")
                    return EXIT_OK
                await repo.update(user, is_superuser=True, is_active=True)
                await session.commit()
                note = " (password unchanged)" if password else ""
                print(f"Promoted {user.email} to superuser{note}.")
                return EXIT_OK

            if password is None:
                password = _prompt_password()
            if password is None:
                print(
                    "A password is required to create a new user: pass --password-stdin "
                    "(recommended) or --password.",
                    file=sys.stderr,
                )
                return EXIT_USAGE
            try:
                data = UserCreate(email=email, password=password, full_name=full_name)
            except ValidationError as exc:
                print(f"Invalid input: {_first_error(exc)}", file=sys.stderr)
                return EXIT_USAGE

            user = await repo.create(
                email=data.email,
                hashed_password=hash_password(data.password),
                full_name=data.full_name,
                is_superuser=True,
            )
            await session.commit()
            print(f"Created superuser {user.email} (id {user.id}).")
            return EXIT_OK
    except OperationalError as exc:
        print(
            f"Database error: {exc.orig}. Is the schema migrated? Run `alembic upgrade head` "
            "or pass --local.",
            file=sys.stderr,
        )
        return EXIT_FAILURE
    finally:
        await dispose_engine()


# --------------------------------------------------------------------------- #
# check-config
# --------------------------------------------------------------------------- #
def redact_url(url: str) -> str:
    """Hide the password in a URL (``postgresql://user:***@host/db``)."""

    parts = urlsplit(url)
    if parts.password is None:
        return url
    netloc = parts.netloc.rsplit("@", 1)[-1]
    user = f"{parts.username}:" if parts.username else ":"
    return urlunsplit(parts._replace(netloc=f"{user}***@{netloc}"))


def _redacted_settings(settings: Settings) -> dict[str, Any]:
    data = settings.model_dump(mode="json")
    data["jwt"]["secret_key"] = f"<redacted, {len(settings.jwt.secret_key)} characters>"
    data["database"]["url"] = redact_url(settings.database.url)
    data["redis"]["url"] = redact_url(settings.redis.url)
    return data


def cmd_check_config(args: argparse.Namespace) -> int:
    from pydantic import ValidationError

    try:
        # Importing the module builds the settings singleton from env and .env.
        from app.core.config import get_settings

        settings = get_settings()
    except ValidationError as exc:
        print("Configuration is INVALID:", file=sys.stderr)
        for error in exc.errors():
            location = ".".join(str(part) for part in error.get("loc", ()))
            message = str(error.get("msg", "")).removeprefix("Value error, ")
            print(f"  {location + ': ' if location else ''}{message}", file=sys.stderr)
        return EXIT_FAILURE

    problems = settings.deployment_problems()
    if args.json:
        report = {"settings": _redacted_settings(settings), "problems": problems}
        print(json.dumps(report, indent=2))
    else:
        _print_summary(settings)
        if problems:
            label = "BLOCKING" if settings.is_deployed else "would block staging/production"
            print(f"\nDeployment readiness: {len(problems)} problem(s) ({label}):")
            for problem in problems:
                print(f"  - {problem}")
        else:
            print("\nDeployment readiness: OK")

    return EXIT_FAILURE if problems and args.strict else EXIT_OK


def _print_summary(settings: Settings) -> None:
    rl = settings.rate_limit
    policies = ", ".join(f"{path} {rate}" for path, rate in (rl.route_limits or {}).items())
    fail_open = "serve without limits" if settings.limiter_fail_open else "503"
    rows = [
        ("environment", settings.environment + (" (debug)" if settings.debug else "")),
        ("database", redact_url(settings.database.url)),
        ("redis", redact_url(settings.redis.url)),
        (
            "jwt",
            f"{settings.jwt.algorithm}, secret <redacted, {len(settings.jwt.secret_key)} chars>, "
            f"access {settings.jwt.access_token_expire_minutes} min, "
            f"refresh {settings.jwt.refresh_token_expire_days} d, "
            f"reuse grace {settings.jwt.refresh_reuse_grace_seconds} s",
        ),
        ("cors", ", ".join(settings.cors_origins) or "(none)"),
        (
            "rate limit",
            (
                f"{rl.max_requests}/{rl.window_seconds}s per client+route"
                if rl.enabled
                else "disabled"
            ),
        ),
        ("route limits", policies or "(none)"),
        ("proxies", f"{rl.proxy_hops} trusted (X-Forwarded-For hop from the right)"),
        ("redis down", f"rate limit and lockout: {fail_open}; token checks: 503"),
        (
            "login lockout",
            (
                f"{settings.login_lockout.max_attempts} failures / "
                f"{settings.login_lockout.window_seconds}s"
                if settings.login_lockout.enabled
                else "disabled"
            ),
        ),
        ("cache", "enabled" if settings.cache.enabled else "disabled"),
    ]
    width = max(len(name) for name, _ in rows)
    for name, value in rows:
        print(f"{name:<{width}}  {value}")


# --------------------------------------------------------------------------- #
# openapi
# --------------------------------------------------------------------------- #
def cmd_openapi(args: argparse.Namespace) -> int:
    from app.main import create_app

    schema = create_app().openapi()
    text = json.dumps(schema, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote OpenAPI {schema['openapi']} ({len(schema['paths'])} paths) to {args.out}")
    else:
        sys.stdout.write(text)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app",
        description="Management commands for the FastAPI production template.",
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    run = sub.add_parser("run", help="start the API with uvicorn")
    run.add_argument(
        "--local",
        action="store_true",
        help="no services needed: SQLite file, in-process Redis, migrations applied",
    )
    run.add_argument(
        "--db", default=DEFAULT_LOCAL_DB, help="SQLite file for --local (default: local.db)"
    )
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8000)
    run.add_argument("--reload", action="store_true", help="restart on code changes")
    run.set_defaults(handler=cmd_run)

    superuser = sub.add_parser(
        "create-superuser", help="create an administrator or promote an existing user"
    )
    superuser.add_argument("--email", required=True)
    secret = superuser.add_mutually_exclusive_group()
    secret.add_argument(
        "--password-stdin", action="store_true", help="read the password from standard input"
    )
    secret.add_argument(
        "--password", help="the password (visible in shell history; prefer --password-stdin)"
    )
    superuser.add_argument("--full-name", default=None)
    superuser.add_argument(
        "--local", action="store_true", help="use the local-mode SQLite database (see run --local)"
    )
    superuser.add_argument("--db", default=DEFAULT_LOCAL_DB, help="SQLite file for --local")
    superuser.set_defaults(handler=cmd_create_superuser)

    check = sub.add_parser("check-config", help="show effective settings and deployment problems")
    check.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 if the config would be refused in staging/production",
    )
    check.add_argument("--json", action="store_true", help="machine-readable output")
    check.set_defaults(handler=cmd_check_config)

    openapi = sub.add_parser("openapi", help="export the OpenAPI schema as JSON")
    openapi.add_argument("--out", help="write to this file instead of stdout")
    openapi.set_defaults(handler=cmd_openapi)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = args.handler
    return int(handler(args))
