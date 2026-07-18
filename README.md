# fastapi-production-template

**A FastAPI starter that skips the first two weeks of setup.** Async SQLAlchemy + Alembic, JWT auth with refresh rotation, Redis caching and rate limiting, structured logging, a full test suite, Docker, and CI — wired together the way you'd actually run it in production.

![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776AB)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0%20async-CA4A34)
![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC)
![Code style](https://img.shields.io/badge/lint-ruff-000000)

## Why

Every new FastAPI service starts the same way: you spend the first sprint re-deciding how auth works, how config is loaded, how sessions are scoped, how errors are shaped, how you log a request id, how rate limiting works, and how tests spin up a database. None of it is the product. All of it is load-bearing, and getting it subtly wrong (leaking stack traces, non-rotating refresh tokens, a session that commits on every request, unbounded revocation lists) is exactly the kind of thing that bites you in month three.

This template makes those decisions once, correctly, and documents *why*. It's a `src`-style app factory with a vertical **feature-slice** layout so adding a new resource is copy-paste-and-rename, not archaeology. It runs on SQLite for tests with zero services and on Postgres + Redis in production with the same code.

## Features

| Area | What's included |
| --- | --- |
| **Auth** | Argon2id password hashing, JWT access + refresh, refresh **rotation** with reuse detection, Redis revocation list, `get_current_user` dependency |
| **Database** | SQLAlchemy 2.0 async (`asyncpg`), UUID + timestamp mixins, request-scoped sessions, Alembic wired for async with an initial migration committed |
| **Feature slices** | `users/` = model → schema → repository → service → router; copy it to add a resource |
| **Caching** | `@cached` Redis decorator with TTL, deterministic keys, and explicit invalidation helpers |
| **Rate limiting** | Redis sliding-window per IP + route, `X-RateLimit-*` headers, 429 problem+json with `Retry-After` |
| **Errors** | Global handlers emitting RFC 9457 `application/problem+json`; never leaks stack traces to clients |
| **Logging** | `structlog` JSON logs, per-request `request_id` bound to every line and echoed as a header |
| **Health** | `/health/live` liveness + `/health/ready` readiness that checks Postgres and Redis |
| **Tests** | `pytest` + `httpx.AsyncClient`, SQLite or Postgres auto-detect, `fakeredis`, full auth edge-case coverage |
| **Ops** | Multi-stage non-root Dockerfile, docker-compose with healthchecks, GitHub Actions CI, Makefile, ruff + mypy |

## Architecture

```mermaid
flowchart LR
    Client -->|HTTP| RC[RequestContext middleware]
    RC --> CORS[CORS]
    CORS --> RL[RateLimit middleware]
    RL --> R[Router]
    R --> S[Service layer]
    S --> Repo[Repository]
    Repo --> DB[(Postgres)]
    RL --> Redis[(Redis)]
    S --> Redis
    R -.problem+json.-> EH[Exception handlers]
```

A request flows outside-in through the middleware stack, into a thin router, down through a service that owns business logic, to a repository that is the only layer that speaks SQL. Redis backs rate limiting, caching, and the token revocation list. Any raised `AppError` short-circuits to the exception handlers and comes back as `problem+json`.

### Request lifecycle for a protected endpoint

```mermaid
sequenceDiagram
    participant C as Client
    participant M as Middleware
    participant D as get_current_user
    participant Svc as Service
    participant DB as Postgres
    C->>M: GET /api/v1/users/me + Bearer token
    M->>M: bind request_id, check rate limit
    M->>D: resolve dependency
    D->>D: decode + validate JWT, check revocation in Redis
    D->>DB: load user by id
    D-->>Svc: current user
    Svc-->>C: 200 UserRead + X-Request-ID
```

## Quickstart

```bash
git clone https://github.com/AleBrito124356/fastapi-production-template.git
cd fastapi-production-template

# 1. Configuration
cp .env.example .env
# Then set a real JWT secret in .env:
python -c "import secrets; print('JWT__SECRET_KEY=' + secrets.token_urlsafe(64))"

# 2a. Run the whole stack with Docker (api + postgres + redis, migrations applied)
docker compose up --build
# API on http://localhost:8000, interactive docs on http://localhost:8000/docs
```

Or run the app on your machine against local services:

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt

# Point .env at your Postgres + Redis, then:
alembic upgrade head
uvicorn app.main:app --reload
```

No services, just the tests:

```bash
pytest          # uses in-memory SQLite + fakeredis, nothing to start
```

## Usage

Register, log in, and call a protected route:

```bash
# Register
curl -s -X POST localhost:8000/api/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"email":"me@example.com","password":"Password123!","full_name":"Me"}'
# -> 201  {"id":"...","email":"me@example.com","is_active":true,"is_superuser":false,...}

# Log in -> token pair
curl -s -X POST localhost:8000/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"me@example.com","password":"Password123!"}'
# -> 200  {"access_token":"eyJ...","refresh_token":"eyJ...","token_type":"bearer"}

# Call a protected route
curl -s localhost:8000/api/v1/users/me -H 'authorization: Bearer eyJ...'
# -> 200  {"id":"...","email":"me@example.com",...}

# Rotate the refresh token (old one is revoked; reusing it now fails)
curl -s -X POST localhost:8000/api/v1/auth/refresh \
  -H 'content-type: application/json' \
  -d '{"refresh_token":"eyJ..."}'
# -> 200  {"access_token":"eyJ...","refresh_token":"eyJ...NEW...","token_type":"bearer"}
```

An error comes back as `application/problem+json`, always with the request id:

```json
{
  "type": "https://errors.example.com/unauthorized",
  "title": "Unauthorized",
  "status": 401,
  "detail": "Incorrect email or password",
  "instance": "/api/v1/auth/login",
  "request_id": "9f2c1a7b8e4d4c1e"
}
```

Common Make targets:

```
make dev        # uvicorn with autoreload
make test       # pytest (SQLite + fakeredis)
make lint       # ruff check + format check
make typecheck  # mypy
make migrate    # alembic upgrade head
make up / down  # docker compose stack
```

## Project structure

```
app/
├── main.py                  # app factory + lifespan (engine, redis)
├── cache.py                 # @cached Redis decorator + invalidation
├── core/
│   ├── config.py            # pydantic-settings, nested, .env
│   ├── logging.py           # structlog JSON + request-id ASGI middleware
│   ├── security.py          # argon2, JWT issue/verify/rotate/revoke
│   ├── redis.py             # shared async Redis client
│   └── exceptions.py        # AppError hierarchy -> problem+json
├── db/
│   ├── base.py              # DeclarativeBase + UUID/timestamp mixins
│   ├── session.py           # async engine, get_db dependency
│   └── alembic/             # async env.py + initial users migration
├── features/
│   ├── users/               # the slice to copy: model/schema/repo/service/router
│   └── health/              # liveness + readiness
└── middleware/
    ├── rate_limit.py        # Redis sliding-window limiter
    ├── exception_handlers.py
    └── problem.py           # problem+json builder
tests/                       # conftest, factories, auth/security/rate-limit suites
Dockerfile  docker-compose.yml  Makefile  pyproject.toml  alembic.ini
```

## Architecture decisions

**Why the repository pattern.** The repository is the only layer that imports SQLAlchemy for a table. Services depend on that narrow interface, so business logic can be unit-tested without a database and the persistence layer can change without touching feature code. It also keeps query patterns (like case-insensitive email lookup) in one auditable place instead of scattered across routers.

**Why refresh rotation with a revocation list.** Long-lived refresh tokens are the highest-value credential a client holds. On every refresh we mint a new pair and add the *old* refresh token's `jti` to a Redis set with a TTL equal to its remaining lifetime. Presenting an already-rotated token is therefore detected as reuse and rejected — the classic signal of a stolen token being replayed. The TTL means the revocation list garbage-collects itself and never grows without bound.

**Why validate `aud` and `iss`, and separate token `type`.** Tokens carry `aud`, `iss`, and a `type` claim. Validating all three means a token minted for another service, or a refresh token, can never be smuggled in where an access token is expected. The test suite pins each of these edge cases.

**Why problem+json.** A single, machine-readable error contract (RFC 9457) means clients parse one shape everywhere, and the handler is the one place that guarantees a 500 never leaks a stack trace or internal message. Every response carries the `request_id` so a user-reported error maps directly to server logs.

**Why the session does not auto-commit.** `get_db` yields a session and rolls back on exception, but commits are explicit in the service layer. Transaction boundaries are visible in the code that owns the write, not hidden in a dependency.

**Why a sliding window for rate limiting.** A fixed-window counter lets a client send `2 × limit` requests across a window boundary. The sorted-set sliding window counts only the requests actually inside the trailing window, and trims old entries in the same atomic pipeline.

## Adding a feature slice

Copy `app/features/users/` to `app/features/widgets/` and work through the files:

1. **`models.py`** — define the ORM model inheriting `UUIDPrimaryKeyMixin, TimestampMixin, Base`.
2. **`schemas.py`** — Pydantic v2 request/response models (`WidgetCreate`, `WidgetRead`, ...).
3. **`repository.py`** — the SQL for this table only: `get_by_id`, `list`, `create`, ...
4. **`service.py`** — business rules; call the repo, commit, raise `AppError` subclasses.
5. **`dependencies.py`** — `get_widget_service` and any auth guards.
6. **`router.py`** — thin endpoints that validate, call the service, serialise.
7. Register the router in `app/main.py`, then generate a migration:

```bash
alembic revision --autogenerate -m "add widgets table"
alembic upgrade head
```

The model is picked up by Alembic automatically as long as it's imported in `app/db/alembic/env.py` (add one `import app.features.widgets.models` line).

## Production deploy notes

- **Secrets**: set `JWT__SECRET_KEY` to a 64-char random value from your secret manager. Never ship the placeholder. The app refuses secrets shorter than 32 chars.
- **Migrations**: run `alembic upgrade head` as a release step *before* the new app version serves traffic, not from inside the web process.
- **Workers**: the image runs `uvicorn --workers 4`. Size workers to CPU; put it behind a reverse proxy or ingress and terminate TLS there.
- **Proxy IPs**: set `RATE_LIMIT__TRUST_FORWARDED_FOR=true` *only* when a trusted proxy sets `X-Forwarded-For`, otherwise clients can spoof their rate-limit identity.
- **Health checks**: point liveness at `/health/live` and readiness at `/health/ready`. Readiness returns 503 when Postgres or Redis is unreachable so traffic drains cleanly.
- **Logs**: keep `LOG_JSON=true` in production and ship stdout to your log aggregator; every line has `request_id`, `level`, and timing.
- **Redis**: caching, rate limiting, and revocation all share one Redis. Use a managed instance with persistence if you rely on revocation surviving a restart.

## Related projects

Part of a set of production-shaped starters and agent toolkits:

- [**nextjs-ai-chat-template**](https://github.com/AleBrito124356/nextjs-ai-chat-template) — a clean Next.js 15 AI chat frontend that pairs naturally with a FastAPI backend like this one.
- [**support-agent-stack**](https://github.com/AleBrito124356/support-agent-stack) — a full customer-support AI service built on FastAPI with RAG, routing, and an admin view; a larger app that uses these same patterns.
- [**docker-compose-stacks**](https://github.com/AleBrito124356/docker-compose-stacks) — copy-paste Compose stacks for Postgres, Redis, and monitoring to run alongside this service.
- [**ml-deployment-patterns**](https://github.com/AleBrito124356/ml-deployment-patterns) — serving sklearn and ONNX models with FastAPI, with input validation and honest latency numbers.

## License

MIT © 2026 Alejandro Brito. See [LICENSE](LICENSE).
