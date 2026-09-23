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
| **Auth** | Argon2id hashing (`argon2-cffi`), JWT access + refresh grouped in **token families** (one per login): atomic single-use refresh rotation, replay detection that revokes the whole session, logout that kills the access token too, `logout-all`, password change that requires the current password and ends every other session |
| **Database** | SQLAlchemy 2.0 async (`asyncpg`), UUID + timestamp mixins, request-scoped sessions, Alembic wired for async with an initial migration committed |
| **Feature slices** | `users/` = model → schema → repository → service → router; copy it to add a resource |
| **Caching** | `@cached` Redis decorator: keys built from the bound signature with type-tagged values (no `1`/`"1"` collisions), refuses values that would not round-trip through JSON, runs uncached when Redis is down, invalidation per call / function / namespace, `refresh`, `bypass_cache()` |
| **Abuse protection** | Redis sliding-window limits per client IP and route *template*, stricter per-route policies (login/register 10/min, refresh 30/min by default), per-account login lockout that survives IP rotation, proxy-aware client IPs, `X-RateLimit-*` headers, 429 problem+json with `Retry-After`, explicit fail-open/fail-closed policy when Redis is down |
| **Errors** | Global handlers emitting RFC 9457 `application/problem+json`; never leaks stack traces to clients |
| **Logging** | `structlog` JSON logs, per-request `request_id` bound to every line and echoed as a header |
| **Health** | `/health/live` liveness + `/health/ready` readiness that checks Postgres and Redis |
| **Tests** | `pytest` + `httpx.AsyncClient`, SQLite or Postgres auto-detect, `fakeredis` (plus a latency-injecting variant that exposes races), auth edge cases: expiry, audience/issuer, token confusion, tampering, concurrent refresh, replay, logout scope, password change |
| **Config** | `pydantic-settings` with nested env vars; staging/production **refuse to start** with a public or guessable JWT secret, `DEBUG=true` or a wildcard CORS origin |
| **Ops** | Multi-stage non-root Dockerfile with a `.dockerignore` that keeps `.env` out of the image, docker-compose with healthchecks and no baked-in secret, GitHub Actions CI, Makefile, ruff + mypy |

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
    D->>D: decode + validate JWT (signature, exp, aud, iss, type)
    D->>D: one Redis MGET: token jti, session family, user watermark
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
# Then set a real JWT secret in .env (the example leaves it empty on purpose;
# the app and `docker compose` refuse to start without one):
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

# Rotate the refresh token. Each refresh token is single-use: presenting one that
# was already redeemed is treated as a replay and revokes the whole session.
curl -s -X POST localhost:8000/api/v1/auth/refresh \
  -H 'content-type: application/json' \
  -d '{"refresh_token":"eyJ..."}'
# -> 200  {"access_token":"eyJ...","refresh_token":"eyJ...NEW...","token_type":"bearer"}

# Change the password: needs the current one, ends every session on every device,
# and returns a fresh pair so this client stays logged in.
curl -s -X POST localhost:8000/api/v1/users/me/password \
  -H 'authorization: Bearer eyJ...' -H 'content-type: application/json' \
  -d '{"current_password":"Password123!","new_password":"An0ther-Passw0rd!"}'
# -> 200  {"access_token":"eyJ...","refresh_token":"eyJ...","token_type":"bearer"}
# wrong current_password -> 403 (not 401, so refresh-on-401 client logic cannot loop)

# Log out: ends this session; its access token is rejected from now on.
# The body is optional; a refresh_token in it must belong to the caller (else 403).
curl -s -X POST localhost:8000/api/v1/auth/logout -H 'authorization: Bearer eyJ...'
# -> 200  {"detail":"Logged out"}

# Log out everywhere: every token issued to this user so far stops working.
curl -s -X POST localhost:8000/api/v1/auth/logout-all -H 'authorization: Bearer eyJ...'
# -> 200  {"detail":"Logged out of all sessions"}
```

Endpoints at a glance:

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/register` | - | 201 `UserRead`, 409 on duplicate email |
| `POST` | `/api/v1/auth/login` | - | starts a new session (token family) |
| `POST` | `/api/v1/auth/refresh` | refresh token | single-use rotation within the same session |
| `POST` | `/api/v1/auth/logout` | access token | ends the caller's session (and the one named by `refresh_token`) |
| `POST` | `/api/v1/auth/logout-all` | access token | ends every session of the user |
| `GET` | `/api/v1/users/me` | access token | current user |
| `PATCH` | `/api/v1/users/me` | access token | profile fields only (`full_name`); `password` is refused with 422 |
| `POST` | `/api/v1/users/me/password` | access token + current password | returns a fresh token pair |
| `GET` | `/api/v1/users` | superuser | paginated list (`limit`, `offset`) |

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

**Why token families and single-use refresh tokens.** Long-lived refresh tokens are the highest-value credential a client holds. Every login mints a *family* id (`fam` claim) that every token of that session carries, through every rotation and into every access token. Redeeming a refresh token claims its `jti` with one atomic `SET ... NX`, so of any number of concurrent requests presenting the same token exactly one wins (a check-then-set would let all of them through). Losing that claim means the token was already redeemed, which is the classic signal of a stolen token being replayed, so the whole family is revoked: the thief's already-rotated pair dies together with the victim's session, as the OAuth 2.0 Security BCP recommends. Other sessions of the same user are untouched.

Revocation state is three kinds of Redis key, all checked with a single `MGET` on every authenticated request:

| Key | Written by | Effect | TTL |
| --- | --- | --- | --- |
| `revoked:<jti>` | refresh (claim), `revoke_token` | that one token is spent | token's remaining lifetime |
| `revoked_family:<fam>` | logout, detected replay | every token of that session | refresh lifetime |
| `tokens_valid_after:<user_id>` | logout-all, password change | every token issued before the watermark | refresh lifetime |

Every TTL is bounded by the lifetime of the tokens the key can affect, so the revocation state garbage-collects itself. `iat` carries sub-second precision (RFC 7519 allows a non-integer NumericDate) so a pair minted right after a watermark bump stays valid; keep server clocks NTP-synced, as a clock running ahead can reject tokens another server mints in the following instant. If Redis cannot be reached a token cannot be checked, so authenticated requests fail rather than skip the check.

Strict replay detection logs a user out if two browser tabs refresh with the same token at once. Either serialise refreshes on the client (one in-flight refresh) or set `JWT__REFRESH_REUSE_GRACE_SECONDS` (0-60, default 0): a duplicate redemption within that window is still refused with 401 and never mints tokens, but does not revoke the session.

**Why password changes need the current password.** Without it, a stolen 15-minute access token becomes a permanent account takeover. `POST /users/me/password` re-authenticates, revokes every earlier token first (if the database write then fails, the user is logged out with the old password intact, which is safe), and returns a new pair. `PATCH /users/me` refuses a `password` field with a 422 instead of silently ignoring it.

**Why validate `aud` and `iss`, and separate token `type`.** Tokens carry `aud`, `iss`, and a `type` claim. Validating all three means a token minted for another service, or a refresh token, can never be smuggled in where an access token is expected. The test suite pins each of these edge cases.

**Why problem+json.** A single, machine-readable error contract (RFC 9457) means clients parse one shape everywhere, and the handler is the one place that guarantees a 500 never leaks a stack trace or internal message. Every response carries the `request_id` so a user-reported error maps directly to server logs.

**Why the session does not auto-commit.** `get_db` yields a session and rolls back on exception, but commits are explicit in the service layer. Transaction boundaries are visible in the code that owns the write, not hidden in a dependency.

**Why a sliding window for rate limiting.** A fixed-window counter lets a client send `2 × limit` requests across a window boundary. The sorted-set sliding window counts only the requests actually inside the trailing window, and trims old entries in the same atomic pipeline. The default bucket is keyed by client IP, method and the *route template* (`/items/{item_id}`), not the raw path: otherwise every distinct id, or every random 404 path, gets a fresh budget and a new Redis key. Credential endpoints get stricter policies on top (`RATE_LIMIT__ROUTE_LIMITS`, a JSON map of path prefix to rate such as `{"/api/v1/auth/login": "10/minute"}`; `{}` disables them); a request must fit every bucket it belongs to, and the headers describe the tightest one.

**Why a per-account lockout on top of IP limits.** An attacker with many IP addresses spreads password guesses thin enough that no per-IP limit notices. `app/core/lockout.py` counts failed password checks per account (`LOGIN_LOCKOUT__MAX_ATTEMPTS`, default 5 per `LOGIN_LOCKOUT__WINDOW_SECONDS`, default 900): after that, login answers 429 with `Retry-After` until the window ends, even for the right password, and without spending an Argon2 verification. A successful login resets the counter. Unknown emails are counted exactly like real ones and the Redis key is a hash of the email, so the lockout reveals nothing about which accounts exist. The wrong-current-password path of `POST /users/me/password` counts too, so a stolen access token cannot brute-force the password there. The trade-off is that anyone who knows an email can lock that account for one window; keep the window short.

**Why an explicit Redis failure policy.** Each Redis consumer decides what an outage means instead of turning it into a 500:

| Consumer | Redis down | Why |
| --- | --- | --- |
| Rate limiter, login lockout | `RATE_LIMIT__FAIL_OPEN`: serve and log `rate_limit_backend_unavailable` (default outside production) or 503 (default in production) | availability vs. abuse protection is a deployment decision |
| Token revocation checks | always 503 problem+json with `Retry-After` | a token that cannot be checked must not be trusted |
| `@cached` | run the function uncached, log `cache_backend_unavailable` | a cache is an optimisation, never a dependency |
| `/health/ready` | 503 with `{"redis": "error"}` | drain traffic from the instance |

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

- **Secrets**: set `JWT__SECRET_KEY` to a 64-char random value from your secret manager. With `ENVIRONMENT=staging` or `production` the app **refuses to start** if the secret is the placeholder, any other secret published in this repo (test/CI values), or guessable (fewer than 8 distinct characters), and likewise with `DEBUG=true` or `"*"` in `CORS_ORIGINS`. The error lists every problem at once and says how to generate a secret. Secrets shorter than 32 characters are refused everywhere. `docker compose` refuses to start while `JWT__SECRET_KEY` is unset or empty.
- **Images**: `.dockerignore` keeps `.env*` (except `.env.example`), `.git`, virtualenvs, caches, local SQLite files and tests out of the build context, so a developer's secrets never get baked into an image. Compose passes `.env` to the container at runtime through `env_file` instead.
- **Migrations**: run `alembic upgrade head` as a release step *before* the new app version serves traffic, not from inside the web process. Percent-encode special characters in the database password (`p@ss` becomes `p%40ss`); Alembic handles encoded URLs, and the test suite pins it.
- **Workers**: the image runs `uvicorn --workers 4`. Size workers to CPU; put it behind a reverse proxy or ingress and terminate TLS there.
- **Proxy IPs**: set `RATE_LIMIT__TRUSTED_PROXY_COUNT` to the number of reverse proxies you control in front of the app (default 0: use the socket peer and ignore `X-Forwarded-For`). Proxies such as nginx with `$proxy_add_x_forwarded_for` *append* the address they saw, so the client controls everything to the left; the limiter therefore takes the Nth entry from the **right**, and falls back to the peer when the header has fewer entries or the entry is not an IP. Reading the first (leftmost) entry, as the old `TRUST_FORWARDED_FOR=true` did, let any client rotate its rate-limit identity per request. The old flag is still accepted and now means one proxy. If uvicorn itself already rewrites the peer (`--forwarded-allow-ips`), keep the count at 0.
- **Health checks**: point liveness at `/health/live` and readiness at `/health/ready`. Readiness returns 503 when Postgres or Redis is unreachable so traffic drains cleanly.
- **Logs**: keep `LOG_JSON=true` in production and ship stdout to your log aggregator; every line has `request_id`, `level`, and timing.
- **Redis**: caching, rate limiting, login lockout and revocation all share one Redis. Use a managed instance with persistence if you rely on revocation surviving a restart. Decide `RATE_LIMIT__FAIL_OPEN` deliberately; see the failure-policy table above.

## Related projects

Part of a set of production-shaped starters and agent toolkits:

- [**nextjs-ai-chat-template**](https://github.com/AleBrito124356/nextjs-ai-chat-template) — a clean Next.js 15 AI chat frontend that pairs naturally with a FastAPI backend like this one.
- [**support-agent-stack**](https://github.com/AleBrito124356/support-agent-stack) — a full customer-support AI service built on FastAPI with RAG, routing, and an admin view; a larger app that uses these same patterns.
- [**docker-compose-stacks**](https://github.com/AleBrito124356/docker-compose-stacks) — copy-paste Compose stacks for Postgres, Redis, and monitoring to run alongside this service.
- [**ml-deployment-patterns**](https://github.com/AleBrito124356/ml-deployment-patterns) — serving sklearn and ONNX models with FastAPI, with input validation and honest latency numbers.

## License

MIT © 2026 Alejandro Brito. See [LICENSE](LICENSE).
