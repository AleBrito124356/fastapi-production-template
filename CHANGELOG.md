# Changelog

All notable changes to this template are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

- **Refresh rotation is now atomic.** Redeeming a refresh token claims its `jti`
  with a single `SET ... NX`. Before, the check (`EXISTS`) and the revoke (`SET`)
  were two round trips, so five concurrent `/auth/refresh` calls with one token
  all succeeded and minted five live sessions.
- **Replay revokes the whole session.** Tokens now carry a `fam` (family) claim
  minted at login. Presenting an already-redeemed refresh token revokes the
  family, so an attacker who rotated a stolen token first loses the pair they
  got. Before, reuse only returned 401 and the attacker's pair kept working.
- **Logout kills the access token.** Logout revokes the caller's token family,
  so the access token is rejected immediately instead of staying valid until
  it expires. The old Redis access-token check was dead code: nothing ever
  wrote an access-token `jti`.
- **Logout is scoped to the caller.** A `refresh_token` in the logout body that
  belongs to another user is refused with 403. Before, any authenticated user
  could log any other user out.
- **Password changes require the current password** and end every session:
  new `POST /api/v1/users/me/password`. Before, `PATCH /users/me` changed the
  password with just an access token and every earlier token stayed valid.
- A deleted or disabled user can no longer mint tokens through `/auth/refresh`.
- **Unsafe production configuration is refused.** With `ENVIRONMENT=staging` or
  `production`, settings validation fails on the placeholder JWT secret (it was
  51 characters, so the old length check accepted it and anyone could forge
  tokens), the secrets published in the tests and CI, guessable secrets,
  `DEBUG=true` and `"*"` in `CORS_ORIGINS`.
- **Rate-limit identity behind proxies cannot be spoofed.** The client IP is the
  Nth `X-Forwarded-For` entry from the right (`RATE_LIMIT__TRUSTED_PROXY_COUNT`).
  The old code read the leftmost entry, which the client controls even behind
  an appending proxy: 20 login attempts against a limit of 3 all went through.
- **`.env` no longer ends up in the Docker image.** A `.dockerignore` keeps
  `.env*`, `.git`, virtualenvs, caches and local databases out of `COPY . .`.
- `docker-compose.yml` no longer hard-codes the placeholder secret; it refuses
  to start until `JWT__SECRET_KEY` is set.
- **Per-account login lockout** (`LOGIN_LOCKOUT__*`, default 5 failures per 15
  minutes): brute force spread over many IPs is stopped; 429 + `Retry-After`
  even for the right password until the window ends. Unknown emails behave the
  same and keys are hashed, so nothing leaks. Wrong current passwords on
  `POST /users/me/password` count too.
- **Stricter limits on credential endpoints** by default: login and register
  10/minute, refresh 30/minute per client (`RATE_LIMIT__ROUTE_LIMITS`).
- The default rate-limit bucket is keyed by route template, not raw path, so
  path parameters and random 404 paths no longer each get a fresh budget (and
  a new Redis key).

### Added

- `POST /api/v1/auth/logout-all`: invalidates every token issued to the user so
  far (per-user `tokens_valid_after` watermark in Redis).
- `JWT__REFRESH_REUSE_GRACE_SECONDS` (default 0 = strict): tolerate a duplicate
  refresh within N seconds (two browser tabs) without revoking the session.
- `/auth/logout` accepts an empty body and then ends the caller's session.
- OpenAPI documents the problem+json error responses of each auth endpoint.
- `RATE_LIMIT__TRUSTED_PROXY_COUNT`; `RATE_LIMIT__TRUST_FORWARDED_FOR=true` is
  still accepted and means one proxy.
- `RATE_LIMIT__FAIL_OPEN`: when Redis is down the limiter and lockout either
  serve and log (default outside production) or answer 503 (default in
  production). Before, every non-exempt endpoint returned 500.
- Redis connection and timeout errors anywhere in a request become a 503
  problem+json with `Retry-After` instead of a 500; token checks fail closed.
- `app/cache.py`: `invalidate_function`, `refresh`, `cache_key`,
  `bypass_cache()`, `exclude=` for parameters such as a DB session, and the
  `CACHE__ENABLED` switch. The module went from 0% to 96% test coverage.
- Tests run Alembic as a subprocess: a percent-encoded URL, and `upgrade head`
  plus `alembic check` so a model change without a migration fails the suite.

### Fixed

- `@cached` keys collided across argument types because they were built with
  `str()`: `lookup("1")` returned the cached result of `lookup(1)`, and
  `lookup("None")` that of `lookup(None)`. Keys now bind the signature and
  encode each value with its type. Unsupported argument types raise instead of
  producing a `repr` key that never matches, and results that would not
  round-trip through JSON (a `datetime` coming back as `str`) raise instead of
  being silently stringified. A Redis failure no longer breaks the call.
- Alembic crashed (`ValueError: invalid interpolation syntax`) when the database
  URL contained a percent-encoded character, e.g. a password with `@`.

### Changed

- **Breaking:** `PATCH /api/v1/users/me` no longer accepts `password`; sending
  it returns 422 with a pointer to `POST /api/v1/users/me/password`.
- `.env.example` ships an empty `JWT__SECRET_KEY`, so a copied `.env` cannot
  silently run on a public secret; `JWT__ALGORITHM` only accepts HS256/384/512.
- **Breaking:** tokens without a `fam` claim, i.e. every token issued before
  this version, are rejected. Users log in again once after the upgrade.
- Password hashing uses `argon2-cffi`'s `PasswordHasher` directly; the
  unmaintained `passlib` dependency (and its DeprecationWarning) is gone.
  Existing `$argon2id$` hashes written by passlib verify unchanged (pinned by a
  recorded fixture in the tests) and outdated parameters are upgraded on login.
