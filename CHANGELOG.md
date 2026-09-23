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

### Added

- `POST /api/v1/auth/logout-all`: invalidates every token issued to the user so
  far (per-user `tokens_valid_after` watermark in Redis).
- `JWT__REFRESH_REUSE_GRACE_SECONDS` (default 0 = strict): tolerate a duplicate
  refresh within N seconds (two browser tabs) without revoking the session.
- `/auth/logout` accepts an empty body and then ends the caller's session.
- OpenAPI documents the problem+json error responses of each auth endpoint.

### Changed

- **Breaking:** `PATCH /api/v1/users/me` no longer accepts `password`; sending
  it returns 422 with a pointer to `POST /api/v1/users/me/password`.
- **Breaking:** tokens without a `fam` claim, i.e. every token issued before
  this version, are rejected. Users log in again once after the upgrade.
- Password hashing uses `argon2-cffi`'s `PasswordHasher` directly; the
  unmaintained `passlib` dependency (and its DeprecationWarning) is gone.
  Existing `$argon2id$` hashes written by passlib verify unchanged (pinned by a
  recorded fixture in the tests) and outdated parameters are upgraded on login.
