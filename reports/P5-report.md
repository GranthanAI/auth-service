# P5: auth-service, Sign in with Google

**Commit (local, not pushed):** "P5: Sign in with Google" (the commit adding this file).

## What changed
- **A1 settings and verifier.** `GOOGLE_SIGNIN_ENABLED` (default false), `GOOGLE_CLIENT_IDS` (comma-separated; `settings.google_client_id_list`). The production
  guard refuses enabled with no client id. Verification is **PyJWT's `PyJWKClient`** against Google's JWKS (`app/security/google_verifier.py`), not google-auth:
  `pyjwt[crypto]` is already a dependency (no new package, no `requests`), the client caches keys for an hour, and each check is explicit and testable offline.
  The blocking key fetch runs in a thread. Checks: RS256 signature, `exp` (10 s leeway), `aud` in the client ids, `iss` in the two Google values, `email_verified`,
  nonce equal (constant-time) to the `nonce` claim; a token with no nonce claim is refused.
- **A2 storage.** `user_identities` (model `UserIdentity`, `IdentityRepository`), unique `(provider, subject)`, index on `user_id`, FK cascade. `users.password_hash` nullable.
  `init_db.migrate_google` (idempotent `CREATE TABLE/INDEX IF NOT EXISTS`, `DROP NOT NULL`). Null hash: login uses `PasswordHasher.verify_or_dummy` (a real Argon2
  verify against a dummy hash, result discarded), so it is the same 401, same work, same lockout counting as a wrong password. change-password gives 409 `NO_PASSWORD_SET`;
  forgot/reset already work and set a first password.
- **A3 `POST /auth/google`** (`GoogleAuthService`, router in `auth.py`): 404 when disabled; 20/min per IP; find identity, else link by email (verified: link,
  `google_linked` audit and "Google sign-in was added to your account" through `email_outbox`; unverified: password cleared, refresh tokens revoked, sessions deleted,
  pending OTPs and reset tokens marked used, email marked verified, `google_link_unverified_takeover_blocked`), else create (ACTIVE, verified, no password; emits
  `UserRegistered` then `EmailVerified`, same payloads as register and verify). Then `AuthService.issue_session` (extracted from `login`, shared) and the same cookie.
  Response adds `is_new_user`. Audit: `USER_LOGGED_IN`/`USER_REGISTERED` (metadata `method: google`), `google_linked`, takeover, `GOOGLE_SIGNIN_REFUSED`, `GOOGLE_SIGNIN_FAILED`
  (reason in the audit row only). Refusals commit their audit row before the error is returned (`get_db` would otherwise roll it back).
- **A4 account endpoints.** `GET /auth/me` adds `has_password`, `sign_in_methods`. `DELETE /auth/me/identities/google` (409 `LAST_SIGN_IN_METHOD`, 404 if none linked, audit `google_unlinked`).
  Account deletion deletes the identities explicitly (see deviations).

## Tests (no network; RSA key built in the test, key lookup monkeypatched)
| File | Result |
| --- | --- |
| tests/test_google_signin.py (new) | 32 passed (80 s) |
| full suite, background, `EMAIL_VERIFICATION_REQUIRED=false` (log /tmp/p5_full2.log) | **146 passed** (320 s) |
| full suite, background, as the dev `.env` is (log /tmp/p5_full.log) | 133 passed, 13 failed: test_account_deletion (10), test_roles (2), test_email_delivery (1) |

The 13 failures are environmental, not from P5: the dev `.env` sets `EMAIL_VERIFICATION_REQUIRED=true`, so those tests' login after register gets "Email address is not verified yet."
They pass with the variable overridden (re-run per file: 14, 11, 19 passed, then the whole suite 146). Run the suite with `EMAIL_VERIFICATION_REQUIRED=false`, or fix those tests to pin it.
Do not run two pytest processes at once: they share `auth_test_db` and drop each other's tables (I did once by accident; the clean runs above were sequential).

Covered: each verification failure (bad signature, expired, wrong aud, wrong iss, email_verified false, nonce mismatch, missing nonce, HS256, garbage), both issuers
accepted, new user (fields, cookie flags, session device parsing, exact events and payload shape vs register), existing identity (last_used, identity email changed, login email not),
verified link (identity, audit, email outbox row, password still works), unverified takeover (revoked tokens, one session left, cleared password, used OTPs, audit, squatter login 401),
deleted account (identities removed, fresh account), stale identity of a deleted user, suspended (linked and not; no session, no link, audit committed, same error as login),
rate limit 429, disabled 404, production guard, null-hash login equals wrong password and counts toward lockout, change-password 409, forgot+reset first password, `/me` fields,
unlink 409 / 204 / 404, FK cascade, init_db migration on an old schema (twice).

## init_db.py on the dev database
Run with the repo python (settings `DATABASE_URL`, `auth_db`). Printed: `Database 'auth_db' already exists.` / `Creating all tables in metadata...` / `Tables created successfully.` /
`Database initialization completed successfully.` Checked after: `users.password_hash` is_nullable = YES; `user_identities` has `user_identities_pkey`,
`uq_user_identities_provider_subject`, `ix_user_identities_user_id`; users table still has 216 rows (none touched). The running auth service was not restarted: it keeps
working (additive change), but it must be restarted to serve `/auth/google` and the new `/auth/me` fields.

## Live check
Not done: `GOOGLE_CLIENT_IDS` is not set in the dev env (no `.env` entry) and `GOOGLE_SIGNIN_ENABLED` is false, so the endpoint answers 404. To try it: set both, restart auth, and
post a real GIS credential with the nonce given to Google.

## Deviations and decisions needed
- **Paths:** the router prefix is `/auth` (as in P4), so these are `GET /auth/me` and `DELETE /auth/me/identities/google`, not `/users/me...`.
- **Register has no deleted-email or blocked-domain rule in this repo.** There is no blocked-domain list anywhere, and `deleted_email_hash` is written on deletion but never read.
  The only "rule" is that a deleted account's email is rewritten, so the address is free and a new account is created; Google sign-in does the same (tested). Nothing was invented.
  If a blocklist or a `deleted_email_hash` check is wanted, it should be added to register and Google together.
- **Error shape:** new errors use `detail: {"code", "message"}` (existing endpoints use a string). Suspended users get login's `400 "Account is suspended."`.
- **Takeover also emits `EmailVerified`** (the address becomes verified), so organisation auto-join can react; it also invalidates pending OTP/reset tokens. An access token the squatter already holds lives up to 15 minutes (no jti list to blacklist).
- **Google-only users cannot delete their account:** `DELETE /auth/me` still requires the password (now a clean 401 for a null hash). Out of scope; needs a decision (e.g. re-auth with Google).
- A concurrent first sign-in with the same Google `sub` could hit the unique constraint and return 500 once; not handled.
- Lint: the repo has no linter configured (no ruff/flake8 config); I ran `compileall` on app, tests and init_db.py.
