# P4: auth-service, report

**Commits (local, not pushed):** `8e156c5` P4a: staff roles in JWT; `f7d223b` P4b: account deletion and user.deleted;
P4c: docs and report (the commit adding this file). Range: `a8a4ac8..HEAD`.

## What changed
- **P4a:** `users.role` (text, default `user`, CHECK `ck_users_role`), `UserRole` and `roles_claim` in `core/enums.py`, `roles` in the access
  token, role re-read at refresh, `python -m app.cli grant-role|revoke-role` (audit row, actor `cli`), `role` on `GET /auth/me`,
  idempotent `migrate_roles` in `init_db.py`.
- **P4b:** `UserStatus.DELETED` (native enum: `ALTER TYPE ... ADD VALUE IF NOT EXISTS` on an AUTOCOMMIT connection), `deleted_at`,
  `deleted_email_hash`, `outbox.topic`/`outbox.key`, `DELETE /auth/me`, `AccountDeletionService`, `USER_DELETED_TOPIC`,
  guards in login/verify/resend/forgot/reset. The outbox worker now claims, publishes and commits one event per transaction.

## Tests run (only these files; full suite not run, owner runs overnight)
| File | Result |
| --- | --- |
| tests/test_roles.py | 11 passed (30 s) |
| tests/test_account_deletion.py | 13 passed (57 s), plus the init_db migration test, 1 passed |
| tests/test_email_delivery.py, tests/test_email_verification_flag.py | 22 passed (73 s), run after P4a |
| tests/test_register_api.py, tests/test_sessions_and_profile.py, tests/test_refresh_rotation.py | 22 passed (28 s), run after P4b |
Not run: test_jwt_and_blacklist.py, test_production_config_guard.py, test_rate_limit_lockout.py. The init_db tests ran against the real
PostgreSQL 16 on port 5433 (drop the column or columns, run the migration twice, check). The enum value itself cannot be dropped, so
only "already present" was exercised, not "added to an old enum".

## Exit check (partly run)
Run against a fresh `auth_exit_db`, `init_db.py`, uvicorn on 8101, real Postgres:
- register 201 -> `grant-role exit.check@example.com billing_admin` -> login 200 -> decoded token `roles: ['billing_admin']`. Verify-email was
  skipped: `EMAIL_VERIFICATION_REQUIRED=false` makes sign-up ACTIVE.
- `DELETE /auth/me` -> 204. Login with the old credentials -> 401 `{'detail': 'Incorrect email or password.'}`, identical to an unknown user.
- Outbox row: topic `user.deleted`, key = user id, payload `{"user_id","event_id","event_type":"user.deleted","occurred_at":"2026-11-09T11:21:31Z","schema_version":"1.0"}`.
- **Not shown: the message on Kafka.** The Kafka at localhost:59092 refused connections from my consumer, so the auth worker fell back to its
  stub logger and marked the row processed without sending. To check yourself, with Kafka up:
  `docker exec <kafka> kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic user.deleted --from-beginning` (or kcat
  `-b localhost:9092 -t user.deleted -C -e`), run auth with `KAFKA_BOOTSTRAP_SERVERS` set, repeat register / grant / login / delete, and expect
  exactly one message for that user id.
- Left behind: an auth-service uvicorn on port 8101 (my background process) and the database `auth_exit_db`; both are safe to remove.

## Deviations
- **Endpoint paths:** the auth router is mounted at `/auth`, so these are `DELETE /auth/me` and `GET /auth/me` (through the gateway:
  `/api/v1/auth/me`), not `/users/me`. The gateway's `/users/*` route maps to a path auth-service does not serve.
- **Refresh tokens and sessions are deleted, not flagged revoked**, so an old token is "unknown" (identical 401) instead of triggering token-reuse detection.
- **"Rate-limited like change-password":** change-password has no rate limit; deletion gets 5 per minute per user.
- The token used for the deletion is blacklisted (the spec leaves issued tokens valid; this only affects the caller's own).
- The outbox worker processes one event per transaction (more commits, no replay of finished events after a restart).
- `ROLE_*` and `ACCOUNT_DELETED` audit rows keep `user_id`; no PII in their metadata.

## Decisions needed
- Should the gateway map `/users/me` to auth's `/auth/me`, or should auth also serve `/users/me`?
- Consumers of `user.deleted` (billing, others) must dedupe on `event_id`; confirm that is acceptable for at-least-once delivery.
