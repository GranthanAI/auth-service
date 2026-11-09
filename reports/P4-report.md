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

## P4d: never mark outbox rows processed without a broker ack (commit `cc1b115`)
**Blocker found by the first exit check:** with Kafka unreachable the producer fell back to a stub logger and the outbox
worker marked the rows processed, so a `user.deleted` could be lost silently.

- `KAFKA_ENABLED` (default true). Unreachable Kafka: error logged, background reconnect with backoff
  (`KAFKA_RECONNECT_BASE_SECONDS` 1 s doubling to `KAFKA_RECONNECT_MAX_SECONDS` 30 s), `send_event` raises `KafkaUnavailable`. Stub mode only with
  `KAFKA_ENABLED=false`; the production guard refuses it (ENVIRONMENT stripped, lowercased, `prod` = production).
- Outbox worker: processed only after `send_and_wait` (acks=all) returns. On failure: `attempts`+1, `last_error` (exception class), `next_attempt_at` =
  now + 5 s doubling to 300 s (`OUTBOX_RETRY_*`), move on; rows are never given up on. Stub mode: rows stay unprocessed, pending count logged.
  New columns `attempts`, `last_error`, `next_attempt_at` (idempotent in `init_db.migrate_deletion`).
- Counters: `auth_outbox_pending` (gauge) and `auth_outbox_publish_failed_total` are in-process (no new dependency), logged by the worker and returned by
  `GET /health/ready`, which answers 503 when Kafka is enabled and the producer has been disconnected over 60 s. `/health` reports the Kafka state honestly.
- **email_outbox worker checked: no such bug.** It deletes a row only after `sender.send` returns; on an exception it increments `attempts`, records
  the exception class and backs off, and deletes only after `EMAIL_MAX_ATTEMPTS` (deliberately, to drop the secret). Unchanged.

### Tests run (only these files)
| File | Result |
| --- | --- |
| tests/test_outbox_delivery.py (new) | 13 passed (14 s): Kafka down -> unprocessed with attempts and doubling backoff -> publishes each once when back; stub mode never marks rows; ack ordering; producer reconnect and `send` raises; `/health/ready` 503 after 60 s; guard refuses `KAFKA_ENABLED=false` in production/prod/` Production `; init_db adds the retry columns to an old table |
| tests/test_jwt_and_blacklist.py, tests/test_production_config_guard.py, tests/test_rate_limit_lockout.py | 32 passed (4 s) |
| tests/test_account_deletion.py, tests/test_roles.py | 25 passed (68 s), re-run because the worker changed |

### Exit check, Kafka part (run)
- **Which Kafka:** the platform one (`graphgpt-kafka`, port 9092) is up, but from Windows Python `localhost` resolves to `::1` first and the advertised
  listener `localhost:9092` is refused (same cause as billing's WinError 64). With `KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092` the client bootstraps but then fails on the
  advertised node. I did not change the shared broker; I started a throwaway `apache/kafka:3.9.1` (`auth-p4d-kafka`) advertising `127.0.0.1:19092`.
  **On Windows, use a broker that advertises 127.0.0.1, or the Docker network.** While the first run could not connect, the service stayed up, logged errors and kept retrying (the new behaviour).
- Auth service on :8101 against a fresh `auth_exit_db` on the 5433 Postgres, Kafka `127.0.0.1:19092`:
```
register 201 user_id 9a08c792-c324-4218-b60e-6dfcabe88e47
grant-role: exit.check2@example.com: user -> billing_admin
login 200 roles ['billing_admin']
DELETE /auth/me 204
old creds login: 401 {'detail': 'Incorrect email or password.'}
/health/ready: {'status': 'ready', 'kafka_enabled': True, 'kafka_connected': True, 'auth_outbox_pending': 0, 'auth_outbox_publish_failed_total': 0}
```
- Broker check: `kafka-get-offsets` gives `user.deleted:0:1` (exactly one message). Console consumer on the broker
  (`kafka-console-consumer.sh --topic user.deleted --partition 0 --offset earliest`):
```
9a08c792-c324-4218-b60e-6dfcabe88e47	{"user_id": "9a08c792-c324-4218-b60e-6dfcabe88e47", "event_id": "c15b04fd-4e6a-4f84-b096-41575a621851", "event_type": "user.deleted", "occurred_at": "2026-11-09T11:36:58Z", "schema_version": "1.0"}
```
  (An earlier `--from-beginning` consumer with a 10 s timeout printed nothing: group join was slower than the timeout, the message was there.)
- Cleaned up: server on 8101 stopped, `auth-p4d-kafka` container and its volumes removed, `auth_exit_db` dropped.
