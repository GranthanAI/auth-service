# Granthan Auth Service

An asynchronous, production-grade authentication, session, and identity management microservice built with **FastAPI**, **PostgreSQL**, **Redis**, and **Kafka**.

---

## 🚀 Key Features

* **Identity Management:** User onboarding, case-insensitive email constraints, profile updates, and email verification workflows.
* **Cryptographic Security:** Password hashing using the **Argon2id** algorithm and regex-enforced complexity rules.
* **Stateless access tokens (JWT):** short-lived signed JWTs.
* **Secure Cookie Session Management:** Token-Rotation-Rotation (RTR) using secure, `HttpOnly`, `SameSite=Strict`, `Secure` refresh token cookies.
* **Token Reuse & Compromise Detection:** If a revoked refresh token is reused, all active sibling sessions are instantly terminated.
* **Active Session Management:** APIs to list logged-in devices and revoke specific or all other devices (mass logouts).
* **Transactional Outbox Event Publisher:** Decouples database writes and message publishing to Kafka (using `select FOR UPDATE SKIP LOCKED` background polling threads) to guarantee **At-Least-Once Delivery** downstream.
* **Redis Caching & Lockouts:** Sliding counter brute-force lockout (5 failed logins lock for 30 mins), endpoint rate limiting, and JWT access token blacklists.
* **Security Middlewares:** correlation ID logging (`X-Request-ID`), frame options protection, and strict `Origin` header CSRF validation on refresh requests.
* **System Diagnostics:** `/health` endpoint checks database, Redis pool, and Kafka connectivity status.

---

## 🛠️ Technology Stack

* **Core Framework:** Python 3.12, FastAPI
* **Database:** PostgreSQL (with SQLAlchemy 2.0 Async ORM and `asyncpg` driver)
* **Caching & Lockout:** Redis (using `redis-py` async pool)
* **Message Broker:** Apache Kafka (using `aiokafka` client)
* **Dependency Manager:** `uv` (Fast environment sync and locking)

---

## 📂 Project Structure

```text
auth-service/
├── app/
│   ├── api/
│   │   ├── middleware.py      # Trace IDs, Security Headers, CSRF checks
│   │   ├── deps.py            # FastAPI DI (get_db, get_redis, get_current_user)
│   │   ├── routers/
│   │   │   ├── auth.py        # Login, Register, Recover, Verification
│   │   │   ├── users.py       # Profile and password changes
│   │   │   ├── sessions.py    # Active session management
│   │   │   └── health.py      # Dependency check probes
│   │   └── schemas/           # Pydantic validation schemas
│   ├── cache/                 # Redis managers, lockouts, blacklists
│   ├── core/                  # Settings configurations and exceptions
│   ├── db/                    # SQLAlchemy engine and session makers
│   ├── events/                # Kafka client connections and serializers
│   ├── models/                # SQLAlchemy database entities
│   ├── repositories/          # Database query wrappers
│   ├── security/              # Hashing, validator strength checks, rate limiters
│   ├── services/              # Domain orchestration services
│   ├── utils/                 # Device and user agent parsers
│   ├── workers/               # Background Outbox Poller Worker
│   └── lifespan.py            # Startup/Shutdown container hooks
├── docs/                      # Architectural specs and testing guides
├── docker-compose.yml         # Local stack setup (Redis, Zookeeper, Kafka)
├── init_db.py                 # PostgreSQL database setup script
├── Makefile                   # Developer shortcuts CLI
├── pyproject.toml             # Package dependencies manifest
└── README.md                  # This file
```

---

## ⚙️ Quick Start Setup

### Prerequisites
* Python 3.12+ (managed via `uv` recommended)
* Docker Desktop (for Redis and Kafka containers)
* Local PostgreSQL database running on port `5432` (password config in `.env`)

### 1. Sync Virtual Environment
Install packages and generate locking assets:
```bash
make sync
```

### 2. Configure Environment variables
Create a `.env` file at the root:
```bash
cp .env.example .env
```
*(Verify database password in `.env` matches your local PostgreSQL configuration).*

### 3. Spin up Docker Stack
Start Redis, Zookeeper, and Kafka containers:
```bash
docker-compose up -d
```

### 4. Provision PostgreSQL Tables
Initialize the database and tables:
```bash
make init-db
```

### 5. Launch FastAPI Application
Start the reload server:
```bash
make run
```
The documentation will be available at: **`http://127.0.0.1:8000/docs`**

---

## First-time setup in a container

Run once on a new server, before starting the service (and again after an upgrade that changes the schema). It creates the
database if it is missing, then the tables; it is safe to run again.

```bash
docker build -t auth-service .
docker run --rm --env-file auth.env auth-service python init_db.py
```

- `auth.env` is the same environment the service itself runs with (not committed): the script loads the app settings, so in
  production it needs `DATABASE_URL`, `JWT_SECRET_KEY`, `EMAIL_SENDER=smtp`, `SMTP_HOST` and so on. Add `--network <name>`
  if PostgreSQL is only reachable on a Docker network.
- The `DATABASE_URL` role needs permission to create the database (or create it yourself first) and the tables.
- **Check the output, not the exit code:** the run succeeded only if the last line is
  `Database initialization completed successfully.` (on an error the script prints it and still exits 0).
- The script prints `DATABASE_URL`, **password included**, so do not keep or share its output.

## 📖 API Testing Guide
For copy-paste JSON payload samples, header structures, and verification workflows for all API endpoints, check out:
👉 **[docs/testing_payloads.md](file:///c:/Users/hp/Desktop/Granthan/auth-service/docs/testing_payloads.md)**

## Email delivery (OTPs and password-reset links)

OTPs and reset links are queued in the `email_outbox` table in the same transaction as the state change and sent by
the email worker (retries with exponential backoff, row deleted after a successful send or after `EMAIL_MAX_ATTEMPTS`).
This table is separate from the Kafka `outbox` on purpose: it holds secrets and is never published.

- `EMAIL_SENDER=smtp` (+ `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `EMAIL_FROM`) for real delivery.
- `EMAIL_SENDER=console` logs the message as `[DEV EMAIL]` and is only accepted when `ENVIRONMENT` is development or test.
- Verification OTPs are stored as a keyed hash (`code_hash`), so they cannot be looked up; `get_otp.py` was removed.
- **Upgrading an existing database:** run `python init_db.py` once. It creates `email_outbox` and renames
  `email_verifications.verification_code` to `code_hash` (invalidating any outstanding plaintext OTPs).

## Staff roles

`users.role` is `user` (default), `support`, `billing_admin` or `admin`. The access token carries `roles`, a list:
`user` -> `[]`, `support` -> `["support"]`, `billing_admin` -> `["billing_admin"]`, `admin` -> `["admin","billing_admin","support"]`.
The api-gateway reads it for `/billing/admin/*`. Refresh re-reads the role from the database, so a revoked role is gone
at the next refresh (within one access-token lifetime). Roles are granted only from the command line, never over HTTP:

```
uv run python -m app.cli grant-role <email> <support|billing_admin|admin>
uv run python -m app.cli revoke-role <email>
```

Each change writes an `audit_logs` row (`ROLE_GRANTED` / `ROLE_REVOKED`, metadata `{"actor":"cli","old":..,"new":..}`).
An existing database is upgraded by re-running `make init-db` (idempotent `ALTER`s for `users.role`, its CHECK constraint,
`DELETED` in `userstatus_enum`, `users.deleted_at`, `users.deleted_email_hash`, `outbox.topic`, `outbox.key`).
`GET /auth/me` also returns `role`.

## Account deletion

`DELETE /auth/me` with `{"password": "..."}` (wrong password: 401; 5 attempts per minute per user, then 429). One
transaction: status `DELETED`, `deleted_at`, email replaced by `deleted+<user_id>@deleted.invalid`, name and avatar
cleared, `deleted_email_hash` = SHA-256 of the lowercased original email (abuse checks only), every session and refresh
token removed, pending emails to the old address deleted and outstanding codes/reset links marked used, one
`user.deleted` outbox row, one audit row. Answer 204. The original email can register again as a new user id. For a
deleted account login, refresh, verify-email, resend-verification, forgot-password and reset-password behave exactly as
for an account that never existed.

Access tokens already issued stay valid until they expire (up to `ACCESS_TOKEN_EXPIRE_MINUTES`, 15 by default); only the
token used for the deletion is blacklisted. **Every service must treat `user.deleted` as final** and not rely on the token.

### `user.deleted` contract

Kafka topic `user.deleted`, message key = `user_id`, value (exactly these fields):

```json
{"event_type":"user.deleted","schema_version":"1.0","event_id":"<uuid>","occurred_at":"2026-11-09T11:21:31Z","user_id":"<uuid>"}
```

Delivery is at-least-once (the outbox worker commits each message in its own transaction, so a restart never replays
finished ones, but a crash between send and commit can repeat one): consumers dedupe on `event_id`. No PII in the event.
Outbox rows with a `topic` are published as-is to that topic; older rows still go wrapped to `user-events`.

## Troubleshooting: `POST /auth/register` returns 500

Almost always the database is behind the code (`create_all` never alters an existing table), so queries fail with
`column users.role does not exist` or `column outbox.topic does not exist`. Run `python init_db.py` against the database
the service really uses; it is idempotent. On Windows, check which server answers on port 5432: a native PostgreSQL
service and the Docker one can both listen there (`netstat -ano | findstr :5432`), and `localhost:5432` may reach the
native one. The shared Docker Postgres is also published on 5433.

## Accounts without a password (Google-only)

- **First password:** a signed-in user with no password (`has_password: false` on `GET /auth/me`) sets one through the
  reset email: `POST /auth/forgot-password` with their own address, then `POST /auth/reset-password` with the emailed
  token. Reset revokes every session and refresh token, exactly as for any reset. `change-password` answers 409 `NO_PASSWORD_SET`.
- **Deleting the account:** `DELETE /auth/me` takes `{password?, code?}`. A user with a password must send the password
  (a code is not accepted). A user without one calls `POST /auth/me/delete-code` (auth required, 3 per hour per user, always
  204), receives a 6-digit code by email (template `account_deletion_code`, valid 10 minutes, 5 attempts, a new code
  replaces the old one) and sends it as `code`. Every failure is 401 `Couldn't confirm it's you.`.
  Only a keyed hash is stored, in the `account_deletion_codes` table (created by `make init-db`; one row per user, removed with the account).
