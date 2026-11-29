# ops-1: CI, Dockerfile, metrics, Sentry (auth-service)

| Part | Status |
|---|---|
| O1 CI (.github/workflows/ci.yml) | Done. push + pull_request, concurrency cancel-in-progress per ref, setup-uv, `uv sync --frozen`, Python 3.12 (requires-python >=3.10). Job env sets EMAIL_VERIFICATION_REQUIRED=false. A plain `postgres:17` service container on port 5433 (not Testcontainers) backs the DB tests. Steps: lint, tests, docker build. |
| Lint | No linter is configured. CI runs `python -m compileall -q app tests init_db.py` (syntax check only). Green locally. |
| Tests | `EMAIL_VERIFICATION_REQUIRED=false pytest -q`: 153 passed locally (about 10 min, mostly password hashing and DB). No Kafka (off in tests), Redis is fakeredis. |
| O2 | Dockerfile already existed; added .dockerignore. Dockerfile CMD now has `--workers ${WEB_CONCURRENCY:-1}` and creates PROMETHEUS_MULTIPROC_DIR. Image builds; size recorded in the summary. |
| O3 Metrics | Done. auth_logins_total{method=password/google, outcome}, auth_registrations_total{method}, auth_refresh_total{outcome}, auth_emails_total{template, outcome sent/retry/gave_up}, auth_outbox_pending gauge (livemax in multiprocess mode). `GET /metrics` unauthenticated like organisation-service (internal service; the gateway does not route it). Multiprocess when PROMETHEUS_MULTIPROC_DIR is set. |
| O4 Sentry | Done. app/core/sentry.py, initialised at import in app/main.py. The outbox and email workers run inside the API process (lifespan), so they are covered; auth starts no other process and has no Kafka consumer, so there are no retried consumer errors to dedupe. |

Env vars the owner must set
- Optional: SENTRY_DSN, SENTRY_ENVIRONMENT (default ENVIRONMENT), SENTRY_RELEASE (git sha), WEB_CONCURRENCY, FORWARDED_ALLOW_IPS.
- Local dev: the dev .env has EMAIL_VERIFICATION_REQUIRED=true, which makes 13 tests fail; run tests with EMAIL_VERIFICATION_REQUIRED=false (CI does).

Still red: nothing. Caveat: the CI DB tests were only run here against the local dev Postgres, not against the CI service container.
