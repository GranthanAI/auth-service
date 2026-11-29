"""Prometheus metrics. Every label has a small fixed set of values (never an email, user id or token)."""
import os

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest

# prometheus-client appends _total to Counter names itself.
LOGINS = Counter("auth_logins", "Login attempts", ["method", "outcome"])                 # method: password|google
REGISTRATIONS = Counter("auth_registrations", "Accounts created", ["method"])             # method: password|google
REFRESH = Counter("auth_refresh", "Refresh-token rotations", ["outcome"])
EMAILS = Counter("auth_emails", "Transactional email sends by template", ["template", "outcome"])  # sent|retry|gave_up
OUTBOX_PENDING = Gauge("auth_outbox_pending", "Event outbox rows not yet published", multiprocess_mode="livemax")


def render_all() -> tuple[bytes, str]:
    """With several uvicorn workers (PROMETHEUS_MULTIPROC_DIR set, as the Dockerfile does) any worker answers with the sum."""
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        from prometheus_client import CollectorRegistry, multiprocess

        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        return generate_latest(registry), CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST
