"""/metrics serves the auth counters; labels are small fixed sets (never an email, id or token)."""
import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db, get_redis
from app.core import metrics as m
from app.core.config import settings
from app.main import app
from app.models.email_outbox import EmailOutbox
from app.models.outbox import Outbox
from app.workers.email_worker import EmailWorker
from app.workers import outbox_worker


def value(counter, **labels) -> float:
    return counter.labels(**labels)._value.get()


@pytest.fixture
def client_factory(session_factory):
    async def _db():
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_redis] = lambda: None
    yield lambda: AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    app.dependency_overrides.clear()


async def test_metrics_endpoint_serves_prometheus_text():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/metrics")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    for name in ("auth_logins_total", "auth_registrations_total", "auth_refresh_total", "auth_emails_total", "auth_outbox_pending"):
        assert f"# TYPE {name}" in r.text or f"# HELP {name}" in r.text, name


async def test_register_login_and_refresh_are_counted_without_leaking_the_email(client_factory, monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_VERIFICATION_REQUIRED", False)
    email = f"metrics_{uuid.uuid4().hex[:10]}@example.com"
    reg0 = value(m.REGISTRATIONS, method="password")
    ok0 = value(m.LOGINS, method="password", outcome="success")
    bad0 = value(m.LOGINS, method="password", outcome="bad_credentials")
    miss0 = value(m.REFRESH, outcome="missing")
    async with client_factory() as client:
        assert (await client.post("/auth/register", json={"email": email, "password": "SecurePassword123!", "full_name": "M T"})).status_code == 201
        assert (await client.post("/auth/login", json={"email": email, "password": "SecurePassword123!"})).status_code == 200
        assert (await client.post("/auth/login", json={"email": email, "password": "wrong-Password-1!"})).status_code == 401
        client.cookies.clear()
        assert (await client.post("/auth/refresh")).status_code == 401
        body = (await client.get("/metrics")).text
    assert value(m.REGISTRATIONS, method="password") == reg0 + 1
    assert value(m.LOGINS, method="password", outcome="success") == ok0 + 1
    assert value(m.LOGINS, method="password", outcome="bad_credentials") == bad0 + 1
    assert value(m.REFRESH, outcome="missing") == miss0 + 1
    assert email not in body and "metrics_" not in body


class _Sender:
    def __init__(self, fail):
        self.fail = fail

    async def send(self, message):
        if self.fail:
            raise ConnectionError("smtp down")


async def test_email_outcomes_are_counted_by_template(session_factory, monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_MAX_ATTEMPTS", 2)
    sent0 = value(m.EMAILS, template="verification_otp", outcome="sent")
    retry0 = value(m.EMAILS, template="password_reset", outcome="retry")
    gave0 = value(m.EMAILS, template="password_reset", outcome="gave_up")
    async with session_factory() as db:
        db.add(EmailOutbox(kind="verification_otp", to_email="a@example.com", payload={"code": "123456"}))
        await db.commit()
    await EmailWorker.process_batch(_Sender(False), session_factory)
    assert value(m.EMAILS, template="verification_otp", outcome="sent") == sent0 + 1
    async with session_factory() as db:
        db.add(EmailOutbox(kind="password_reset", to_email="a@example.com", payload={"token": "tok"}))
        await db.commit()
    await EmailWorker.process_batch(_Sender(True), session_factory)
    assert value(m.EMAILS, template="password_reset", outcome="retry") == retry0 + 1
    from datetime import datetime, timedelta, timezone
    async with session_factory() as db:
        for row in (await db.execute(EmailOutbox.__table__.select())).fetchall():
            await db.execute(EmailOutbox.__table__.update().values(next_attempt_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    await EmailWorker.process_batch(_Sender(True), session_factory)
    assert value(m.EMAILS, template="password_reset", outcome="gave_up") == gave0 + 1


async def test_outbox_pending_gauge_follows_the_unprocessed_row_count(session_factory, monkeypatch):
    monkeypatch.setattr(outbox_worker, "async_session", session_factory)
    async with session_factory() as db:
        for i in range(3):
            db.add(Outbox(event_type="user.deleted", topic="user.deleted", key=f"u{i}", payload={}))
            await db.flush()
        await db.commit()
    await outbox_worker.OutboxWorker._refresh_pending()
    assert m.OUTBOX_PENDING._value.get() == 3
