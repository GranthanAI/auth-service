"""P4d: an outbox row is marked processed only after the broker acks it; no silent stub fallback."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text, update

from app.core.config import Settings, settings
from app.events import producer as producer_mod
from app.events.producer import KafkaProducerClient, KafkaUnavailable
from app.models.outbox import Outbox
from app.workers import outbox_worker
from app.workers.outbox_worker import OutboxMetrics, OutboxWorker, backoff_seconds

STRONG = "k9Qx2mV7pLr4Zt8WyB3nHd6Fs1JcUe5A"


class FakeKafka:
    """Stands in for the producer: `up` False = broker unreachable; `.acked` = messages the broker acknowledged."""
    def __init__(self):
        self.up = False
        self.acked: list[tuple[str, str | None, dict]] = []

    async def send_event(self, topic, key, value):
        if not self.up:
            raise ConnectionError("broker down")
        self.acked.append((topic, key, value))


@pytest.fixture
def kafka(monkeypatch, session_factory):
    fake = FakeKafka()
    monkeypatch.setattr(outbox_worker, "async_session", session_factory)
    monkeypatch.setattr(outbox_worker.KafkaProducerClient, "send_event", staticmethod(fake.send_event))
    monkeypatch.setattr(settings, "KAFKA_ENABLED", True)
    OutboxMetrics.publish_failed_total = 0
    return fake


async def add_rows(session_factory, n=2):
    async with session_factory() as db:
        for i in range(n):
            db.add(Outbox(event_type="user.deleted", topic="user.deleted", key=f"u{i}", payload={"user_id": f"u{i}"}))
            await db.flush()
        await db.commit()


async def rows(session_factory):
    async with session_factory() as db:
        return (await db.execute(select(Outbox).order_by(Outbox.created_at))).scalars().all()


async def test_kafka_down_keeps_rows_with_attempts_and_backoff_then_publishes_once(kafka, session_factory):
    await add_rows(session_factory)
    before = datetime.now(timezone.utc)
    await OutboxWorker._process_outbox()
    rs = await rows(session_factory)
    assert [r.processed for r in rs] == [False, False]
    assert [r.attempts for r in rs] == [1, 1] and all(r.last_error == "ConnectionError" for r in rs)
    assert all(r.next_attempt_at >= before + timedelta(seconds=backoff_seconds(1) - 1) for r in rs)
    assert OutboxMetrics.pending == 2 and OutboxMetrics.publish_failed_total == 2

    await OutboxWorker._process_outbox()  # still backing off: not retried yet
    assert [r.attempts for r in await rows(session_factory)] == [1, 1]

    async with session_factory() as db:  # time passes
        await db.execute(update(Outbox).values(next_attempt_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    await OutboxWorker._process_outbox()  # still down: attempts grow, backoff doubles
    rs = await rows(session_factory)
    assert [r.attempts for r in rs] == [2, 2] and backoff_seconds(2) == 2 * backoff_seconds(1)

    kafka.up = True  # Kafka comes back
    async with session_factory() as db:
        await db.execute(update(Outbox).values(next_attempt_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    await OutboxWorker._process_outbox()
    await OutboxWorker._process_outbox()
    assert sorted(m[1] for m in kafka.acked) == ["u0", "u1"]  # each exactly once
    assert all(r.processed for r in await rows(session_factory)) and OutboxMetrics.pending == 0


async def test_stub_mode_never_marks_rows_processed(kafka, session_factory, monkeypatch, caplog):
    monkeypatch.setattr(settings, "KAFKA_ENABLED", False)
    kafka.up = True  # even a working fake must not be used
    await add_rows(session_factory)
    with caplog.at_level("INFO"):
        await OutboxWorker._process_outbox()
    rs = await rows(session_factory)
    assert [r.processed for r in rs] == [False, False] and [r.attempts for r in rs] == [0, 0]
    assert kafka.acked == [] and OutboxMetrics.pending == 2
    assert "auth_outbox_pending=2" in caplog.text
    # and nothing is lost: enabling Kafka later publishes them
    monkeypatch.setattr(settings, "KAFKA_ENABLED", True)
    await OutboxWorker._process_outbox()
    assert len(kafka.acked) == 2


async def test_a_row_is_processed_only_after_the_ack(kafka, session_factory):
    """send_event is awaited before the flag is set: an error raised after the message was handed over leaves it
    unprocessed (so it is sent again rather than lost)."""
    kafka.up = True
    await add_rows(session_factory, 1)
    ack = asyncio.Event()

    async def slow_send(topic, key, value):
        async with session_factory() as db:  # seen from another connection while the send is in flight
            (r,) = (await db.execute(select(Outbox))).scalars().all()
            assert r.processed is False
        ack.set()

    outbox_worker.KafkaProducerClient.send_event = staticmethod(slow_send)
    await OutboxWorker._process_outbox()
    assert ack.is_set() and (await rows(session_factory))[0].processed is True


# --- the producer ------------------------------------------------------------------------

class FakeAIOProducer:
    available = False
    starts = 0

    def __init__(self, **kw):
        self.sent = []

    async def start(self):
        FakeAIOProducer.starts += 1
        if not FakeAIOProducer.available:
            raise ConnectionError("no broker")

    async def stop(self):
        pass

    async def send_and_wait(self, topic, value, key):
        self.sent.append((topic, key, value))


@pytest.fixture
def producer(monkeypatch):
    FakeAIOProducer.available, FakeAIOProducer.starts = False, 0
    monkeypatch.setattr(producer_mod, "AIOKafkaProducer", FakeAIOProducer)
    monkeypatch.setattr(settings, "KAFKA_ENABLED", True)
    monkeypatch.setattr(settings, "KAFKA_RECONNECT_BASE_SECONDS", 0.01)
    monkeypatch.setattr(settings, "KAFKA_RECONNECT_MAX_SECONDS", 0.05)
    KafkaProducerClient._producer = None
    KafkaProducerClient._disconnected_since = None
    yield KafkaProducerClient
    return


async def test_unreachable_kafka_makes_send_raise_and_reconnects_with_backoff(producer):
    try:
        await producer.initialize()  # does not raise: the service still starts
        assert producer._producer is None
        with pytest.raises(KafkaUnavailable):
            await producer.send_event("t", "k", {})
        await asyncio.sleep(0.2)
        assert FakeAIOProducer.starts >= 3  # kept retrying
        FakeAIOProducer.available = True
        for _ in range(100):
            if producer._producer is not None:
                break
            await asyncio.sleep(0.02)
        assert producer._producer is not None and producer._disconnected_since is None
        await producer.send_event("t", "k", {"a": 1})
        assert producer._producer.sent == [("t", b"k", {"a": 1})]
    finally:
        await producer.close()


async def test_readiness_fails_after_60s_disconnected_only_when_enabled(producer, monkeypatch):
    import time
    try:
        await producer.initialize()
        assert producer.ready() is True  # just started
        producer._disconnected_since = time.monotonic() - 61
        assert producer.ready() is False
        monkeypatch.setattr(settings, "KAFKA_ENABLED", False)
        assert producer.ready() is True
    finally:
        await producer.close()


async def test_ready_endpoint_reports_503_when_not_ready(producer):
    import time
    import httpx
    from fastapi import FastAPI
    from app.api.routers import health

    app = FastAPI()
    app.include_router(health.router)
    try:
        await producer.initialize()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            assert (await c.get("/health/ready")).status_code == 200
            producer._disconnected_since = time.monotonic() - 61
            r = await c.get("/health/ready")
        assert r.status_code == 503 and r.json()["status"] == "not_ready"
        assert {"auth_outbox_pending", "auth_outbox_publish_failed_total"} <= set(r.json())
    finally:
        await producer.close()


async def test_stub_mode_producer_never_publishes(producer, monkeypatch):
    monkeypatch.setattr(settings, "KAFKA_ENABLED", False)
    await producer.initialize()
    assert producer._producer is None and FakeAIOProducer.starts == 0
    with pytest.raises(KafkaUnavailable):
        await producer.send_event("t", "k", {})


# --- config ------------------------------------------------------------------------------

GOOD = dict(ENVIRONMENT="production", JWT_SECRET_KEY=STRONG, EMAIL_SENDER="smtp", SMTP_HOST="smtp.example.com")


@pytest.mark.parametrize("env", ["production", "prod", " Production ", "PROD"])
def test_production_guard_refuses_kafka_disabled(env):
    with pytest.raises(ValueError, match="KAFKA_ENABLED"):
        Settings(_env_file=None, **{**GOOD, "ENVIRONMENT": env, "KAFKA_ENABLED": False})


def test_kafka_disabled_is_fine_in_development_and_enabled_in_production():
    Settings(_env_file=None, KAFKA_ENABLED=False)
    Settings(_env_file=None, **GOOD)
    assert Settings(_env_file=None).KAFKA_ENABLED is True  # the default


async def test_init_db_adds_the_retry_columns_to_an_old_outbox(session_factory):
    from sqlalchemy.ext.asyncio import create_async_engine
    from init_db import migrate_deletion
    from tests.conftest import TEST_DB_URL

    engine = create_async_engine(TEST_DB_URL)
    try:
        async with engine.begin() as conn:
            for c in ("attempts", "last_error", "next_attempt_at"):
                await conn.execute(text(f"ALTER TABLE outbox DROP COLUMN {c}"))
        await migrate_deletion(engine)
        await migrate_deletion(engine)
        async with engine.begin() as conn:
            cols = {r[0] for r in await conn.execute(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name='outbox'"))}
        assert {"attempts", "last_error", "next_attempt_at"} <= cols
    finally:
        await engine.dispose()
