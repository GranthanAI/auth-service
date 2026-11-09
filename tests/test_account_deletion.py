"""P4b: DELETE /auth/me, the user.deleted outbox event and its worker, and "deleted == no such user"."""
import hashlib
import re
import uuid

import fakeredis.aioredis
import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select

from app.api.deps import get_db, get_redis
from app.api.routers import auth as auth_router, users as users_router
from app.core.config import settings
from app.core.enums import UserStatus
from app.events.topics import USER_DELETED_TOPIC
from app.models.audit_log import AuditLog
from app.models.email_outbox import EmailOutbox
from app.models.outbox import Outbox
from app.models.refresh_token import RefreshToken
from app.models.session import Session
from app.models.user import User
from app.workers import outbox_worker
from app.workers.outbox_worker import OutboxWorker

PASSWORD = "Str0ng-Passw0rd!x"
EMAIL = "Gone.Person@Example.com"


@pytest.fixture(autouse=True)
def cheap_password_hashing(monkeypatch):
    """Argon2 at production cost takes seconds per hash; these tests do not test the hash strength."""
    from argon2 import PasswordHasher as Argon
    from app.security.password_hasher import PasswordHasher
    monkeypatch.setattr(PasswordHasher, "_ph", Argon(time_cost=1, memory_cost=1024, parallelism=1, hash_len=16))


@pytest.fixture
async def client(session_factory):
    app = FastAPI()
    app.include_router(auth_router.router)
    app.include_router(users_router.router)
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)

    async def _db():
        async with session_factory() as session:
            yield session
            await session.commit()

    async def _redis():
        return redis

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_redis] = _redis
    transport = httpx.ASGITransport(app=app, client=("203.0.113.9", 4000))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        yield c


async def signup_and_login(client, email=EMAIL):
    r = await client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Gone Person"})
    assert r.status_code == 201, r.text
    login = await client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200, login.text
    return r.json()["id"], login.json()["access_token"], login.cookies.get("refresh_token") or login.headers


def auth(token):
    return {"Authorization": f"Bearer {token}"}


async def delete_me(client, token, password=PASSWORD):
    return await client.request("DELETE", "/auth/me", json={"password": password}, headers=auth(token))


async def outbox_rows(session_factory, event_type="user.deleted"):
    async with session_factory() as db:
        return (await db.execute(select(Outbox).where(Outbox.event_type == event_type))).scalars().all()


async def test_deletion_erases_pii_ends_sessions_and_queues_one_event(client, session_factory):
    uid, token, _ = await signup_and_login(client)
    r = await delete_me(client, token)
    assert r.status_code == 204 and r.content == b""

    async with session_factory() as db:
        user = await db.get(User, uuid.UUID(uid))
        assert user.status == UserStatus.DELETED and user.deleted_at is not None
        assert user.email == f"deleted+{uid}@deleted.invalid"
        assert user.full_name is None and user.avatar_url is None
        assert user.deleted_email_hash == hashlib.sha256(EMAIL.lower().encode()).hexdigest()
        assert (await db.execute(select(func.count()).select_from(RefreshToken))).scalar() == 0
        assert (await db.execute(select(func.count()).select_from(Session))).scalar() == 0
        actions = [a.action for a in (await db.execute(select(AuditLog))).scalars()]
        assert "ACCOUNT_DELETED" in actions

    (row,) = await outbox_rows(session_factory)
    assert row.topic == USER_DELETED_TOPIC == "user.deleted" and row.key == uid and row.processed is False
    p = row.payload
    assert set(p) == {"event_type", "schema_version", "event_id", "occurred_at", "user_id"}
    assert p["event_type"] == "user.deleted" and p["schema_version"] == "1.0" and p["user_id"] == uid
    uuid.UUID(p["event_id"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", p["occurred_at"])
    assert EMAIL.lower() not in str(p).lower()  # no PII in the event


async def test_the_token_used_for_deletion_stops_working_at_once(client):
    _, token, _ = await signup_and_login(client)
    assert (await delete_me(client, token)).status_code == 204
    assert (await client.get("/auth/me", headers=auth(token))).status_code == 401


async def test_wrong_password_is_401_and_nothing_changes(client, session_factory):
    uid, token, _ = await signup_and_login(client)
    r = await delete_me(client, token, password="Not-The-Password-1!")
    assert r.status_code == 401
    assert await outbox_rows(session_factory) == []
    async with session_factory() as db:
        user = await db.get(User, uuid.UUID(uid))
        assert user.status == UserStatus.ACTIVE and user.email == EMAIL.lower()
    assert (await client.get("/auth/me", headers=auth(token))).status_code == 200


async def test_deletion_requires_authentication_and_is_rate_limited(client):
    assert (await client.request("DELETE", "/auth/me", json={"password": PASSWORD})).status_code in (401, 403)
    _, token, _ = await signup_and_login(client)
    codes = [(await delete_me(client, token, password="wrong-password-123")).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]


async def test_deleted_user_login_looks_like_an_unknown_user(client):
    await signup_and_login(client)
    _, token, _ = await signup_and_login(client, "keeper@example.com")
    del token
    login = await client.post("/auth/login", json={"email": "keeper@example.com", "password": PASSWORD})
    await delete_me(client, login.json()["access_token"])  # keeper is gone

    deleted = await client.post("/auth/login", json={"email": "keeper@example.com", "password": PASSWORD})
    unknown = await client.post("/auth/login", json={"email": "never-existed@example.com", "password": PASSWORD})
    assert deleted.status_code == unknown.status_code == 401
    assert deleted.json() == unknown.json()


async def test_old_refresh_token_looks_like_an_unknown_token(client):
    _, token, refresh = await signup_and_login(client)
    await delete_me(client, token)
    assert isinstance(refresh, str)
    deleted = await client.post("/auth/refresh", headers={"Cookie": f"refresh_token={refresh}"})
    unknown = await client.post("/auth/refresh", headers={"Cookie": "refresh_token=never-issued-token"})
    assert deleted.status_code == unknown.status_code == 401 and deleted.json() == unknown.json()


async def test_verify_resend_and_forgot_for_a_deleted_email_look_like_unknown(client, session_factory):
    await signup_and_login(client)
    _, token, _ = await signup_and_login(client, "second@example.com")
    await delete_me(client, token)
    for path, body in [
        ("/auth/verify-email", {"email": "second@example.com", "code": "123456"}),
        ("/auth/resend-verification", {"email": "second@example.com"}),
        ("/auth/forgot-password", {"email": "second@example.com"}),
    ]:
        gone = await client.post(path, json=body)
        ghost = await client.post(path, json={**body, "email": "ghost@example.com"})
        gone_body = str(gone.json()).replace("second@example.com", "X")
        ghost_body = str(ghost.json()).replace("ghost@example.com", "X")
        assert (gone.status_code, gone_body) == (ghost.status_code, ghost_body), path
    async with session_factory() as db:
        assert (await db.execute(select(EmailOutbox))).scalars().all() == []


async def test_pending_email_and_reset_links_are_cancelled(client, session_factory, monkeypatch):
    from app.models.password_reset import PasswordReset
    from app.services.password_reset_service import PasswordResetService

    uid, token, _ = await signup_and_login(client)
    assert (await client.post("/auth/forgot-password", json={"email": EMAIL})).status_code == 200
    async with session_factory() as db:
        (mail,) = (await db.execute(select(EmailOutbox))).scalars().all()
        raw = mail.payload["token"]
    assert (await delete_me(client, token)).status_code == 204
    async with session_factory() as db:
        assert (await db.execute(select(EmailOutbox))).scalars().all() == []
        assert all(r.used for r in (await db.execute(select(PasswordReset))).scalars())
    r = await client.post("/auth/reset-password", json={"token": raw, "new_password": "An0ther-Str0ng-Pass!"})
    assert r.status_code == 400
    del PasswordResetService


async def test_the_same_email_can_register_again_as_a_new_user(client):
    old_id, token, _ = await signup_and_login(client)
    await delete_me(client, token)
    again = await client.post("/auth/register", json={"email": EMAIL, "password": PASSWORD, "full_name": "Back Again"})
    assert again.status_code == 201 and again.json()["id"] != old_id
    login = await client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert login.status_code == 200


# --- the outbox worker -------------------------------------------------------------------

async def test_worker_publishes_the_event_exactly_as_stored_and_only_once(client, session_factory, monkeypatch):
    uid, token, _ = await signup_and_login(client)
    await delete_me(client, token)
    sent = []

    async def fake_send(topic, key, value):
        sent.append((topic, key, value))

    monkeypatch.setattr(outbox_worker, "async_session", session_factory)
    monkeypatch.setattr(outbox_worker.KafkaProducerClient, "send_event", staticmethod(fake_send))
    await OutboxWorker._process_outbox()
    await OutboxWorker._process_outbox()
    deleted = [m for m in sent if m[0] == "user.deleted"]
    assert len(deleted) == 1
    (row,) = await outbox_rows(session_factory)
    assert deleted[0] == ("user.deleted", uid, row.payload) and row.processed is True
    # the older event types still go out wrapped, on user-events, keyed by the row id
    wrapped = [m for m in sent if m[0] == "user-events"]
    assert wrapped and all(set(m[2]) == {"event_type", "payload", "created_at"} for m in wrapped)


class Crash(BaseException):
    """Simulates the process dying (not an Exception, so the worker cannot swallow it)."""


async def test_restart_in_the_middle_of_a_batch_does_not_republish(session_factory, monkeypatch):
    async with session_factory() as db:
        for i in range(5):
            db.add(Outbox(event_type="user.deleted", topic="user.deleted", key=f"u{i}",
                          payload={"user_id": f"u{i}"}, processed=False))
            await db.flush()  # distinct created_at ordering is by insert order within the transaction
        await db.commit()

    published, calls = [], {"n": 0}

    async def flaky_send(topic, key, value):
        calls["n"] += 1
        if calls["n"] == 3:  # the process dies while sending the third message
            raise Crash()
        published.append(key)

    monkeypatch.setattr(outbox_worker, "async_session", session_factory)
    monkeypatch.setattr(outbox_worker.KafkaProducerClient, "send_event", staticmethod(flaky_send))
    with pytest.raises(Crash):
        await OutboxWorker._process_outbox()
    assert len(published) == 2
    await OutboxWorker._process_outbox()  # the restart
    assert sorted(published) == [f"u{i}" for i in range(5)]  # every message exactly once
    assert len(published) == len(set(published)) == 5


async def test_a_failing_message_does_not_block_the_batch(session_factory, monkeypatch):
    async with session_factory() as db:
        db.add(Outbox(event_type="user.deleted", topic="user.deleted", key="bad", payload={}, processed=False))
        await db.flush()
        db.add(Outbox(event_type="user.deleted", topic="user.deleted", key="good", payload={}, processed=False))
        await db.commit()
    published = []

    async def send(topic, key, value):
        if key == "bad":
            raise ConnectionError("broker down")
        published.append(key)

    monkeypatch.setattr(outbox_worker, "async_session", session_factory)
    monkeypatch.setattr(outbox_worker.KafkaProducerClient, "send_event", staticmethod(send))
    await OutboxWorker._process_outbox()
    assert published == ["good"]
    async with session_factory() as db:
        left = (await db.execute(select(Outbox).where(Outbox.processed == False))).scalars().all()  # noqa: E712
        assert [o.key for o in left] == ["bad"]  # stays queued for the next poll


def test_settings_unchanged_by_this_module():
    assert settings.OUTBOX_BATCH_SIZE >= 5


async def test_init_db_deletion_migration_upgrades_an_old_database_and_is_idempotent(session_factory):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from init_db import migrate_deletion
    from tests.conftest import TEST_DB_URL

    engine = create_async_engine(TEST_DB_URL)
    try:
        async with engine.begin() as conn:  # an "old" database: no deletion columns
            for stmt in ("ALTER TABLE users DROP COLUMN deleted_at", "ALTER TABLE users DROP COLUMN deleted_email_hash",
                         "ALTER TABLE outbox DROP COLUMN topic", "ALTER TABLE outbox DROP COLUMN key"):
                await conn.execute(text(stmt))
        await migrate_deletion(engine)
        await migrate_deletion(engine)
        async with engine.begin() as conn:
            cols = {r[0] for r in await conn.execute(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name IN ('users','outbox')"))}
            assert {"deleted_at", "deleted_email_hash", "topic", "key"} <= cols
            labels = {r[0] for r in await conn.execute(text(
                "SELECT enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid WHERE t.typname = 'userstatus_enum'"))}
            assert "DELETED" in labels
    finally:
        await engine.dispose()
