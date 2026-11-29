"""Sign in with Google (P5). No network: ID tokens are signed with an RSA key built here and the JWKS fetch is replaced
by a monkeypatched key lookup. Real PostgreSQL (the shared dev Postgres, auth_test_db)."""

import time
import uuid
from datetime import datetime, timedelta, timezone

import fakeredis.aioredis
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from app.api.deps import get_db, get_redis
from app.cache.login_attempt_cache import LoginAttemptCache
from app.core.config import Settings, settings
from app.core.enums import UserStatus
from app.main import app
from app.models.audit_log import AuditLog
from app.models.email_outbox import EmailOutbox
from app.models.email_verification import EmailVerification
from app.models.outbox import Outbox
from app.models.refresh_token import RefreshToken
from app.models.session import Session
from app.models.user import User
from app.models.user_identity import UserIdentity
from app.repositories.session_repository import SessionRepository
from app.security.google_verifier import GoogleTokenVerifier
from app.security.password_hasher import PasswordHasher
from app.security.rate_limiter import RedisRateLimiter
from app.services.account_deletion_service import AccountDeletionService
from app.services.jwt_service import JWTService
from app.services.refresh_token_service import RefreshTokenService

CLIENT_ID = "test-client.apps.googleusercontent.com"
NONCE = "nonce-abc-123"
PASSWORD = "SecurePassword123!"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(sub="g-sub-1", email=None, nonce=NONCE, aud=CLIENT_ID, iss="https://accounts.google.com", exp_in=3600,
               email_verified=True, key=_KEY, **extra):
    now = int(time.time())
    claims = {"iss": iss, "aud": aud, "sub": sub, "email": email or f"{uuid.uuid4().hex[:8]}@example.com",
              "email_verified": email_verified, "nonce": nonce, "iat": now, "exp": now + exp_in,
              "name": "Gina Google", "picture": "https://lh3.example.com/a.png", **extra}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


@pytest.fixture(autouse=True)
def google_on(monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_SIGNIN_ENABLED", True)
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_IDS", f"other-client, {CLIENT_ID}")
    monkeypatch.setattr(GoogleTokenVerifier, "_signing_key", classmethod(lambda cls, cred: _KEY.public_key()))
    RedisRateLimiter._fallback.clear()
    LoginAttemptCache._fallback.clear()


@pytest.fixture
async def client(session_factory):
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
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


async def google(client, token, nonce=NONCE, ua="Mozilla/5.0 (Windows NT 10.0) Chrome/120"):
    return await client.post("/auth/google", json={"credential": token, "nonce": nonce}, headers={"user-agent": ua})


async def add_user(session_factory, email, password=PASSWORD, verified=True, status=UserStatus.ACTIVE, sessions=0):
    async with session_factory() as db:
        user = User(id=uuid.uuid4(), email=email, password_hash=PasswordHasher.hash(password) if password else None,
                    is_email_verified=verified, status=status)
        db.add(user)
        await db.flush()
        for _ in range(sessions):
            _, tok = await RefreshTokenService.create_refresh_token(db, user.id)
            await SessionRepository.create(db, user.id, tok.id, "D", "B", "O", "127.0.0.1",
                                           datetime.now(timezone.utc) + timedelta(days=30))
        await db.commit()
        return user.id


async def add_identity(session_factory, uid, sub, email="x@example.com"):
    async with session_factory() as db:
        db.add(UserIdentity(user_id=uid, provider="google", subject=sub, email=email))
        await db.commit()


async def rows(session_factory, model, *where):
    async with session_factory() as db:
        return (await db.execute(select(model).where(*where))).scalars().all()


async def audit_actions(session_factory, user_id=None):
    where = [AuditLog.user_id == user_id] if user_id else []
    return [a.action for a in await rows(session_factory, AuditLog, *where)]


def bearer(user_id, email):
    token, _, _ = JWTService.generate_access_token(user_id, email, "user")
    return {"Authorization": f"Bearer {token}"}


# -- switch and configuration -------------------------------------------------

async def test_disabled_means_404(client, monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_SIGNIN_ENABLED", False)
    r = await google(client, make_token())
    assert r.status_code == 404


def test_production_guard_requires_a_client_id_when_enabled():
    good = dict(ENVIRONMENT="production", JWT_SECRET_KEY="k9Qx2mV7pLr4Zt8WyB3nHd6Fs1JcUe5A", EMAIL_SENDER="smtp",
                SMTP_HOST="smtp.example.com")
    with pytest.raises(ValueError, match="GOOGLE_CLIENT_IDS"):
        Settings(_env_file=None, **good, GOOGLE_SIGNIN_ENABLED=True)
    Settings(_env_file=None, **good, GOOGLE_SIGNIN_ENABLED=True, GOOGLE_CLIENT_IDS="a.apps.googleusercontent.com")
    Settings(_env_file=None, **good)
    assert Settings(_env_file=None).GOOGLE_SIGNIN_ENABLED is False


# -- verification failures ----------------------------------------------------

BAD_TOKENS = {
    "bad_signature": lambda: make_token(key=_OTHER_KEY),
    "expired": lambda: make_token(exp_in=-3600),
    "wrong_aud": lambda: make_token(aud="someone-elses-client"),
    "wrong_iss": lambda: make_token(iss="https://evil.example.com"),
    "email_not_verified": lambda: make_token(email_verified=False),
    "garbage": lambda: "not.a.jwt",
}


@pytest.mark.parametrize("name", list(BAD_TOKENS))
async def test_verification_failure_is_401_without_detail(client, session_factory, name):
    r = await google(client, BAD_TOKENS[name]())
    assert r.status_code == 401
    assert r.json() == {"detail": {"code": "GOOGLE_TOKEN_INVALID", "message": "Google sign-in failed."}}
    assert "refresh_token" not in r.cookies
    assert await rows(session_factory, User) == []
    assert "GOOGLE_SIGNIN_FAILED" in await audit_actions(session_factory)  # the reason is audited, not returned


async def test_nonce_mismatch_is_401(client, session_factory):
    r = await google(client, make_token(nonce="the-real-one"), nonce="a-different-one")
    assert r.status_code == 401 and r.json()["detail"]["code"] == "GOOGLE_TOKEN_INVALID"
    assert await rows(session_factory, User) == []


async def test_token_without_a_nonce_claim_is_refused(client):
    claims = jwt.decode(make_token(), options={"verify_signature": False})
    del claims["nonce"]
    r = await google(client, jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": "k1"}))
    assert r.status_code == 401


async def test_both_google_issuers_are_accepted(client):
    assert (await google(client, make_token(iss="accounts.google.com"))).status_code == 200
    assert (await google(client, make_token(sub="s2", iss="https://accounts.google.com"))).status_code == 200


async def test_wrong_algorithm_is_refused(client):
    hs = jwt.encode({"iss": "accounts.google.com", "aud": CLIENT_ID, "sub": "x", "email": "a@example.com",
                     "email_verified": True, "nonce": NONCE, "exp": int(time.time()) + 60},
                    "secret-secret-secret-secret-secret-1234", algorithm="HS256")
    assert (await google(client, hs)).status_code == 401


# -- the three paths ----------------------------------------------------------

async def test_new_user_is_created_and_signed_in(client, session_factory):
    r = await google(client, make_token(sub="new-sub", email="New.Person@Example.com"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["is_new_user"] is True and body["token_type"] == "bearer" and body["access_token"]
    cookie = r.headers["set-cookie"].lower()
    assert "refresh_token=" in cookie
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie and "path=/" in cookie

    (user,) = await rows(session_factory, User)
    assert user.email == "new.person@example.com" and user.full_name == "Gina Google"
    assert user.avatar_url == "https://lh3.example.com/a.png"
    assert user.is_email_verified and user.status == UserStatus.ACTIVE and user.password_hash is None
    assert user.role == "user" and user.last_login is not None
    (ident,) = await rows(session_factory, UserIdentity)
    assert (ident.user_id, ident.provider, ident.subject) == (user.id, "google", "new-sub")
    (sess,) = await rows(session_factory, Session)
    assert sess.browser == "Chrome" and sess.os == "Windows"

    # exactly what register plus verification emit
    events = await rows(session_factory, Outbox)
    assert sorted(e.event_type for e in events) == ["EmailVerified", "UserRegistered"]
    reg = next(e for e in events if e.event_type == "UserRegistered").payload
    ver = next(e for e in events if e.event_type == "EmailVerified").payload
    assert set(reg) == {"event_id", "timestamp", "user_id", "email", "full_name"}
    assert set(ver) == {"event_id", "timestamp", "user_id", "email"}
    assert reg["user_id"] == ver["user_id"] == str(user.id) and reg["email"] == user.email
    actions = await audit_actions(session_factory, user.id)
    assert "USER_REGISTERED" in actions and "USER_LOGGED_IN" in actions


async def test_google_user_events_have_the_same_shape_as_register(client, session_factory):
    await client.post("/auth/register", json={"email": "pw@example.com", "password": PASSWORD, "full_name": "Pw User"})
    pw_reg = next(e for e in await rows(session_factory, Outbox) if e.event_type == "UserRegistered").payload
    await google(client, make_token(sub="shape", email="shape@example.com"))
    g_reg = next(e for e in await rows(session_factory, Outbox)
                 if e.event_type == "UserRegistered" and e.payload["email"] == "shape@example.com").payload
    assert set(g_reg) == set(pw_reg)


async def test_existing_identity_signs_in_and_updates_last_used_and_identity_email(client, session_factory):
    uid = await add_user(session_factory, "owner@example.com")
    await add_identity(session_factory, uid, "sub-x", "old@example.com")
    r = await google(client, make_token(sub="sub-x", email="changed@example.com"))
    assert r.status_code == 200 and r.json()["is_new_user"] is False
    (ident,) = await rows(session_factory, UserIdentity)
    assert ident.email == "changed@example.com" and ident.last_used_at is not None
    (user,) = await rows(session_factory, User)
    assert user.email == "owner@example.com"  # never changed silently
    assert user.last_login is not None
    assert len(await rows(session_factory, Session)) == 1 and len(await rows(session_factory, RefreshToken)) == 1
    assert await rows(session_factory, Outbox) == []


async def test_verified_account_with_same_email_is_linked_and_notified(client, session_factory):
    uid = await add_user(session_factory, "linked@example.com")
    r = await google(client, make_token(sub="link-sub", email="Linked@Example.com"))
    assert r.status_code == 200 and r.json()["is_new_user"] is False
    (ident,) = await rows(session_factory, UserIdentity)
    assert ident.user_id == uid and ident.subject == "link-sub"
    (user,) = await rows(session_factory, User)
    (mail,) = await rows(session_factory, EmailOutbox)
    assert mail.kind == "google_linked" and mail.to_email == "linked@example.com"
    assert "google_linked" in await audit_actions(session_factory, uid)
    assert PasswordHasher.verify(user.password_hash, PASSWORD)  # the password still works
    from app.email.templates import render
    assert render("google_linked", mail.to_email, {}).subject == "Google sign-in was added to your account"


async def test_unverified_account_is_taken_over_safely(client, session_factory):
    uid = await add_user(session_factory, "squat@example.com", verified=False, status=UserStatus.PENDING, sessions=2)
    async with session_factory() as db:
        db.add(EmailVerification(user_id=uid, code_hash="a" * 64,
                                 expires_at=datetime.now(timezone.utc) + timedelta(minutes=10)))
        await db.commit()
    r = await google(client, make_token(sub="real-owner", email="squat@example.com"))
    assert r.status_code == 200, r.text
    (user,) = await rows(session_factory, User)
    assert user.password_hash is None and user.is_email_verified and user.status == UserStatus.ACTIVE
    tokens = await rows(session_factory, RefreshToken, RefreshToken.user_id == uid)
    assert len([t for t in tokens if t.revoked]) == 2  # the squatter's two tokens are revoked
    assert len([t for t in tokens if not t.revoked]) == 1  # the new login's token is live
    assert len(await rows(session_factory, Session)) == 1  # only the new session survives
    assert all(v.used for v in await rows(session_factory, EmailVerification))
    actions = await audit_actions(session_factory, uid)
    assert "google_link_unverified_takeover_blocked" in actions and "google_linked" not in actions
    assert await rows(session_factory, EmailOutbox) == []  # no "was added" mail: the account was not theirs
    lr = await client.post("/auth/login", json={"email": "squat@example.com", "password": PASSWORD})
    assert lr.status_code == 401  # the squatter's password is gone
    assert len(await rows(session_factory, UserIdentity)) == 1


# -- deleted and suspended ----------------------------------------------------

async def test_deleted_account_is_not_resurrected(client, session_factory):
    uid = await add_user(session_factory, "gone@example.com")
    assert (await google(client, make_token(sub="gone-sub", email="gone@example.com"))).status_code == 200
    async with session_factory() as db:
        user = await db.get(User, uid)
        await AccountDeletionService.delete_account(db, user, None, None)
        await db.commit()
    assert await rows(session_factory, UserIdentity) == []  # identities go with the deletion
    r2 = await google(client, make_token(sub="gone-sub", email="gone@example.com"))
    assert r2.status_code == 200 and r2.json()["is_new_user"] is True  # as with register: a fresh account
    users = await rows(session_factory, User)
    assert len(users) == 2
    old = next(u for u in users if u.id == uid)
    assert old.status == UserStatus.DELETED and old.email.endswith("@deleted.invalid")


async def test_leftover_identity_of_a_deleted_user_is_refused(client, session_factory):
    uid = await add_user(session_factory, "x@example.com", status=UserStatus.DELETED)
    await add_identity(session_factory, uid, "stale")
    r = await google(client, make_token(sub="stale"))
    assert r.status_code == 401 and r.json()["detail"]["code"] == "GOOGLE_TOKEN_INVALID"


@pytest.mark.parametrize("linked", [True, False])
async def test_suspended_user_is_refused_like_login(client, session_factory, linked):
    uid = await add_user(session_factory, "sus@example.com", status=UserStatus.SUSPENDED)
    if linked:
        await add_identity(session_factory, uid, "sus-sub", "sus@example.com")
    r = await google(client, make_token(sub="sus-sub", email="sus@example.com"))
    assert r.status_code == 400 and r.json() == {"detail": "Account is suspended."}
    assert "refresh_token" not in r.cookies
    assert await rows(session_factory, Session) == [] and await rows(session_factory, RefreshToken) == []
    assert len(await rows(session_factory, UserIdentity)) == (1 if linked else 0)  # a refused attempt links nothing
    assert "GOOGLE_SIGNIN_REFUSED" in await audit_actions(session_factory, uid)  # the refusal is committed
    login = await client.post("/auth/login", json={"email": "sus@example.com", "password": PASSWORD})
    assert login.status_code == 400 and login.json() == {"detail": "Account is suspended."}


# -- rate limit ---------------------------------------------------------------

async def test_rate_limit_is_20_per_minute_per_ip(client):
    for _ in range(20):
        assert (await google(client, "not.a.jwt")).status_code == 401
    r = await google(client, "not.a.jwt")
    assert r.status_code == 429 and "retry-after" in r.headers


# -- password side ------------------------------------------------------------

async def test_null_hash_password_login_is_refused_like_a_wrong_password(client, session_factory):
    await add_user(session_factory, "nopw@example.com", password=None)
    await add_user(session_factory, "haspw@example.com")
    a = await client.post("/auth/login", json={"email": "nopw@example.com", "password": "AnyPassword123!"})
    b = await client.post("/auth/login", json={"email": "haspw@example.com", "password": "WrongPassword123!"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (401, {"detail": "Incorrect email or password."})


async def test_null_hash_login_counts_toward_lockout(session_factory, monkeypatch):
    monkeypatch.setattr(settings, "FAILED_LOGIN_LIMIT", 3)  # below the 5/min login rate limit
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    await add_user(session_factory, "lock@example.com", password=None)

    async def _db():
        async with session_factory() as s:
            yield s
    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            body = {"email": "lock@example.com", "password": "x" * 12}
            for _ in range(settings.FAILED_LOGIN_LIMIT):
                assert (await c.post("/auth/login", json=body)).status_code == 401
            assert (await c.post("/auth/login", json=body)).status_code == 403
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


def test_null_hash_verify_does_real_argon_work_and_is_false():
    PasswordHasher.verify_or_dummy(None, "warm-up")
    start = time.perf_counter()
    assert PasswordHasher.verify_or_dummy(None, "whatever") is False
    assert time.perf_counter() - start > 0.005  # a real Argon2 verification ran, not an early return


async def test_change_password_without_a_password_is_409(client, session_factory):
    uid = await add_user(session_factory, "cp@example.com", password=None)
    r = await client.post("/auth/change-password", headers=bearer(uid, "cp@example.com"),
                          json={"old_password": "", "new_password": "BrandNewPassw0rd!"})
    assert r.status_code == 409
    assert r.json()["detail"] == {"code": "NO_PASSWORD_SET", "message": "Use 'Forgot password' to set one"}


async def test_forgot_and_reset_set_a_first_password(client, session_factory):
    uid = await add_user(session_factory, "first@example.com", password=None)
    assert (await client.post("/auth/forgot-password", json={"email": "first@example.com"})).status_code == 200
    (mail,) = await rows(session_factory, EmailOutbox, EmailOutbox.kind == "password_reset")
    r = await client.post("/auth/reset-password",
                          json={"token": mail.payload["token"], "new_password": "BrandNewPassw0rd!"})
    assert r.status_code == 200, r.text
    login = await client.post("/auth/login", json={"email": "first@example.com", "password": "BrandNewPassw0rd!"})
    assert login.status_code == 200
    (user,) = await rows(session_factory, User)
    assert user.id == uid and user.password_hash is not None


# -- account endpoints --------------------------------------------------------

async def test_me_reports_sign_in_methods(client, session_factory):
    pw_only = await add_user(session_factory, "a@example.com")
    both = await add_user(session_factory, "b@example.com")
    g_only = await add_user(session_factory, "c@example.com", password=None)
    await add_identity(session_factory, both, "sb")
    await add_identity(session_factory, g_only, "sc")
    for uid, email, has_pw, methods in ((pw_only, "a@example.com", True, ["password"]),
                                        (both, "b@example.com", True, ["password", "google"]),
                                        (g_only, "c@example.com", False, ["google"])):
        r = await client.get("/auth/me", headers=bearer(uid, email))
        assert r.status_code == 200
        assert r.json()["has_password"] is has_pw and r.json()["sign_in_methods"] == methods
        assert "password_hash" not in r.json()


async def test_unlink_google_is_409_without_a_password(client, session_factory):
    uid = await add_user(session_factory, "only@example.com", password=None)
    await add_identity(session_factory, uid, "only-sub", "only@example.com")
    r = await client.delete("/auth/me/identities/google", headers=bearer(uid, "only@example.com"))
    assert r.status_code == 409 and r.json()["detail"]["code"] == "LAST_SIGN_IN_METHOD"
    assert len(await rows(session_factory, UserIdentity)) == 1


async def test_unlink_google_succeeds_with_a_password_and_is_audited(client, session_factory):
    uid = await add_user(session_factory, "both@example.com")
    await add_identity(session_factory, uid, "both-sub", "both@example.com")
    r = await client.delete("/auth/me/identities/google", headers=bearer(uid, "both@example.com"))
    assert r.status_code == 204
    assert await rows(session_factory, UserIdentity) == []
    assert "google_unlinked" in await audit_actions(session_factory, uid)
    again = await client.delete("/auth/me/identities/google", headers=bearer(uid, "both@example.com"))
    assert again.status_code == 404


async def test_deleting_the_user_row_cascades_to_identities(session_factory):
    uid = await add_user(session_factory, "cascade@example.com")
    await add_identity(session_factory, uid, "cs", "cascade@example.com")
    async with session_factory() as db:
        await db.execute(text("DELETE FROM users WHERE id = :i"), {"i": uid})
        await db.commit()
    assert await rows(session_factory, UserIdentity) == []


async def test_init_db_google_migration_upgrades_an_old_database_and_is_idempotent(session_factory):
    from sqlalchemy.ext.asyncio import create_async_engine
    from init_db import migrate_google
    from tests.conftest import TEST_DB_URL

    engine = create_async_engine(TEST_DB_URL)
    try:
        async with engine.begin() as conn:  # an "old" database: no identities table, NOT NULL password_hash
            await conn.execute(text("DROP TABLE user_identities"))
            await conn.execute(text("ALTER TABLE users ALTER COLUMN password_hash SET NOT NULL"))
        await migrate_google(engine)
        await migrate_google(engine)
        async with engine.begin() as conn:
            nullable = await conn.scalar(text(
                "SELECT is_nullable FROM information_schema.columns "
                "WHERE table_name='users' AND column_name='password_hash'"))
            idx = {r[0] for r in await conn.execute(text(
                "SELECT indexname FROM pg_indexes WHERE tablename='user_identities'"))}
            assert nullable == "YES"
            assert {"uq_user_identities_provider_subject", "ix_user_identities_user_id"} <= idx
    finally:
        await engine.dispose()


# -- account deletion without a password (A1) and first-password reset (A2) ---

from app.models.account_deletion_code import AccountDeletionCode  # noqa: E402

DELETE_MSG = {"detail": "Couldn't confirm it's you."}


async def send_code(client, session_factory, uid, email):
    r = await client.post("/auth/me/delete-code", headers=bearer(uid, email))
    assert r.status_code == 204, r.text
    mails = [m for m in await rows(session_factory, EmailOutbox, EmailOutbox.kind == "account_deletion_code")
             if m.to_email == email]
    return mails[-1].payload["code"]


async def delete_with(client, uid, email, **body):
    return await client.request("DELETE", "/auth/me", headers=bearer(uid, email), json=body)


async def test_password_user_deletes_with_password_and_code_is_refused(client, session_factory):
    uid = await add_user(session_factory, "pw@example.com")
    code = await send_code(client, session_factory, uid, "pw@example.com")
    r = await delete_with(client, uid, "pw@example.com", code=code)
    assert (r.status_code, r.json()) == (401, DELETE_MSG)
    r = await delete_with(client, uid, "pw@example.com", password="wrong-password-1!")
    assert (r.status_code, r.json()) == (401, DELETE_MSG)
    assert (await delete_with(client, uid, "pw@example.com", password=PASSWORD)).status_code == 204
    assert await rows(session_factory, AccountDeletionCode) == []


async def test_google_only_user_deletes_with_a_code_once(client, session_factory):
    uid = await add_user(session_factory, "g@example.com", password=None)
    assert (await delete_with(client, uid, "g@example.com")).status_code == 401
    code = await send_code(client, session_factory, uid, "g@example.com")
    (row,) = await rows(session_factory, AccountDeletionCode)
    assert row.code_hash != code and len(row.code_hash) == 64
    wrong = "000000" if code != "000000" else "111111"
    r = await delete_with(client, uid, "g@example.com", code=wrong)
    assert (r.status_code, r.json()) == (401, DELETE_MSG)
    assert (await delete_with(client, uid, "g@example.com", code=code)).status_code == 204
    (user,) = await rows(session_factory, User)
    assert user.status == UserStatus.DELETED
    assert await rows(session_factory, AccountDeletionCode) == []
    assert len(await rows(session_factory, Outbox, Outbox.event_type == "user.deleted")) == 1


async def test_used_code_cannot_be_reused(client, session_factory):
    uid = await add_user(session_factory, "re@example.com", password=None)
    code = await send_code(client, session_factory, uid, "re@example.com")
    async with session_factory() as db:  # consume it without deleting the account
        from app.services.deletion_code_service import DeletionCodeService
        assert await DeletionCodeService.consume(db, uid, code) is True
        await db.commit()
    r = await delete_with(client, uid, "re@example.com", code=code)
    assert (r.status_code, r.json()) == (401, DELETE_MSG)


async def test_expired_code_is_refused(client, session_factory):
    uid = await add_user(session_factory, "ex@example.com", password=None)
    code = await send_code(client, session_factory, uid, "ex@example.com")
    async with session_factory() as db:
        row = await db.get(AccountDeletionCode, uid)
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
    r = await delete_with(client, uid, "ex@example.com", code=code)
    assert (r.status_code, r.json()) == (401, DELETE_MSG)


async def test_five_wrong_attempts_burn_the_code(client, session_factory):
    uid = await add_user(session_factory, "at@example.com", password=None)
    code = await send_code(client, session_factory, uid, "at@example.com")
    wrong = "000000" if code != "000000" else "111111"
    from app.services.deletion_code_service import DeletionCodeService
    for _ in range(5):  # at the service: the endpoint's own 5/min limit would answer 429 first
        async with session_factory() as db:
            assert await DeletionCodeService.consume(db, uid, wrong) is False
            await db.commit()
    r = await delete_with(client, uid, "at@example.com", code=code)
    assert (r.status_code, r.json()) == (401, DELETE_MSG)
    assert await rows(session_factory, AccountDeletionCode) == []


async def test_new_code_replaces_the_old_one(client, session_factory):
    uid = await add_user(session_factory, "nw@example.com", password=None)
    first = await send_code(client, session_factory, uid, "nw@example.com")
    await client.post("/auth/me/delete-code", headers=bearer(uid, "nw@example.com"))
    assert len(await rows(session_factory, AccountDeletionCode)) == 1
    mails = await rows(session_factory, EmailOutbox, EmailOutbox.kind == "account_deletion_code")
    second = [m.payload["code"] for m in mails if m.payload["code"] != first]
    if second:  # (a 1-in-900000 collision would make both equal)
        assert (await delete_with(client, uid, "nw@example.com", code=first)).status_code == 401


async def test_delete_code_is_rate_limited_to_3_per_hour_and_needs_auth(client, session_factory):
    assert (await client.post("/auth/me/delete-code")).status_code in (401, 403)
    uid = await add_user(session_factory, "rl@example.com", password=None)
    codes = [(await client.post("/auth/me/delete-code", headers=bearer(uid, "rl@example.com"))).status_code
             for _ in range(4)]
    assert codes == [204, 204, 204, 429]


async def test_delete_code_does_not_log_the_code(client, session_factory, caplog):
    uid = await add_user(session_factory, "lg@example.com", password=None)
    with caplog.at_level("DEBUG"):
        code = await send_code(client, session_factory, uid, "lg@example.com")
        await delete_with(client, uid, "lg@example.com", code=code)
    assert code not in caplog.text


async def test_reset_on_a_null_hash_user_sets_password_and_revokes_sessions(client, session_factory):
    uid = await add_user(session_factory, "nh@example.com", password=None, sessions=2)
    assert (await client.get("/auth/me", headers=bearer(uid, "nh@example.com"))).json()["has_password"] is False
    await client.post("/auth/forgot-password", json={"email": "nh@example.com"})
    (mail,) = await rows(session_factory, EmailOutbox, EmailOutbox.kind == "password_reset")
    r = await client.post("/auth/reset-password",
                          json={"token": mail.payload["token"], "new_password": "BrandNewPassw0rd!"})
    assert r.status_code == 200, r.text
    assert await rows(session_factory, Session, Session.user_id == uid) == []
    assert all(t.revoked for t in await rows(session_factory, RefreshToken, RefreshToken.user_id == uid))
    assert (await client.get("/auth/me", headers=bearer(uid, "nh@example.com"))).json()["has_password"] is True
