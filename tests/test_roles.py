"""P4a: staff roles in the access token, refresh picks up role changes, the CLI audits, init_db upgrades old DBs."""
import fakeredis.aioredis
import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, text

from app.api.deps import get_db, get_redis
from app.api.routers import auth as auth_router, users as users_router
from app.api.schemas.auth import LoginRequest
from app.api.schemas.user import UserCreate
from app.cli import main as cli_main, set_role
from app.core.enums import roles_claim
from app.models.audit_log import AuditLog
from app.models.user import User
from app.security.jwt_manager import JWTManager
from app.services.auth_service import AuthService
from app.services.jwt_service import JWTService
from app.services.user_service import UserService

PASSWORD = "Str0ng-Passw0rd!x"


@pytest.mark.parametrize("role,claim", [
    ("user", []), ("support", ["support"]), ("billing_admin", ["billing_admin"]),
    ("admin", ["admin", "billing_admin", "support"]),
])
def test_access_token_roles_claim_per_role(role, claim):
    import uuid
    token, _, _ = JWTService.generate_access_token(uuid.uuid4(), "a@example.com", role)
    assert JWTManager.decode_access_token(token)["roles"] == claim == roles_claim(role)


def test_unknown_or_missing_role_means_no_roles():
    assert roles_claim(None) == [] and roles_claim("root") == []


async def _register(session_factory, email="staff@example.com"):
    async with session_factory() as db:
        user = await UserService.register_user(db, UserCreate(email=email, password=PASSWORD, full_name="Staff Person"))
        await db.commit()
        return user.id


async def _login(session_factory, email):
    async with session_factory() as db:
        access, refresh, _ = await AuthService.login(db, LoginRequest(email=email, password=PASSWORD), "127.0.0.1", "UA")
        await db.commit()
        return JWTManager.decode_access_token(access), refresh


async def _refresh(session_factory, refresh):
    async with session_factory() as db:
        access, new_refresh, _ = await AuthService.refresh(db, refresh, "127.0.0.1", "UA")
        await db.commit()
        return JWTManager.decode_access_token(access), new_refresh


async def test_login_and_refresh_pick_up_role_changes(session_factory):
    email = "staff@example.com"
    await _register(session_factory, email)
    claims, refresh = await _login(session_factory, email)
    assert claims["roles"] == []

    await set_role(email, "billing_admin", session_factory)
    claims, refresh = await _refresh(session_factory, refresh)
    assert claims["roles"] == ["billing_admin"]

    await set_role(email, "user", session_factory)  # revoked: gone at the next refresh
    claims, refresh = await _refresh(session_factory, refresh)
    assert claims["roles"] == []

    await set_role(email, "admin", session_factory)
    claims, _ = await _login(session_factory, email)
    assert claims["roles"] == ["admin", "billing_admin", "support"]


async def test_cli_functions_write_an_audit_row(session_factory):
    uid = await _register(session_factory)
    assert await set_role("STAFF@example.com", "support", session_factory) == ("user", "support")
    assert await set_role("staff@example.com", "user", session_factory) == ("support", "user")
    async with session_factory() as db:
        rows = (await db.execute(select(AuditLog).order_by(AuditLog.created_at))).scalars().all()
        assert [(r.action, r.user_id, r.metadata_json) for r in rows if r.action.startswith("ROLE_")] == [
            ("ROLE_GRANTED", uid, {"actor": "cli", "old": "user", "new": "support"}),
            ("ROLE_REVOKED", uid, {"actor": "cli", "old": "support", "new": "user"}),
        ]
    with pytest.raises(LookupError):
        await set_role("nobody@example.com", "support", session_factory)


def test_cli_rejects_a_role_that_is_not_grantable(capsys):
    with pytest.raises(SystemExit):
        cli_main(["grant-role", "a@example.com", "root"])
    with pytest.raises(SystemExit):
        cli_main(["grant-role", "a@example.com", "user"])  # use revoke-role


async def test_database_rejects_an_unknown_role(session_factory):
    from sqlalchemy.exc import IntegrityError
    await _register(session_factory)
    async with session_factory() as db:
        with pytest.raises(IntegrityError):
            await db.execute(text("UPDATE users SET role = 'root'"))


async def test_me_returns_role_email_and_verified_flag(session_factory):
    email = "staff@example.com"
    await _register(session_factory, email)
    await set_role(email, "support", session_factory)
    claims, _ = await _login(session_factory, email)
    token, _, _ = JWTService.generate_access_token(__import__("uuid").UUID(claims["sub"]), email, "support")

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
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = await c.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    body = r.json()
    assert r.status_code == 200 and body["role"] == "support" and body["email"] == email
    assert body["is_email_verified"] is False and "id" in body and "status" in body


async def test_init_db_upgrades_a_database_created_without_the_column(session_factory):
    from init_db import migrate_roles, ROLE_MIGRATION
    from tests.conftest import TEST_DB_URL
    from sqlalchemy.ext.asyncio import create_async_engine

    await _register(session_factory)
    engine = create_async_engine(TEST_DB_URL)
    try:
        async with engine.begin() as conn:  # make it an "old" database
            await conn.execute(text("ALTER TABLE users DROP COLUMN role"))
        await migrate_roles(engine)
        await migrate_roles(engine)  # idempotent
        async with engine.begin() as conn:
            assert (await conn.execute(text("SELECT role FROM users"))).scalar() == "user"
            n = (await conn.execute(text(
                "SELECT count(*) FROM pg_constraint WHERE conname='ck_users_role' AND conrelid='users'::regclass"
            ))).scalar()
            assert n == 1
        from sqlalchemy.exc import IntegrityError
        with pytest.raises(IntegrityError):
            async with engine.begin() as conn:
                await conn.execute(text("UPDATE users SET role = 'root'"))
    finally:
        await engine.dispose()
    assert len(ROLE_MIGRATION) == 2
