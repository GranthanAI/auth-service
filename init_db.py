import asyncio
import sys
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text
from app.db.base import Base

# Import all models to ensure they register on the Base metadata
from app.models.user import User
from app.models.refresh_token import RefreshToken
from app.models.session import Session
from app.models.email_verification import EmailVerification
from app.models.account_deletion_code import AccountDeletionCode  # noqa: F401
from app.models.password_reset import PasswordReset
from app.models.audit_log import AuditLog
from app.models.outbox import Outbox
from app.models.email_outbox import EmailOutbox
from app.models.user_identity import UserIdentity

from app.core.config import settings

def masked(url):
    """The URL with its password hidden, safe to print."""
    return make_url(url).render_as_string(hide_password=True)


async def create_database_if_not_exists():
    # Parse DB URL to connect to the default 'postgres' database
    base_url, db_name = settings.DATABASE_URL.rsplit("/", 1)
    postgres_url = f"{base_url}/postgres"
    
    print(f"Connecting to {masked(postgres_url)} to check if database '{db_name}' exists...")
    temp_engine = create_async_engine(postgres_url, isolation_level="AUTOCOMMIT")
    
    async with temp_engine.connect() as conn:
        result = await conn.execute(
            text("SELECT 1 FROM pg_database WHERE datname = :dbname"),
            {"dbname": db_name}
        )
        exists = result.scalar()
        if not exists:
            print(f"Database '{db_name}' does not exist. Creating database '{db_name}'...")
            await conn.execute(text(f"CREATE DATABASE {db_name}"))
            print(f"Database '{db_name}' created successfully.")
        else:
            print(f"Database '{db_name}' already exists.")
            
    await temp_engine.dispose()

async def create_tables():
    print(f"Connecting to {masked(settings.DATABASE_URL)} to create tables...")
    engine = create_async_engine(settings.DATABASE_URL)
    
    async with engine.begin() as conn:
        print("Creating all tables in metadata...")
        await conn.run_sync(Base.metadata.create_all)
        print("Tables created successfully.")
        
    await engine.dispose()

# Idempotent one-off migration: email_verifications.verification_code (plaintext 6 digits) -> code_hash (64-char hash).
# Any OTP issued before the migration is invalidated (they were plaintext and expire in minutes anyway).
HASH_OTP_MIGRATION = """
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_name = 'email_verifications' AND column_name = 'verification_code') THEN
    UPDATE email_verifications SET used = TRUE;
    ALTER TABLE email_verifications RENAME COLUMN verification_code TO code_hash;
    ALTER TABLE email_verifications ALTER COLUMN code_hash TYPE VARCHAR(64);
  END IF;
END $$;
"""


async def migrate_hash_otp():
    engine = create_async_engine(settings.DATABASE_URL)
    async with engine.begin() as conn:
        await conn.execute(text(HASH_OTP_MIGRATION))
    await engine.dispose()


# Idempotent upgrade of an existing database (the schema is created by create_all, which never alters a table):
# users.role (P4a). A fresh database already has the column and the constraint from create_all.
ROLE_MIGRATION = [
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'user'",
    """
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'ck_users_role' AND conrelid = 'users'::regclass) THEN
    ALTER TABLE users ADD CONSTRAINT ck_users_role CHECK (role IN ('user','support','billing_admin','admin'));
  END IF;
END $$;
""",
]


async def migrate_roles(engine=None):
    own = engine is None
    engine = engine or create_async_engine(settings.DATABASE_URL)
    async with engine.begin() as conn:
        for stmt in ROLE_MIGRATION:
            await conn.execute(text(stmt))
    if own:
        await engine.dispose()


# P4b: DELETED status (native enum), deletion columns, outbox routing columns. ALTER TYPE ... ADD VALUE must not run
# inside a transaction block on older PostgreSQL, so it runs on an AUTOCOMMIT connection.
DELETION_ENUM_MIGRATION = "ALTER TYPE userstatus_enum ADD VALUE IF NOT EXISTS 'DELETED'"
DELETION_MIGRATION = [
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at timestamptz",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_email_hash text",
    "ALTER TABLE outbox ADD COLUMN IF NOT EXISTS topic varchar(100)",
    "ALTER TABLE outbox ADD COLUMN IF NOT EXISTS key varchar(100)",
    # P4d: retry bookkeeping for failed publishes
    "ALTER TABLE outbox ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0",
    "ALTER TABLE outbox ADD COLUMN IF NOT EXISTS last_error varchar(100)",
    "ALTER TABLE outbox ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NOT NULL DEFAULT now()",
]


async def migrate_deletion(engine=None):
    own = engine is None
    engine = engine or create_async_engine(settings.DATABASE_URL)
    async with engine.connect() as conn:
        auto = await conn.execution_options(isolation_level="AUTOCOMMIT")
        await auto.execute(text(DELETION_ENUM_MIGRATION))
    async with engine.begin() as conn:
        for stmt in DELETION_MIGRATION:
            await conn.execute(text(stmt))
    if own:
        await engine.dispose()


# P5: Sign in with Google. user_identities (create_all makes it on a fresh database; these statements are the idempotent
# upgrade of an existing one) and users.password_hash becomes nullable (a Google-created account has no password yet).
GOOGLE_MIGRATION = [
    """
CREATE TABLE IF NOT EXISTS user_identities (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider text NOT NULL,
  subject text NOT NULL,
  email text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
)
""",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identities_provider_subject ON user_identities (provider, subject)",
    "CREATE INDEX IF NOT EXISTS ix_user_identities_user_id ON user_identities (user_id)",
    "ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL",
]


async def migrate_google(engine=None):
    own = engine is None
    engine = engine or create_async_engine(settings.DATABASE_URL)
    async with engine.begin() as conn:
        for stmt in GOOGLE_MIGRATION:
            await conn.execute(text(stmt))
    if own:
        await engine.dispose()


async def main():
    try:
        await create_database_if_not_exists()
        await create_tables()
        await migrate_hash_otp()
        await migrate_roles()
        await migrate_deletion()
        await migrate_google()
        print("Database initialization completed successfully.")
    except Exception as e:
        print(f"Error during database initialization: {e}")
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())
