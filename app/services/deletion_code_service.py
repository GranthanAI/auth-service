import hmac
import secrets
import uuid
from datetime import datetime, timezone, timedelta

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.email.queue import EmailQueue
from app.email.templates import KIND_ACCOUNT_DELETION_CODE
from app.models.account_deletion_code import AccountDeletionCode
from app.models.user import User
from app.security.otp import hash_otp

CODE_TTL_MINUTES = 10
MAX_ATTEMPTS = 5


def _hash(user_id: uuid.UUID, code: str) -> str:
    return hash_otp(user_id, f"account_deletion:{code}")


class DeletionCodeService:
    @staticmethod
    async def issue(db: AsyncSession, user: User) -> None:
        """Replace any pending code with a new one and queue the email. The raw code is never logged or returned."""
        code = str(secrets.randbelow(900000) + 100000)
        await db.execute(delete(AccountDeletionCode).where(AccountDeletionCode.user_id == user.id))
        db.add(AccountDeletionCode(
            user_id=user.id, code_hash=_hash(user.id, code), attempts=0,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)))
        await db.flush()
        await EmailQueue.enqueue(db, KIND_ACCOUNT_DELETION_CODE, user.email,
                                 {"code": code, "minutes": CODE_TTL_MINUTES})

    @staticmethod
    async def consume(db: AsyncSession, user_id: uuid.UUID, code: str) -> bool:
        """True (and the code is spent) when valid. A wrong guess counts an attempt; the caller commits."""
        row = await db.get(AccountDeletionCode, user_id)
        if row is None:
            return False
        if row.expires_at <= datetime.now(timezone.utc) or row.attempts >= MAX_ATTEMPTS:
            await db.delete(row)
            await db.flush()
            return False
        if hmac.compare_digest(row.code_hash, _hash(user_id, code)):
            await db.delete(row)
            await db.flush()
            return True
        row.attempts += 1
        if row.attempts >= MAX_ATTEMPTS:
            await db.delete(row)
        await db.flush()
        return False
