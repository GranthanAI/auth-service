import uuid
from datetime import datetime, timezone
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user_identity import UserIdentity


class IdentityRepository:
    @staticmethod
    async def get_by_subject(db: AsyncSession, provider: str, subject: str) -> UserIdentity | None:
        result = await db.execute(
            select(UserIdentity).where(UserIdentity.provider == provider, UserIdentity.subject == subject))
        return result.scalar_one_or_none()

    @staticmethod
    async def list_for_user(db: AsyncSession, user_id: uuid.UUID, provider: str | None = None) -> list[UserIdentity]:
        stmt = select(UserIdentity).where(UserIdentity.user_id == user_id)
        if provider:
            stmt = stmt.where(UserIdentity.provider == provider)
        return list((await db.execute(stmt)).scalars().all())

    @staticmethod
    async def create(db: AsyncSession, user_id: uuid.UUID, provider: str, subject: str, email: str | None) -> UserIdentity:
        identity = UserIdentity(user_id=user_id, provider=provider, subject=subject, email=email,
                                last_used_at=datetime.now(timezone.utc))
        db.add(identity)
        await db.flush()
        return identity

    @staticmethod
    async def delete_for_user(db: AsyncSession, user_id: uuid.UUID, provider: str | None = None) -> int:
        stmt = delete(UserIdentity).where(UserIdentity.user_id == user_id)
        if provider:
            stmt = stmt.where(UserIdentity.provider == provider)
        result = await db.execute(stmt)
        await db.flush()
        return result.rowcount or 0
