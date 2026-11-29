import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import delete, func, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import UserStatus
from app.events.outbox_publisher import OutboxPublisher
from app.events.topics import USER_DELETED_TOPIC
from app.models.account_deletion_code import AccountDeletionCode
from app.models.email_outbox import EmailOutbox
from app.models.email_verification import EmailVerification
from app.models.password_reset import PasswordReset
from app.models.user import User
from app.repositories.identity_repository import IdentityRepository
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.session_repository import SessionRepository
from app.services.audit_service import AuditService


def user_deleted_event(user_id: uuid.UUID, now: datetime) -> dict:
    """The exact user.deleted message (schema 1.0)."""
    return {
        "event_type": "user.deleted",
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "occurred_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user_id": str(user_id),
    }


class AccountDeletionService:
    @staticmethod
    async def delete_account(db: AsyncSession, user: User, ip_address: str | None, user_agent: str | None) -> None:
        """Erase the account's PII in place and end every session, queueing exactly one user.deleted event. Everything
        happens in the caller's transaction (the caller commits): nothing is half-deleted and no event is queued
        for a deletion that rolled back."""
        now = datetime.now(timezone.utc)
        original_email = user.email.lower()

        user.status = UserStatus.DELETED
        user.deleted_at = now
        user.deleted_email_hash = hashlib.sha256(original_email.encode("utf-8")).hexdigest()
        user.email = f"deleted+{user.id}@deleted.invalid"
        user.full_name = None
        user.avatar_url = None
        db.add(user)
        await db.flush()

        # Sessions first (they reference the refresh tokens). The tokens are removed rather than flagged revoked, so
        # presenting one later is an unknown token, exactly as for an account that never existed.
        await SessionRepository.delete_all_for_user(db, user.id)
        await RefreshTokenRepository.delete_all_for_user(db, user.id)
        # The row is erased in place (not deleted), so the FK cascade does not fire: remove the linked identities.
        await IdentityRepository.delete_for_user(db, user.id)

        # No pending mail (a verification code, a reset link) may reach the old address, and no emailed code or
        # link may work any more.
        await db.execute(delete(EmailOutbox).where(func.lower(EmailOutbox.to_email) == original_email))
        await db.execute(delete(AccountDeletionCode).where(AccountDeletionCode.user_id == user.id))
        await db.execute(update(EmailVerification).where(EmailVerification.user_id == user.id).values(used=True))
        await db.execute(update(PasswordReset).where(PasswordReset.user_id == user.id).values(used=True))

        await OutboxPublisher.queue_event(
            db, "user.deleted", user_deleted_event(user.id, now), topic=USER_DELETED_TOPIC, key=str(user.id)
        )
        await AuditService.log_action(
            db=db, user_id=user.id, action="ACCOUNT_DELETED", ip_address=ip_address, user_agent=user_agent
        )
