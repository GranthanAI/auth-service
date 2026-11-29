import uuid
import secrets
import hashlib
from datetime import datetime, timezone, timedelta
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import UserStatus
from app.core.config import settings
from app.core.exceptions import AuthServiceException, UserNotFoundException, SamePasswordException
from app.repositories.user_repository import UserRepository
from app.repositories.password_reset_repository import PasswordResetRepository
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.session_repository import SessionRepository
from app.security.password_hasher import PasswordHasher
from app.security.validators import validate_password_strength

from app.email.queue import EmailQueue
from app.email.templates import KIND_PASSWORD_RESET
from app.models.user import User
from app.events.outbox_publisher import OutboxPublisher
from app.events.auth_events import PasswordResetEvent

class PasswordResetService:
    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @classmethod
    async def request_password_reset(cls, db: AsyncSession, email: str) -> User | None:
        """
        Generate a secure recovery token, save its SHA-256 hash in PostgreSQL and queue the reset email that carries
        the raw token (email_outbox, same transaction). Returns the user, or None for an unknown email: the caller
        must answer identically either way so the endpoint cannot be used to discover accounts. The raw token is
        never returned, logged or printed.
        """
        user = await UserRepository.get_by_email(db, email)
        if not user or user.status == UserStatus.DELETED:
            return None

        raw_token = secrets.token_urlsafe(32)
        token_hash = cls._hash_token(raw_token)
        expires_at = datetime.now(timezone.utc) + timedelta(hours=settings.PASSWORD_RESET_EXPIRE_HOURS)

        await PasswordResetRepository.create(db, user.id, token_hash, expires_at)
        await EmailQueue.enqueue(db, KIND_PASSWORD_RESET, user.email, {"token": raw_token})
        return user

    @classmethod
    async def reset_password(cls, db: AsyncSession, raw_token: str, new_password: str) -> None:
        """
        Validate reset token, hash and update the password, mark the token as used, 
        and force log out all active user sessions for security.
        """
        token_hash = cls._hash_token(raw_token)
        active_reset = await PasswordResetRepository.get_active_token(db, token_hash)
        
        if not active_reset:
            raise AuthServiceException("Invalid or expired password reset token.")

        user = await UserRepository.get_by_id(db, active_reset.user_id)
        if not user:
            raise UserNotFoundException(str(active_reset.user_id))
        if user.status == UserStatus.DELETED:
            raise AuthServiceException("Invalid or expired password reset token.")

        # Validate complexity constraints
        validate_password_strength(new_password)

        # Mismatch check to avoid same password
        if user.password_hash is not None and PasswordHasher.verify(user.password_hash, new_password):
            raise SamePasswordException()

        # Hash new password
        new_password_hash = PasswordHasher.hash(new_password)

        # Update password
        await UserRepository.update(db, user, {"password_hash": new_password_hash})

        # Mark token as used
        await PasswordResetRepository.mark_as_used(db, active_reset.id)

        # Revoke all tokens and delete all sessions (Security Invalidation)
        await RefreshTokenRepository.revoke_all_for_user(db, user.id)
        await SessionRepository.delete_all_for_user(db, user.id)

        # Transactionally queue PasswordReset outbox event
        event = PasswordResetEvent(
            user_id=user.id,
            email=user.email
        )
        await OutboxPublisher.queue_event(db, "PasswordReset", event.model_dump(mode="json"))
