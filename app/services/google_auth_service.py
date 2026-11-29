import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import UserStatus
from app.core.exceptions import AuthServiceException, LastSignInMethodException
from app.email.queue import EmailQueue
from app.email.templates import KIND_GOOGLE_LINKED
from app.events.auth_events import EmailVerifiedEvent, UserRegisteredEvent
from app.events.outbox_publisher import OutboxPublisher
from app.models.email_verification import EmailVerification
from app.models.password_reset import PasswordReset
from app.models.user import User
from app.repositories.identity_repository import IdentityRepository
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.security.google_verifier import GoogleTokenInvalid, GoogleTokenVerifier
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService

logger = logging.getLogger("app.services.google_auth")
PROVIDER = "google"


@dataclass
class GoogleSignInResult:
    access_token: str
    refresh_token: str
    expires_in: int
    is_new_user: bool


class GoogleAuthService:
    @staticmethod
    def _profile(claims: dict) -> tuple[str, str | None, str | None]:
        email = claims["email"].strip().lower()
        name = claims.get("name")
        full_name = name.strip()[:100] if isinstance(name, str) and len(name.strip()) >= 2 else None
        picture = claims.get("picture")
        avatar = picture if isinstance(picture, str) and picture.startswith("https://") and len(picture) <= 1024 else None
        return email, full_name, avatar

    @staticmethod
    async def _audit(db, user_id, action, ip, ua, meta=None):
        await AuditService.log_action(db=db, user_id=user_id, action=action, ip_address=ip, user_agent=ua,
                                      metadata_dict={"method": "google", **(meta or {})})

    @classmethod
    async def _refuse_if_not_allowed(cls, db, user: User, ip, ua) -> None:
        """Login's refusal for suspended/disabled accounts. Runs before anything is changed."""
        if user.status not in (UserStatus.ACTIVE, UserStatus.PENDING):
            await cls._audit(db, user.id, "GOOGLE_SIGNIN_REFUSED", ip, ua, {"status": user.status.value})
            raise AuthServiceException("Account is suspended.")

    @classmethod
    async def sign_in(cls, db: AsyncSession, credential: str, nonce: str, ip: str | None, ua: str | None) -> GoogleSignInResult:
        try:
            claims = await GoogleTokenVerifier.verify(credential, nonce)
        except GoogleTokenInvalid as e:
            logger.warning("Google sign-in refused: %s", e.reason)
            await cls._audit(db, None, "GOOGLE_SIGNIN_FAILED", ip, ua, {"reason": e.reason})
            raise

        email, full_name, avatar = cls._profile(claims)
        subject = claims["sub"]
        is_new = False

        identity = await IdentityRepository.get_by_subject(db, PROVIDER, subject)
        if identity is not None:
            user = await UserRepository.get_by_id(db, identity.user_id)
            if user is None or user.status == UserStatus.DELETED:
                logger.warning("Google sign-in refused: identity of a missing or deleted user")
                await cls._audit(db, None, "GOOGLE_SIGNIN_FAILED", ip, ua, {"reason": "identity of deleted user"})
                raise GoogleTokenInvalid("identity of deleted user")
            await cls._refuse_if_not_allowed(db, user, ip, ua)
            identity.last_used_at = datetime.now(timezone.utc)
            if identity.email != email:
                identity.email = email  # the identity's address only; the account's login email is never changed silently
            db.add(identity)
            await db.flush()
        else:
            user = await UserRepository.get_by_email(db, email)
            if user is not None:
                await cls._refuse_if_not_allowed(db, user, ip, ua)
                if not user.is_email_verified:
                    await cls._takeover_blocked(db, user, ip, ua)
                    await IdentityRepository.create(db, user.id, PROVIDER, subject, email)
                else:
                    await IdentityRepository.create(db, user.id, PROVIDER, subject, email)
                    await EmailQueue.enqueue(db, KIND_GOOGLE_LINKED, user.email, {})
                    await cls._audit(db, user.id, "google_linked", ip, ua)
            else:
                user = await UserRepository.create_external(db, email, full_name, avatar)
                await IdentityRepository.create(db, user.id, PROVIDER, subject, email)
                # Exactly what register and email verification emit, so billing (Free plan) and organisation-service
                # (domain auto-join) react as they do for a password sign-up.
                await OutboxPublisher.queue_event(db, "UserRegistered", UserRegisteredEvent(
                    user_id=user.id, email=user.email, full_name=user.full_name).model_dump(mode="json"))
                await OutboxPublisher.queue_event(db, "EmailVerified", EmailVerifiedEvent(
                    user_id=user.id, email=user.email).model_dump(mode="json"))
                await cls._audit(db, user.id, "USER_REGISTERED", ip, ua, {"email": user.email})
                is_new = True

        if user.status == UserStatus.PENDING:  # Google proved the address: nothing is left to verify
            user = await UserRepository.update(db, user, {"status": UserStatus.ACTIVE, "is_email_verified": True})

        access_token, refresh_token, expires_in = await AuthService.issue_session(db, user, ip, ua)
        await cls._audit(db, user.id, "USER_LOGGED_IN", ip, ua)
        return GoogleSignInResult(access_token, refresh_token, expires_in, is_new)

    @classmethod
    async def _takeover_blocked(cls, db: AsyncSession, user: User, ip, ua) -> None:
        """The matching account never confirmed its address, so whoever registered it may not own it. Strip every
        credential they could hold, then mark the address verified (Google just proved it)."""
        user.password_hash = None
        user.is_email_verified = True
        if user.status == UserStatus.PENDING:
            user.status = UserStatus.ACTIVE
        db.add(user)
        await db.flush()
        await RefreshTokenRepository.revoke_all_for_user(db, user.id)
        await SessionRepository.delete_all_for_user(db, user.id)
        await db.execute(update(EmailVerification).where(EmailVerification.user_id == user.id).values(used=True))
        await db.execute(update(PasswordReset).where(PasswordReset.user_id == user.id).values(used=True))
        await OutboxPublisher.queue_event(db, "EmailVerified", EmailVerifiedEvent(
            user_id=user.id, email=user.email).model_dump(mode="json"))
        await cls._audit(db, user.id, "google_link_unverified_takeover_blocked", ip, ua)

    @staticmethod
    async def unlink_google(db: AsyncSession, user: User, ip: str | None, ua: str | None) -> bool:
        """Remove the Google sign-in. Refused while it is the only way in (no password). False if none was linked."""
        if user.password_hash is None:
            raise LastSignInMethodException()
        removed = await IdentityRepository.delete_for_user(db, user.id, PROVIDER)
        if not removed:
            return False
        await AuditService.log_action(db=db, user_id=user.id, action="google_unlinked", ip_address=ip,
                                      user_agent=ua, metadata_dict={"method": "google"})
        return True

    @staticmethod
    async def sign_in_methods(db: AsyncSession, user: User) -> list[str]:
        methods = ["password"] if user.password_hash is not None else []
        if await IdentityRepository.list_for_user(db, user.id, PROVIDER):
            methods.append("google")
        return methods
