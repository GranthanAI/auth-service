from fastapi import APIRouter, Cookie, Depends, HTTPException, status, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession
from redis.asyncio import Redis

from app.models.user import User
from app.api.deps import get_db, get_current_user, get_redis
from app.api.schemas.user import UserResponse, MeResponse, ProfileUpdate, PasswordChangeRequest, DeleteAccountRequest
from app.services.user_service import UserService
from app.services.password_service import PasswordService
from app.services.audit_service import AuditService
from app.services.session_service import SessionService
from app.services.account_deletion_service import AccountDeletionService
from app.services.deletion_code_service import DeletionCodeService
from app.services.google_auth_service import GoogleAuthService
from app.security.password_hasher import PasswordHasher
from app.security.rate_limiter import RedisRateLimiter
from app.cache.jwt_blacklist import JWTBlacklist
from app.core.exceptions import (
    AuthServiceException,
    UserNotFoundException,
    IncorrectPasswordException,
    SamePasswordException,
    NoPasswordSetException,
    LastSignInMethodException,
)

router = APIRouter(prefix="/auth", tags=["users"])

@router.get("/me", response_model=MeResponse)
async def get_me(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> MeResponse:
    """
    Get profile information of the currently authenticated user, and how they can sign in.
    """
    return MeResponse(
        **UserResponse.model_validate(current_user).model_dump(),
        has_password=current_user.password_hash is not None,
        sign_in_methods=await GoogleAuthService.sign_in_methods(db, current_user),
    )

@router.delete("/me/identities/google", status_code=status.HTTP_204_NO_CONTENT)
async def unlink_google(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> Response:
    """Remove Google sign-in from the account. 409 LAST_SIGN_IN_METHOD when the account has no password."""
    try:
        removed = await GoogleAuthService.unlink_google(
            db, current_user, request.client.host if request.client else None, request.headers.get("user-agent"))
    except LastSignInMethodException as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"code": "LAST_SIGN_IN_METHOD", "message": e.message})
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Google sign-in is not linked to this account.")
    return Response(status_code=status.HTTP_204_NO_CONTENT)

@router.patch("/profile", response_model=UserResponse)
async def update_profile(
    request: Request,
    profile_update: ProfileUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> User:
    """
    Update profile fields (full name, avatar URL) of the currently authenticated user.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        updated_user = await UserService.update_profile(db, current_user.id, profile_update)
        
        # Log Audit Log
        await AuditService.log_action(
            db=db,
            user_id=current_user.id,
            action="PROFILE_UPDATED",
            ip_address=ip_address,
            user_agent=user_agent
        )
        await db.commit()
        return updated_user
    except UserNotFoundException as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e)
        )
    except AuthServiceException as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )

@router.post("/change-password", status_code=status.HTTP_200_OK)
async def change_password(
    request: Request,
    payload: PasswordChangeRequest,
    refresh_token: str | None = Cookie(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> dict:
    """
    Change the password of the currently authenticated user.
    Checks correctness of the old password, validates complexity, and prevents recycling.
    Blacklists the active access token to force re-authentication or invalidate the token.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        await PasswordService.change_password(
            db=db,
            user_id=current_user.id,
            old_password=payload.old_password,
            new_password=payload.new_password
        )
        
        # Credentials changed: sign out every OTHER device (their refresh tokens are
        # revoked, so they cannot obtain new access tokens). This browser stays signed in.
        signed_out = await SessionService.revoke_other_sessions(db, current_user.id, refresh_token)

        # Blacklist the current active access token (since credentials changed)
        jti = getattr(request.state, "jti", None)
        token_exp = getattr(request.state, "token_exp", None)
        if jti and token_exp:
            from datetime import datetime, timezone
            now = int(datetime.now(timezone.utc).timestamp())
            remaining = token_exp - now
            if remaining > 0:
                await JWTBlacklist.blacklist_token(jti, remaining, redis=redis)

        # Log Audit Log
        await AuditService.log_action(
            db=db,
            user_id=current_user.id,
            action="PASSWORD_CHANGED",
            ip_address=ip_address,
            user_agent=user_agent
        )
        return {"message": "Password changed successfully.", "other_sessions_signed_out": signed_out}
    except NoPasswordSetException as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"code": "NO_PASSWORD_SET", "message": e.message})
    except (IncorrectPasswordException, SamePasswordException) as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except UserNotFoundException as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e)
        )
    except AuthServiceException as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.post("/me/delete-code", status_code=status.HTTP_204_NO_CONTENT)
async def send_delete_code(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> Response:
    """Email a 6-digit code (10 min, 5 attempts) that confirms account deletion for users without a password.
    Always 204, whether or not the user has a password. 3 per hour per user."""
    await RedisRateLimiter.check_rate_limit(
        request, "delete_code", limit=3, window_seconds=3600, redis=redis, subject=str(current_user.id))
    await DeletionCodeService.issue(db, current_user)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_account(
    request: Request,
    payload: DeleteAccountRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> Response:
    """
    Delete the authenticated user's account after re-checking the password. PII is erased, every session and refresh
    token ends, and one user.deleted event is queued in the same transaction. Access tokens already issued stay
    valid until they expire (at most ACCESS_TOKEN_EXPIRE_MINUTES) except this request's own, which is blacklisted;
    every service treats user.deleted as final.
    """
    await RedisRateLimiter.check_rate_limit(
        request, "delete_account", limit=5, redis=redis, subject=str(current_user.id))
    if current_user.password_hash is not None:
        confirmed = payload.password is not None and PasswordHasher.verify_or_dummy(
            current_user.password_hash, payload.password)
    else:
        confirmed = bool(payload.code) and await DeletionCodeService.consume(db, current_user.id, payload.code)
        if not confirmed:
            await db.commit()  # keep the attempt count / spent code even though we refuse
    if not confirmed:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Couldn't confirm it's you.")

    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    await AccountDeletionService.delete_account(db, current_user, ip_address, user_agent)
    await db.commit()  # the deletion and its event are durable before we answer

    jti = getattr(request.state, "jti", None)
    token_exp = getattr(request.state, "token_exp", None)
    if jti and token_exp:
        from datetime import datetime, timezone
        remaining = token_exp - int(datetime.now(timezone.utc).timestamp())
        if remaining > 0:
            await JWTBlacklist.blacklist_token(jti, remaining, redis=redis)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
