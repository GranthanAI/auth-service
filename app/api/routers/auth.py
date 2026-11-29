from fastapi import APIRouter, Depends, HTTPException, status, Request, Response, Cookie
from sqlalchemy.ext.asyncio import AsyncSession
from redis.asyncio import Redis

from app.api.deps import get_db, get_redis
from app.security.jwt_manager import JWTManager
from app.cache.jwt_blacklist import JWTBlacklist
from app.api.schemas.user import UserResponse, UserCreate
from app.api.schemas.auth import (
    LoginRequest,
    TokenResponse,
    EmailVerifyRequest,
    ResendVerifyRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    GoogleSignInRequest,
    GoogleTokenResponse,
)
from app.services.user_service import UserService
from app.services.auth_service import AuthService
from app.services.verification_service import VerificationService
from app.services.password_reset_service import PasswordResetService
from app.services.audit_service import AuditService
from app.services.google_auth_service import GoogleAuthService
from app.security.google_verifier import GoogleTokenInvalid
from app.repositories.user_repository import UserRepository
from app.security.rate_limiter import RedisRateLimiter, client_ip as get_client_ip
from app.core.config import settings
from app.core.metrics import LOGINS, REFRESH, REGISTRATIONS
from app.cache.login_attempt_cache import LoginAttemptCache
from app.core.exceptions import (
    UserAlreadyExistsException,
    AuthServiceException,
    IncorrectPasswordException,
    InvalidTokenException,
    CompromiseDetectedException,
    UserNotFoundException,
    SamePasswordException
)

router = APIRouter(prefix="/auth", tags=["auth"])

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    request: Request,
    user_create: UserCreate,
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> UserResponse:
    """
    Onboard a new user profile using basic validations and encrypt credentials.
    Generates a verification OTP only when EMAIL_VERIFICATION_REQUIRED is true; otherwise the account is
    ACTIVE immediately.
    """
    # Rate limit check (5 attempts per minute)
    await RedisRateLimiter.check_rate_limit(request, "register", limit=5, redis=redis)
    
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        user = await UserService.register_user(db, user_create)
        
        # Verification code only when EMAIL_VERIFICATION_REQUIRED (otherwise the account is already ACTIVE)
        await VerificationService.on_registration(db, user.id)
        REGISTRATIONS.labels(method="password").inc()
        
        # Log Audit Log
        await AuditService.log_action(
            db=db,
            user_id=user.id,
            action="USER_REGISTERED",
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_dict={"email": user.email}
        )
        return user  # type: ignore
    except UserAlreadyExistsException as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(e)
        )
    except AuthServiceException as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )

@router.post("/login", response_model=TokenResponse)
async def login(
    response: Response,
    request: Request,
    login_payload: LoginRequest,
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> TokenResponse:
    """
    Log in a user. Verifies email/password credentials, logs the device session, 
    and sets a secure HttpOnly refresh token cookie.
    """
    # Rate limit check (5 attempts per minute)
    await RedisRateLimiter.check_rate_limit(request, "login", limit=5, redis=redis)

    # Brute force lockout check: per (client IP, email) with exponential backoff, plus a high per-email ceiling.
    client_ip = get_client_ip(request)
    remaining = await LoginAttemptCache.get_lockout_remaining(client_ip, login_payload.email, redis=redis)
    if remaining > 0:
        LOGINS.labels(method="password", outcome="locked").inc()
        minutes = max(1, -(-remaining // 60))
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is temporarily locked out due to multiple failed login attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}.",
            headers={"Retry-After": str(remaining)},
        )

    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        access_token, refresh_token, expires_in = await AuthService.login(
            db, login_payload, ip_address, user_agent
        )
        
        LOGINS.labels(method="password", outcome="success").inc()
        # Reset lockout attempts on successful login
        await LoginAttemptCache.reset(client_ip, login_payload.email, redis=redis)

        # Fetch user to log
        user = await UserRepository.get_by_email(db, login_payload.email)
        user_id = user.id if user else None
        
        # Log Audit Log
        await AuditService.log_action(
            db=db,
            user_id=user_id,
            action="USER_LOGGED_IN",
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Set refresh token cookie securely
        response.set_cookie(
            key="refresh_token",
            value=refresh_token,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
            max_age=30 * 24 * 60 * 60  # 30 days
        )
        return TokenResponse(access_token=access_token, expires_in=expires_in)
    except IncorrectPasswordException:
        LOGINS.labels(method="password", outcome="bad_credentials").inc()
        # Increment failed login attempts
        await LoginAttemptCache.record_failure(client_ip, login_payload.email, redis=redis)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password."
        )
    except AuthServiceException as e:
        LOGINS.labels(method="password", outcome="refused").inc()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )

@router.post("/google", response_model=GoogleTokenResponse)
async def google_sign_in(
    response: Response,
    request: Request,
    payload: GoogleSignInRequest,
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> GoogleTokenResponse:
    """
    Sign in with a Google Identity Services ID token (the frontend sends the credential and the nonce it gave Google).
    Verifies the token, finds / links / creates the user, then behaves exactly like a successful login.
    """
    if not settings.GOOGLE_SIGNIN_ENABLED:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    await RedisRateLimiter.check_rate_limit(request, "google_signin", limit=20, redis=redis)

    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        result = await GoogleAuthService.sign_in(db, payload.credential, payload.nonce, ip_address, user_agent)
    except GoogleTokenInvalid:
        LOGINS.labels(method="google", outcome="invalid_token").inc()
        await db.commit()  # keep the audit row; get_db rolls back when an exception propagates
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "GOOGLE_TOKEN_INVALID", "message": "Google sign-in failed."}
        )
    except AuthServiceException as e:
        LOGINS.labels(method="google", outcome="refused").inc()
        await db.commit()  # the refusal was audited
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    LOGINS.labels(method="google", outcome="success").inc()
    if result.is_new_user:
        REGISTRATIONS.labels(method="google").inc()
    response.set_cookie(
        key="refresh_token",
        value=result.refresh_token,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
        max_age=30 * 24 * 60 * 60  # 30 days
    )
    return GoogleTokenResponse(
        access_token=result.access_token, expires_in=result.expires_in, is_new_user=result.is_new_user)

@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(
    response: Response,
    request: Request,
    refresh_token: str | None = Cookie(None),
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> TokenResponse:
    """
    Rotate refresh tokens and issue a new access token (Refresh Token Rotation).
    If token reuse is detected, all user sessions are terminated for safety.
    """
    # Rate limit check (10 attempts per minute)
    await RedisRateLimiter.check_rate_limit(request, "refresh", limit=10, redis=redis)

    if not refresh_token:
        REFRESH.labels(outcome="missing").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token cookie."
        )
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        access_token, new_refresh_token, expires_in = await AuthService.refresh(
            db, refresh_token, ip_address, user_agent
        )
        
        REFRESH.labels(outcome="success").inc()
        # Set updated refresh token cookie
        response.set_cookie(
            key="refresh_token",
            value=new_refresh_token,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
            max_age=30 * 24 * 60 * 60
        )
        return TokenResponse(access_token=access_token, expires_in=expires_in)
    except InvalidTokenException as e:
        REFRESH.labels(outcome="invalid").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )
    except CompromiseDetectedException as e:
        REFRESH.labels(outcome="compromised").inc()
        # Clear token cookie to prevent infinite error loops
        response.delete_cookie(key="refresh_token", path="/")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )
    except AuthServiceException as e:
        REFRESH.labels(outcome="refused").inc()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )

@router.post("/logout")
async def logout(
    response: Response,
    request: Request,
    refresh_token: str | None = Cookie(None),
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> dict:
    """
    Revoke current refresh token, blacklist access token, and clear client cookies.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    # Blacklist current active access token (JWT) if present in headers
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ")[1]
        payload = JWTManager.decode_access_token(token)
        if payload:
            from datetime import datetime, timezone
            now = int(datetime.now(timezone.utc).timestamp())
            remaining = payload["exp"] - now
            if remaining > 0:
                await JWTBlacklist.blacklist_token(payload["jti"], remaining, redis=redis)

    if refresh_token:
        try:
            # Look up token to find user_id for logging logout
            from app.services.refresh_token_service import RefreshTokenService
            from app.repositories.refresh_token_repository import RefreshTokenRepository
            hashed_token = RefreshTokenService._hash_token(refresh_token)
            db_token = await RefreshTokenRepository.get_by_hash(db, hashed_token)
            user_id = db_token.user_id if db_token else None
            
            await AuthService.logout(db, refresh_token)
            
            if user_id:
                await AuditService.log_action(
                    db=db,
                    user_id=user_id,
                    action="USER_LOGGED_OUT",
                    ip_address=ip_address,
                    user_agent=user_agent
                )
        except Exception:
            pass
    # Clean cookie
    response.delete_cookie(key="refresh_token", path="/")
    return {"message": "Logged out successfully."}

@router.post("/verify-email")
async def verify_email(
    request: Request,
    payload: EmailVerifyRequest,
    db: AsyncSession = Depends(get_db)
) -> dict:
    """
    Verify the user's email address using the generated OTP code.
    Changes user status to ACTIVE on successful validation.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        await VerificationService.verify_email_code(db, payload.email, payload.code)
        
        # Log Audit Log
        user = await UserService.get_user_by_email(db, payload.email)
        await AuditService.log_action(
            db=db,
            user_id=user.id,
            action="EMAIL_VERIFIED",
            ip_address=ip_address,
            user_agent=user_agent
        )
        return {"message": "Email address verified successfully. Your account is now active."}
    except UserNotFoundException as e:
         raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except AuthServiceException as e:
         raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@router.post("/resend-verification")
async def resend_verification(
    request: Request,
    payload: ResendVerifyRequest,
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> dict:
    """
    Invalidate any active codes and issue a fresh 6-digit email verification OTP.
    """
    await RedisRateLimiter.check_rate_limit(
        request, "resend_verification", limit=settings.EMAIL_ENDPOINT_IP_LIMIT,
        window_seconds=settings.EMAIL_ENDPOINT_IP_WINDOW_SECONDS, redis=redis)
    await RedisRateLimiter.check_rate_limit(
        request, "resend_verification", limit=settings.EMAIL_ENDPOINT_EMAIL_LIMIT,
        window_seconds=settings.EMAIL_ENDPOINT_EMAIL_WINDOW_SECONDS, redis=redis, subject=payload.email)
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        user = await VerificationService.resend_verification(db, payload.email)

        if user:
            await AuditService.log_action(
                db=db,
                user_id=user.id,
                action="VERIFICATION_RESENT",
                ip_address=ip_address,
                user_agent=user_agent
            )
        # Same response whether or not the address has an account, so this cannot be used to enumerate users.
        return {"message": "If an account exists for that email and still needs verification, a new verification code has been sent."}
    except AuthServiceException as e:
         raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@router.post("/forgot-password")
async def forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db),
    redis: Redis | None = Depends(get_redis)
) -> dict:
    """
    Request a password reset link/token for the specified email.
    """
    await RedisRateLimiter.check_rate_limit(
        request, "forgot_password", limit=settings.EMAIL_ENDPOINT_IP_LIMIT,
        window_seconds=settings.EMAIL_ENDPOINT_IP_WINDOW_SECONDS, redis=redis)
    await RedisRateLimiter.check_rate_limit(
        request, "forgot_password", limit=settings.EMAIL_ENDPOINT_EMAIL_LIMIT,
        window_seconds=settings.EMAIL_ENDPOINT_EMAIL_WINDOW_SECONDS, redis=redis, subject=payload.email)
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        user = await PasswordResetService.request_password_reset(db, payload.email)

        if user:
            await AuditService.log_action(
                db=db,
                user_id=user.id,
                action="PASSWORD_RESET_REQUESTED",
                ip_address=ip_address,
                user_agent=user_agent
            )
        # Same response whether or not the address has an account, so this cannot be used to enumerate users.
        return {"message": "If an account exists for that email, a password reset link has been sent."}
    except AuthServiceException as e:
         raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@router.post("/reset-password")
async def reset_password(
    request: Request,
    payload: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db)
) -> dict:
    """
    Reset user password using a valid reset token.
    Force log out all active sessions on success.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    try:
        # Load user ID prior to resetting token invalidation
        hashed_token = PasswordResetService._hash_token(payload.token)
        from app.repositories.password_reset_repository import PasswordResetRepository
        active_reset = await PasswordResetRepository.get_active_token(db, hashed_token)
        user_id = active_reset.user_id if active_reset else None
        
        await PasswordResetService.reset_password(db, payload.token, payload.new_password)
        
        # Log Audit Log
        if user_id:
            await AuditService.log_action(
                db=db,
                user_id=user_id,
                action="PASSWORD_RESET_SUCCESSFUL",
                ip_address=ip_address,
                user_agent=user_agent
            )
        return {"message": "Password reset successfully. All active sessions have been logged out."}
    except SamePasswordException as e:
         raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except UserNotFoundException as e:
         raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except AuthServiceException as e:
         raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
