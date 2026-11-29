"""Verification of a Google Identity Services ID token.

PyJWT's PyJWKClient against Google's JWKS rather than google-auth: PyJWT[crypto] is already a dependency (no new package),
PyJWKClient caches the key set, and every check (signature, exp, aud, iss) is explicit and testable offline. google-auth's
verify_oauth2_token would add a dependency plus the `requests` transport for the same result."""
import asyncio
import hmac
import logging

import jwt
from jwt import PyJWKClient

from app.core.config import settings

logger = logging.getLogger("app.security.google_verifier")

GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")


class GoogleTokenInvalid(Exception):
    """Any verification failure. `reason` is for logs and audit only; it must never reach the client."""
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class GoogleTokenVerifier:
    _client: PyJWKClient | None = None

    @classmethod
    def _signing_key(cls, credential: str):
        """Blocking: fetches (and caches for an hour) Google's keys. Tests replace this method."""
        if cls._client is None:
            cls._client = PyJWKClient(GOOGLE_JWKS_URL, cache_keys=True, lifespan=3600, timeout=5)
        return cls._client.get_signing_key_from_jwt(credential).key

    @classmethod
    async def verify(cls, credential: str, nonce: str) -> dict:
        try:
            key = await asyncio.to_thread(cls._signing_key, credential)
        except Exception as e:  # malformed token, unknown kid, JWKS unreachable
            raise GoogleTokenInvalid(f"signing key: {type(e).__name__}")
        try:
            claims = jwt.decode(
                credential, key, algorithms=["RS256"], audience=settings.google_client_id_list,
                options={"require": ["exp", "iss", "aud", "sub"]}, leeway=10,
            )
        except jwt.PyJWTError as e:
            raise GoogleTokenInvalid(f"decode: {type(e).__name__}")
        if claims.get("iss") not in GOOGLE_ISSUERS:
            raise GoogleTokenInvalid("iss")
        if claims.get("email_verified") not in (True, "true"):
            raise GoogleTokenInvalid("email_verified")
        if not isinstance(claims.get("email"), str) or not claims["email"].strip() or not isinstance(claims["sub"], str):
            raise GoogleTokenInvalid("missing email or sub")
        token_nonce = claims.get("nonce")
        if not nonce or not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce.encode(), nonce.encode()):
            raise GoogleTokenInvalid("nonce")
        return claims
