"""Sentry error reporting with personal data stripped (billing-service's idea, adapted to this layout).

`init_sentry` does nothing without a DSN. `sentry_before_send` runs on every event: it removes request bodies, cookies and
Authorization headers, blanks any key named like a secret/message/content/email, and masks e-mail addresses, JWTs,
Razorpay ids, share/invite tokens and API keys that appear inside strings."""
import re
from collections.abc import Mapping
from typing import Any

REDACTED = "[redacted]"

# A key is sensitive when its lower-cased name contains one of these words.
_SENSITIVE_KEY = re.compile(
    r"key|token|secret|passw|credential|otp|code|authorization|cookie|session|email|jwt|bearer|razorpay|rzp|invite|share"
    r"|message|content|body|document|prompt|signature"
)
_KEY_ALLOWED = frozenset({"status_code", "content-type", "content_type", "content-length", "content_length"})

_PATTERNS = (
    re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),                       # e-mail address
    re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*"),                    # JWT
    re.compile(r"(?i)bearer\s+\S+"),                                                         # Authorization value
    re.compile(r"\b(?:rzp_(?:live|test)_|pay_|order_|rfnd_|sub_|cust_|plan_|inv_|acc_|qr_|pl_)[A-Za-z0-9]{6,}"),  # Razorpay ids
    re.compile(r"\b(?:sk|pk|rk|AIza|xox[abp])[-_][A-Za-z0-9_\-]{16,}"),                     # API keys
    re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"),                 # share / invite tokens (43 base64url)
)


def _scrub_string(value: str) -> str:
    for pattern in _PATTERNS:
        value = pattern.sub(REDACTED, value)
    return value


def redact(value: Any) -> Any:
    """A copy of `value` with sensitive keys blanked and secrets masked inside strings."""
    if isinstance(value, Mapping):
        out = {}
        for k, v in value.items():
            name = str(k).lower()
            out[k] = REDACTED if name not in _KEY_ALLOWED and _SENSITIVE_KEY.search(name) else redact(v)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _scrub_string(value)
    return value


def sentry_before_send(event: dict[str, Any], hint: Any = None) -> dict[str, Any] | None:
    request = event.get("request")
    if isinstance(request, dict):
        for dropped in ("data", "cookies", "query_string"):
            request.pop(dropped, None)
    user = event.get("user")
    if isinstance(user, dict):
        event["user"] = {"id": user["id"]} if user.get("id") else {}
    result: dict[str, Any] = redact(event)
    return result


def init_sentry(dsn: str, environment: str, release: str = "", traces_sample_rate: float = 0.05) -> bool:
    """Start Sentry. A no-op (returns False) without a DSN."""
    if not dsn:
        return False
    import sentry_sdk

    sentry_sdk.init(
        dsn=dsn,
        environment=environment,
        release=release or None,
        traces_sample_rate=traces_sample_rate,
        send_default_pii=False,
        before_send=sentry_before_send,
    )
    return True


def init_sentry_from_settings(settings) -> bool:
    return init_sentry(settings.SENTRY_DSN, settings.SENTRY_ENVIRONMENT or settings.ENVIRONMENT, settings.SENTRY_RELEASE)
