"""Sentry: off without a DSN, and before_send strips personal data from a fake event."""
import json

from app.core import sentry as s

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlLXZhbHVl"
SHARE = "A" * 43


def fake_event():
    return {
        "message": "user a@b.com failed",
        "logentry": {"message": "doc text secret content", "formatted": "x"},
        "user": {"id": "u1", "email": "a@b.com", "ip_address": "1.2.3.4"},
        "request": {
            "url": f"http://gw/api/v1/shares/public/{SHARE}",
            "method": "POST",
            "query_string": "token=abc",
            "data": {"password": "hunter2"},
            "cookies": {"access_token": JWT},
            "headers": {"Authorization": f"Bearer {JWT}", "Cookie": "access_token=x", "X-Api-Key": "k", "Content-Type": "application/json"},
        },
        "exception": {"values": [{"type": "ValueError", "value": f"bad {JWT} for a@b.com pay_Abcdef123456 rzp_live_abcdefgh123 sk-abcdefghijklmnop1234"}]},
        "extra": {"otp": "123456", "invite_token": "t", "razorpay_payment_id": "pay_x", "api_key": "k", "code": "1", "keep": "ok"},
        "breadcrumbs": {"values": [{"message": "chat text", "data": {"document": "full text"}, "category": "log"}]},
    }


def test_before_send_strips_personal_data():
    out = s.sentry_before_send(fake_event())
    dumped = json.dumps(out)
    for leaked in ("a@b.com", JWT, SHARE, "hunter2", "abc", "123456", "hunter", "chat text", "full text", "doc text", "pay_Abcdef", "rzp_live", "sk-abc", "1.2.3.4"):
        assert leaked not in dumped, leaked
    assert out["user"] == {"id": "u1"}
    assert "data" not in out["request"] and "cookies" not in out["request"]
    assert out["request"]["headers"]["Authorization"] == s.REDACTED
    assert out["request"]["headers"]["Content-Type"] == "application/json"
    assert out["extra"]["keep"] == "ok"
    assert out["exception"]["values"][0]["type"] == "ValueError"


def test_init_without_a_dsn_does_nothing():
    assert s.init_sentry("", "production") is False


def test_init_with_a_dsn_sets_up_the_hook(monkeypatch):
    import sentry_sdk
    seen = {}
    monkeypatch.setattr(sentry_sdk, "init", lambda **kw: seen.update(kw))
    assert s.init_sentry("https://k@o0.ingest.sentry.io/1", "staging", "abc123") is True
    assert seen["before_send"] is s.sentry_before_send
    assert seen["traces_sample_rate"] == 0.05 and seen["release"] == "abc123" and seen["send_default_pii"] is False
