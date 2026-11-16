"""Alert effectiveness: the two real-world failure paths (an unhandled exception through main.py's
catch-all handler, an SMTP failure in email_service) must reach notification routing as
`portal.error`. test_webhook_channels.py covers alert_rows() with synthetic rows; this drives the
real emitters through the real log sink. Nothing reaches the network."""

import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from app.core import log_sink
from app.core.config import settings
from app.services import email_service, notification_service


@pytest.fixture()
def routed(monkeypatch):
    calls: list[dict] = []

    async def fake_notify(event, **kwargs):
        calls.append({"event": event, **kwargs})
        return 0

    monkeypatch.setattr(notification_service, "notify", fake_notify)
    log_sink._drain()  # nothing queued by earlier tests
    return calls


def _wait_for(calls, predicate, timeout=6.0):
    """The lifespan flush task may drain the sink first; either way the alert lands in `calls`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        asyncio.run(log_sink.flush(alert=True))
        if any(predicate(c) for c in calls):
            return True
        time.sleep(0.1)
    return False


def test_unhandled_exception_reaches_portal_error_routing(client, routed):
    app = client.app

    @app.get("/__boom")
    async def boom():
        raise RuntimeError("synthetic failure for alert test")

    # No `with`: the fixture's client already ran the lifespan; this one only changes how a crash surfaces.
    lenient = TestClient(app, raise_server_exceptions=False)
    assert lenient.get("/__boom").status_code == 500
    assert _wait_for(routed, lambda x: x["event"] == "portal.error" and "unhandled exception" in x["title"])


def test_smtp_failure_reaches_portal_error_routing(client, routed, monkeypatch):
    import smtplib

    monkeypatch.setattr(settings, "smtp_host", "smtp.invalid")

    class BrokenSMTP:
        def __init__(self, *a, **k):
            raise smtplib.SMTPConnectError(421, "relay down")

    monkeypatch.setattr(email_service.smtplib, "SMTP", BrokenSMTP)
    with pytest.raises(smtplib.SMTPException):
        email_service.send_password_reset_email("user@example.invalid", "https://x.invalid/r", 30)
    assert _wait_for(routed, lambda x: x["event"] == "portal.error" and "SMTP send failed" in x["title"])
