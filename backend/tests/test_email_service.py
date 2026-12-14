import app.services.email_service as email_service


class _FakeSMTP:
    """Stand-in for smtplib.SMTP — records constructor args and every call made on it."""

    instances: list["_FakeSMTP"] = []

    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.starttls_called = False
        self.starttls_context = None
        self.login_args = None
        self.sendmail_args = None
        _FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def starttls(self, context=None):
        self.starttls_called = True
        self.starttls_context = context

    def login(self, username, password):
        self.login_args = (username, password)

    def sendmail(self, from_addr, to_addrs, message):
        self.sendmail_args = (from_addr, to_addrs, message)


def _reset_fake_smtp(monkeypatch):
    _FakeSMTP.instances = []
    monkeypatch.setattr(email_service.smtplib, "SMTP", _FakeSMTP)


def test_send_email_noop_when_smtp_host_unset(monkeypatch, caplog):
    monkeypatch.setattr(email_service.settings, "smtp_host", "")
    _reset_fake_smtp(monkeypatch)

    with caplog.at_level("WARNING"):
        email_service.send_email("user@example.com", "Subject", "body text")

    assert _FakeSMTP.instances == []
    assert any("smtp" in r.message.lower() for r in caplog.records)


def test_send_email_connects_and_sends_with_tls_and_login(monkeypatch):
    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(email_service.settings, "smtp_port", 2525)
    monkeypatch.setattr(email_service.settings, "smtp_use_tls", True)
    monkeypatch.setattr(email_service.settings, "smtp_username", "svc-user")
    monkeypatch.setattr(email_service.settings, "smtp_password", "svc-pass")
    monkeypatch.setattr(email_service.settings, "smtp_from_address", "noreply@example.com")
    _reset_fake_smtp(monkeypatch)

    email_service.send_email("user@example.com", "Hi there", "plain body", "<p>html body</p>")

    assert len(_FakeSMTP.instances) == 1
    smtp = _FakeSMTP.instances[0]
    assert smtp.host == "smtp.example.com"
    assert smtp.port == 2525
    assert smtp.starttls_called is True
    # Explicit default context: certificate/hostname verification must not be left implicit.
    import ssl

    assert isinstance(smtp.starttls_context, ssl.SSLContext)
    assert smtp.starttls_context.verify_mode == ssl.CERT_REQUIRED
    assert smtp.login_args == ("svc-user", "svc-pass")
    from_addr, to_addrs, message = smtp.sendmail_args
    assert from_addr == "noreply@example.com"
    assert to_addrs == ["user@example.com"]
    assert "plain body" in message
    assert "html body" in message
    assert "Hi there" in message


def test_send_email_skips_starttls_when_tls_disabled(monkeypatch):
    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(email_service.settings, "smtp_use_tls", False)
    monkeypatch.setattr(email_service.settings, "smtp_username", "")
    monkeypatch.setattr(email_service.settings, "smtp_password", "")
    _reset_fake_smtp(monkeypatch)

    email_service.send_email("user@example.com", "Subject", "body")

    smtp = _FakeSMTP.instances[0]
    assert smtp.starttls_called is False


def test_send_email_skips_login_when_credentials_empty(monkeypatch):
    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(email_service.settings, "smtp_use_tls", False)
    monkeypatch.setattr(email_service.settings, "smtp_username", "")
    monkeypatch.setattr(email_service.settings, "smtp_password", "")
    _reset_fake_smtp(monkeypatch)

    email_service.send_email("user@example.com", "Subject", "body")

    smtp = _FakeSMTP.instances[0]
    assert smtp.login_args is None


def test_send_email_skips_login_when_only_username_set(monkeypatch):
    # Both username AND password must be non-empty to attempt login.
    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(email_service.settings, "smtp_use_tls", False)
    monkeypatch.setattr(email_service.settings, "smtp_username", "svc-user")
    monkeypatch.setattr(email_service.settings, "smtp_password", "")
    _reset_fake_smtp(monkeypatch)

    email_service.send_email("user@example.com", "Subject", "body")

    smtp = _FakeSMTP.instances[0]
    assert smtp.login_args is None


def test_send_email_text_only_gets_a_branded_html_part(monkeypatch):
    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(email_service.settings, "smtp_use_tls", False)
    monkeypatch.setattr(email_service.settings, "smtp_username", "")
    monkeypatch.setattr(email_service.settings, "smtp_password", "")
    _reset_fake_smtp(monkeypatch)

    email_service.send_email("user@example.com", "Subject", "plain <only> body\n\nhttps://p.example/x")

    _from_addr, _to_addrs, message = _FakeSMTP.instances[0].sendmail_args
    assert "plain <only> body" in message  # text part untouched
    assert "plain &lt;only&gt; body" in message  # html part escaped
    assert "<b>think</b>Shield" in message  # wrapped in the brand layout
    assert 'href="https://p.example/x"' in message and "Open thinkShield Portal" in message


def test_send_password_reset_email_includes_reset_url_in_both_bodies(monkeypatch):
    captured = {}

    def fake_send_email(to_address, subject, text_body, html_body=None):
        captured["to_address"] = to_address
        captured["subject"] = subject
        captured["text_body"] = text_body
        captured["html_body"] = html_body

    monkeypatch.setattr(email_service, "send_email", fake_send_email)

    reset_url = "https://portal.example.com/reset-password?token=abc123"
    email_service.send_password_reset_email("user@example.com", reset_url, ttl_minutes=30)

    assert captured["to_address"] == "user@example.com"
    assert captured["subject"]  # non-empty
    assert "password" in captured["subject"].lower()
    assert reset_url in captured["text_body"]
    assert reset_url in captured["html_body"]
    assert "30 minutes" in captured["text_body"]
    assert "30 minutes" in captured["html_body"]


def test_a_failing_smtp_send_logs_at_error_without_the_recipient_and_still_raises(monkeypatch):
    import smtplib

    import pytest
    import structlog

    class _Broken(_FakeSMTP):
        def sendmail(self, from_addr, to_addrs, message):
            raise smtplib.SMTPServerDisconnected("connection lost")

    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.invalid")
    monkeypatch.setattr(email_service.smtplib, "SMTP", _Broken)
    with structlog.testing.capture_logs() as logs, pytest.raises(smtplib.SMTPServerDisconnected):
        email_service.send_email("someone@example.com", "Subject", "body")
    (entry,) = [e for e in logs if e["event"] == "SMTP send failed"]
    assert entry["log_level"] == "error" and entry["error_type"] == "SMTPServerDisconnected"
    assert "someone@example.com" not in str(entry) and "exc_info" not in entry


def test_a_refused_recipient_is_logged_as_a_warning_so_it_does_not_page_developers(monkeypatch):
    """One bad mailbox is that address's problem, not a portal fault: WARNING (not ERROR), so it does
    not become a `portal.error` alert. It still raises, so the caller knows this send did not go."""
    import smtplib

    import pytest
    import structlog

    class _Refusing(_FakeSMTP):
        def sendmail(self, from_addr, to_addrs, message):
            raise smtplib.SMTPRecipientsRefused({to_addrs[0]: (550, b"no such user")})

    monkeypatch.setattr(email_service.settings, "smtp_host", "smtp.example.invalid")
    monkeypatch.setattr(email_service.smtplib, "SMTP", _Refusing)
    with structlog.testing.capture_logs() as logs, pytest.raises(smtplib.SMTPRecipientsRefused):
        email_service.send_email("someone@example.com", "Subject", "body")
    (entry,) = [e for e in logs if e["event"] == "SMTP send failed"]
    assert entry["log_level"] == "warning" and entry["error_type"] == "SMTPRecipientsRefused"
    assert "someone@example.com" not in str(entry)


def test_an_unset_smtp_host_stays_a_warning_not_an_error(monkeypatch):
    import structlog

    monkeypatch.setattr(email_service.settings, "smtp_host", "")
    with structlog.testing.capture_logs() as logs:
        email_service.send_email("someone@example.com", "Subject", "body")
    assert {e["log_level"] for e in logs} == {"warning"}
