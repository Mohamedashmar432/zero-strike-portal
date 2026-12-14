"""Who can receive what: portal-health events are admin-only, everyone-events only go through a broadcast,
a portal-side scan failure shows members a generic line, and a refused recipient is not an outage.

Everything is synthetic; webhooks are stubbed by conftest and no email leaves the process.
"""

import asyncio
import smtplib
from pathlib import Path

import app
from app.core.config import settings
from app.core.notification_events import BY_KEY, EVENTS
from app.models.notification import Notification
from app.models.scan import Scan
from app.schemas.finding_review import ExemptionOut
from app.services import alert_service, email_service, notification_service
from app.services import cloud_scan_service as css
from tests.test_auth_flow import register_and_login
from tests.test_cloud_scan_service import _as_popen, _FakeCompleted
from tests.test_users import _admin_headers

NOTIF = "/api/v1/notifications"


def _h(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _setup_project(client, admin_email, member_email):
    admin = _admin_headers(client, email=admin_email)
    member = _h(register_and_login(client, email=member_email))
    project = client.post("/api/v1/projects", json={"name": "Placeholder Project"}, headers=admin).json()
    client.post(
        f"/api/v1/projects/{project['id']}/members",
        json={"email": member_email, "role": "collaborator"},
        headers=admin,
    )
    return admin, member, project


# --- catalog -----------------------------------------------------------------------------------


def test_every_portal_health_event_is_admin_audience():
    health = {e.key for e in EVENTS if e.portal_health}
    assert health >= {
        "scanner.unhealthy", "scanner.binary_missing", "scanner.download_failed",
        "advisories.feed_unreachable", "portal.error", "email.delivery_failed", "scan.portal_failure",
    }
    assert all(BY_KEY[k].audience == "admin" for k in health)


def test_audience_table_after_the_change():
    audience = {e.key: e.audience for e in EVENTS}
    assert audience["scan.failed"] == "project" and audience["scan.portal_failure"] == "admin"
    assert audience["broadcast.draft_created"] == "admin"
    assert audience["finding.extension_requested"] == "admin"
    assert audience["finding.risk_eta_set"] == "project"
    for key in ("portal.announcement", "scanner.version_published", "scan_engine.rule_pack_published"):
        assert audience[key] == "all" and BY_KEY[key].emailable
    assert BY_KEY["portal.announcement"].default_email and BY_KEY["scanner.version_published"].default_email
    assert not BY_KEY["scan_engine.rule_pack_published"].default_email
    assert not BY_KEY["email.delivery_failed"].emailable  # emailing about broken email is noise
    assert BY_KEY["scan.portal_failure"].emailable and BY_KEY["scan.portal_failure"].default_email
    assert BY_KEY["finding.risk_expiring"].label == "Risk acceptance ending"


def test_a_member_never_receives_a_portal_health_event(client, monkeypatch):
    admin, member, project = _setup_project(client, "na-admin1@zs.dev", "na-member1@zs.dev")
    emailed: list[str] = []
    project_alerts: list[str] = []

    async def fake_send(addresses, *a, **k):
        emailed.extend(addresses)

    async def fake_project_alert(*a, **k):
        project_alerts.append("x")

    monkeypatch.setattr(notification_service, "_send_emails", fake_send)
    monkeypatch.setattr(alert_service, "send_project_alert", fake_project_alert)

    async def run():
        for event in EVENTS:
            if event.portal_health:
                # Even carrying a project id the member belongs to.
                await notification_service.notify(event.key, project_id=project["id"], title=f"health {event.key}")

    asyncio.run(run())
    assert client.get(NOTIF, headers=member).json()["items"] == []
    assert "na-member1@zs.dev" not in emailed and project_alerts == []
    # Admins do get the in-app ones they subscribe to by default.
    admin_events = {i["event"] for i in client.get(NOTIF, headers=admin).json()["items"]}
    assert "scanner.unhealthy" in admin_events and "scan.portal_failure" in admin_events


def test_notify_refuses_an_all_users_event_and_inserts_nothing(client):
    _admin_headers(client, email="na-admin2@zs.dev")
    register_and_login(client, email="na-member2@zs.dev")

    async def run():
        out = []
        for key in ("portal.announcement", "scanner.version_published", "scan_engine.rule_pack_published"):
            out.append(await notification_service.notify(key, title="should go nowhere"))
        return out

    assert asyncio.run(run()) == [0, 0, 0]
    assert asyncio.run(Notification.find().count()) == 0


def test_only_the_broadcast_service_may_name_an_all_users_event():
    all_keys = [e.key for e in EVENTS if e.audience == "all"]
    allowed = {"notification_events.py", "broadcast_service.py"}
    offenders = []
    for path in Path(app.__file__).parent.rglob("*.py"):
        if path.name in allowed:
            continue
        text = path.read_text(encoding="utf-8")
        offenders += [f"{path.name}: {k}" for k in all_keys if f'"{k}"' in text or f"'{k}'" in text]
    assert offenders == []


def test_the_exemption_wire_contract_is_untouched():
    assert set(ExemptionOut.model_fields) == {"fingerprint", "file", "kind"}


# --- email classification and health ----------------------------------------------------------


def _email_alerts():
    return [n for n in asyncio.run(Notification.find().to_list()) if n.event == "email.delivery_failed"]


def test_a_refused_recipient_does_not_raise_the_outbound_email_alert(client, monkeypatch):
    _admin_headers(client, email="na-admin3@zs.dev")

    def refuse(*a, **k):
        raise smtplib.SMTPRecipientsRefused({"someone@example.test": (550, b"no such user")})

    monkeypatch.setattr(email_service, "send_email", refuse)
    asyncio.run(notification_service._send_emails(["someone@example.test"], "t", "b", None))
    assert _email_alerts() == []

    asyncio.run(notification_service.report_email_failure("signup decision", smtplib.SMTPRecipientsRefused({})))
    assert _email_alerts() == []
    # A 5xx to DATA that blames the mailbox is a refusal too; a 4xx is a transport problem.
    assert email_service.is_recipient_refusal(smtplib.SMTPDataError(553, b"bad mailbox"))
    assert not email_service.is_recipient_refusal(smtplib.SMTPDataError(451, b"try later"))


def test_an_auth_failure_does_raise_the_alert_for_admins_only(client, monkeypatch):
    admin = _admin_headers(client, email="na-admin4@zs.dev")
    member = _h(register_and_login(client, email="na-member4@zs.dev"))

    def broken(*a, **k):
        raise smtplib.SMTPAuthenticationError(535, b"rejected")

    monkeypatch.setattr(email_service, "send_email", broken)
    asyncio.run(notification_service._send_emails(["someone@example.test"], "t", "b", None))
    assert len(_email_alerts()) == 1
    assert [i["event"] for i in client.get(NOTIF, headers=admin).json()["items"]] == ["email.delivery_failed"]
    assert client.get(NOTIF, headers=member).json()["items"] == []


def test_a_project_mailbox_transport_failure_alerts_admins(client, monkeypatch):
    admin, member, project = _setup_project(client, "na-admin5@zs.dev", "na-member5@zs.dev")

    def broken(*a, **k):
        raise smtplib.SMTPServerDisconnected("gone")

    monkeypatch.setattr(email_service, "send_email", broken)
    asyncio.run(
        alert_service._safe_emails(
            ["owner@example.test"], "t", "b", None, project["id"], {"trigger": "scan_failed"}, None
        )
    )
    assert len(_email_alerts()) == 1
    assert client.get(NOTIF, headers=member).json()["items"] == []


def test_email_health_is_admin_only_and_tracks_the_last_send(client, monkeypatch):
    admin = _admin_headers(client, email="na-admin6@zs.dev")
    member = _h(register_and_login(client, email="na-member6@zs.dev"))
    monkeypatch.setitem(email_service.email_health, "last_success_at", None)
    monkeypatch.setitem(email_service.email_health, "last_failure_at", None)
    monkeypatch.setitem(email_service.email_health, "last_failure_type", None)

    assert client.get(f"{NOTIF}/preferences", headers=member).json()["email_health"] is None
    health = client.get(f"{NOTIF}/preferences", headers=admin).json()["email_health"]
    assert health == {"last_success_at": None, "last_failure_at": None, "last_failure_type": None}

    class FakeSMTP:
        fail: Exception | None = None

        def __init__(self, host, port, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, **k):
            pass

        def login(self, *a):
            pass

        def sendmail(self, *a):
            if FakeSMTP.fail:
                raise FakeSMTP.fail

    monkeypatch.setattr(settings, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(email_service.smtplib, "SMTP", FakeSMTP)
    email_service.send_email("a@example.test", "s", "t")
    FakeSMTP.fail = smtplib.SMTPRecipientsRefused({"a@example.test": (550, b"no")})
    try:
        email_service.send_email("a@example.test", "s", "t")
    except smtplib.SMTPRecipientsRefused:
        pass
    health = client.get(f"{NOTIF}/preferences", headers=admin).json()["email_health"]
    assert health["last_success_at"] and health["last_failure_at"]
    assert health["last_failure_type"] == "SMTPRecipientsRefused"
    assert "example.test" not in str(health)
    assert client.get(f"{NOTIF}/preferences", headers=member).json()["email_health"] is None


# --- portal-side scan failure ------------------------------------------------------------------


def test_a_portal_side_scan_failure_is_generic_for_members_and_detailed_for_admins(client, monkeypatch, tmp_path):
    admin, member, project = _setup_project(client, "na-admin7@zs.dev", "na-member7@zs.dev")
    monkeypatch.setattr(css.settings, "clone_workdir_path", str(tmp_path))
    monkeypatch.setattr(css, "validate_repo_url", lambda url: None)

    def fake_run(cmd, **kwargs):
        if cmd[0] == "git":
            return _FakeCompleted(0, b"", b"")
        raise FileNotFoundError(cmd[0])  # the scanner binary is missing

    monkeypatch.setattr(css.subprocess, "Popen", _as_popen(fake_run))

    async def run() -> str:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        scan = Scan(
            project_id=project["id"], scan_type="cloud", triggered_by="cloud", status="running",
            repo_url="https://github.com/example/repo", created_at=now, updated_at=now,
        )
        await scan.insert()
        await css.run_cloud_scan(str(scan.id))
        return str(scan.id)

    scan_id = asyncio.run(run())

    as_member = client.get(f"/api/v1/scans/{scan_id}", headers=member).json()
    as_admin = client.get(f"/api/v1/scans/{scan_id}", headers=admin).json()
    assert as_member["status"] == "failed" and as_member["error_message"] == css.PORTAL_FAILURE_MESSAGE
    assert as_member["admin_error_detail"] is None
    assert "not available on this server" in as_admin["admin_error_detail"]
    assert as_admin["error_message"] == css.PORTAL_FAILURE_MESSAGE
    for listing in (
        client.get(f"/api/v1/projects/{project['id']}/scans", headers=member).json()["items"][0],
    ):
        assert listing["admin_error_detail"] is None

    member_items = client.get(NOTIF, headers=member).json()["items"]
    assert [i["event"] for i in member_items] == ["scan.failed"]
    assert member_items[0]["body"] == css.PORTAL_FAILURE_MESSAGE
    assert "available on this server" not in str(member_items)

    admin_items = {i["event"]: i for i in client.get(NOTIF, headers=admin).json()["items"]}
    assert "scan.portal_failure" in admin_items
    assert "not available on this server" in admin_items["scan.portal_failure"]["body"]
    assert admin_items["scan.portal_failure"]["project_id"] is None  # never reachable by a project channel


def test_a_repository_side_scan_failure_keeps_its_own_message(client, monkeypatch, tmp_path):
    admin, member, project = _setup_project(client, "na-admin8@zs.dev", "na-member8@zs.dev")
    monkeypatch.setattr(css.settings, "clone_workdir_path", str(tmp_path))
    monkeypatch.setattr(css, "validate_repo_url", lambda url: None)
    monkeypatch.setattr(
        css.subprocess, "Popen", _as_popen(lambda cmd, **kw: _FakeCompleted(128, b"", b"fatal: repository not found"))
    )

    async def run() -> str:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        scan = Scan(
            project_id=project["id"], scan_type="cloud", triggered_by="cloud", status="running",
            repo_url="https://github.com/example/repo", created_at=now, updated_at=now,
        )
        await scan.insert()
        await css.run_cloud_scan(str(scan.id))
        return str(scan.id)

    scan_id = asyncio.run(run())
    body = client.get(f"/api/v1/scans/{scan_id}", headers=member).json()
    assert body["error_message"] != css.PORTAL_FAILURE_MESSAGE and "repository not found" in body["error_message"]
    assert body["admin_error_detail"] is None
    assert [i["event"] for i in client.get(NOTIF, headers=member).json()["items"]] == ["scan.failed"]
    assert "scan.portal_failure" not in {i["event"] for i in client.get(NOTIF, headers=admin).json()["items"]}
