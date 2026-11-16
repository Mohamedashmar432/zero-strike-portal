"""Link-only alert emails (#32): tighten-only policy, and no attachment reaches send_email when it is on."""

import asyncio

import pytest

from app.core.config import settings
from app.services import alert_service, email_service, workspace_settings_service
from tests.test_alerts import _h, _project
from tests.test_auth_flow import register_and_login
from tests.test_risk_acknowledgement import _accept_both, _base, _batch, mailbox  # noqa: F401
from tests.test_finding_review import _setup
from tests.test_users import _admin_headers


def _set_workspace(client, admin, value):
    r = client.put("/api/v1/workspace-settings", json={"alert_emails_link_only": value}, headers=admin)
    assert r.status_code == 200 and r.json()["alert_emails_link_only"] is value


def _set_project(client, owner, pid, value):
    r = client.put(f"/api/v1/projects/{pid}/policy", json={"alert_emails_link_only": value}, headers=owner)
    assert r.status_code == 200, r.text
    return r.json()


def _policy(pid):
    async def go():
        project = await workspace_settings_service.load_project(pid)
        return (await workspace_settings_service.effective_alert_email_policy(project)).link_only

    return asyncio.run(go())


@pytest.mark.parametrize(
    "ws,proj,expected",
    [
        (False, None, False),  # default: unchanged
        (False, False, False),
        (False, True, True),  # project tightens
        (True, None, True),
        (True, False, True),  # project cannot loosen
        (True, True, True),
    ],
)
def test_policy_is_tighten_only(client, ws, proj, expected):
    admin = _admin_headers(client)
    owner = _h(register_and_login(client, email="lo-owner@zs.dev"))
    pid = _project(client, owner)
    _set_workspace(client, admin, ws)
    body = _set_project(client, owner, pid, proj)
    assert body["alert_emails_link_only"] is proj and body["effective_alert_emails_link_only"] is expected
    assert _policy(pid) is expected


def test_workspace_flag_is_admin_only(client):
    owner = _h(register_and_login(client, email="lo-nonadmin@zs.dev"))
    r = client.put("/api/v1/workspace-settings", json={"alert_emails_link_only": True}, headers=owner)
    assert r.status_code == 403


def _send_alert(monkeypatch, pid, scan_id="scan-1"):
    sent, rendered = [], []

    async def fake_pdf(sid):
        rendered.append(sid)
        return ("report.pdf", b"%PDF-1")

    monkeypatch.setattr(alert_service, "_render_pdf", fake_pdf)
    monkeypatch.setattr(
        alert_service.email_service,
        "send_email",
        lambda to, subject, text, html=None, attachments=None: sent.append((to, text, attachments)),
    )
    out = asyncio.run(alert_service._safe_emails(["a@x.io"], "T", "body", "/p/1", pid, {}, scan_id))
    assert out == "sent"
    return sent, rendered


@pytest.mark.parametrize(
    "ws,proj,attached",
    [(False, None, True), (True, None, False), (False, True, False), (True, False, False)],
)
def test_alert_email_attachment_follows_policy(client, monkeypatch, ws, proj, attached):
    admin = _admin_headers(client)
    owner = _h(register_and_login(client, email="lo-alert@zs.dev"))
    pid = _project(client, owner)
    _set_workspace(client, admin, ws)
    _set_project(client, owner, pid, proj)
    sent, rendered = _send_alert(monkeypatch, pid)
    assert len(sent) == 1
    to, text, attachments = sent[0]
    assert "/p/1" in text  # the link is always there
    if attached:
        assert attachments and rendered
    else:
        assert not attachments and not rendered  # not even rendered


def test_risk_acknowledgement_honours_link_only(client, mailbox, monkeypatch):  # noqa: F811
    member, admin, pid = _setup(client, "lo", required=False)
    _accept_both(client, member, pid)
    _set_workspace(client, admin, True)
    r = client.post(f"{_base(pid)}/risk-acknowledgements", json={}, headers=admin)
    assert r.status_code == 201, r.text
    assert [x["delivery"] for x in r.json()["recipients"]] == ["sent"]
    mail = mailbox[0]
    assert mail["attachments"] == []
    assert "/acknowledge-risk#token=" in mail["text"] and "attached" not in mail["text"]


def test_risk_acknowledgement_default_still_attaches(client, mailbox):  # noqa: F811
    member, admin, pid = _setup(client, "lo2", required=False)
    _accept_both(client, member, pid)
    r = client.post(f"{_base(pid)}/risk-acknowledgements", json={}, headers=admin)
    assert r.status_code == 201
    assert len(mailbox[0]["attachments"]) == 2


def test_link_only_does_not_change_not_configured(client, monkeypatch):
    assert settings.smtp_host == ""
    member, admin, pid = _setup(client, "lo3", required=False)
    _accept_both(client, member, pid)
    _set_workspace(client, admin, True)
    r = client.post(f"{_base(pid)}/risk-acknowledgements", json={}, headers=admin)
    assert [x["delivery"] for x in r.json()["recipients"]] == ["not_configured"]
    assert email_service  # imported for parity with the other email tests
