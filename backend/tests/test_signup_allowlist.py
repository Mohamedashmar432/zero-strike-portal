import asyncio

import pytest

from app.core.config import settings
from app.models.workspace_settings import WorkspaceSettings
from app.services.auth_service import NOT_ALLOWED_DETAIL, is_email_allowed
from tests.test_users import _admin_headers

from tests.test_auth_flow import register_and_login

URL = "/api/v1/workspace-settings"


def _set(domains, emails):
    async def go():
        ws = await WorkspaceSettings.find_one()
        if ws is None:
            ws = WorkspaceSettings()
            await ws.insert()
        ws.signup_allowed_domains = domains
        ws.signup_allowed_emails = emails
        await ws.save()

    asyncio.run(go())


def _reg(client, email):
    return client.post("/api/v1/auth/register", json={"email": email, "password": "hunter2pass", "name": "U"})


def test_rule_four_states_and_case():
    assert is_email_allowed("a@x.com", [], [])
    assert is_email_allowed("a@X.com", ["x.com"], [])
    assert not is_email_allowed("a@y.com", ["x.com"], [])
    assert is_email_allowed("Bob@Y.com", [], ["bob@y.com"])
    assert not is_email_allowed("eve@y.com", [], ["bob@y.com"])  # emails-only never opens the portal
    assert is_email_allowed("bob@y.com", ["x.com"], ["BOB@y.com"])
    assert not is_email_allowed("eve@y.com", ["x.com"], ["bob@y.com"])


def test_register_via_domain_and_refusal(client):
    _set(["corp.io"], [])
    assert _reg(client, "a@corp.io").status_code == 201
    r = _reg(client, "a@other.net")
    assert r.status_code == 422
    assert "corp.io" not in r.json()["detail"]


def test_register_via_individual_email_and_message_hides_list(client):
    _set(["corp.io"], ["vip@other.net"])
    assert _reg(client, "vip@other.net").status_code == 201
    r = _reg(client, "nobody@other.net")
    assert r.status_code == 422
    assert "vip@other.net" not in r.text


def test_open_when_both_empty(client):
    _set([], [])
    assert _reg(client, "anyone@anywhere.org").status_code == 201


def test_only_emails_mode(client):
    _set([], ["vip@other.net"])
    assert _reg(client, "vip@other.net").status_code == 201
    r = _reg(client, "x@corp.io")
    assert r.status_code == 422
    assert r.json()["detail"] == NOT_ALLOWED_DETAIL
    assert "vip@other.net" not in r.text


def test_none_falls_back_to_env_default(client, monkeypatch):
    monkeypatch.setattr(settings, "signup_allowed_email_domains", ["default.org"])
    _set(None, [])
    assert _reg(client, "a@default.org").status_code == 201
    assert _reg(client, "a@other.net").status_code == 422


def test_invite_honours_allowlist(client):
    owner = register_and_login(client, email="owner@zerostrike.dev")
    h = {"Authorization": f"Bearer {owner['access_token']}"}
    p = client.post("/api/v1/projects", json={"name": "P", "description": ""}, headers=h).json()
    _set(["corp.io"], ["vip@other.net"])
    bad = client.post(f"/api/v1/projects/{p['id']}/members", json={"email": "x@other.net"}, headers=h)
    assert bad.status_code == 422
    ok = client.post(f"/api/v1/projects/{p['id']}/members", json={"email": "vip@other.net"}, headers=h)
    assert ok.status_code == 201


def test_admin_update_normalises_and_exposes(client):
    h = _admin_headers(client)
    r = client.put(
        URL,
        json={"signup_allowed_domains": [" @Corp.io ", "corp.io", "b.io"],
              "signup_allowed_emails": ["Vip@Other.net", "vip@other.net"]},
        headers=h,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["signup_allowed_domains"] == ["corp.io", "b.io"]
    assert body["signup_allowed_emails"] == ["vip@other.net"]
    assert body["signup_allowed_domains_is_default"] is False


def test_default_is_reported(client):
    h = _admin_headers(client)
    body = client.get(URL, headers=h).json()
    assert body["signup_allowed_domains_is_default"] is True
    assert body["signup_allowed_domains"] == settings.signup_allowed_email_domains


@pytest.mark.parametrize("domains", [["nodot"], ["-a.com"], ["a-.com"], ["a b.com"], ["a..com"]])
def test_bad_domain_422(client, domains):
    h = _admin_headers(client)
    r = client.put(URL, json={"signup_allowed_domains": domains}, headers=h)
    assert r.status_code == 422
    assert domains[0] in r.text


def test_bad_email_422(client):
    h = _admin_headers(client)
    r = client.put(URL, json={"signup_allowed_emails": ["not-an-email"]}, headers=h)
    assert r.status_code == 422
    assert "not-an-email" in r.text


def test_caps(client):
    h = _admin_headers(client)
    assert client.put(URL, json={"signup_allowed_domains": [f"d{i}.com" for i in range(101)]}, headers=h).status_code == 422
    assert client.put(URL, json={"signup_allowed_emails": [f"u{i}@x.com" for i in range(501)]}, headers=h).status_code == 422
    assert client.put(URL, json={"signup_allowed_emails": [f"u{i}@x.com" for i in range(500)]}, headers=h).status_code == 200


def test_non_admin_forbidden(client):
    t = register_and_login(client, email="plain@zerostrike.dev")
    h = {"Authorization": f"Bearer {t['access_token']}"}
    assert client.put(URL, json={"signup_allowed_emails": ["a@b.com"]}, headers=h).status_code == 403


def test_allowlist_is_visible_to_admins_only(client):
    _set(["zerostrike.dev"], ["vip@example.org"])
    t = register_and_login(client, email="reader@zerostrike.dev")
    member = client.get(URL, headers={"Authorization": f"Bearer {t['access_token']}"})
    assert member.status_code == 200 and "vip@example.org" not in member.text
    body = member.json()
    assert body["signup_allowed_domains"] is None and body["signup_allowed_emails"] is None
    assert body["signup_allowed_domains_is_default"] is None
    admin = client.get(URL, headers=_admin_headers(client)).json()
    assert admin["signup_allowed_domains"] == ["zerostrike.dev"] and admin["signup_allowed_emails"] == ["vip@example.org"]
