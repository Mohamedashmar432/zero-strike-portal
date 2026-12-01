"""The admin kill switch for the user MCP (WorkspaceSettings.user_mcp_enabled), and the fingerprint
carried into the risk-acceptance CSV/PDF."""

from datetime import datetime, timezone

from app.models.risk_acknowledgement import AckItem
from app.services import pdf_report_service, risk_acknowledgement_service
from app.services.mcp_oauth_service import MCP_MAINTENANCE_MESSAGE
from tests.test_mcp_oauth import _admin_user, _authorize, _connect, _pkce, _register, _request_id, _rpc, _user


def _set(client, headers, on: bool):
    r = client.put("/api/v1/workspace-settings", json={"user_mcp_enabled": on}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["user_mcp_enabled"] is on


def _consent(client, headers):
    reg = _register(client)
    _, challenge = _pkce()
    rid = _request_id(_authorize(client, reg, challenge))
    return client.get(f"/api/v1/oauth/requests/{rid}", headers=headers)


def test_off_by_default_members_get_maintenance_admins_do_not(client):
    member = _user(client, "member@zerostrike.dev")
    admin = _admin_user(client, "admin@zerostrike.dev")
    assert client.get("/api/v1/workspace-settings", headers=member).json()["user_mcp_enabled"] is False

    r = _consent(client, member)
    assert r.status_code == 503
    assert r.json()["detail"] == MCP_MAINTENANCE_MESSAGE
    assert _consent(client, admin).status_code == 200


def test_switching_off_cuts_existing_member_tokens_and_spares_admins(client):
    admin = _admin_user(client, "admin@zerostrike.dev")
    member = _user(client, "member@zerostrike.dev")
    _set(client, admin, True)
    _, member_tokens = _connect(client, member)
    _, admin_tokens = _connect(client, admin)
    assert _rpc(client, member_tokens["access_token"], "tools/list").status_code == 200

    _set(client, admin, False)
    r = _rpc(client, member_tokens["access_token"], "tools/list")
    assert r.status_code == 503
    assert r.json()["error_description"] == MCP_MAINTENANCE_MESSAGE
    assert _rpc(client, admin_tokens["access_token"], "tools/list").status_code == 200

    _set(client, admin, True)
    assert _rpc(client, member_tokens["access_token"], "tools/list").status_code == 200


def test_only_an_admin_can_flip_the_switch(client):
    member = _user(client, "member@zerostrike.dev")
    r = client.put("/api/v1/workspace-settings", json={"user_mcp_enabled": True}, headers=member)
    assert r.status_code == 403


def test_risk_acceptance_csv_and_pdf_carry_the_fingerprint():
    item = AckItem(
        vulnerability_id="v1",
        fingerprint="fp-abc123def456",
        file_path="src/app.py",
        requested_by_user_id="u1",
        requested_at=datetime.now(timezone.utc),
        comment="Compensated by a WAF rule and network isolation in production",
    )
    csv_text = risk_acknowledgement_service.render_csv([item]).decode("utf-8-sig")
    assert csv_text.splitlines()[0].split(",")[5] == "Fingerprint"
    assert "fp-abc123def456" in csv_text
    assert "fp-abc123def456" in pdf_report_service.render_risk_acceptance_html("Alpha", [item])
