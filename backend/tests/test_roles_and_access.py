"""Viewer project role, Auditor portal role and the per-project access report (ticket #39,
docs/ROLES_AND_ACCESS.md)."""

import asyncio
import json
from datetime import datetime, timezone

import pytest

from app.main import create_app
from app.models.ai_fix_proposal import AIFixProposal
from app.models.api_key import ApiKey
from app.models.audit_log import AuditLog
from app.models.project_member import ProjectMember
from app.models.project_repo import ProjectRepo
from app.models.risk_acknowledgement import RiskAcknowledgementBatch
from app.models.user import User
from app.models.vulnerability import Vulnerability
from tests._route_access import classify, is_scoped, iter_api_routes, viewer_allowed
from tests.test_auth_flow import register_and_login
from tests.test_mcp import _admin, _issue
from tests.test_mcp import _rpc as mcp_admin_rpc
from tests.test_mcp_oauth import _call as mcp_call
from tests.test_mcp_oauth import _connect, _seed, _vuln_id
from tests.test_mcp_oauth import _project as _mcp_project
from tests.test_users import _promote_to_admin

API = "/api/v1"


def _run(coro):
    return asyncio.run(coro)


def _login(client, email):
    r = client.post(f"{API}/auth/login", json={"email": email, "password": "hunter2pass"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _user(client, email):
    register_and_login(client, email=email)
    return _login(client, email)


def _set_role(email, role):
    async def go():
        u = await User.find_one(User.email == email)
        u.role = role
        await u.save()

    _run(go())


def _invite(client, owner, project_id, email, role=None):
    body = {"email": email, **({"role": role} if role else {})}
    r = client.post(f"{API}/projects/{project_id}/members", json=body, headers=owner)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture()
def world(client):
    """An owner's project with a collaborator and a viewer already members, plus seeded scan data."""
    owner = _user(client, "ra-owner@zerostrike.dev")
    collab = _user(client, "ra-collab@zerostrike.dev")
    viewer = _user(client, "ra-viewer@zerostrike.dev")
    project = client.post(f"{API}/projects", json={"name": "Roles"}, headers=owner).json()
    pid = project["id"]
    collab_member = _invite(client, owner, pid, "ra-collab@zerostrike.dev")
    _invite(client, owner, pid, "ra-viewer@zerostrike.dev", role="viewer")
    scan_id, finding_id = _seed(pid)
    return dict(owner=owner, collab=collab, viewer=viewer, pid=pid, scan_id=scan_id, finding_id=finding_id,
                vuln_id=_vuln_id(pid), collab_member_id=collab_member["id"])


# --- invites -------------------------------------------------------------------------------------


def test_invite_as_viewer_and_default_role(client, world):
    members = client.get(f"{API}/projects/{world['pid']}/members", headers=world["owner"]).json()
    roles = {m["invited_email"]: m["role"] for m in members}
    assert roles["ra-viewer@zerostrike.dev"] == "viewer"
    assert roles["ra-collab@zerostrike.dev"] == "collaborator"  # omitted role stays collaborator


def test_owner_is_not_invitable_and_pending_viewer_invite_keeps_role_and_claim_token(client, world):
    r = client.post(f"{API}/projects/{world['pid']}/members",
                    json={"email": "x@zerostrike.dev", "role": "owner"}, headers=world["owner"])
    assert r.status_code == 422
    body = _invite(client, world["owner"], world["pid"], "later-viewer@zerostrike.dev", role="viewer")
    assert body["status"] == "pending" and body["role"] == "viewer"
    row = _run(ProjectMember.find_one(ProjectMember.invited_email == "later-viewer@zerostrike.dev"))
    assert row.invite_token_hash  # claim-token rule untouched


def test_role_route_moves_a_member_between_viewer_and_collaborator(client, world):
    members = client.get(f"{API}/projects/{world['pid']}/members", headers=world["owner"]).json()
    mid = next(m["id"] for m in members if m["role"] == "viewer")
    url = f"{API}/projects/{world['pid']}/members/{mid}"
    r = client.patch(url, json={"role": "collaborator"}, headers=world["owner"])
    assert r.status_code == 200 and r.json()["role"] == "collaborator"
    assert client.patch(url, json={"role": "viewer"}, headers=world["owner"]).json()["role"] == "viewer"


# --- viewer: read yes, write no ------------------------------------------------------------------


def test_viewer_reads_but_cannot_touch_api_keys_or_members(client, world):
    v, pid = world["viewer"], world["pid"]
    assert client.get(f"{API}/projects/{pid}", headers=v).status_code == 200
    assert client.get(f"{API}/projects/{pid}/members", headers=v).status_code == 200
    assert client.get(f"{API}/scans/{world['scan_id']}", headers=v).status_code == 200
    assert client.get(f"{API}/projects/{pid}/vulnerabilities", headers=v).status_code == 200
    # API key metadata is withheld from viewers even on GET.
    assert client.get(f"{API}/apikeys", params={"project_id": pid}, headers=v).status_code == 403
    assert client.post(f"{API}/apikeys", json={"project_id": pid, "label": "k", "expires_in_days": 30}, headers=v).status_code == 403
    assert client.post(f"{API}/projects/{pid}/members", json={"email": "z@zerostrike.dev"}, headers=v
                       ).status_code == 403


def test_viewer_can_leave_but_not_remove_others(client, world):
    pid = world["pid"]
    members = client.get(f"{API}/projects/{pid}/members", headers=world["owner"]).json()
    mine = next(m["id"] for m in members if m["role"] == "viewer")
    assert client.delete(f"{API}/projects/{pid}/members/{world['collab_member_id']}",
                         headers=world["viewer"]).status_code == 403
    assert client.delete(f"{API}/projects/{pid}/members/{mine}", headers=world["viewer"]).status_code == 204


def test_viewer_cannot_be_assigned_findings(client, world):
    viewer_id = str(_run(User.find_one(User.email == "ra-viewer@zerostrike.dev")).id)
    r = client.patch(f"{API}/projects/{world['pid']}/vulnerabilities/{world['vuln_id']}/assignment",
                     json={"assignee_user_id": viewer_id}, headers=world["owner"])
    assert r.status_code == 400


def _seed_extra(w):
    async def go():
        now = datetime.now(timezone.utc)
        proposal = AIFixProposal(finding_id=w["finding_id"], scan_id=w["scan_id"], project_id=w["pid"])
        await proposal.insert()
        repo = ProjectRepo(project_id=w["pid"], provider="github", organization="o", repo_full_name="o/r",
                           clone_url="https://github.com/o/r.git", selected_branch="main",
                           created_by="x", created_at=now, updated_at=now)
        await repo.insert()
        batch = RiskAcknowledgementBatch(project_id=w["pid"], created_by_user_id="x")
        await batch.insert()
        return str(proposal.id), str(repo.id), str(batch.id)

    return _run(go())


def _mutating_member_routes(w, proposal_id, repo_id, batch_id):
    p, s, f, v = w["pid"], w["scan_id"], w["finding_id"], w["vuln_id"]
    return [
        ("POST", f"/projects/{p}/scans", {"scan_type": "cloud", "repo_url": "https://github.com/o/r.git"}),
        ("POST", f"/projects/{p}/repos/{repo_id}/sync", {}),
        ("POST", f"/projects/{p}/repos/{repo_id}/pr-status/refresh", None),
        ("POST", f"/projects/{p}/compliance-audits", {}),
        ("POST", f"/projects/{p}/vulnerabilities/bulk", {"ids": [v], "action": "assign", "assignee_user_id": None}),
        ("PATCH", f"/projects/{p}/vulnerabilities/{v}/status", {"status": "open"}),
        ("PATCH", f"/projects/{p}/vulnerabilities/{v}/assignment", {"assignee_user_id": None}),
        ("POST", f"/projects/{p}/risk-acknowledgements/{batch_id}/acknowledge", None),
        ("DELETE", f"/projects/{p}/members/{w['collab_member_id']}", None),
        ("POST", f"/scans/{s}/ai-analysis", {}),
        ("POST", f"/scans/{s}/auto-fix", {}),
        ("POST", f"/scans/{s}/auto-fix/quota/requests", {"requested_additional": 5, "reason": "need more"}),
        ("POST", f"/scans/{s}/auto-fix/approve-batch", {"proposal_ids": [proposal_id]}),
        ("POST", f"/findings/{f}/ai-analysis", {}),
        ("POST", f"/findings/{f}/auto-fix", {}),
        ("POST", f"/findings/{f}/comments", {"body": "hello"}),
        ("POST", f"/fix-proposals/{proposal_id}/dismiss", {}),
        ("POST", f"/fix-proposals/{proposal_id}/ask", {"question": "why?"}),
        ("POST", f"/fix-proposals/{proposal_id}/revise", {"instruction": "shorter"}),
    ]


def test_viewer_is_refused_on_every_mutating_member_route(client, world):
    """Table-driven over the 19 member-guarded mutating routes: the viewer gets 403 on each, a collaborator
    gets anything but 403 (so the refusal is the role, not a malformed request)."""
    proposal_id, repo_id, batch_id = _seed_extra(world)
    rows = _mutating_member_routes(world, proposal_id, repo_id, batch_id)
    assert len(rows) == 19
    for method, path, body in rows:
        kw = {"json": body} if body is not None else {}
        rv = client.request(method, f"{API}{path}", headers=world["viewer"], **kw)
        assert rv.status_code == 403, (method, path, rv.status_code, rv.text[:200])
        if "/members/" in path or path.endswith(("/acknowledge", "/approve-batch")):
            continue  # refused for collaborators by design too (owner/admin only), so no signal here
        rc = client.request(method, f"{API}{path}", headers=world["collab"], **kw)
        assert rc.status_code != 403, (method, path, rc.status_code, rc.text[:200])


# --- completeness guard --------------------------------------------------------------------------

# Mutating routes that are deliberately not project access decisions: sign-in, a user's own data, the
# public token-carrying links, or creating a project (any signed-in non-auditor).
NON_PROJECT_MUTATIONS = (
    "/auth/", "/users/me", "/apikeys/validate", "/connections/", "/repo-credentials", "/repo-lookup",
    "/oauth/", "/risk-acknowledgements/lookup", "/risk-acknowledgements/acknowledge", "/notifications/",
)
NON_PROJECT_EXACT = {("POST", "/projects")}


def test_every_mutating_route_has_an_access_decision():
    """Fails when a new POST/PUT/PATCH/DELETE route has no recognisable guard (require_member,
    require_owner_or_admin, require_admin, an API key, ...). Add the guard, or, if the route truly is not
    project data, add it to NON_PROJECT_* above with a reason. require_member is default-deny for viewers,
    so a project route that uses it cannot admit a viewer by accident."""
    undecided = []
    for r in iter_api_routes(create_app().routes):
        for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
            if classify(r) != "UNCLASSIFIED":
                continue
            if m == "GET" or (m, r.path) in NON_PROJECT_EXACT or r.path.startswith(NON_PROJECT_MUTATIONS):
                continue
            undecided.append((m, r.path))
    assert not undecided, f"routes without an access decision: {undecided}"


def test_scoped_get_routes_also_have_a_decision():
    undecided = [r.path for r in iter_api_routes(create_app().routes)
                 if is_scoped(r) and classify(r) == "UNCLASSIFIED" and "GET" not in r.methods]
    assert not undecided


def test_viewer_policy_matches_the_classification():
    assert viewer_allowed("member", "GET") and not viewer_allowed("member", "POST")
    assert not viewer_allowed("owner_or_admin", "GET") and not viewer_allowed("member_no_viewer", "GET")
    labels = {classify(r) for r in iter_api_routes(create_app().routes)}
    assert {"member", "owner_or_admin", "admin", "member_no_viewer", "member_or_auditor"} <= labels


def test_require_member_is_default_deny_outside_a_request(client, world):
    from fastapi import HTTPException

    from app.services import project_service

    viewer = _run(User.find_one(User.email == "ra-viewer@zerostrike.dev"))
    collab = _run(User.find_one(User.email == "ra-collab@zerostrike.dev"))

    async def go():
        assert await project_service.require_member(world["pid"], collab) == "collaborator"
        with pytest.raises(HTTPException) as e:  # no request bound: not known to be a read
            await project_service.require_member(world["pid"], viewer)
        assert e.value.status_code == 403
        assert await project_service.require_member(world["pid"], viewer, allow_viewer=True) == "viewer"

    _run(go())


# --- user MCP ------------------------------------------------------------------------------------


def test_viewer_cannot_mark_false_positive_over_user_mcp(client):
    owner = _user(client, "mcp-ra-owner@zerostrike.dev")
    viewer = _user(client, "mcp-ra-viewer@zerostrike.dev")
    from app.services import workspace_settings_service  # the user MCP kill switch is off by default

    _run(workspace_settings_service.update_workspace_settings(user_mcp_enabled=True))
    project = _mcp_project(client, owner)
    _seed(project["id"])
    _invite(client, owner, project["id"], "mcp-ra-viewer@zerostrike.dev", role="viewer")
    _, tokens = _connect(client, viewer)
    out = mcp_call(client, tokens["access_token"], "mark_false_positive",
                   vulnerability_id=_vuln_id(project["id"]), comment="not real")
    assert "read-only" in out["__error__"]
    assert _run(Vulnerability.find_one(Vulnerability.project_id == project["id"])).review is None


# --- auditor -------------------------------------------------------------------------------------


@pytest.fixture()
def auditor(client, world):
    _user(client, "ra-auditor@zerostrike.dev")
    _set_role("ra-auditor@zerostrike.dev", "auditor")
    return _login(client, "ra-auditor@zerostrike.dev")


def test_auditor_reads_audit_logs_but_not_system_logs_or_admin_surfaces(client, world, auditor):
    assert client.get(f"{API}/audit-logs", headers=auditor).status_code == 200
    assert client.get(f"{API}/audit-logs/verify", headers=auditor).status_code == 200
    assert client.get(f"{API}/audit-logs/system", headers=auditor).status_code == 403
    assert client.get(f"{API}/users", headers=auditor).status_code == 403
    assert client.get(f"{API}/admin/mcp-tokens", headers=auditor).status_code == 403


def test_auditor_lists_projects_and_reads_compliance_but_cannot_change_anything(client, world, auditor):
    pid = world["pid"]
    listed = client.get(f"{API}/projects", headers=auditor).json()
    assert any(p["id"] == pid for p in listed["items"])
    assert client.get(f"{API}/projects/{pid}/compliance-audits", headers=auditor).status_code == 200
    assert client.get(f"{API}/projects/{pid}/risk-acceptances", headers=auditor).status_code == 200
    # No membership: project data is not readable, and nothing is writable.
    assert client.get(f"{API}/projects/{pid}/vulnerabilities", headers=auditor).status_code == 403
    assert client.get(f"{API}/scans/{world['scan_id']}", headers=auditor).status_code == 403
    assert client.post(f"{API}/projects/{pid}/compliance-audits", json={}, headers=auditor).status_code == 403
    assert client.post(f"{API}/projects/{pid}/scans", json={"scan_type": "cloud", "repo_url": "https://github.com/o/r.git"}, headers=auditor
                       ).status_code == 403
    assert client.post(f"{API}/projects", json={"name": "nope"}, headers=auditor).status_code == 403
    assert client.patch(f"{API}/projects/{pid}", json={"name": "x"}, headers=auditor).status_code == 403
    assert client.delete(f"{API}/projects/{pid}", headers=auditor).status_code == 403
    assert client.post(f"{API}/apikeys", json={"project_id": pid, "label": "k", "expires_in_days": 30}, headers=auditor
                       ).status_code == 403


def test_admin_sets_auditor_role_with_an_audit_row_and_the_mcp_admin_check_refuses_it(client):
    admin = _admin(client, "ra-admin@zerostrike.dev")
    token = _issue(client, admin)["raw_token"]
    _user(client, "ra-target@zerostrike.dev")
    uid = str(_run(User.find_one(User.email == "ra-target@zerostrike.dev")).id)
    r = client.patch(f"{API}/users/{uid}", json={"role": "auditor"}, headers=admin)
    assert r.status_code == 200 and r.json()["role"] == "auditor"
    row = _run(AuditLog.find_one(AuditLog.action == "User Role Changed"))
    assert row.metadata["to_role"] == "auditor"

    # An auditor is not an admin for the MCP re-check, even holding a token issued while they were admin.
    _set_role("ra-admin@zerostrike.dev", "auditor")
    assert mcp_admin_rpc(client, token, "tools/list").status_code == 403


# --- access report -------------------------------------------------------------------------------

SECRET_FIELDS = ("key_hash", "prefix", "token", "password", "secret", "invite_token_hash")


def test_access_report_contents_and_no_secrets(client, world):
    pid = world["pid"]
    created = client.post(f"{API}/apikeys", json={"project_id": pid, "label": "ci", "expires_in_days": 30}, headers=world["owner"])
    assert created.status_code == 201
    raw = created.json().get("raw_token") or created.json().get("token") or ""
    r = client.get(f"{API}/projects/{pid}/access-report", headers=world["owner"])
    assert r.status_code == 200
    body = r.json()
    by_email = {m["email"]: m for m in body["members"]}
    assert by_email["ra-viewer@zerostrike.dev"]["role"] == "viewer"
    assert by_email["ra-owner@zerostrike.dev"]["joined_via"] == "self"
    assert by_email["ra-collab@zerostrike.dev"]["joined_via"] == "invited"
    assert by_email["ra-collab@zerostrike.dev"]["invited_by_email"] == "ra-owner@zerostrike.dev"
    assert body["api_keys"]["total"] == 1 and body["api_keys"]["active"] == 1
    assert by_email["ra-owner@zerostrike.dev"]["api_keys_created"] == 1
    text = json.dumps(body).lower()
    for field in SECRET_FIELDS:
        assert f'"{field}' not in text
    if raw:
        assert raw not in r.text
    assert _run(AuditLog.find_one(AuditLog.action == "Access Report Viewed")) is not None


def test_access_report_access_rules_and_csv(client, world, auditor):
    pid = world["pid"]
    url = f"{API}/projects/{pid}/access-report"
    assert client.get(url, headers=world["collab"]).status_code == 403
    assert client.get(url, headers=world["viewer"]).status_code == 403
    assert client.get(url, headers=auditor).status_code == 200
    _promote_to_admin("ra-collab@zerostrike.dev")
    assert client.get(url, headers=_login(client, "ra-collab@zerostrike.dev")).status_code == 200
    csv_r = client.get(url, params={"format": "csv"}, headers=auditor)
    assert csv_r.status_code == 200 and csv_r.headers["content-type"].startswith("text/csv")
    assert csv_r.text.splitlines()[0].startswith("email,name,role")
    assert "ra-viewer@zerostrike.dev" in csv_r.text
    assert client.get(url, params={"format": "xml"}, headers=auditor).status_code == 422


def test_access_report_never_reads_key_material(client, world):
    async def go():
        await ApiKey(project_id=world["pid"], label="l", prefix="zs_PREFIXMARK", key_hash="HASHMARK",
                     created_by="x", created_at=datetime.now(timezone.utc),
                     expires_at=datetime(2099, 1, 1, tzinfo=timezone.utc)).insert()

    _run(go())
    r = client.get(f"{API}/projects/{world['pid']}/access-report", headers=world["owner"])
    assert "PREFIXMARK" not in r.text and "HASHMARK" not in r.text
