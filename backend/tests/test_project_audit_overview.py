"""Admin-only per-project Audit Log tab: GET /admin/projects/{id}/audit-overview."""

import asyncio
from datetime import datetime, timedelta, timezone

from app.models.audit_log import AuditLog
from app.models.scan import Scan
from app.models.user_activity_day import UserActivityDay
from app.services import audit_service
from tests.test_auth_flow import register_and_login
from tests.test_scans import _create_project, _headers
from tests.test_users import _admin_headers


def _url(pid):
    return f"/api/v1/admin/projects/{pid}/audit-overview"


def _scan(pid, *, scan_type, status, age_days=0, repo="https://x/r", ci=None, by=None):
    async def run():
        at = datetime.now(timezone.utc) - timedelta(days=age_days)
        await Scan(
            project_id=pid, scan_type=scan_type, status=status, repo_url=repo, ci_provider=ci,
            created_by=by, triggered_by="cloud" if scan_type == "cloud" else "ci",
            created_at=at, updated_at=at,
        ).insert()

    asyncio.run(run())


def _audit(pid, action, *, age_days=0, actor_type="user", user=None):
    async def run():
        await audit_service.record(action, actor_type=actor_type, actor_user_id=user, project_id=pid)
        if age_days:
            await AuditLog.get_pymongo_collection().update_one(
                {"action": action, "project_id": pid},
                {"$set": {"created_at": datetime.now(timezone.utc) - timedelta(days=age_days)}},
            )

    asyncio.run(run())


def test_member_gets_403_and_unknown_project_404(client):
    owner = _headers(register_and_login(client, email="pao-owner@zs.dev"))
    pid = _create_project(client, owner, "PAO P")["id"]
    assert client.get(_url(pid), headers=owner).status_code == 403
    admin = _admin_headers(client, email="pao-admin0@zs.dev")
    assert client.get(_url("0" * 24), headers=admin).status_code == 404


def test_kpis_users_and_timeline(client):
    owner = _headers(register_and_login(client, email="pao-o2@zs.dev"))
    pid = _create_project(client, owner, "PAO K")["id"]
    client.get(f"/api/v1/projects/{pid}", headers=owner)  # owner becomes an active project member
    admin = _admin_headers(client, email="pao-admin@zs.dev")
    client.get(f"/api/v1/projects/{pid}", headers=admin)  # admin viewing: not a project user
    _scan(pid, scan_type="cicd", status="completed", ci="github_actions")
    _scan(pid, scan_type="cicd", status="failed", repo="https://x/other", ci="gitlab_ci")
    _scan(pid, scan_type="cloud", status="failed")
    _scan(pid, scan_type="cicd", status="completed", age_days=30)  # outside the 7-day default
    _audit(pid, "Scan Created", actor_type="api_key")
    _audit(pid, "Scan Failed", actor_type="system")
    _audit(pid, "Member Role Changed", user="a" * 24)

    resp = client.get(_url(pid), headers=admin)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    k = body["kpis"]
    assert k["cicd_scans"]["total"] == 2 and k["cicd_scans"]["failed"] == 1 and k["cicd_scans"]["completed"] == 1
    assert k["cloud_scans"]["total"] == 1 and k["cloud_scans"]["failed"] == 1
    assert k["pipelines"] == 2
    assert k["api_key_uses"] == 1
    assert k["failed_audit_actions"] == 1 and k["failed_scans"] == 2 and k["errors"] == 3
    assert body["kpis"]["total_actions"] >= 3
    emails = {u["email"] for u in body["users"]}
    assert "pao-o2@zs.dev" in emails and "pao-admin@zs.dev" not in emails
    owner_row = next(u for u in body["users"] if u["email"] == "pao-o2@zs.dev")
    assert owner_row["active_now"] is True and owner_row["last_seen_at"] is not None
    assert k["active_now"] == 1 and k["active_users_period"] == 1
    cats = {e["action"]: e for e in body["timeline"]}
    assert cats["Scan Failed"]["success"] is False and cats["Member Role Changed"]["category"] == "privilege"
    assert body["dropped"] == 0 and body["timeline_total"] == k["total_actions"]


def test_active_now_needs_a_recent_last_seen(client):
    owner = _headers(register_and_login(client, email="pao-o3@zs.dev"))
    pid = _create_project(client, owner, "PAO A")["id"]
    client.get(f"/api/v1/projects/{pid}", headers=owner)
    admin = _admin_headers(client, email="pao-admin3@zs.dev")

    async def age():
        await UserActivityDay.get_pymongo_collection().update_many(
            {"project_ids": pid}, {"$set": {"last_seen_at": datetime.now(timezone.utc) - timedelta(hours=2)}}
        )

    asyncio.run(age())
    body = client.get(_url(pid), headers=admin).json()
    assert body["kpis"]["active_now"] == 0 and body["kpis"]["active_users_period"] == 1
    assert body["users"][0]["active_now"] is False


def test_windowing_paging_and_category(client):
    owner = _headers(register_and_login(client, email="pao-o4@zs.dev"))
    pid = _create_project(client, owner, "PAO W")["id"]
    admin = _admin_headers(client, email="pao-admin4@zs.dev")
    base = len(client.get(_url(pid), headers=admin).json()["timeline"])
    _audit(pid, "Old Thing", age_days=20)
    for i in range(5):
        _audit(pid, f"Thing {i}")
    _audit(pid, "API Key Created")
    r = client.get(_url(pid), params={"limit": 2}, headers=admin).json()
    assert len(r["timeline"]) == 2 and r["timeline_total"] == base + 6 and r["dropped"] == base + 4
    wide = client.get(_url(pid), params={"days": 60}, headers=admin).json()
    assert wide["timeline_total"] == base + 7
    priv = client.get(_url(pid), params={"category": "privilege"}, headers=admin).json()
    assert [e["action"] for e in priv["timeline"]] == ["API Key Created"] and priv["truncated"] is False
    assert client.get(_url(pid), params={"limit": 201}, headers=admin).status_code == 422
    assert client.get(_url(pid), params={"category": "bogus"}, headers=admin).status_code == 422
