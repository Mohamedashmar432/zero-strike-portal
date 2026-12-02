"""CI/CD scans that never report back time out to `failed`; portal admins can delete any scan
(docs/SCAN_TIMEOUT_AND_ADMIN_DELETE.md)."""

import asyncio
from datetime import datetime, timedelta, timezone

from app.core.config import settings
from app.models.audit_log import AuditLog
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.project import Project
from app.models.report import Report
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.services import scan_queue_service
from tests.test_scanner_endpoints import _FIXTURE, _create_scan, _project, _raw_key, _scanner
from tests.test_users import _admin_headers
from tests.test_auth_flow import register_and_login
from tests.test_vulnerabilities_api import _seed_and_reconcile, _vuln_id


def _h(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _run(coro):
    return asyncio.run(coro)


async def _age(scan_id: str, minutes: int):
    old = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    await Scan.get_pymongo_collection().update_one(
        {"_id": (await Scan.get(scan_id)).id}, {"$set": {"updated_at": old, "created_at": old}}
    )


# --- CI/CD timeout ------------------------------------------------------------------------------


def test_cicd_scan_left_pending_times_out_to_failed_and_a_late_upload_still_completes_it(client):
    owner = register_and_login(client, email="to-owner@zerostrike.dev")
    project = _project(client, _h(owner))
    token = _raw_key(client, _h(owner), project["id"])
    stale = _create_scan(client, token, project["id"])["scan_id"]
    fresh = _create_scan(client, token, project["id"])["scan_id"]
    _run(_age(stale, settings.cicd_scan_timeout_minutes + 5))

    assert _run(scan_queue_service.expire_stale_cicd_scans()) == 1
    assert _run(scan_queue_service.expire_stale_cicd_scans()) == 0  # idempotent

    detail = client.get(f"/api/v1/scans/{stale}", headers=_h(owner)).json()
    assert detail["status"] == "failed"
    assert detail["error_message"] == scan_queue_service.CICD_TIMEOUT_MESSAGE
    assert client.get(f"/api/v1/scans/{fresh}", headers=_h(owner)).json()["status"] == "pending"

    row = _run(AuditLog.find_one(AuditLog.action == "Scan Timed Out"))
    assert row.actor_type == "system" and row.target_id == stale and row.metadata["previous_status"] == "pending"

    # The pipeline was only slow: its upload still lands and the timeout message goes away.
    r = client.post(
        f"/api/v1/scans/{stale}/upload/json",
        content=_FIXTURE.read_bytes(),
        headers={**_scanner(token), "Content-Type": "application/json"},
    )
    assert r.status_code == 200
    detail = client.get(f"/api/v1/scans/{stale}", headers=_h(owner)).json()
    assert detail["status"] == "completed" and detail["error_message"] is None


def test_timeout_covers_running_cicd_scans_but_never_cloud_scans(client):
    owner = register_and_login(client, email="to-owner2@zerostrike.dev")
    project = _project(client, _h(owner))
    token = _raw_key(client, _h(owner), project["id"])
    running = _create_scan(client, token, project["id"])["scan_id"]
    client.put(f"/api/v1/scans/{running}/status", json={"status": "running"}, headers=_scanner(token))

    async def cloud():
        old = datetime.now(timezone.utc) - timedelta(days=1)
        s = Scan(project_id=project["id"], scan_type="cloud", status="queued", created_at=old, updated_at=old)
        await s.insert()
        return str(s.id)

    cloud_id = _run(cloud())
    _run(_age(running, settings.cicd_scan_timeout_minutes + 1))
    assert _run(scan_queue_service.expire_stale_cicd_scans()) == 1
    assert _run(Scan.get(running)).status == "failed"
    assert _run(Scan.get(cloud_id)).status == "queued"  # cloud scans have their own reaper


def test_cloud_crash_reaper_leaves_a_running_cicd_scan_to_the_timeout(client):
    """The reaper used to pick up every 'running' Scan, so a slow CI/CD pipeline was failed after ~45 min with
    the cloud worker's out-of-memory message. Only the CI/CD timeout may fail it, with its own message."""
    owner = register_and_login(client, email="to-owner4@zerostrike.dev")
    project = _project(client, _h(owner))
    token = _raw_key(client, _h(owner), project["id"])
    sid = _create_scan(client, token, project["id"])["scan_id"]
    client.put(f"/api/v1/scans/{sid}/status", json={"status": "running"}, headers=_scanner(token))
    _run(_age(sid, settings.cicd_scan_timeout_minutes + 5))  # past both windows

    _run(scan_queue_service.reap_stuck_scans())
    assert _run(Scan.get(sid)).status == "running"
    _run(scan_queue_service.expire_stale_cicd_scans())
    scan = _run(Scan.get(sid))
    assert scan.status == "failed" and scan.error_message == scan_queue_service.CICD_TIMEOUT_MESSAGE


def test_timeout_can_be_disabled(client, monkeypatch):
    owner = register_and_login(client, email="to-owner3@zerostrike.dev")
    project = _project(client, _h(owner))
    token = _raw_key(client, _h(owner), project["id"])
    sid = _create_scan(client, token, project["id"])["scan_id"]
    _run(_age(sid, 100_000))
    monkeypatch.setattr(settings, "cicd_scan_timeout_minutes", 0)
    assert _run(scan_queue_service.expire_stale_cicd_scans()) == 0


# --- admin delete -------------------------------------------------------------------------------


def test_only_a_portal_admin_can_delete_a_scan_and_it_takes_its_data_with_it(client):
    owner = register_and_login(client, email="del-owner@zerostrike.dev")
    project = _project(client, _h(owner))
    token = _raw_key(client, _h(owner), project["id"])
    sid = _create_scan(client, token, project["id"])["scan_id"]
    client.post(
        f"/api/v1/scans/{sid}/upload/json",
        content=_FIXTURE.read_bytes(),
        headers={**_scanner(token), "Content-Type": "application/json"},
    )
    assert _run(Finding.find(Finding.scan_id == sid).count()) == 4

    # Even the project owner may not: deleting history is a portal-admin decision.
    assert client.delete(f"/api/v1/scans/{sid}", headers=_h(owner)).status_code == 403

    admin = _admin_headers(client, email="del-admin@zerostrike.dev")
    assert client.delete(f"/api/v1/scans/{sid}", headers=admin).status_code == 204
    assert client.get(f"/api/v1/scans/{sid}", headers=_h(owner)).status_code == 404
    assert _run(Finding.find(Finding.scan_id == sid).count()) == 0
    assert _run(Report.find_one(Report.scan_id == sid)) is None
    # Every vulnerability only this scan ever saw, with no review or comment, goes with it.
    assert _run(Vulnerability.find(Vulnerability.project_id == project["id"]).count()) == 0

    row = _run(AuditLog.find_one(AuditLog.action == "Scan Deleted"))
    assert row.target_id == sid and row.metadata["findings"] == 4 and row.actor_type == "user"
    assert client.delete(f"/api/v1/scans/{sid}", headers=admin).status_code == 404


def test_a_stuck_pending_scan_can_be_deleted(client):
    owner = register_and_login(client, email="del-owner2@zerostrike.dev")
    project = _project(client, _h(owner))
    token = _raw_key(client, _h(owner), project["id"])
    sid = _create_scan(client, token, project["id"])["scan_id"]
    admin = _admin_headers(client, email="del-admin2@zerostrike.dev")
    assert client.delete(f"/api/v1/scans/{sid}", headers=admin).status_code == 204
    assert _run(Scan.get(sid)) is None


def test_deleting_the_latest_scan_repoints_vulnerabilities_and_keeps_reviewed_or_discussed_ones(client):
    owner = register_and_login(client, email="del-owner3@zerostrike.dev")
    project = _project(client, _h(owner))
    pid = project["id"]
    now = datetime.now(timezone.utc)
    older, _ = _seed_and_reconcile(pid, [{"fingerprint": "fp-both"}], created_at=now - timedelta(days=1))
    newer, _ = _seed_and_reconcile(
        pid,
        [{"fingerprint": "fp-both"}, {"fingerprint": "fp-reviewed"}, {"fingerprint": "fp-talked"},
         {"fingerprint": "fp-only"}],
        created_at=now,
    )
    both, reviewed, talked = (_vuln_id(pid, fp) for fp in ("fp-both", "fp-reviewed", "fp-talked"))

    async def annotate():
        v = await Vulnerability.get(reviewed)
        await Vulnerability.get_pymongo_collection().update_one(
            {"_id": v.id}, {"$set": {"review": {"kind": "accepted_risk", "status": "accepted",
                                                 "requested_by_user_id": "u", "requested_at": now,
                                                 "request_comment": "x" * 40, "file_path": "app.py"}}}
        )
        await FindingComment(
            project_id=pid, vulnerability_id=talked, finding_id="f", scan_id=newer, author_user_id="u",
            body="keep me", created_at=now,
        ).insert()

    _run(annotate())
    admin = _admin_headers(client, email="del-admin3@zerostrike.dev")
    assert client.delete(f"/api/v1/scans/{newer}", headers=admin).status_code == 204

    v = _run(Vulnerability.get(both))
    assert v.current_scan_id == older  # repointed at the scan that still has it
    assert _run(Finding.get(v.latest_finding_id)).scan_id == older
    assert _run(Vulnerability.get(reviewed)) is not None  # the accepted exemption survives
    assert _run(Vulnerability.get(talked)) is not None  # and so does a discussion
    assert _run(Vulnerability.find_one(Vulnerability.project_id == pid, Vulnerability.fingerprint == "fp-only")) is None


def test_delete_is_refused_for_a_running_cloud_scan_and_under_legal_hold(client):
    owner = register_and_login(client, email="del-owner4@zerostrike.dev")
    project = _project(client, _h(owner))
    admin = _admin_headers(client, email="del-admin4@zerostrike.dev")

    async def cloud_running():
        now = datetime.now(timezone.utc)
        s = Scan(project_id=project["id"], scan_type="cloud", status="running", created_at=now, updated_at=now)
        await s.insert()
        return str(s.id)

    running = _run(cloud_running())
    r = client.delete(f"/api/v1/scans/{running}", headers=admin)
    assert r.status_code == 409 and "running" in r.json()["detail"]

    async def hold():
        p = await Project.get(project["id"])
        p.legal_hold = True
        await p.save()

    _run(hold())
    token = _raw_key(client, _h(owner), project["id"])
    sid = _create_scan(client, token, project["id"])["scan_id"]
    r = client.delete(f"/api/v1/scans/{sid}", headers=admin)
    assert r.status_code == 409 and "legal hold" in r.json()["detail"]
