import asyncio
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

from app.models.audit_log import AuditLog
from app.models.finding import Finding, LocationEmbedded
from app.models.project import Project
from app.models.report import Report
from app.models.scan import Scan
from app.models.vulnerability import FindingReview, Vulnerability
from app.services import project_export_service, retention_service, workspace_settings_service
from tests.test_users import _admin_headers

NOW = datetime.now(timezone.utc)


def _days(n):
    return NOW - timedelta(days=n)


async def _project(name="Retained", **kw) -> Project:
    p = Project(name=name, owner_id="owner", created_at=NOW, updated_at=NOW, **kw)
    await p.insert()
    return p


async def _scan(project, age_days, repo="repo-1", status="completed") -> Scan:
    scan = Scan(
        project_id=str(project.id), scan_type="cicd", status=status, project_repo_id=repo,
        created_at=_days(age_days), updated_at=_days(age_days), completed_at=_days(age_days),
    )
    await scan.insert()
    sid = str(scan.id)
    await Finding(
        scan_id=sid, project_id=str(project.id), message="m", location=LocationEmbedded(file="a.py"),
        created_at=_days(age_days),
    ).insert()
    await Report(
        scan_id=sid, project_id=str(project.id), raw_json="{}", raw_html="<html/>", json_uploaded_at=_days(age_days),
    ).insert()
    return scan


async def _set_retention(scan_days=None, raw_days=None):
    await workspace_settings_service.update_workspace_settings(
        retention_scan_days=scan_days, retention_report_raw_days=raw_days
    )


async def _findings(scan):
    return await Finding.find(Finding.scan_id == str(scan.id)).count()


async def _raw(scan):
    return (await Report.find_one(Report.scan_id == str(scan.id))).raw_json


def test_policy_none_is_a_no_op(client):
    async def run():
        p = await _project()
        old = await _scan(p, 500)
        await _scan(p, 1)
        assert await retention_service.sweep() == {"scans_swept": 0, "findings_deleted": 0, "reports_stripped": 0}
        assert await _findings(old) == 1
        assert await AuditLog.find(AuditLog.action == "Retention Sweep").count() == 0

    asyncio.run(run())


def test_sweeps_only_old_completed_non_latest_scans(client):
    async def run():
        p = await _project()
        oldest = await _scan(p, 500)
        old_failed = await _scan(p, 400, status="failed")
        recent = await _scan(p, 10)
        latest = await _scan(p, 100)  # inside the 180-day window
        await _set_retention(scan_days=180)
        counts = await retention_service.sweep()
        assert counts == {"scans_swept": 1, "findings_deleted": 1, "reports_stripped": 1}
        assert await _findings(oldest) == 0 and await _raw(oldest) is None
        assert await _findings(old_failed) == 1  # not completed
        assert await _findings(recent) == 1
        assert await _findings(latest) == 1  # 100 days < 180
        swept = await Scan.get(oldest.id)
        assert swept.data_swept_at is not None  # the Scan row itself stays
        row = await AuditLog.find_one(AuditLog.action == "Retention Sweep")
        assert row.actor_type == "system" and row.metadata == counts
        # Idempotent: a second pass finds nothing and writes no second audit row.
        assert (await retention_service.sweep())["scans_swept"] == 0
        assert await AuditLog.find(AuditLog.action == "Retention Sweep").count() == 1

    asyncio.run(run())


def test_latest_completed_scan_per_repo_is_kept_even_when_old(client):
    async def run():
        p = await _project()
        a_old, a_latest = await _scan(p, 900, repo="a"), await _scan(p, 400, repo="a")
        b_only = await _scan(p, 800, repo="b")
        await _set_retention(scan_days=180)
        await retention_service.sweep()
        assert await _findings(a_old) == 0
        assert await _findings(a_latest) == 1
        assert await _findings(b_only) == 1

    asyncio.run(run())


def test_scan_backing_an_accepted_review_is_kept(client):
    async def run():
        p = await _project()
        backing = await _scan(p, 700)
        plain = await _scan(p, 650)
        await _scan(p, 1)
        review = FindingReview(
            kind="accepted_risk", status="accepted", exempt=True, file_path="a.py", requested_by_user_id="u",
            requested_at=_days(700), request_comment="x" * 40,
        )
        await Vulnerability(
            project_id=str(p.id), repo_scope_key="repo-1", fingerprint="fp", review=review,
            first_seen_at=_days(700), last_seen_at=_days(1), first_seen_scan_id=str(backing.id),
        ).insert()
        await _set_retention(scan_days=180)
        await retention_service.sweep()
        assert await _findings(backing) == 1 and await _raw(backing) is not None
        assert await _findings(plain) == 0
        assert await Vulnerability.find().count() == 1  # vulnerabilities are never touched

    asyncio.run(run())


def test_legal_hold_project_is_skipped_entirely(client):
    async def run():
        held = await _project("Held", legal_hold=True)
        free = await _project("Free")
        h_old, f_old = await _scan(held, 900), await _scan(free, 900)
        await _scan(held, 1), await _scan(free, 1)
        await _set_retention(scan_days=180)
        await retention_service.sweep()
        assert await _findings(h_old) == 1
        assert await _findings(f_old) == 0

    asyncio.run(run())


def test_batch_bound_is_respected_and_the_rest_waits_for_the_next_tick(client):
    async def run():
        p = await _project()
        for i in range(5):
            await _scan(p, 900 - i)
        await _scan(p, 1)
        await _set_retention(scan_days=180)
        assert (await retention_service.sweep(batch_size=2))["scans_swept"] == 2
        assert (await retention_service.sweep(batch_size=2))["scans_swept"] == 2
        assert (await retention_service.sweep(batch_size=2))["scans_swept"] == 1

    asyncio.run(run())


def test_raw_only_policy_strips_blobs_but_keeps_findings(client):
    async def run():
        p = await _project()
        old, latest = await _scan(p, 400), await _scan(p, 300)
        recent = await _scan(p, 5)
        await _set_retention(raw_days=90)
        await retention_service.sweep()
        assert await _raw(old) is None and await _findings(old) == 1
        assert await _raw(recent) == "{}"
        assert await _raw(latest) is None  # 300d old and not the newest completed scan (5d is)

    asyncio.run(run())


def test_project_twin_can_only_shorten(client):
    async def run():
        await _set_retention(scan_days=365)
        shorter = await _project("S", retention_scan_days=60)
        longer = await _project("L", retention_scan_days=1000)
        inherit = await _project("I")
        assert (await workspace_settings_service.effective_retention_policy(shorter)).scan_days == 60
        assert (await workspace_settings_service.effective_retention_policy(longer)).scan_days == 365
        assert (await workspace_settings_service.effective_retention_policy(inherit)).scan_days == 365
        await _set_retention(scan_days=None)
        assert (await workspace_settings_service.effective_retention_policy(inherit)).scan_days is None

    asyncio.run(run())


def test_retention_settings_are_validated_and_admin_only(client):
    headers = _admin_headers(client, email="ret-admin@zerostrike.dev")
    assert client.put("/api/v1/workspace-settings", json={"retention_scan_days": 5}, headers=headers).status_code == 422
    assert client.put("/api/v1/workspace-settings", json={"retention_scan_days": 99999}, headers=headers).status_code == 422
    r = client.put("/api/v1/workspace-settings", json={"retention_scan_days": 2190}, headers=headers)
    assert r.status_code == 200 and r.json()["retention_scan_days"] == 2190
    r = client.put("/api/v1/workspace-settings", json={"retention_scan_days": None}, headers=headers)
    assert r.json()["retention_scan_days"] is None


# --- export, purge guard, legal hold ----------------------------------------------------------------


def _seed_exportable(client, headers):
    pid = client.post("/api/v1/projects", json={"name": "Exportable"}, headers=headers).json()["id"]

    async def seed():
        p = await Project.get(pid)
        p.alert_webhook_enc = "SECRET-WEBHOOK-VALUE"
        await p.save()
        scan = await _scan(p, 3)
        scan.repo_token = "SECRET-REPO-TOKEN"
        await scan.save()

    asyncio.run(seed())
    return pid


def test_export_has_no_secrets_and_manifest_hashes_verify(client):
    headers = _admin_headers(client, email="ret-export@zerostrike.dev")
    pid = _seed_exportable(client, headers)
    r = client.get(f"/api/v1/admin/projects/{pid}/export", headers=headers)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    manifest = json.loads(zf.read("manifest.json"))
    assert {"project.json", "scans.json", "findings.json", "vulnerabilities.json", "reviews.json",
            "compliance_audits.json"} == set(manifest["files"])
    import hashlib

    for name, meta in manifest["files"].items():
        data = zf.read(name)
        assert hashlib.sha256(data).hexdigest() == meta["sha256"]
        assert meta["records"] == len(json.loads(data))
    assert manifest["files"]["scans.json"]["records"] == 1
    blob = b"".join(zf.read(n) for n in zf.namelist()).decode()
    assert "SECRET-WEBHOOK-VALUE" not in blob and "SECRET-REPO-TOKEN" not in blob
    for key in ("alert_webhook_enc", "repo_token", "key_hash", "password_hash"):
        assert f'"{key}"' not in blob
    assert asyncio.run(AuditLog.find(AuditLog.action == "Project Data Exported").count()) == 1


def test_export_is_admin_only_and_404s_unknown_project(client):
    headers = _admin_headers(client, email="ret-export2@zerostrike.dev")
    assert client.get("/api/v1/admin/projects/000000000000000000000000/export", headers=headers).status_code == 404
    assert client.get("/api/v1/admin/projects/000000000000000000000000/export").status_code == 401


def test_export_over_the_size_cap_is_413(client, monkeypatch):
    headers = _admin_headers(client, email="ret-export3@zerostrike.dev")
    pid = _seed_exportable(client, headers)
    monkeypatch.setattr(project_export_service, "EXPORT_MAX_BYTES", 10)
    assert client.get(f"/api/v1/admin/projects/{pid}/export", headers=headers).status_code == 413


def _purge(client, headers, pid, **extra):
    return client.post(
        "/api/v1/admin/data/purge",
        json={"categories": ["projects"], "project_id": pid, "confirm": "DELETE", **extra},
        headers=headers,
    )


def test_purge_of_projects_needs_a_recent_export_or_skip_export(client):
    headers = _admin_headers(client, email="ret-purge@zerostrike.dev")
    pid = _seed_exportable(client, headers)
    r = _purge(client, headers, pid)
    assert r.status_code == 409 and "Export project data first" in r.json()["detail"]
    assert asyncio.run(Project.get(pid)) is not None  # nothing deleted

    assert client.get(f"/api/v1/admin/projects/{pid}/export", headers=headers).status_code == 200
    assert _purge(client, headers, pid).status_code == 200
    assert asyncio.run(Project.get(pid)) is None


def test_skip_export_is_recorded_in_the_audit_row(client):
    headers = _admin_headers(client, email="ret-skip@zerostrike.dev")
    pid = _seed_exportable(client, headers)
    assert _purge(client, headers, pid, skip_export=True).status_code == 200
    row = asyncio.run(AuditLog.find_one(AuditLog.action == "admin.data.purge"))
    assert row.metadata["skip_export"] is True


def test_legal_hold_blocks_purge_and_delete_unless_forced(client):
    headers = _admin_headers(client, email="ret-hold@zerostrike.dev")
    pid = _seed_exportable(client, headers)
    r = client.put(f"/api/v1/admin/projects/{pid}/legal-hold", json={"legal_hold": True}, headers=headers)
    assert r.status_code == 200 and r.json()["legal_hold"] is True
    assert asyncio.run(AuditLog.find(AuditLog.action == "Project Legal Hold Set").count()) == 1

    r = _purge(client, headers, pid, skip_export=True)
    assert r.status_code == 409 and "legal hold" in r.json()["detail"]
    assert client.delete(f"/api/v1/projects/{pid}", headers=headers).status_code == 409
    assert asyncio.run(Project.get(pid)) is not None

    r = _purge(client, headers, pid, skip_export=True, force=True)
    assert r.status_code == 200
    row = asyncio.run(AuditLog.find_one(AuditLog.action == "admin.data.purge"))
    assert row.metadata["force"] is True


def test_legal_hold_is_reflected_in_project_get_and_list(client):
    headers = _admin_headers(client, email="ret-hold3@zerostrike.dev")
    pid = _seed_exportable(client, headers)

    def seen():
        got = client.get(f"/api/v1/projects/{pid}", headers=headers).json()["legal_hold"]
        listed = client.get("/api/v1/projects", headers=headers).json()
        items = listed["items"] if isinstance(listed, dict) else listed
        return got, next(p["legal_hold"] for p in items if p["id"] == pid)

    assert seen() == (False, False)
    client.put(f"/api/v1/admin/projects/{pid}/legal-hold", json={"legal_hold": True}, headers=headers)
    assert seen() == (True, True)
    client.put(f"/api/v1/admin/projects/{pid}/legal-hold", json={"legal_hold": False}, headers=headers)
    assert seen() == (False, False)


def test_legal_hold_is_admin_only(client):
    from tests.test_auth_flow import register_and_login

    headers = _admin_headers(client, email="ret-hold2@zerostrike.dev")
    pid = _seed_exportable(client, headers)
    tokens = register_and_login(client, email="ret-plain@zerostrike.dev")
    plain = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.put(f"/api/v1/admin/projects/{pid}/legal-hold", json={"legal_hold": True}, headers=plain).status_code == 403
