"""Data minimization (#31): add-only scan path exclusions and optional PII redaction of stored snippets."""

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import app.services.cloud_scan_service as css
from app.models.finding import Finding
from app.models.report import Report
from app.models.scan import Scan
from app.schemas.report import GoReportIn
from app.services import report_ingestion_service as ingest_svc
from app.services import workspace_settings_service
from app.services.pii_redaction import redact_pii, redact_pii_json
from tests.test_alerts import _h, _project
from tests.test_auth_flow import register_and_login
from tests.test_cloud_scan_service import _FakeCompleted, _as_popen
from tests.test_users import _admin_headers

_FIXTURE = Path(__file__).parent / "fixtures" / "go_report_sample.json"

# 4111 1111 1111 1111 is the well-known Luhn-valid test number; ...1112 is not.
_PII = "mail jo.doe@example.com ssn 123-45-6789 card 4111 1111 1111 1111 phone +44 20 7946 0958 and (415) 555-0132"


# --- exclusions -----------------------------------------------------------------------------------


def _put_policy(client, owner, pid, dirs):
    return client.put(f"/api/v1/projects/{pid}/policy", json={"scan_exclude_dirs": dirs}, headers=owner)


def test_project_exclusions_are_normalised_and_returned(client):
    owner = _h(register_and_login(client, email="ex-owner@zs.dev"))
    pid = _project(client, owner)
    r = _put_policy(client, owner, pid, [" tests ", "fixtures/", "tests", "a/b.c-d_e", ""])
    assert r.status_code == 200, r.text
    assert r.json()["scan_exclude_dirs"] == ["tests", "fixtures", "a/b.c-d_e"]
    assert _put_policy(client, owner, pid, None).json()["scan_exclude_dirs"] == []  # null clears


@pytest.mark.parametrize(
    "bad",
    ["/etc", "../x", "a/../b", "..", "a/..", "C:\\x", "a\\b", "*.py", "a b", "-rf", "a;b", "$(x)", "x" * 201, ".", "a//b"],
)
def test_bad_exclusion_entries_are_rejected(client, bad):
    owner = _h(register_and_login(client, email="ex-bad@zs.dev"))
    pid = _project(client, owner)
    assert _put_policy(client, owner, pid, [bad]).status_code == 422
    admin = _admin_headers(client)
    assert client.put("/api/v1/workspace-settings", json={"scan_exclude_dirs": [bad]}, headers=admin).status_code == 422


def test_too_many_exclusions_rejected(client):
    owner = _h(register_and_login(client, email="ex-many@zs.dev"))
    pid = _project(client, owner)
    assert _put_policy(client, owner, pid, [f"d{i}" for i in range(50)]).status_code == 200
    assert _put_policy(client, owner, pid, [f"d{i}" for i in range(51)]).status_code == 422


def test_workspace_exclusions_admin_only(client):
    owner = _h(register_and_login(client, email="ex-nonadmin@zs.dev"))
    r = client.put("/api/v1/workspace-settings", json={"scan_exclude_dirs": ["x"]}, headers=owner)
    assert r.status_code == 403


def test_effective_exclusions_are_a_union(client):
    admin = _admin_headers(client)
    owner = _h(register_and_login(client, email="ex-union@zs.dev"))
    pid = _project(client, owner)
    assert client.put("/api/v1/workspace-settings", json={"scan_exclude_dirs": ["ws1", "shared"]}, headers=admin).status_code == 200
    body = _put_policy(client, owner, pid, ["shared", "proj1"]).json()
    assert body["effective_scan_exclude_dirs"] == ["ws1", "shared", "proj1"]
    assert body["workspace_scan_exclude_dirs"] == ["ws1", "shared"]
    # a project cannot remove the workspace's: clearing its own list leaves the workspace's in force
    assert _put_policy(client, owner, pid, []).json()["effective_scan_exclude_dirs"] == ["ws1", "shared"]

    async def go():
        project = await workspace_settings_service.load_project(pid)
        return await workspace_settings_service.effective_scan_exclude_dirs(project)

    assert asyncio.run(go()) == ["ws1", "shared"]


def test_cloud_scan_argv_has_default_workspace_and_project_exclusions(client, monkeypatch, tmp_path):
    admin = _admin_headers(client)
    owner = _h(register_and_login(client, email="ex-argv@zs.dev"))
    pid = _project(client, owner)
    client.put("/api/v1/workspace-settings", json={"scan_exclude_dirs": ["ws-dir"]}, headers=admin)
    _put_policy(client, owner, pid, ["proj-dir", "vendor"])  # "vendor" duplicates a built-in default

    monkeypatch.setattr(css.settings, "clone_workdir_path", str(tmp_path))
    monkeypatch.setattr(css, "validate_repo_url", lambda url: None)
    argvs = []

    def fake_run(cmd, **kwargs):
        if cmd[0] == "git":
            return _FakeCompleted(0, b"", b"")
        argvs.append(list(cmd))
        return _FakeCompleted(1, _FIXTURE.read_bytes(), b"")

    monkeypatch.setattr(css.subprocess, "Popen", _as_popen(fake_run))

    async def run():
        now = datetime.now(timezone.utc)
        scan = Scan(project_id=pid, scan_type="cloud", triggered_by="cloud", status="running",
                    repo_url="https://github.com/example/repo", created_at=now, updated_at=now)
        await scan.insert()
        await css.run_cloud_scan(str(scan.id))

    asyncio.run(run())
    argv = argvs[0]
    excluded = [argv[i + 1] for i, a in enumerate(argv) if a == "--exclude-dir"]
    assert set(css._DEFAULT_EXCLUDE_DIRS) <= set(excluded)
    assert {"ws-dir", "proj-dir"} <= set(excluded)
    assert excluded.count("vendor") == 1


# --- PII redaction --------------------------------------------------------------------------------


def test_redact_pii_patterns():
    out = redact_pii(_PII)
    for token in ("EMAIL", "SSN", "CARD", "PHONE"):
        assert f"[REDACTED:{token}]" in out
    for leaked in ("jo.doe@", "123-45-6789", "4111", "7946", "555-0132"):
        assert leaked not in out
    assert redact_pii(out) == out  # idempotent


def test_redact_pii_leaves_non_pii_alone():
    for text in (
        "4111 1111 1111 1112",  # Luhn-invalid 16 digits
        "4111111111111112",
        "id = 1234567890123456",  # Luhn-invalid
        "host 10.0.0.1 and 192.168.1.20",  # IPv4 is not PII here
        "code J45.909 and E11.9",  # ICD-10 style: not attempted
        "000-12-3456 666-12-3456 900-12-3456",  # SSNs that cannot be issued
        "call 555-0132 or 12345678",  # unformatted phone: not attempted
        "a @ b",
    ):
        assert redact_pii(text) == text, text


def test_redact_pii_json_keeps_structure_and_is_idempotent():
    doc = {"a": [_PII, 3, None, {"k": "x@y.io"}], "n": 1.5, _PII: "key untouched"}
    once = redact_pii_json(json.dumps(doc))
    parsed = json.loads(once)
    assert "[REDACTED:EMAIL]" in parsed["a"][0] and parsed["a"][1] == 3 and parsed["a"][2] is None
    assert parsed["a"][3] == {"k": "[REDACTED:EMAIL]"} and parsed["n"] == 1.5
    assert redact_pii_json(once) == once
    assert redact_pii_json("not json {") is None


def _ingest(flag: bool):
    """Ingest the standard fixture with PII planted in a snippet and in the raw report."""

    async def go():
        ws = await workspace_settings_service.get_workspace_settings()
        ws.redact_pii_in_stored_snippets = flag
        await ws.save()
        doc = json.loads(_FIXTURE.read_text())
        doc["Notes"] = _PII
        report = GoReportIn.model_validate(doc)
        next(f for f in report.findings if f.kind == "sast").evidence[0].snippet = _PII
        now = datetime.now(timezone.utc)
        scan = Scan(project_id="pii-proj", scan_type="cloud", created_at=now, updated_at=now)
        await scan.insert()
        assert await ingest_svc.ingest(scan, report, json.dumps(doc)) == 4
        snippets = [e.snippet for f in await Finding.find(Finding.scan_id == str(scan.id)).to_list() for e in f.evidence]
        raw = (await Report.find_one(Report.scan_id == str(scan.id))).raw_json
        return snippets, raw

    return asyncio.run(go())


def test_pii_flag_off_leaves_storage_unchanged(client):
    snippets, raw = _ingest(False)
    assert any("jo.doe@example.com" in (s or "") for s in snippets)
    assert json.loads(raw)["Notes"] == _PII


def test_pii_flag_on_redacts_snippets_and_raw_json(client):
    snippets, raw = _ingest(True)
    joined = " ".join(s or "" for s in snippets)
    assert "[REDACTED:EMAIL]" in joined and "[REDACTED:SSN]" in joined and "[REDACTED:CARD]" in joined
    assert "jo.doe@example.com" not in joined and "123-45-6789" not in joined and "4111" not in joined
    notes = json.loads(raw)["Notes"]  # still valid JSON
    assert "[REDACTED:EMAIL]" in notes and "jo.doe@example.com" not in raw and "123-45-6789" not in raw


def test_pii_flag_is_admin_only_and_not_nullable(client):
    owner = _h(register_and_login(client, email="pii-nonadmin@zs.dev"))
    assert client.put("/api/v1/workspace-settings", json={"redact_pii_in_stored_snippets": True}, headers=owner).status_code == 403
    admin = _admin_headers(client)
    assert client.put("/api/v1/workspace-settings", json={"redact_pii_in_stored_snippets": None}, headers=admin).status_code == 422
    r = client.put("/api/v1/workspace-settings", json={"redact_pii_in_stored_snippets": True}, headers=admin)
    assert r.status_code == 200 and r.json()["redact_pii_in_stored_snippets"] is True
