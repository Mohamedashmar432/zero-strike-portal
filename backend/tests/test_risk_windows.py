"""Severity-based remediation windows (docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md section 4.2/5.4): the due
date of an accepted risk is fixed by the finding's severity at request time, the windows are admin-editable
workspace policy bounded by the maximum, and `risk_expiry_days` is no longer accepted. Synthetic users only."""

import asyncio
from datetime import datetime

from app.core.timeutils import as_utc
from app.models.audit_log import AuditLog
from app.models.vulnerability import Vulnerability
from app.models.workspace_settings import RiskAcceptanceWindows, WorkspaceSettings
from app.services import finding_review_service, workspace_settings_service
from tests._review_helpers import RISK_COMMENT, decide, get_vuln, notes, request_risk, set_modes, status_url, world

SETTINGS = "/api/v1/workspace-settings"


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _set_severity(w, fp: str, severity: str | None) -> None:
    async def go():
        await Vulnerability.get_pymongo_collection().update_one(
            {"project_id": w["pid"], "fingerprint": fp}, {"$set": {"current_severity": severity}}
        )

    asyncio.run(go())


def _days(review: dict) -> int:
    return (_iso(review["requested_expires_at"]) - _iso(review["requested_at"])).days


# --- the window is fixed by severity -------------------------------------------------------------------------


def test_window_per_severity_with_info_and_unknown_counting_as_low(client):
    w = world(client, "w1")
    cases = {"fp-a": ("critical", 15), "fp-b": ("high", 30), "fp-c": ("medium", 90), "fp-d": ("low", 180),
             "fp-e": ("info", 180), "fp-dep": (None, 180)}
    for fp, (severity, _days_expected) in cases.items():
        _set_severity(w, fp, severity)
    for fp, (severity, days) in cases.items():
        r = request_risk(client, w, fp)
        assert r.status_code == 200, r.text
        review = r.json()["review"]
        assert _days(review) == days, (fp, severity)
        assert review["window_days"] == days
        assert review["severity_at_request"] == (severity or "unknown")


def test_the_window_is_clamped_to_the_workspace_maximum(client):
    w = world(client, "w2", cap=20)  # service-level cap, below critical's neighbours
    _set_severity(w, "fp-a", "critical")
    _set_severity(w, "fp-b", "high")
    assert _days(request_risk(client, w, "fp-a").json()["review"]) == 15
    assert _days(request_risk(client, w, "fp-b").json()["review"]) == 20  # 30 held to the maximum


def test_a_severity_change_after_the_request_does_not_move_the_due_date(client):
    w = world(client, "w3")
    review = request_risk(client, w, "fp-a").json()["review"]
    assert _days(review) == 30
    _set_severity(w, "fp-a", "critical")
    assert decide(client, w, "fp-a").status_code == 200
    after = get_vuln(w, "fp-a").review
    assert after.window_days == 30 and after.severity_at_request == "high"
    assert (as_utc(after.expires_at) - as_utc(after.requested_at)).days == 30


def test_the_old_risk_expiry_days_field_is_refused_not_ignored(client):
    w = world(client, "w4")
    body = {"status": "accepted_risk", "resolution_comment": RISK_COMMENT, "risk_expiry_days": 30}
    r = client.patch(status_url(w, "fp-a"), json=body, headers=w["member"])
    assert r.status_code == 422
    assert "The remediation due date is set by severity. Use Request more time to ask for longer." in r.text
    bulk = {"ids": [get_vuln(w, "fp-a").id.__str__()], "action": "status", "status": "accepted_risk",
            "resolution_comment": RISK_COMMENT, "risk_expiry_days": 30}
    r = client.post(f"/api/v1/projects/{w['pid']}/vulnerabilities/bulk", json=bulk, headers=w["member"])
    assert r.status_code == 422 and "set by severity" in r.text
    assert get_vuln(w, "fp-a").review is None


def test_extension_fields_come_in_pairs(client):
    w = world(client, "w5")
    body = {"status": "accepted_risk", "resolution_comment": RISK_COMMENT, "extension_days": 10}
    r = client.patch(status_url(w, "fp-a"), json=body, headers=w["member"])
    assert r.status_code == 422 and "Give both the extra days and why they are needed." in r.text


# --- the policy ----------------------------------------------------------------------------------------------


def test_every_signed_in_user_reads_the_windows_and_the_defaults_are_the_cited_ones(client):
    w = world(client, "w6")
    got = client.get(SETTINGS, headers=w["viewer"]).json()
    assert got["risk_acceptance_windows"] == {"critical": 15, "high": 30, "medium": 90, "low": 180}
    assert got["risk_acceptance_max_days"] == 180  # new-workspace default raised from 90


def test_put_validates_the_windows_against_the_maximum_and_each_other(client):
    w = world(client, "w7")
    ok = {"critical": 10, "high": 20, "medium": 60, "low": 120}
    assert client.put(SETTINGS, json={"risk_acceptance_windows": ok}, headers=w["member"]).status_code == 403
    r = client.put(SETTINGS, json={"risk_acceptance_windows": ok}, headers=w["admin"])
    assert r.status_code == 200 and r.json()["risk_acceptance_windows"] == ok

    # Schema bound: 1..365 each, so 400 is refused by the schema before the maximum is consulted.
    assert client.put(SETTINGS, json={"risk_acceptance_windows": {**ok, "low": 400}}, headers=w["admin"]).status_code == 422
    assert client.put(SETTINGS, json={"risk_acceptance_windows": {**ok, "low": 0}}, headers=w["admin"]).status_code == 422
    assert client.put(SETTINGS, json={"risk_acceptance_windows": None}, headers=w["admin"]).status_code == 422

    # Within 1..365 but above the stored maximum (180).
    r = client.put(SETTINGS, json={"risk_acceptance_windows": {**ok, "low": 200}}, headers=w["admin"])
    assert r.status_code == 422 and r.json()["detail"] == "A severity window cannot be longer than the maximum (180 days)."
    # The maximum and the windows in one request: allowed when they agree.
    r = client.put(
        SETTINGS,
        json={"risk_acceptance_max_days": 365, "risk_acceptance_windows": {**ok, "low": 200}},
        headers=w["admin"],
    )
    assert r.status_code == 200 and r.json()["risk_acceptance_windows"]["low"] == 200
    # Lowering the maximum below an existing window is refused, so a stored window is never silently above it.
    r = client.put(SETTINGS, json={"risk_acceptance_max_days": 100}, headers=w["admin"])
    assert r.status_code == 422 and "(100 days)" in r.json()["detail"]

    r = client.put(
        SETTINGS, json={"risk_acceptance_windows": {"critical": 40, "high": 30, "medium": 90, "low": 180}},
        headers=w["admin"],
    )
    assert r.status_code == 422
    assert r.json()["detail"] == "Critical cannot be longer than High, High than Medium, or Medium than Low."


def test_a_changed_window_applies_to_the_next_request_and_is_audited(client):
    w = world(client, "w8")
    client.put(
        SETTINGS, json={"risk_acceptance_windows": {"critical": 5, "high": 10, "medium": 20, "low": 40}}, headers=w["admin"]
    )
    assert _days(request_risk(client, w, "fp-a").json()["review"]) == 10
    rows = asyncio.run(AuditLog.find(AuditLog.action == "Workspace Settings Updated").to_list())
    assert any("risk_acceptance_windows" in (r.metadata or {}) for r in rows)


def test_risk_window_days_is_the_one_resolver():
    ws = WorkspaceSettings(risk_acceptance_max_days=50)
    assert workspace_settings_service.risk_window_days("CRITICAL", ws) == 15
    assert workspace_settings_service.risk_window_days("low", ws) == 50
    assert workspace_settings_service.risk_window_days(None, ws) == 50
    assert workspace_settings_service.risk_window_days("bogus", ws) == 50


# --- migration of a stored workspace --------------------------------------------------------------------------


def _legacy_workspace(max_days: int) -> None:
    async def go():
        await workspace_settings_service.get_workspace_settings()
        await WorkspaceSettings.get_pymongo_collection().update_many(
            {},
            {
                "$set": {"risk_acceptance_max_days": max_days},
                "$unset": {"risk_windows_v1_applied": "", "risk_acceptance_windows": ""},
            },
        )

    asyncio.run(go())


def test_windows_migration_clamps_to_a_stored_maximum_of_90_audits_notifies_and_runs_once(client):
    w = world(client, "w9")
    _legacy_workspace(90)
    assert asyncio.run(finding_review_service.migrate_risk_windows_v1()) is True
    ws = asyncio.run(workspace_settings_service.get_workspace_settings())
    assert ws.risk_acceptance_windows == RiskAcceptanceWindows(critical=15, high=30, medium=90, low=90)
    assert ws.risk_acceptance_max_days == 90  # never raised
    audits = asyncio.run(AuditLog.find(AuditLog.action == "Workspace Settings Migrated").to_list())
    assert any((a.metadata or {}).get("risk_acceptance_max_days") == 90 for a in audits)
    assert any("Remediation windows are capped" in t for _, t in notes(client, w["admin"]))

    assert asyncio.run(finding_review_service.migrate_risk_windows_v1()) is False
    again = [t for _, t in notes(client, w["admin"]) if "Remediation windows are capped" in t]
    assert len(again) == 1


def test_windows_migration_with_a_large_enough_maximum_is_silent(client):
    w = world(client, "w10")
    _legacy_workspace(365)
    assert asyncio.run(finding_review_service.migrate_risk_windows_v1()) is True
    ws = asyncio.run(workspace_settings_service.get_workspace_settings())
    assert ws.risk_acceptance_windows.low == 180 and ws.risk_acceptance_max_days == 365
    assert not any("Remediation windows are capped" in t for _, t in notes(client, w["admin"]))


def test_a_fresh_workspace_needs_no_window_migration(client):
    set_modes()
    asyncio.run(workspace_settings_service.get_workspace_settings())
    assert asyncio.run(finding_review_service.migrate_risk_windows_v1()) is False
