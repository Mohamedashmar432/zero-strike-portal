"""The 14-day end-date backfill for risk acceptances that have none
(docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md section 4.4): deploy time plus 14 days, only rows with no end
date, idempotent, audited per row and in summary, and noticed once per (project, user). Synthetic users only."""

import asyncio
from datetime import datetime, timedelta, timezone

from app.core.timeutils import as_utc
from app.models.audit_log import AuditLog
from app.models.workspace_settings import WorkspaceSettings
from app.services import finding_review_service
from tests._review_helpers import audit, decide, get_vuln, notes, post_message, request_fp, request_risk, set_modes, set_review, vid, world


def _now():
    return datetime.now(timezone.utc)


def _clear_marker() -> None:
    """The app's own startup already ran the migration on an empty database; clear its marker so the test can."""

    async def go():
        await WorkspaceSettings.get_pymongo_collection().update_many({}, {"$set": {"risk_eta_backfill_v1_at": None}})

    asyncio.run(go())


def _backfill() -> int:
    return asyncio.run(finding_review_service.migrate_risk_eta_backfill_v1())


def _near(value, expected: datetime, seconds: float = 120) -> bool:
    return abs((as_utc(value) - expected).total_seconds()) <= seconds


def _legacy_world(client, tag: str) -> dict:
    """Two accepted-risk rows with no end date (one accepted, one auto-approved), two open non-exempt ones
    (pending, and in review), one row that already has an end date and one false positive."""
    w = world(client, tag, risk="pre_approval")
    request_risk(client, w, "fp-a")
    decide(client, w, "fp-a")  # accepted
    request_risk(client, w, "fp-b")  # pending
    request_risk(client, w, "fp-c")
    assert post_message(client, w, "fp-c", "Which entry point reaches this?").status_code == 201  # in_review, not exempt
    set_modes(risk="post_review")
    request_risk(client, w, "fp-d")  # provisional, exempt
    request_risk(client, w, "fp-dep")  # provisional with its end date, left alone
    assert request_fp(client, w, "fp-e").status_code == 200  # false positive: exempt, never has an end date
    for fp in ("fp-a", "fp-d"):
        set_review(w, fp, expires_at=None)
    for fp in ("fp-b", "fp-c"):
        set_review(w, fp, requested_expires_at=None)
    _clear_marker()
    return w


def test_rows_without_an_end_date_get_deploy_time_plus_14_days_and_others_are_untouched(client):
    w = _legacy_world(client, "b1")
    untouched = get_vuln(w, "fp-dep").review.expires_at
    fp_review = get_vuln(w, "fp-e").review
    target = _now() + timedelta(days=14)

    assert _backfill() == 4

    for fp in ("fp-a", "fp-d"):  # exempt: accepted and provisional alike
        r = get_vuln(w, fp).review
        assert _near(r.expires_at, target) and r.expiry_warnings == [] and r.eta_backfilled_at is not None
        assert r.exempt is True
    for fp in ("fp-b", "fp-c"):  # open, not exempt: the due date, not an exemption
        r = get_vuln(w, fp).review
        assert _near(r.requested_expires_at, target) and r.expires_at is None and r.exempt is False
        assert r.eta_backfilled_at is not None
    assert get_vuln(w, "fp-dep").review.expires_at == untouched and get_vuln(w, "fp-dep").review.eta_backfilled_at is None
    after_fp = get_vuln(w, "fp-e").review
    assert after_fp.expires_at is None and after_fp.eta_backfilled_at is None and after_fp.kind == fp_review.kind


def test_a_second_run_touches_nothing_and_sends_nothing(client):
    w = _legacy_world(client, "b2")
    assert _backfill() == 4
    audits = len(asyncio.run(AuditLog.find(AuditLog.action == "Risk ETA Backfilled").to_list()))
    sent = len(notes(client, w["member"]))
    assert _backfill() == 0
    assert len(asyncio.run(AuditLog.find(AuditLog.action == "Risk ETA Backfilled").to_list())) == audits == 4
    assert len(notes(client, w["member"])) == sent
    marker = asyncio.run(WorkspaceSettings.find_one()).risk_eta_backfill_v1_at
    assert marker is not None


def test_even_with_the_marker_cleared_a_rerun_updates_no_row_twice(client):
    w = _legacy_world(client, "b3")
    assert _backfill() == 4
    _clear_marker()
    assert _backfill() == 0  # every update is conditioned on the null field
    assert len(asyncio.run(AuditLog.find(AuditLog.action == "Risk ETA Backfilled").to_list())) == 4
    _ = w


def test_audit_rows_per_row_and_a_summary(client):
    w = _legacy_world(client, "b4")
    _backfill()
    for fp in ("fp-a", "fp-b", "fp-c", "fp-d"):
        row = audit("Risk ETA Backfilled", vid(w, fp))
        assert len(row) == 1 and row[0].actor_type == "system" and row[0].project_id == w["pid"]
        assert row[0].metadata["days"] == 14 and row[0].metadata["field"] in ("expires_at", "requested_expires_at")
    assert not audit("Risk ETA Backfilled", vid(w, "fp-dep")) and not audit("Risk ETA Backfilled", vid(w, "fp-e"))
    summary = asyncio.run(AuditLog.find(AuditLog.action == "Risk ETA Backfill Completed").to_list())
    assert len(summary) == 1 and summary[0].metadata["rows"] == 4 and summary[0].project_id is None


def test_one_grouped_notice_per_project_and_user_and_one_for_admins(client):
    w = _legacy_world(client, "b5")
    _backfill()
    mine = [t for e, t in notes(client, w["member"]) if e == "finding.risk_eta_set"]
    assert mine == ["End date set on 4 accepted risks in Review b5"]
    assert not [1 for e, _ in notes(client, w["collab"]) if e == "finding.risk_eta_set"]  # not a requester or owner
    assert not [1 for e, _ in notes(client, w["viewer"]) if e == "finding.risk_eta_set"]
    admin_notes = [t for e, t in notes(client, w["admin"]) if t.startswith("Risk acceptances backfilled: 4")]
    assert len(admin_notes) == 1


def test_a_workspace_with_nothing_to_backfill_just_records_the_marker(client):
    set_modes()
    _clear_marker()
    assert _backfill() == 0
    assert asyncio.run(WorkspaceSettings.find_one()).risk_eta_backfill_v1_at is not None
    assert not asyncio.run(AuditLog.find(AuditLog.action == "Risk ETA Backfill Completed").to_list())


def test_the_seven_day_warning_fires_through_tick_once_the_end_is_a_week_out(client):
    w = _legacy_world(client, "b6")
    _backfill()
    assert not [1 for e, _ in notes(client, w["member"]) if e == "finding.risk_expiring"]  # 14 days out: quiet
    set_review(w, "fp-a", expires_at=_now() + timedelta(days=6, hours=23))  # one week after deploy
    asyncio.run(finding_review_service.tick())
    asyncio.run(finding_review_service.tick())  # claimed atomically: the second tick repeats nothing
    warned = [t for e, t in notes(client, w["member"]) if e == "finding.risk_expiring"]
    assert warned == ["Risk acceptance ends in 7 days"]
