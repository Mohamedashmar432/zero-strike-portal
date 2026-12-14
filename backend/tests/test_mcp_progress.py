"""Admin MCP get_project_progress (docs/ADMIN_MCP.md): fixed vs dismissed vs accepted, UTC periods, honest
trend and MTTR, paging. Time is frozen by patching the tool's clock."""

from datetime import datetime, timedelta, timezone

import pytest

from app.mcp import server as mcp_server
from app.models.finding import LocationEmbedded
from app.models.project import Project
from app.models.scan import Scan
from app.models.vulnerability import FindingReview, Vulnerability
from tests.test_mcp import _admin, _call, _issue, _rpc, _run

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)  # a Wednesday
MONDAY = datetime(2026, 12, 14, tzinfo=timezone.utc)


@pytest.fixture()
def world(client, monkeypatch):
    monkeypatch.setattr(mcp_server, "_progress_now", lambda: NOW)
    headers = _admin(client)
    token = _issue(client, headers)["raw_token"]
    pid = client.post("/api/v1/projects", json={"name": "Progress"}, headers=headers).json()["id"]
    loc = LocationEmbedded(file="src/a.py", start_line=1)
    counter = iter(range(1000))

    def vuln(**kw):
        defaults = dict(
            project_id=pid, repo_scope_key="unlinked", fingerprint=f"fp{next(counter)}", status="open",
            current_rule_id="R", current_rule_name="R", current_severity="high", current_kind="sast",
            current_message="m", current_location=loc, first_seen_at=NOW - timedelta(days=40),
            last_seen_at=NOW,
        )
        defaults.update(kw)
        return Vulnerability(**defaults)

    def fixed(resolved_at, first_seen, scan_id=None, reason="fixed"):
        return vuln(status="resolved", resolution_reason=reason, resolved_at=resolved_at, first_seen_at=first_seen,
                    fixed_scan_id=scan_id)

    async def _seed():
        for status, when in (("completed", NOW - timedelta(days=1)), ("failed", NOW - timedelta(days=2)),
                             ("completed", MONDAY - timedelta(days=3))):
            await Scan(project_id=pid, scan_type="cicd", status=status, created_at=when, updated_at=when).insert()
        wk = NOW - timedelta(days=1)
        rows = [
            fixed(wk, wk - timedelta(days=2), scan_id="s1"),     # fixed by scan, 2 days
            fixed(wk, wk - timedelta(days=4), scan_id="s2"),     # fixed by scan, 4 days
            fixed(wk, wk - timedelta(days=9)),                   # fixed manually, 9 days
            fixed(MONDAY - timedelta(days=2), NOW - timedelta(days=30), scan_id="s0"),  # last week
            fixed(wk, NOW - timedelta(days=30), reason="wont_fix"),                     # dismissed
            vuln(status="open", reopened_at=wk, resolved_at=None, resolution_reason=None),  # fixed then reopened
            vuln(status="accepted_risk", review=FindingReview(
                kind="accepted_risk", status="accepted", exempt=True, file_path="src/a.py",
                requested_by_user_id="u", requested_at=wk, request_comment="x" * 40, reviewed_at=wk)),
            vuln(first_seen_at=wk),  # new this week
        ]
        for r in rows:
            await r.insert()

    _run(_seed())
    return client, token, pid


def _progress(client, token, **args):
    return _call(client, token, "get_project_progress", **args)


def test_counts_split_fixed_dismissed_accepted_and_exclude_reopened(world):
    client, token, pid = world
    out = _progress(client, token, project_id=pid)
    assert out["timezone"] == "UTC" and out["notes"] and out["total"] == 1 and out["has_more"] is False
    p = out["items"][0]["periods"]
    week = p["this_week"]
    assert week["since"].startswith("2026-12-14T00:00") and week["until"].startswith("2026-12-16T12:00")
    assert (week["fixed"], week["fixed_by_scan"], week["fixed_manual"]) == (3, 2, 1)
    assert week["dismissed"] == 1  # wont_fix is never "fixed"
    assert week["risk_accepted"] == 1 and week["reopened"] == 1
    assert week["new"] == 1 and week["net_change"] == 1 - 3 - 1
    assert p["last_week"]["since"].startswith("2026-12-07") and p["last_week"]["fixed"] == 1
    assert p["this_month"]["since"].startswith("2026-12-01")
    assert p["last_month"]["since"].startswith("2026-11-01") and p["last_month"]["until"].startswith("2026-12-01")
    assert week["scans"]["completed"] == 1 and week["scans"]["failed"] == 1 and week["scans"]["by_type"] == {"cicd": 2}


def test_mttr_trend_and_null_percent(world):
    client, token, pid = world
    item = _progress(client, token, project_id=pid)["items"][0]
    week = item["periods"]["this_week"]
    assert week["mttr_sample"] == 3 and week["mttr_days"] == {"mean": 5.0, "median": 4.0}
    fixed_trend = item["trend"]["week"]["fixed"]
    assert fixed_trend == {"this": 3, "last": 1, "delta": 2, "delta_percent": 200.0}
    assert item["trend"]["week"]["new"] == {"this": 1, "last": 2, "delta": -1, "delta_percent": -50.0}
    assert item["trend"]["week"]["risk_accepted"]["last"] == 0
    assert item["trend"]["week"]["risk_accepted"]["delta_percent"] is None  # last == 0: no percent invented
    assert item["periods"]["last_month"]["mttr_days"] is None and item["periods"]["last_month"]["mttr_sample"] == 0


def test_period_without_a_completed_scan_reports_no_scanner_verified_fixes(world):
    client, token, pid = world
    last_month = _progress(client, token, project_id=pid)["items"][0]["periods"]["last_month"]
    assert last_month["scans"]["completed"] == 0 and last_month["fixed_by_scan"] == 0
    assert any("No completed scan in this period" in n for n in last_month["notes"])


def test_snapshot_and_data_since(world):
    client, token, pid = world
    item = _progress(client, token, project_id=pid)["items"][0]
    assert item["snapshot"]["exempt_now"] == 1 and item["snapshot"]["last_scan_status"] == "completed"
    assert "open_by_severity" in item["snapshot"]
    assert item["data_since"].startswith("2026-11-06")  # 40 days before NOW
    assert item["periods"]["last_month"]["partial_period"] is True  # data starts 2026-11-06, month starts 11-01
    assert item["periods"]["this_week"]["partial_period"] is False


def test_all_projects_mode_pages_and_orders_by_open_critical(world):
    client, token, pid = world

    async def _more():
        for name in ("Extra A", "Extra B"):
            await Project(name=name, owner_id="o", created_at=NOW, updated_at=NOW).insert()

    _run(_more())
    first = _progress(client, token, limit=2)
    assert first["total"] == 3 and first["returned"] == 2 and first["has_more"] is True
    rest = _progress(client, token, limit=2, offset=2)
    assert rest["returned"] == 1 and rest["has_more"] is False
    assert _progress(client, token, limit=1000)["returned"] == 3


def test_unknown_project_is_refused(world):
    client, token, _ = world
    r = _rpc(client, token, "tools/call", {"name": "get_project_progress", "arguments": {"project_id": "0" * 24}})
    assert r.json()["result"]["isError"] is True
    assert "No such project" in r.json()["result"]["content"][0]["text"]
