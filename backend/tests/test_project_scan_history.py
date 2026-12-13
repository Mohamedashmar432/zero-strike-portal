"""Paginated, server-filtered project scan history, and the MCP scan list/report paging."""

import asyncio
from datetime import datetime, timedelta, timezone

from app.models.finding import Finding, LocationEmbedded
from app.models.scan import Scan
from tests.test_auth_flow import register_and_login
from tests.test_mcp import _admin, _call, _issue
from tests.test_project_scan_activity import _create_project, _headers, _repo

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


async def _scan(project_id, repo_id, when, status="completed", scan_type="cloud", repo_url=None, severities=()):
    scan = await Scan(
        project_id=project_id, scan_type=scan_type, status=status, project_repo_id=repo_id,
        repo_url=repo_url, created_at=when, completed_at=when, updated_at=when,
    ).insert()
    for sev in severities:
        await Finding(
            scan_id=str(scan.id), project_id=project_id, project_repo_id=repo_id, severity=sev,
            message="m", location=LocationEmbedded(file="a.py"),
        ).insert()
    return str(scan.id)


def _history(client, owner, pid, **params):
    return client.get(f"/api/v1/projects/{pid}/scan-history", params=params, headers=_headers(owner))


def test_history_reaches_scans_beyond_the_newest_50_of_a_repo(client):
    owner = register_and_login(client, email="hist1@zerostrike.dev")
    pid = _create_project(client, _headers(owner))["id"]

    async def seed():
        repo = await _repo(pid, "acme/busy")
        old = await _scan(pid, str(repo.id), T0, severities=["high"])
        for i in range(1, 61):
            await _scan(pid, str(repo.id), T0 + timedelta(days=i))
        return str(repo.id), old

    repo_id, old = asyncio.run(seed())
    # The activity feed truncates to the newest 50, which is the bug this endpoint exists to fix.
    activity = client.get(f"/api/v1/projects/{pid}/scan-activity", headers=_headers(owner)).json()
    assert old not in [s["scan_id"] for s in activity["repos"][0]["scans"]]

    body = _history(client, owner, pid, repo_id=repo_id, page=3, page_size=30).json()
    assert body["total"] == 61 and body["page"] == 3 and body["page_size"] == 30
    assert [i["scan_id"] for i in body["items"]] == [old]
    assert body["items"][0]["total_findings"] == 1 and body["items"][0]["repo_id"] == repo_id


def test_history_filters_dates_status_type_and_unlinked(client):
    owner = register_and_login(client, email="hist2@zerostrike.dev")
    pid = _create_project(client, _headers(owner))["id"]

    async def seed():
        repo = await _repo(pid, "acme/one")
        rid = str(repo.id)
        a = await _scan(pid, rid, T0)
        b = await _scan(pid, rid, T0 + timedelta(days=10), status="failed")
        c = await _scan(pid, None, T0 + timedelta(days=20), scan_type="cicd", repo_url="https://x.example/other.git")
        # legacy row: no project_repo_id, URL matches the connected repo's clone URL
        d = await _scan(pid, None, T0 + timedelta(days=30), repo_url="https://github.com/acme/one")
        return rid, a, b, c, d

    rid, a, b, c, d = asyncio.run(seed())
    ids = lambda r: [i["scan_id"] for i in r.json()["items"]]  # noqa: E731
    assert ids(_history(client, owner, pid)) == [d, c, b, a]
    since = (T0 + timedelta(days=10)).isoformat()
    until = (T0 + timedelta(days=30)).isoformat()
    assert ids(_history(client, owner, pid, since=since, until=until)) == [c, b]  # since in, until out
    assert ids(_history(client, owner, pid, status="failed")) == [b]
    assert ids(_history(client, owner, pid, scan_type="cicd")) == [c]
    assert ids(_history(client, owner, pid, repo_id=rid)) == [d, b, a]
    unlinked = _history(client, owner, pid, repo_id="unlinked")
    assert ids(unlinked) == [c] and unlinked.json()["items"][0]["repo_id"] is None
    assert _history(client, owner, pid, repo_id="nope").json()["total"] == 0


def test_history_pagination_and_limits(client):
    owner = register_and_login(client, email="hist3@zerostrike.dev")
    pid = _create_project(client, _headers(owner))["id"]

    async def seed():
        return [await _scan(pid, None, T0 + timedelta(hours=i)) for i in range(5)]

    created = asyncio.run(seed())
    newest_first = created[::-1]
    p1 = _history(client, owner, pid, page=1, page_size=2).json()
    p3 = _history(client, owner, pid, page=3, page_size=2).json()
    assert p1["total"] == 5 and [i["scan_id"] for i in p1["items"]] == newest_first[:2]
    assert [i["scan_id"] for i in p3["items"]] == newest_first[4:]
    assert _history(client, owner, pid, page=9, page_size=2).json()["items"] == []
    assert _history(client, owner, pid, page_size=101).status_code == 422
    assert _history(client, owner, pid, page=0).status_code == 422


def test_history_is_member_gated(client):
    owner = register_and_login(client, email="hist4@zerostrike.dev")
    outsider = register_and_login(client, email="hist5@zerostrike.dev")
    pid = _create_project(client, _headers(owner))["id"]
    assert _history(client, owner, pid).status_code == 200
    assert _history(client, outsider, pid).status_code == 403


# --- MCP ---------------------------------------------------------------------------------------


def _mcp_seed(client):
    headers = _admin(client, email="mcphist@zerostrike.dev")
    token = _issue(client, headers)["raw_token"]
    pid = client.post("/api/v1/projects", json={"name": "Hist"}, headers=headers).json()["id"]

    async def seed():
        out = []
        for i in range(7):
            out.append(
                await _scan(
                    pid, None, T0 + timedelta(days=i), repo_url=f"https://github.com/acme/{'a' if i < 4 else 'b'}.git",
                    severities=["high", "low"] if i == 0 else (),
                )
            )
        return out

    return token, pid, asyncio.run(seed())


def test_mcp_list_scans_pages_filters_and_brief(client):
    token, pid, ids = _mcp_seed(client)
    page1 = _call(client, token, "list_scans", project_id=pid, limit=3, brief=True)
    assert (page1["total"], page1["returned"], page1["offset"], page1["has_more"]) == (7, 3, 0, True)
    assert [r["id"] for r in page1["items"]] == ids[::-1][:3]
    assert set(page1["items"][0]) == set(mcp_brief_keys())
    last = _call(client, token, "list_scans", project_id=pid, limit=3, offset=6)
    assert (last["returned"], last["has_more"]) == (1, False) and last["items"][0]["id"] == ids[0]
    assert "scanner_version" in last["items"][0]  # not brief

    window = _call(
        client, token, "list_scans", project_id=pid,
        since=(T0 + timedelta(days=1)).isoformat(), until=(T0 + timedelta(days=3)).isoformat(),
    )
    assert [r["id"] for r in window["items"]] == [ids[2], ids[1]] and window["total"] == 2
    by_repo = _call(client, token, "list_scans", project_id=pid, repo_url="https://GitHub.com/acme/b")
    assert by_repo["total"] == 3
    # beyond the old 200 cap: a per-call limit above 200 is honoured up to 500
    assert _call(client, token, "list_scans", project_id=pid, limit=100000)["returned"] == 7


def test_mcp_list_scan_reports_counts_and_pages(client):
    token, pid, ids = _mcp_seed(client)
    out = _call(client, token, "list_scan_reports", project_id=pid, limit=2, offset=5)
    assert (out["total"], out["returned"], out["offset"], out["has_more"]) == (7, 2, 5, False)
    oldest = out["items"][-1]
    assert oldest["id"] == ids[0] and oldest["finding_count"] == 2
    assert oldest["severity"]["high"] == 1 and oldest["severity"]["low"] == 1
    newest = _call(client, token, "list_scan_reports", project_id=pid, limit=1)["items"][0]
    assert newest["finding_count"] == 0 and _call(client, token, "list_scan_reports", project_id=pid, limit=1)["has_more"]
    win = _call(client, token, "list_scan_reports", project_id=pid, until=(T0 + timedelta(days=1)).isoformat())
    assert [r["id"] for r in win["items"]] == [ids[0]]


def mcp_brief_keys():
    from app.mcp import server

    return server._BRIEF_SCAN_KEYS
