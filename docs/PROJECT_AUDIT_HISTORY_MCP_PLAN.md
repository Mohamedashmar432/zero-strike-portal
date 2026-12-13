# Plan: repo isolation, full scan history, MCP date-range scans, project Audit Log tab

Status: planned 2026-12-10. Plan by Sonnet 5.5, build by Sonnet 5 subagents, QA after build.

## 0. Already done (this session)
Repo isolation: `scanner_scans._reject_foreign_repo` now compares only against projects sharing a member
or owner with the key's project. Unit-tested; still needs e2e + browser pass (section 5).

## 1. Scan History loses old scans (root cause)
`project_stats_service.get_project_scan_activity(project_id, limit_per_repo=50)` feeds the Scan History tab
(`GET /projects/{id}/scan-activity`, `frontend/components/projects/project-history-tab.tsx`). It keeps only
the newest 50 scans per repo and applies a global heuristic `.limit(limit_per_repo*(repos+1)*3)`, so an old
scan of a busy repo is simply never returned. The tab then filters that truncated list client-side by repo
and month, so it can never reach further back.

Fix: a paginated, server-filtered history endpoint; the tab uses it.
- `GET /projects/{project_id}/scan-history?repo_id=&since=&until=&status=&scan_type=&page=1&page_size=25`
  (member-gated like `scan-activity`; `page_size` max 100). Returns `{items: [ScanHistoryItem + repo_id,
  repo_label], total, page, page_size}` sorted newest first. repo_id `unlinked` = scans matching no repo.
  `since`/`until` filter `created_at` (inclusive/exclusive ISO datetimes). No hidden cap.
- Keep `scan-activity` (trend chart, repo list, current findings) but the list section of the tab switches
  to the new endpoint with a repo select, date-range inputs (native `<input type="date">`), and a pager.
  The trend chart keeps using scan-activity (trend of last 50 is fine; label it "last 50 scans").
- Show the true total ("142 scans") so truncation can never read as the whole history.

## 2. Admin MCP: any number of scans, date-filtered
`mcp/server.py: list_scans` is capped by `MAX_LIMIT=200`, has no date filter, no offset, no repo filter.
- `list_scans(project_id, status, scan_type, repo_url, since, until, limit, offset, brief)`: `since`/`until`
  ISO-8601 on `created_at`; `repo_url` matched with `project_repo_service.repo_url_regex`; `offset` for paging;
  `brief=true` returns only id, project_id, status, scan_type, repo_url, branch, git_commit, created_at,
  completed_at, error_message so a page of 500 stays small. Cap for this tool: 500 per call (others stay 200).
  The result states `total`, `returned`, `offset`, `has_more`, so a truncated page can never read as complete.
- New `list_scan_reports(project_id, since, until, limit, offset)`: per scan severity counts + finding count
  for the window (reuse `project_stats_service.get_severity_by_scan_ids`), brief rows, same paging fields.
- Same `since`/`until`/`offset` on `list_findings` and `list_audit_logs` only if trivial; otherwise leave.
- Output still passes through `_safe_tool` redaction/truncation; each call still writes the `MCP tool called`
  audit row. Update `docs/ADMIN_MCP.md` (tool count 37 -> 38 and the new params).

## 3. Project "Audit Log" tab (portal admin only)
New rail item `audit` ("Audit Log") in `project-sidebar.tsx`, shown only when `user.role === "admin"`;
the data endpoint is `require_admin`, so hiding the tab is cosmetic and the server is the gate. A project
member who is not an admin never sees it and gets 403 from the API.

Backend `GET /admin/projects/{project_id}/audit-overview?since=&until=&days=7` (router
`admin_project_insights.py`, service `project_insights_service`), reusing `audit_service`, `activity_service`,
`scan_counts`, `project_activity`:
- `kpis`: `active_now` (users seen in the last 15 min), `active_users_period`, `total_actions` (audit rows
  for the project in the window), `errors` (failed audit rows + failed scans + project-scoped WARNING+
  system logs), `cicd_scans` and `cloud_scans` with completed/failed splits, `pipelines` (distinct
  `repo_url` + `ci_provider` among cicd scans in the window), `api_key_uses`.
- `users[]`: per user email, role, `last_seen_at`, `active_now`, `actions` count, `scans_started`,
  `errors`, sorted by actions.
- `timeline[]`: newest-first project audit events (actor, action, category via `audit_service.classify`,
  success/failure, time), paged with `limit`(<=200)/`offset`; states how many it dropped, never a silent cut.
- "Active now" needs a timestamp: `user_activity_days` is per day. Add `last_seen_at` to that doc, updated by
  the existing throttled upsert (no new write path), and treat rows without it as not-active-now.
  Admin viewers of a project they are not a member of are still not counted as its users.
Frontend: `frontend/lib/api/admin-project-audit.ts`, `components/projects/project-audit-tab.tsx` (KPI tiles,
users table, event list, date range, category filter), wired into the project page `?tab=audit`. Follow the
Signal Room design system and the admin audit-log page's patterns; no `<style>`/inline script (CSP).

## 4. Work split (disjoint files)
- Agent A (backend): sections 1 (backend) and 2, with tests.
- Agent B (backend + frontend): section 3, with tests.
- Agent C (frontend): section 1 (tab UI), using the contract in section 1.
Shared files (`queryKeys`, `main.py`) are edited minimally; no agent reformats files.

## 5. Verification (after build)
Backend: full pytest + ruff. Frontend: `tsc --noEmit` + `npm run lint` (not `npm run build` while dev runs).
Browser QA per CLAUDE.md, as admin and as non-admin member: backend restarted on :8001 and new routes seen in
`/openapi.json`; Scan History shows scans older than the newest 50, date filter and pager work, totals match;
Audit Log tab visible to admin only, member gets 403; repo isolation e2e (two unrelated users, same repo,
both 201; same-user swapped key 403); MCP `list_scans` with since/until/offset/brief over the wire; finish
with console + network clean, and record what the pass caught.
