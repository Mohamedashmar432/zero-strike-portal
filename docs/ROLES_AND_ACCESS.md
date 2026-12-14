# Roles and access

Ticket #39. Two portal roles beside the project roles, plus a per-project access report.

## Roles

| Scope | Role | What it can do |
| --- | --- | --- |
| Portal (`User.role`) | `admin` | Everything. Also passes the admin MCP re-check (`mcp/auth.py`). |
| Portal | `user` | Default. Access comes only from project membership. |
| Portal | `auditor` | Read-only, portal-wide, deliberately narrow (below). Set by an admin through `PATCH /users/{id}` (audit row `User Role Changed`). |
| Project (`ProjectMember.role`) | `owner` | Manage the project, members, keys, repos, settings. |
| Project | `collaborator` | Read and work: trigger scans, triage findings, request fixes, run audits. |
| Project | `viewer` | Read-only member. |

## Viewer: default-deny

`project_service.require_member(project_id, user, *, allow_viewer=None)` is the single membership gate.
For a `viewer`:

* `allow_viewer=None` (the default) admits the viewer only when the current request is a GET/HEAD/OPTIONS.
  The verb comes from `core/request_context.py`, bound by the app-wide `bind_request_context` dependency.
  No bound request (a background task, a spawned task) counts as a write, so the answer is "refused".
* `allow_viewer=False` refuses a viewer even on a GET. Used for API key metadata (`GET /apikeys`,
  `GET /apikeys/{id}`).
* `allow_viewer=True` admits always. Used only for `DELETE /projects/{id}/members/{member_id}`, where a viewer
  may remove their own membership (the handler still refuses removing anyone else).

`require_owner_or_admin` already refuses everything but owners and portal admins, so viewers (and
collaborators) fail it. A new mutating route that calls `require_member` therefore cannot admit a viewer by
accident, and one that calls neither is caught by `tests/test_roles_and_access.py::
test_every_mutating_route_has_an_access_decision`, which reads every route's handler source (and the helpers it
calls) via `tests/_route_access.py`. A viewer also cannot be assigned findings (`apply_assignment`).

Outside HTTP: the user MCP tool `mark_false_positive` refuses viewers (`mcp/user_server.py`); its other tools are
reads. Membership checks that are not `require_member` (project listings, stats, notification fan-out) are reads
or recipients and are unaffected.

## Auditor: minimal

`require_auditor_or_admin` (`core/deps.py`) is used on exactly these routes. Everything else keeps
`require_admin` or membership.

* `GET /audit-logs` and `GET /audit-logs/verify` (not `/audit-logs/system`, which stays admin-only)
* `GET /projects/{id}/access-report`
* `GET /projects/{id}/risk-acceptances` and its `report.pdf` / `report.csv` exports (`require_member_or_auditor`; emails masked, justifications redacted)
* `GET /projects/{id}/compliance-audits` and `GET /compliance/audits/{id}` (`require_member_or_auditor`)
* `GET /projects` lists every project, read-only

An auditor has no project membership, so every other project route returns 403. An auditor cannot create
projects, trigger scans or audits, read secrets, snippets, AI provider keys or key material, or hold an admin MCP
token (`mcp/auth.py` requires `role == "admin"` on every request).

## Access report

`GET /projects/{id}/access-report` (owner, portal admin or auditor; `?format=csv` for a download). Per member:
role, `joined_via` (`self` for the project creator, otherwise `invited`), who invited them, accepted state,
last activity day (`user_activity_days`), API keys they created and their active Connected Apps (OAuth grants)
count. Per project: API key total, active count and last used time. Counts and dates only: no key prefix, hash,
token, invite token or secret value. Each read writes an `Access Report Viewed` audit row.

## Route table

Generated from the live route table (`tests/_route_access.py`). "yes" for a viewer means read-only access; a
viewer is refused on every non-GET row except leaving a project. Portal-admin-only routes (`/admin/*`, `/users`,
audit-log system logs and similar) are not listed. Portal admins pass every row.

| Route | Method | Owner | Collaborator | Viewer | Notes |
| --- | --- | --- | --- | --- | --- |
| `/api/v1/apikeys` | GET | yes | yes | no |  |
| `/api/v1/apikeys` | POST | yes | no | no |  |
| `/api/v1/apikeys/{key_id}` | DELETE | yes | no | no |  |
| `/api/v1/apikeys/{key_id}` | GET | yes | yes | no |  |
| `/api/v1/compliance/audits/{audit_id}` | GET | yes | yes | yes | also auditor (read) |
| `/api/v1/findings/{finding_id}/ai-analysis` | GET | yes | yes | yes |  |
| `/api/v1/findings/{finding_id}/ai-analysis` | POST | yes | yes | no |  |
| `/api/v1/findings/{finding_id}/auto-fix` | GET | yes | yes | yes |  |
| `/api/v1/findings/{finding_id}/auto-fix` | POST | yes | yes | no |  |
| `/api/v1/findings/{finding_id}/comments` | GET | yes | yes | yes |  |
| `/api/v1/findings/{finding_id}/comments` | POST | yes | yes | no |  |
| `/api/v1/fix-proposals/{proposal_id}` | GET | yes | yes | yes |  |
| `/api/v1/fix-proposals/{proposal_id}/approve` | POST | yes | no | no |  |
| `/api/v1/fix-proposals/{proposal_id}/ask` | POST | yes | yes | no |  |
| `/api/v1/fix-proposals/{proposal_id}/conversation` | GET | yes | yes | yes |  |
| `/api/v1/fix-proposals/{proposal_id}/dismiss` | POST | yes | yes | no |  |
| `/api/v1/fix-proposals/{proposal_id}/patch` | GET | yes | yes | yes |  |
| `/api/v1/fix-proposals/{proposal_id}/revise` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}` | DELETE | yes | no | no |  |
| `/api/v1/projects/{project_id}` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}` | PATCH | yes | no | no |  |
| `/api/v1/projects/{project_id}/access-report` | GET | yes | no | no | also auditor (read) |
| `/api/v1/projects/{project_id}/ai-analytics` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/ai-budget` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/ai-budget` | PUT | yes | no | no |  |
| `/api/v1/projects/{project_id}/ai-events` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/ai-provider` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/ai-provider` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/ai-provider/{config_id}` | DELETE | yes | no | no |  |
| `/api/v1/projects/{project_id}/ai-provider/{config_id}` | PUT | yes | no | no |  |
| `/api/v1/projects/{project_id}/ai-provider/{config_id}/activate` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/ai-provider/{config_id}/test` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/ai-usage` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/alerts` | GET | yes | no | no |  |
| `/api/v1/projects/{project_id}/alerts` | PUT | yes | no | no |  |
| `/api/v1/projects/{project_id}/alerts/test` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/audit-log` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/auto-fix/scans` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/compliance-audits` | GET | yes | yes | yes | also auditor (read) |
| `/api/v1/projects/{project_id}/compliance-audits` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}/live-alerts` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/members` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/members` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/members/{member_id}` | DELETE | yes | own membership only | own membership only |  |
| `/api/v1/projects/{project_id}/members/{member_id}` | PATCH | yes | no | no |  |
| `/api/v1/projects/{project_id}/owasp-summary` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/policy` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/policy` | PUT | yes | no | no |  |
| `/api/v1/projects/{project_id}/repos` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/repos` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/repos/{repo_id}` | DELETE | yes | no | no |  |
| `/api/v1/projects/{project_id}/repos/{repo_id}` | PATCH | yes | no | no |  |
| `/api/v1/projects/{project_id}/repos/{repo_id}/pr-status/refresh` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}/repos/{repo_id}/reauth` | POST | yes | no | no |  |
| `/api/v1/projects/{project_id}/repos/{repo_id}/scan-history` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/repos/{repo_id}/sync` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}/risk-acceptances` | GET | yes | yes | yes | also auditor (read) |
| `/api/v1/projects/{project_id}/risk-acceptances/report.csv` | GET | yes | yes | yes | also auditor (read) |
| `/api/v1/projects/{project_id}/risk-acceptances/report.pdf` | GET | yes | yes | yes | also auditor (read) |
| `/api/v1/projects/{project_id}/risk-acknowledgements` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/risk-acknowledgements/{batch_id}` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/risk-acknowledgements/{batch_id}/acknowledge` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}/scan-activity` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/scans` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/scans` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}/scans/{scan_id}/regression` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/vulnerabilities` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/vulnerabilities/bulk` | POST | yes | yes | no |  |
| `/api/v1/projects/{project_id}/vulnerabilities/facets` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/vulnerabilities/summary` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/vulnerabilities/{vulnerability_id}` | GET | yes | yes | yes |  |
| `/api/v1/projects/{project_id}/vulnerabilities/{vulnerability_id}/assignment` | PATCH | yes | yes | no |  |
| `/api/v1/projects/{project_id}/vulnerabilities/{vulnerability_id}/status` | PATCH | yes | yes | no |  |
| `/api/v1/scans/{scan_id}` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/ai-analysis` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/ai-analysis` | POST | yes | yes | no |  |
| `/api/v1/scans/{scan_id}/auto-fix` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/auto-fix` | POST | yes | yes | no |  |
| `/api/v1/scans/{scan_id}/auto-fix/activity` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/auto-fix/approve-batch` | POST | yes | no | no |  |
| `/api/v1/scans/{scan_id}/auto-fix/brief` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/auto-fix/overview` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/auto-fix/quota` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/auto-fix/quota/requests` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/auto-fix/quota/requests` | POST | yes | yes | no |  |
| `/api/v1/scans/{scan_id}/comments/summary` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/findings` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/report` | GET | yes | yes | yes |  |
| `/api/v1/scans/{scan_id}/report/pdf` | GET | yes | yes | yes |  |
