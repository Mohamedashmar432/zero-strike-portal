# CI/CD scan timeout and admin scan deletion

Date: 2026-12-02. Code: `services/scan_queue_service.py: expire_stale_cicd_scans`,
`services/scan_deletion_service.py`, `routers/scans.py: delete_scan`, `components/scans/delete-scan-button.tsx`.

## Problem

A CI/CD scan is created by the scanner at the start of a pipeline (`pending`), then moved to `running`
and completed by the scanner's own upload. The portal never hears from a pipeline that is cancelled by an
engineer or fails before its upload step, so that scan stayed `pending` (or `running`) forever. The
"Pipeline scan stalled" alert already fired after about 45 minutes, but nothing changed the status, and
nobody could remove the row: only a whole project, or the admin data purge, deleted scans.

## Timeout

- `poll_loop` (every `queue_poll_interval_seconds`) calls `expire_stale_cicd_scans()`.
- A `cicd` scan in `pending` or `running` whose `updated_at` is older than `cicd_scan_timeout_minutes`
  (env `CICD_SCAN_TIMEOUT_MINUTES`, default 120, 0 disables) is set to **`failed`** with the message
  "Timed out: the pipeline never uploaded a report, so it was most likely cancelled or failed before the
  upload step. Re-run the pipeline to scan again."
- Why `failed` and not a new `cancelled`/`timed_out` status: the portal cannot tell a cancelled pipeline
  from a crashed one, and a new status would have to be taught to every badge, filter, count, digest and
  the MCP tools. The message carries the distinction.
- Each scan is claimed with one conditional `find_one_and_update` on its status and `updated_at`, so an
  upload that lands at the same moment wins and a second replica cannot double-process it.
- One `Scan Timed Out` audit row per scan, `actor_type="system"`. No new notification: the stalled alert
  has already told the project.
- A late upload still works: ingestion completes the scan and clears the timeout message, so a slow
  pipeline is never lost. That is also why the timeout can be fairly short.
- Cloud scans are untouched; their own reaper (`reap_stuck_scans`) already fails them. That reaper is
  now filtered to `scan_type="cloud"`: before, it also picked up every CI/CD scan left `running` for ~45
  minutes and failed it with the cloud worker's "out of memory" message (found by the live E2E pass).

## Admin deletion

`DELETE /api/v1/scans/{scan_id}`, `require_admin` (portal admins only; a project owner gets 403).
Any status. Refused with a readable 409 when:

- the project is under legal hold;
- it is a cloud scan that is `running` (its worker would rewrite what was deleted);
- an Auto-Fix (remediation) job for the scan is `queued`/`running` (it could push a PR for a scan that is gone).

Deleted with the scan: its `Report`, its `Finding` rows, and the scan-scoped AI artifacts
(`AIScanInsight`, `AIAnalysisJob`, `AIFixProposal`, `FixConversation`, `RemediationJob`).

Kept: comments (keyed by vulnerability), AI finding insights (keyed by fingerprint, shared across scans),
compliance audits (historical evidence) and the audit log.

Vulnerabilities span scans and are repaired, not cascaded:

- if the vulnerability still has a finding in another scan, its `latest_finding_id` / `current_scan_id`
  are repointed at the newest remaining finding;
- if no finding is left anywhere, it is deleted, unless it has a review (an accepted exemption must
  outlive the scan that first reported it) or comments, in which case it is kept with its pointers cleared.

Every deletion writes a `Scan Deleted` audit row (the admin, the scan's status/type/branch, and counts).

UI: a red Delete button on the scan page header and a trash icon in the project's Scans table, both
rendered only for portal admins, behind a confirmation dialog that says what is removed and kept.
