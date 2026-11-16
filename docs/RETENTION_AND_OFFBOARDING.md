# Retention, offboarding export and legal hold (ticket #33)

Code-only. Backup retention and Atlas snapshot settings are infrastructure and are not configured here.

## Retention is opt-in

`WorkspaceSettings.retention_scan_days` and `retention_report_raw_days` default to `None`, meaning keep forever. Nothing is deleted
until a portal admin sets a value (30 to 3650 days, Settings > General). A project owner or admin may set a **shorter** scan window
through `/projects/{id}/policy` (`Project.retention_scan_days`); `workspace_settings_service.effective_retention_policy` takes the
minimum at read time, so a project can never keep data longer than the workspace allows.

## What the sweeper does

`services/retention_service.py: sweep()` runs from the scan queue's `poll_loop` at most once an hour, handles at most 200 scans or
reports per run, and records one `Retention Sweep` audit row (actor `system`, counts only) when it did something.

- `retention_scan_days`: a completed scan older than the window loses its per-scan `Finding` rows and its report's raw JSON/HTML.
  The `Scan` row and the report's summary stats stay, and the scan is marked `data_swept_at` so it is not revisited.
- `retention_report_raw_days`: only the raw JSON/HTML blobs; findings stay.

## Never touched

- `AuditLog` (immutable, no TTL) and the system-log TTL collection, which keeps its own 90-day expiry.
- `Vulnerability` documents, including their review history.
- The latest completed scan of each repo scope, so a project always keeps its current state.
- Any scan referenced by an `accepted` finding review (`current_scan_id`, `first_seen_scan_id`): the evidence behind an accepted risk.
- Every project under legal hold.

Denormalised project counters (`total_findings`, severity rollups) are not recomputed after a sweep; they describe all-time volume.

## Offboarding export, then purge

`GET /admin/projects/{id}/export` (admin) returns a ZIP of `project.json`, `scans.json`, `findings.json`, `vulnerabilities.json`,
`reviews.json`, `compliance_audits.json` and `manifest.json` (record counts and a sha256 per file). Credential-shaped keys (tokens,
secrets, passwords, hashes, `*_enc`, API key material) are stripped by name at every depth. The ZIP is built in memory and
refused with 413 above 200 MB. Each export writes a `Project Data Exported` audit row.

`POST /admin/data/purge` with the `projects` category now answers 409 unless every targeted project has an export from the last 24
hours or the request carries `skip_export: true` (recorded in the `admin.data.purge` audit row). Deleting a project through
`DELETE /projects/{id}` is unchanged apart from the legal-hold refusal below.

## Legal hold

`Project.legal_hold` is set by an admin (`PUT /admin/projects/{id}/legal-hold`, audited as `Project Legal Hold Set` / `Cleared`).
While set, the sweeper skips the project, `DELETE /projects/{id}` answers 409, and a purge touching it answers 409 unless
`force: true`, which is recorded in the audit row.

## Six-year records (HIPAA-style)

Leave `retention_scan_days` unset, or set it to 2190 days or more, and put projects that must be preserved under legal hold. This
page describes how the portal behaves; it is not a compliance determination.

## Limits

Database backups and Atlas point-in-time retention are configured outside this code. A sweep cannot reach data already captured
in a backup, and an export is a point-in-time copy, not an archive format.
