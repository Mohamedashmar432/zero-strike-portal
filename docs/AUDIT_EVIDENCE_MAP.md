# Audit evidence coverage

This document lists which SOC 2 (Trust Services Criteria, Common Criteria series) and ISO/IEC 27001:2022
(Annex A) controls the portal's audit log can supply evidence for, and by which recorded action. It is an
**evidence coverage** map, not a statement that any control is met or that the portal is compliant. Whether
an event is sufficient evidence for a control is an auditor's judgement.

Action names below are the literal strings passed to `audit_service.record(...)` in `backend/app/`
(grep of the call sites). Rows are bucketed `privilege` / `project` / `admin` by
`audit_service.classify` from the action name.

## Coverage

| Framework control | What the audit log can show | Recorded actions |
| --- | --- | --- |
| SOC 2 CC6.1 logical access; ISO 27001 A.5.15 access control, A.5.16 identity management | Who was given or lost access, and with which role | `register`, `Signup Approved`, `Signup Rejected`, `Register Rejected`, `User Invited`, `Invite Accepted`, `Member Role Updated`, `Member Removed`, `User Deleted` |
| SOC 2 CC6.1, CC6.2; ISO 27001 A.5.17 authentication information, A.8.5 secure authentication | Sign-in, sign-out, failed sign-in and credential lifecycle | `login`, `logout`, `Login Failed`, `password_changed`, `password_reset`, `Password Reset Requested`, `Password Reset Requested For Unknown Account`, `Password Reset Email Failed` |
| SOC 2 CC6.1, CC6.3; ISO 27001 A.5.18 access rights, A.8.2 privileged access | Issue, rename and revocation of machine and agent credentials | `API Key Created`, `API Key Revoked`, `MCP credential issued`, `MCP credential renamed`, `MCP credential revoked`, `MCP app authorized`, `MCP app revoked`, `MCP app access denied` |
| SOC 2 CC6.6, CC6.7; ISO 27001 A.8.3 information access restriction | Use of admin-only MCP tools (each call is a fail-closed audit row) | `MCP tool called` |
| SOC 2 CC7.2 monitoring; ISO 27001 A.8.15 logging, A.8.16 monitoring activities | The log itself, plus alerting exercise | `Alert Test Sent`, `Digest Sent`, `Digest Test Sent`, `Global Alerts Updated`, `Project Alerts Updated`, `Live Alert Settings Changed`, `Live Alert Check Triggered` |
| SOC 2 CC7.1 vulnerability management; ISO 27001 A.8.8 management of technical vulnerabilities | Scans run, reports ingested, finding lifecycle and exemptions | `Scan Created`, `Scan Status Updated`, `Scan Report Uploaded`, `Scan Rejected`, `Vulnerability Status Updated`, `Vulnerability Assignment Updated`, `Vulnerability Reconciled`, `Finding Review Requested`, `Finding Review Accepted`, `Finding Review Auto-Accepted`, `Finding Review Revoked`, `Finding Review Expired`, `Risk Acknowledged`, `Risk Acknowledgement Requested`, `Risk Acknowledgement Resent`, `Risk Acknowledgement Link Expired` |
| SOC 2 CC7.1, CC8.1 change management; ISO 27001 A.8.9 configuration management, A.8.32 change management | Configuration and rule changes, and automated code changes | `Workspace Settings Updated`, `Project Policy Updated`, `Project Updated`, `Auto-Fix Settings Updated`, `Scan Engine Rule Pack Published`, `Scan Engine Rule Pack Rolled Back`, `Scan Engine Custom Rule Saved`, `Scan Engine Custom Rule Deleted`, `Scan Engine Rule Retired`, `Scan Engine Rule Restored`, `Scan Engine Thresholds Updated`, `AI Fix Approved`, `AI Fix Branch Pushed`, `AI Fix PR Opened`, `Auto-Fix PR Merged` |
| SOC 2 CC6.1; ISO 27001 A.5.23 cloud services, A.8.4 access to source code | Repository connections and their credentials | `Project Repo Connected`, `Project Repo Re-authenticated`, `Project Repo Removed`, `Repo Credential Added`, `Repo Credential Updated`, `Repo Credential Reconnected`, `Repo Credential Removed`, `Connection Connected`, `Connection Disconnected` |
| SOC 2 CC3.2, CC4.1 risk assessment and monitoring; ISO 27001 A.5.36 compliance with policies | Compliance audit runs | `Compliance Audit Started`, `Compliance Audit Completed`, `Compliance Audit Failed` |
| SOC 2 CC9.2; ISO 27001 A.5.19-A.5.22 supplier relationships | Third-party AI provider configuration and spend limits | `AI Provider Added`, `AI Provider Updated`, `AI Provider Activated`, `AI Provider Deactivated`, `AI Provider Removed`, `Project AI Provider Added`, `Project AI Provider Updated`, `Project AI Provider Activated`, `Project AI Provider Removed`, `Project BYOK Enabled`, `AI Budget Updated` |
| SOC 2 P4.2 / C1.2 retention and disposal; ISO 27001 A.8.10 information deletion | Data and project removal | `admin.data.purge`, `Project Deleted` |

## Controls with no audit evidence yet

The portal records nothing that evidences the following, because they are outside what it observes or are not
yet instrumented. They need evidence from other systems or new audit events.

- SOC 2 CC1 (control environment), CC2 (communication), CC5 (control activities) and most of A1 (availability
  and recovery testing); ISO 27001 clauses 4-10 and A.5.1 policies, A.6 people controls, A.7 physical controls.
- ISO 27001 A.8.13 backup and A.8.14 redundancy: no backup or restore events are recorded here.
- ISO 27001 A.8.20-A.8.22 network security, A.8.24 cryptography management (key rotation), A.8.25-A.8.29
  secure development lifecycle: no audit action covers them; infrastructure and CI logs are the evidence source.
- SOC 2 CC6.4 / CC6.5 physical access and CC7.3-CC7.5 incident response: no incident open/close events.
- Read access to findings and reports (who viewed what) is not recorded; only changes are.
- Failed authorization (403) attempts are not recorded as audit rows.
- Dismissed or failed AI fixes are recorded, but there is no event for model or prompt changes.

## Tamper-evident hash chain

Every row written by `audit_service.record()` (the only writer; there is no update path) carries:

- `seq`: a gap-free integer from an atomic counter (`counters` collection, `$inc` via `find_one_and_update`).
- `prev_hash`: the `hash` of the row at `seq - 1`.
- `hash`: SHA-256 over a canonical JSON array of `seq`, `prev_hash`, `created_at` (UTC, millisecond ISO),
  `action`, `actor_type`, `actor_user_id`, `project_id`, `target_type`, `target_id` and `metadata`.
  `ip_address` and `user_agent` are stored but not hashed.

`GET /api/v1/audit-logs/verify?limit=N` (admin only) recomputes the chain from the first hashed row and returns
`{checked, first_seq, last_seq, ok, first_break, legacy_unhashed_rows}`. `first_break.reason` is one of
`hash_mismatch` (a row was edited), `missing_row` (a row was deleted or never landed), `prev_hash_mismatch`
(rows were reordered or spliced) or `chain_gap`.

Concurrency: a writer takes its `seq` first, then waits up to 2 seconds for the row at `seq - 1` to be inserted.
If it never appears (for example the predecessor's insert failed after taking its number), the new row is stored
with `prev_hash = null` and `metadata.chain_gap = true` instead of failing the request, and verification reports
the missing seq. Failures of the counter or the insert propagate exactly as the insert's always did.

### Limits

- Rows written before this change have no `seq` and are not covered. Verification skips them and reports the
  count as `legacy_unhashed_rows`.
- Metadata is normalised to JSON types (non-JSON values become strings) before hashing and storage.
- Truncating the newest rows leaves a valid shorter chain; nothing in the database can reveal it.
- Someone with write access to the database can edit rows and recompute the entire chain, so this detects
  accidental and casual tampering, not a privileged attacker. Closing that gap means periodically exporting the
  latest `seq` and `hash` to a store the database credentials cannot write to (for example immutable object
  storage) and comparing on verify. **That export is an infrastructure follow-up and is not implemented.**
