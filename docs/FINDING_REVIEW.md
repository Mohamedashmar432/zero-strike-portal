# Finding review: admin-accepted exemptions from the CI gate

## Why this exists

Pipelines fail on critical/high findings in the scanner's local JSON report, counted by a `grep`
that lives in every customer's pipeline YAML (`frontend/lib/cicd/findings-gate.ts`). Marking a
finding as a false positive used to hide it only in the portal, so the next pipeline run failed on it
again; and any project member could make that call alone.

Now a member *requests* an exemption, a portal admin decides, and an accepted exemption stops the
finding counting in the portal **and** in the CI gate, with no change to anyone's YAML.

## Admin review is a workspace setting (default on)

`WorkspaceSettings.finding_review_required` (Settings > General > Finding review, `PUT
/api/v1/workspace-settings`, admin only, no project twin) decides whether a request needs an admin.

- **Off.** A member's request is accepted the moment it is made
  (`finding_review_service.request_review`): review status `accepted`, reviewed by the requester,
  comment "Auto-accepted: admin review is off", the finding resolved as false positive (or
  accepted risk) and exempt from the next scan. Audit row `Finding Review Auto-Accepted`. The
  requester is notified (`finding.review_decided`); no admin is. The row appears on Finding Reviews
  as accepted and an admin can still revoke it.
- **On (default).** Everything below: the request stays pending, the finding keeps blocking, an admin decides.
  Both switches default on for new workspaces. For an existing workspace, the startup migration
  `migrate_review_defaults_v2` (marker `review_defaults_v2_applied`, runs once) flips each switch on unless the
  audit log shows an admin explicitly set it to false; it writes a `Workspace Settings Migrated` audit row
  and notifies admins, and never touches Vulnerability rows.

Flipping the setting never rewrites history: pending requests stay pending (admins still decide
them) and accepted exemptions stay accepted. Acceptance side effects live in one helper
(`_apply_acceptance`) shared by auto-accept and an admin's `decide`.

## The workflow (when review is required)

| Finding kind | What a member may request | Effect while pending |
|---|---|---|
| Code (SAST, secret, config) | False positive (comment required) | None: still open, still blocks CI |
| Dependency (SCA) | Accepted risk (comment required). False positive is refused (422): a published advisory against the installed version is almost never wrong | None |

A portal admin (`User.role == "admin"`) accepts or rejects (rejecting needs a comment) on
**Administration > Finding Reviews**, and can later revoke an acceptance (comment required), which
reopens the finding so the next run blocks again. An admin cannot approve their own request (403) unless they are the only active
admin; that exception is audited with `self_approved: true`. Rejecting your own request is allowed.

**Expiry.** An accepted risk expires: `FindingReview.expires_at` is set on acceptance (default
`risk_acceptance_default_expiry_days` = 90; the approving admin may pass `expires_in_days` 1-365 to `decide`).
False positives never expire, and risks accepted before expiry existed keep `expires_at = null` (no expiry).
`expire_accepted_risks()` (run at startup and at the top of `accepted_exemptions`) sets the review to the
`expired` status, keeps `reviewed_at` unchanged (so older risk acknowledgements stop counting), reopens the
finding like a revoke, writes a `Finding Review Expired` audit row (actor `system`) and notifies the requester.
An expired finding can be requested again. False-positive exemptions otherwise end on revoke, or when the
code changes enough to change the fingerprint.

Every step writes an audit row (`Finding Review Requested / Accepted / Rejected / Revoked / Migrated`)
and a notification (`finding.review_requested` to admins, `finding.review_decided` to the requester).

## What "exempt" means, exactly

An exemption is **(fingerprint, repo-relative file)**, scoped to one project and repo scope. The
fingerprint has no path in it (SAST: rule + enclosing function + snippet), so matching it alone
would also silence an identical snippet in another file. A moved or renamed file therefore needs a
new review.

`finding_review_service.accepted_exemptions(project_id, repo_scope_key)` is the single source both
consumers read, so the portal and the pipeline cannot disagree:

1. **Portal counts.** `report_ingestion_service._apply_suppression` marks matching findings
   `suppressed` with `suppressed_reason` `false_positive` or `accepted_risk`. They are stored and shown
   under "Show suppressed", never counted.
2. **CI gate.** `POST /api/v1/scans` (scanner create-scan) returns `accepted_exemptions`. The scanner
   (v0.40.0+) moves matching findings from `Findings` into a new `AcceptedExemptions` section of its
   report, leaves them out of `Stats` and the exit code, and prints
   `thinkShield: N finding(s) accepted by a portal admin ... reported, not counted`.

## Why no pipeline YAML changes

- Every pipeline downloads the `latest` scanner on each run, so a scanner release reaches all of them.
- YAML pipelines run the scanner with `--server/--token`; it calls create-scan before scanning and
  gets the list in the response. Older scanners ignore the field.
- Azure DevOps Classic runs a script the portal serves (`backend/app/ci_scripts/azure-classic.{sh,ps1}`).
  It writes `accepted_exemptions` from its own registration response to a file and points the
  scanner at it with `ZEROSTRIKE_ACCEPTED_EXEMPTIONS_FILE`.
- **The layout contract.** The YAML gate counts `^      "Severity": "critical"`: six spaces, a
  field of a `Findings` element. An exempted finding is nested one level deeper
  (`"AcceptedExemptions": [{"Fingerprint", "File", "Kind", "Finding": {...}}]`), so its `Severity`
  is indented eight and the unchanged gate does not count it. `TestReportLayoutContract` in the
  scanner fails if that ever changes. Do not "fix" the test; fix the layout.

## Accepted risk: any finding, its own switch, a real justification (2026-11-05)

See `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md` for the full design.

- **Any finding kind** can be accepted as a risk (`finding_review_service.kinds_allowed`); false positive
  stays code-only. A request of the other kind while one is pending is a 409.
- **Two independent switches.** `finding_review_required` now governs false positives only;
  `risk_acceptance_review_required` (admin-only, no project twin, default on) governs accepted risk. A
  startup migration (`migrate_risk_review_toggle`) seeds the new one from the old one when it was never
  stored, so an upgrade never loosens review.
- **The justification is validated** (`validate_risk_comment`): at least 40 characters, at least 6 words of
  two or more letters, not a placeholder or one word repeated. False positives keep "any non-empty comment".
- **Status changes** go through `vulnerability_triage_service.apply_status_change`, shared by the PATCH and
  the bulk route. Moving a finding to `open` / `in_progress` while its review is `accepted` is a 409 ("Ask an
  admin to revoke the exemption") for both kinds.
- **Notifications.** The requester is told in-app only (`finding.review_decided` is not emailable).
  `risk.acknowledgement_requested` (project owner, in-app) and `risk.acknowledged` (admins, in-app) are new.
- **Acknowledgement** (`risk_acknowledgement_service`): an admin, never automatically, emails the project
  owner plus up to 10 extra addresses a PDF and CSV of the accepted risks with a single-use link (token in
  the URL fragment, sha256-stored, 14 days, max 5 sends per recipient, 10 minute resend throttle, a resend
  rotates it). With `smtp_host` unset a recipient is `not_configured` and nothing says "sent". The batch is a
  frozen snapshot; an acknowledgement stops counting once any covered risk is re-decided or revoked
  (state `superseded`). Extra recipients move finding data outside the portal: flag for NDA/MSA review.

## Migration

`migrate_unreviewed_accepted_risks` does the same for accepted risks set by the old owner/admin-only direct
triage: a review-less `accepted_risk` row reopens as `open`, with a pending accepted-risk review when the
audit trail names who set it (and the original comment), otherwise with no review. Never auto-accepted;
idempotent. The CI gate is unchanged: those rows stop being exempt until an admin accepts.

On startup, `migrate_unreviewed_false_positives` moves every `resolved / false_positive` row that has
no review back to `open` with a **pending** review, keeping the original comment and requester.
Dependency rows marked false positive reopen with no review (that verdict is no longer allowed).
It is idempotent. Expect teams' old false positives to block again until an admin reviews them.

## Verified end to end (2026-10-26)

A synthetic repo (a command-injection high in `src/runner.py`, the minimist 1.2.0 critical) was run
through the portal's own generated GitHub Actions gate, unchanged, and the served Azure Classic
PowerShell script:

| Step | Pipeline |
|---|---|
| No reviews | Blocked (1 critical, 1 high) |
| Member requested FP + accepted risk in the UI | Blocked (pending changes nothing) |
| Admin accepted both in the UI | **Passed**; both still in the report, not counted |
| Admin revoked the accepted risk | Blocked (1 critical) |
| Same snippet copied to `src/other.py` | Blocked: same fingerprint, other file, not exempt |
| Azure Classic (PowerShell, absolute source path) | Exemption applied to `src/runner.py` only |
