# Finding review: admin-accepted exemptions from the CI gate

## Why this exists

Pipelines fail on critical/high findings in the scanner's local JSON report, counted by a `grep`
that lives in every customer's pipeline YAML (`frontend/lib/cicd/findings-gate.ts`). Marking a
finding as a false positive used to hide it only in the portal, so the next pipeline run failed on it
again; and any project member could make that call alone.

Now a member *requests* an exemption, a portal admin decides, and an accepted exemption stops the
finding counting in the portal **and** in the CI gate, with no change to anyone's YAML.

## Review mode is a workspace setting (per kind)

Two admin-only settings (Settings > General, `PUT /api/v1/workspace-settings`, no project twin) decide what a
member's request becomes. They replaced the old on/off booleans `finding_review_required` and
`risk_acceptance_review_required` (still stored, read only by migrations, and served as derived read-only values
`mode != "off"`).

| Setting | Default | `post_review` | `pre_approval` | `off` |
|---|---|---|---|---|
| `false_positive_review_mode` | `post_review` | `provisional`, exempt now | `pending`, still blocks | `accepted` |
| `risk_acceptance_review_mode` | `pre_approval` | `provisional`, exempt now | `pending`, still blocks | `accepted` |

- **`post_review`**: auto-approved. The finding stops blocking CI and the portal at once (`review.exempt = true`), the
  requester is told "auto-approved, an admin may follow up", and admins get `finding.review_requested` ("Auto-approved,
  needs your review"). It sits in Finding Reviews until an admin confirms (`accepted`) or rejects it (the finding reopens).
  Audit row `Finding Review Provisionally Accepted`. `reviewed_at` stays empty: it means "an admin decided", which the
  risk acknowledgement validity check depends on.
- **`pre_approval`**: the request is `pending`, the finding keeps blocking, an admin decides.
- **`off`**: accepted the moment it is made, reviewed by the requester, comment "Auto-accepted: admin review is off",
  audit `Finding Review Auto-Accepted`; no admin is asked, the row shows only under Accepted and can still be revoked.

Flipping a mode never rewrites rows: pending requests stay pending and exemptions stay exempt. The exemption side
effects live in one helper (`_exemption_fields`) shared by every immediate exemption and an admin's `decide`.
`risk_acceptance_max_days` (new-workspace default 180, 1-365; a stored value is never raised) caps any single grant, initial or extended, at that many days from now; lowering it never touches existing rows. Per-severity windows are described below and in `docs/RISK_ACCEPTANCE_WINDOWS.md`.

## Statuses and `review.exempt`

`pending, provisional, in_review, accepted, rejected, revoked, expired`. Open = the first three. **`review.exempt` is the
only exemption signal**; `finding_review_service._set_state` (and the guarded writes in `claim`) set status and exempt
together.

| Status | exempt | Meaning |
|---|---|---|
| `pending` | no | Waiting for an admin; still blocks |
| `provisional` | yes | Auto-approved (`post_review`); an admin confirms later |
| `in_review` | as it was | An admin asked a question. From `provisional` it stays exempt (a question is not a verdict); from `pending` it stays blocking. `queried_from` records which |
| `accepted` | yes | Final; an admin can revoke it |
| `rejected`, `revoked`, `expired` | no | Closed; a new request may follow, with a new `review.id` |

A request while one is open (`pending`, `provisional`, `in_review`) is a **409** ("A request is already open for this
finding. Add to its conversation instead."); while `accepted` a 409 ("already exempted"). The old silent overwrite of a
same-kind pending request is gone. A finding with an exempt review cannot be moved to open/in_progress by status change
(409) until an admin rejects or revokes.

## The workflow

| Finding kind | What a member may request | Effect while not exempt |
|---|---|---|
| Code (SAST, secret, config) | False positive (comment required) | None: still open, still blocks CI |
| Any finding, dependency included | Accepted risk (comment of 40+ chars; the remediation due date is set by severity) | None |

A dependency finding cannot be a false positive (422): a published advisory against the installed version is almost never wrong.

A portal admin (`User.role == "admin"`) decides on **Administration > Finding Reviews**, whose default view is
`status=needs_action` (pending, provisional, or in_review awaiting the admin; oldest first; a pseudo-status, not in the
real status list). `decide` works from `pending`, `provisional` and `in_review`: accept makes it `accepted`; reject needs
a comment, and rejecting something that was exempt (provisional, or in_review from provisional) **reopens the finding at
once**, while rejecting a `pending` one changes nothing. A later revoke (comment required, `accepted` only) also reopens
it. An admin cannot approve their own request (403) unless they are the only active admin (audited `self_approved:
true`); rejecting your own is allowed. Concurrent actions on one review resolve through a conditional update: the loser
gets a 409 "This review changed while you were writing. Reload and try again."

### Conversation on a request

An admin and the requester talk on the finding detail page (`#review-thread`), through
`GET /projects/{id}/vulnerabilities/{vid}/review/thread` and `POST .../review/messages`.

- **Who posts**: only the requester (as `requester`, even if also an admin) and portal admins (as `admin`). The POST is
  `require_member`, so a viewer is refused by default; a member who is neither gets 403. **Who reads**: every project
  member, viewers included. The GET returns `can_post` and `post_as`, computed with the same rules as the POST.
- **State**: an admin's message on `pending`/`provisional` is a question and moves the review to `in_review`
  (`awaiting = requester`); further admin messages keep it there; the requester's reply sets `awaiting = admin`. A
  requester message on `pending`/`provisional` adds context without changing status. Posting to `accepted` is a 409 ("This
  exemption is final. Revoke it to reopen the question."), to rejected/revoked/expired "This review is closed.", past
  200 messages "message limit".
- **Storage**: the insert-only `review_messages` collection (body 1-4000 chars; no edit or delete route; removed with the
  project, never expired). It is separate from `Vulnerability` so a whole-document save during ingest cannot drop a
  message. `review.message_count`, `last_message_at` and `awaiting` are denormalized counters. Earlier requests' threads
  come back under `earlier`.
- **Notifications**: a question notifies the requester (`finding.review_query`, in-app always, email by default); a reply
  notifies the admins who posted on that review, else all admins (`finding.review_reply`). Bodies name the rule and file,
  never the message text. Audit rows `Finding Review Queried` and `Finding Review Reply Posted` (body truncated to 500).

### Remediation due date, risk accepted until, and more time

User-facing terms: **Remediation due date** (set by severity when the request is made), **Risk accepted until** (the
effective, approved end of the exemption) and **Request more time** (an extension). Wire fields and audit action names keep
their old spelling (`requested_expires_at`, `expires_at`, `Finding Review ETA ...`) for API and audit continuity.

- **Set by severity, not chosen.** `request_review` computes `requested_expires_at = requested_at + risk_window_days(severity)`
  from the workspace's per-severity windows (defaults critical 15, high 30, medium 90, low 180; info and unknown use low;
  see `docs/RISK_ACCEPTANCE_WINDOWS.md`) and snapshots `severity_at_request` and `window_days` on the review; a later severity
  change does not move it. `risk_expiry_days` is gone from the single and bulk request bodies and a client that still sends
  it gets a 422. The exemption lasts only until then: `expires_at` is that date from the moment the risk becomes exempt.
- **Admin shorten.** `decide` accepts `expires_in_days` and `POST /admin/finding-reviews/{id}/expiry` shortens a live
  exemption (audit `Finding Review ETA Shortened`); a date later than the current one is 422 ("Shortening must end the risk
  acceptance before its current end date"). Accepting a pending risk whose due date already passed is a 409. A pre-feature
  pending risk with no due date gets `min(risk_acceptance_default_expiry_days, risk_acceptance_max_days)`.
- **Request more time (extension).** One `review.extension` at a time, with `extension_history` for decided ones; at most
  **3 approved** extensions per risk acceptance (409 after). Ask at request time (`extension_days` plus
  `extension_justification`, both or neither, 422 otherwise; on `PATCH .../status` and `POST .../bulk`) or later with
  `POST /projects/{pid}/vulnerabilities/{vid}/review/extension` `{days, justification}` (`require_member`, then the
  requester, a project owner or a portal admin, else 403; the risk must be `accepted_risk`, open or accepted, with a future
  end date). Days are at least 1 and the resulting end may not exceed now plus `risk_acceptance_max_days`; the
  justification follows the 40-character rule. The request adds a message to the conversation, audits
  `Risk Acceptance Extension Requested` and notifies admins (`finding.extension_requested`). An admin decides in the queue
  (`POST /admin/finding-reviews/{id}/extension/decide` `{decision, granted_days?, comment?}`, or `extension_decision` on
  `decide` for a request that arrived with one): approve may grant **fewer days than requested, never more** (422), reject needs
  a comment, self-approval is 403 unless the sole active admin. Approval moves the end date by exactly the granted days,
  re-arms the 7 and 1 day warnings, writes `Risk Acceptance Extension Approved|Rejected` (requested, granted, before, after) and
  notifies the requester. **A pending extension never extends CI exemption**: the date moves only on approval, and if the
  risk expires first the extension becomes `lapsed` (so does one pending when the review is rejected or revoked).
- **Admin queue.** `needs_action` includes pending extensions; `extension_pending` and `ending_soon` are further
  pseudo-statuses (not in `_STATUSES`). `ending_soon` lists exempt risk acceptances ending within `within_days` (1-60,
  default 14, up to 500 rows, soonest first) and adds `ending_by_date`. `POST /admin/finding-reviews/bulk-extend`
  `{vulnerability_ids (<=100), days 1-365, comment 1-500}` gives each exempt risk more days, checks every row on its own
  (`{id, ok, detail, expires_at}`), audits each as `Finding Review ETA Extended` (`bulk: true`) and tells each requester once
  per project.
- **Legacy rows.** A legacy accepted risk with `expires_at = null` no longer stays open-ended: the 14-day backfill below
  gives it an end date. False positives never expire.
- **Expiry on every poll tick.** `finding_review_service.tick()` runs on the scan queue's `poll_loop` (and
  `accepted_exemptions` still expires first). An exempt risk past `expires_at` becomes `expired`, `reviewed_at` is kept (so
  older acknowledgements stop counting), the finding reopens, the requester and project owners are notified and a
  `Finding Review Expired` audit row (actor `system`) is written. A pending/in_review-from-pending risk past its
  due date also becomes `expired` (`before_decision`), with nothing to reopen.
- **Warnings.** `finding.risk_expiring` goes to the requester and project owners once at 7 days and once at 1 day left,
  claimed with an atomic `$addToSet` on `review.expiry_warnings`, so ticks and replicas cannot repeat it. A risk granted
  for under 7 days gets only the 1-day warning, under one day none. An expired finding can be requested again.

### Risk acceptance export

`GET /projects/{pid}/risk-acceptances/report.pdf` and `.csv` (query `review_status` `all|accepted|provisional|in_review|pending`,
default `all`) are open to every project member, viewer and auditor (`require_member_or_auditor`); a non-member gets the
usual 404. Columns: finding, rule id, severity, file, fingerprint (first 12 characters), status, requested by, requester
email (masked), role, requested at, remediation due date, risk accepted until, days remaining, extension, approved by,
approved at, justification, first seen (the PDF shows a subset). Emails are masked, the justification goes through
`secret_redaction.redact` (CSV capped at 2000 characters, PDF at 1000), there is no snippet or secret value column, and at
most 2000 rows are written with a "Showing the first 2000 of N risk acceptances." note. Every export is audited as
`Risk Acceptance Report Exported` (format, rows, status). The acknowledgement batch routes stay admin-only.

False-positive exemptions otherwise end on revoke, or when the code changes enough to change the fingerprint.

Every step writes an audit row (`Finding Review Requested / Provisionally Accepted / Auto-Accepted / Queried / Reply
Posted / Accepted / Rejected / ETA Shortened / ETA Extended / Revoked / Expired / Migrated`, plus `Risk Acceptance Extension
Requested|Approved|Rejected`, `Risk ETA Backfilled`, `Risk ETA Backfill Completed` and `Risk Acceptance Report Exported`).

## What "exempt" means, exactly

An exemption is **(fingerprint, repo-relative file)**, scoped to one project and repo scope. The
fingerprint has no path in it (SAST: rule + enclosing function + snippet), so matching it alone
would also silence an identical snippet in another file. A moved or renamed file therefore needs a
new review.

`finding_review_service.accepted_exemptions(project_id, repo_scope_key)` is the single source both
consumers read (it queries `review.exempt`, so `provisional` and `accepted` both count; the wire shape
`{fingerprint, file, kind}` is unchanged), so the portal and the pipeline cannot disagree:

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

## Accepted risk: any finding, its own mode, a real justification (2026-11-05)

See `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md` for the full design.

- **Any finding kind** can be accepted as a risk (`finding_review_service.kinds_allowed`); false positive
  stays code-only. A request while any review is open is a 409.
- **Two independent modes.** `false_positive_review_mode` and `risk_acceptance_review_mode` (see above). Originally two
  booleans; `migrate_risk_review_toggle` seeded the second from the first, then the v3 migration below converted both.
- **The justification is validated** (`validate_risk_comment`): at least 40 characters, at least 6 words of
  two or more letters, not a placeholder or one word repeated. False positives keep "any non-empty comment".
- **Status changes** go through `vulnerability_triage_service.apply_status_change`, shared by the PATCH and
  the bulk route. Moving a finding to `open` / `in_progress` while its review is exempt (provisional, in_review from provisional, or
  accepted) is a 409 ("Ask an admin to reject or revoke the exemption") for both kinds.
- **Notifications.** The requester is told in-app only (`finding.review_decided` is not emailable; the question and
  expiry-warning events are separate and emailable).
  `risk.acknowledgement_requested` (project owner, in-app) and `risk.acknowledged` (admins, in-app) are new.
- **Acknowledgement** (`risk_acknowledgement_service`): an admin, never automatically, emails the project
  owner plus up to 10 extra addresses a PDF and CSV of the accepted risks with a single-use link (token in
  the URL fragment, sha256-stored, 14 days, max 5 sends per recipient, 10 minute resend throttle, a resend
  rotates it). With `smtp_host` unset a recipient is `not_configured` and nothing says "sent". The batch is a
  frozen snapshot; an acknowledgement stops counting once any covered risk is re-decided or revoked
  (state `superseded`). Only admin-confirmed `accepted` risks are eligible, never `provisional`. Extra recipients move finding data outside the portal: flag for NDA/MSA review.

## Migration

`migrate_unreviewed_accepted_risks` does the same for accepted risks set by the old owner/admin-only direct
triage: a review-less `accepted_risk` row reopens as `open`, with a pending accepted-risk review when the
audit trail names who set it (and the original comment), otherwise with no review. Never auto-accepted;
idempotent. The CI gate is unchanged: those rows stop being exempt until an admin accepts.

On startup, `migrate_unreviewed_false_positives` moves every `resolved / false_positive` row that has
no review back to `open` with a **pending** review, keeping the original comment and requester.
Dependency rows marked false positive reopen with no review (that verdict is no longer allowed).
It is idempotent. Expect teams' old false positives to block again until an admin reviews them.

**v3 migrations** (run in the lifespan after the ones above, before the expiry sweep; each idempotent):

- `migrate_review_modes_v3` (marker `review_modes_v3_applied`) maps the old booleans to modes:
  `finding_review_required` true -> `false_positive_review_mode = post_review`, false -> `off`;
  `risk_acceptance_review_required` true -> `pre_approval`, false -> `off`. It writes a `Workspace Settings Migrated`
  audit row (`before`/`after`) and, when false positives became `post_review`, notifies admins. **This loosens an
  existing workspace that had false-positive review "required"**: its new requests are now auto-approved and reviewed
  afterwards. That is why it is audited and announced; set the mode to `pre_approval` to keep approval-first. It never
  touches Vulnerability rows. `migrate_review_defaults_v2` (the earlier "flip both on unless an admin set false" step)
  still runs first and feeds it.
- `migrate_review_fields_v3` gives every existing review a `review.id`, `exempt = (status == "accepted")`,
  `message_count = 0` and `expiry_warnings = []` (audit `Finding Review Migrated`, with a row count). Pending rows stay
  pending whatever the mode.

**Windows and backfill migrations** (after the v3 ones, before the expiry sweep; each idempotent, a failure is logged and does
not stop boot):

- `migrate_risk_windows_v1` (marker `risk_windows_v1_applied`) stores the default windows on a workspace that predates them,
  clamped to its stored `risk_acceptance_max_days` (a stored 90 cannot hold a 180-day low window). It never raises the stored
  maximum; when a window had to be capped it audits `Workspace Settings Migrated` and tells admins.
- `migrate_risk_eta_backfill_v1` gives every exempt accepted risk with no `expires_at`, and every open not-yet-exempt risk with
  no due date, an end date of **deploy time + 14 days** (not 14 days from the original acceptance, which would end most
  legacy rows on deploy day). Each update is conditioned on the null field, so a re-run changes nothing, and the workspace
  marker `risk_eta_backfill_v1_at` is set last. It writes one `Risk ETA Backfilled` row per risk plus
  `Risk ETA Backfill Completed`, sends each requester and project owner one grouped `finding.risk_eta_set` per project, and
  admins one notice linking `/admin/finding-reviews?status=ending_soon`. A crash between the updates and the notices loses
  the notice only; the 7 and 1 day warnings still fire. Runbook: `docs/RISK_ACCEPTANCE_WINDOWS.md`.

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
