# Admin-only portal health, broadcast approval, risk remediation windows, admin visibility: build plan

Status: plan, decision-complete. Written 2026-12-13 against branch `feat/mcp-toggle-and-fingerprint-search`
(HEAD `99b54d7` plus the uncommitted ETA / thread / notification-center work described in
`docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md`, which is **already built** in the working tree and is the
base this plan extends). Planner: read-only on code. Builders follow section 9; testers follow section 10. Where
this plan and the code disagree at build time, the code's current behaviour wins for anything this plan does not
explicitly change, and the builder records the discrepancy in its report.

Product-owner scope:

1. Portal-health notifications reach portal admins only.
2. Admin Broadcast center with an approval step; auto-drafts for major portal and scanner releases; nothing reaches
   users until an admin approves.
3. Risk acceptance CSV/PDF export for every project member.
4. Admin-only surfaces disappear for everyone else (no "admin only" placeholders).
5. Replace the "Ignore in CI for" / "ETA" wording with standard governance terms.
6. Severity-based remediation windows with an extension request flow.
7. Backfill a 14-day end date onto every existing risk acceptance that has none.

---

## 1. Findings from the code

### 1.1 Notification audiences today (requirement 1)

`Audience` is `"project" | "admin" | "all"` (`backend/app/core/notification_events.py:20`). Recipients are resolved
in `backend/app/services/notification_service.py:64-92`: `all` = every active, approved user (`:67-69`), `admin` =
active approved admins (`:71-74`), `project` = members of the named project. Admin-audience events are also posted
to the portal-wide webhook (`notification_service.py:126-127` -> `alert_service.send_global`,
`backend/app/services/alert_service.py:367`). Webhook channels with a project list only receive events that carry
that project id (`backend/app/services/webhook_channel_service.py:116`), so project-less admin events never reach a
project-scoped channel.

| Event (`notification_events.py` line) | Audience today | Portal health? | Change |
|---|---|---|---|
| `scan.completed` (:46) | project | no | none |
| `scan.failed` (:53) | project | **partly** | When the failure is portal-side (see 1.2) the project gets a generic body and admins get the detail through a new admin event `scan.portal_failure`. |
| `compliance.audit_completed` / `controls_failing` (:61, :68) | project | no | none |
| `autofix.proposal_created` / `apply_failed` / `quota_exhausted` (:76-97) | project | no | none |
| `ai.budget_threshold` (:98) | project, narrowed to owner (`ai_budget_service.py:130-138`) | no (project spend the owner set) | none; see decision D1.3 |
| `autofix.quota_requested` (:107) | admin | n/a | none |
| `finding.review_requested` (:115) | admin | n/a | none |
| `finding.review_decided` (:123) | project, narrowed | no | none |
| `risk.acknowledgement_requested` (:131) / `risk.acknowledged` (:140) | project / admin | no | none |
| `scanner.unhealthy` (:148), `scanner.binary_missing` (:156), `scanner.download_failed` (:187) | admin | yes | none (already admin) |
| `user.signup_requested` (:165) | admin | n/a | none |
| `scan_engine.rule_noisy` (:173) | admin | n/a | none |
| `email.delivery_failed` (:180) | admin | yes | already admin; set `emailable=False` (emailing about broken email is noise) |
| `pipeline.upload_stalled` / `pipeline.silent` (:196, :204) | project | no (customer pipeline) | none |
| `dependency.new_advisory` (:212) | project | no | none |
| `advisories.feed_unreachable` (:221) | admin | yes | none |
| `portal.error` (:230) | admin | yes | none |
| `finding.review_query` (:238), `finding.review_reply` (:247), `finding.risk_expiring` (:255) | project / admin / project | no | relabel only (section 6) |
| `portal.announcement` (:264) | **all, sent immediately** | no | only via an approved broadcast (section 3) |
| `scanner.version_published` (:273) | **all, sent immediately** (`download_service.py:313`) | no | only via an approved broadcast |
| `scan_engine.rule_pack_published` (:282) | **all, sent immediately** (`scan_engine_service.py:504`) | no | only via an approved broadcast |

Direct paths outside `notify()`:

| Path | Who receives | Portal health? | Change |
|---|---|---|---|
| `notification_service.report_email_failure` (`notification_service.py:213-236`), called from `_send_emails` (`:209-210`), `auth_service.py:199`, `:482` | admins (`email.delivery_failed`) | yes | classify refusals, see 1.3 |
| `email_service.send_email` ERROR log "SMTP send failed" (`email_service.py:105-114`) -> `portal.error` via `error_alert_service.alert_rows` (`error_alert_service.py:49-80`) | admins | yes | none |
| `alert_service.send_global` (`alert_service.py:367`) | the portal-wide webhook (admin-configured) | yes | none |
| `alert_service.on_scan_failed` -> `send_project_alert` (`alert_service.py:358-365`, `:254-272`) | the project's own webhook and up to 3 owner-chosen mailboxes | partly | uses the same generic body as `scan.failed` for portal-side failures |
| `alert_service._safe_emails` (`:203-251`) failures | audited only | yes | also call `report_email_failure("project alert")` |
| Webhook channel delivery failures (`webhook_channel_service`) | recorded on the channel (admin page), WARNING log | yes | none (already admin-only) |
| `pipeline_alert_service.notify_scan_failed` (`pipeline_alert_service.py:63-80`) | project (`scan.failed`) | partly | portal-side split, see 1.2 |
| Startup `scanner.unhealthy` (`main.py:131`) | admins | yes | none |
| Review-mode migrations notify via `finding.review_requested` (`finding_review_service.py:788`, `:877`) | admins | n/a | none |

### 1.2 Portal-side scan failures leak into project notifications

`cloud_scan_service.run_cloud_scan` (`backend/app/services/cloud_scan_service.py:488-530`) stores the raw exception
text as `scan.error_message` (`_fail`, `:471-485`) and sends it as the `scan.failed` body
(`pipeline_alert_service.py:73`). For `ScannerUnavailableError` (`:526`), the low-disk guard (`_guard_disk`,
`:506`, `:508`) and unexpected exceptions (not `CloudScanError`, `:524`), that text describes the portal's own
infrastructure (binary path, disk), and it reaches every project member, the project webhook and the project
mailboxes.

### 1.3 "Outbound email is failing" while settings say email is configured

`email_delivery_configured` is `bool(settings.smtp_host)` (`backend/app/routers/notifications.py:144`,
`live_alert_service.py:729`, `:760`). It means "an SMTP host is set", not "mail is getting through". The
"Outbound email is failing" notification (`notification_service.py:226-232`) is raised only when `send_email`
**raised**, and `send_email` returns silently while `smtp_host` is empty (`email_service.py:71-73`). So the
two can only appear together when a host *is* set and at least one send failed. That combination is consistent,
not contradictory.

It is still a bug, in two ways:

1. **Classification.** `_send_emails` counts any exception per recipient as a failure (`notification_service.py:194-201`),
   including `smtplib.SMTPRecipientsRefused` for one bad address (for example a test account on a non-routable
   placeholder domain). One refused recipient therefore raises "Outbound email is failing" for the whole portal.
   That is the most likely source of the observed alert. Confirm by reading the matching `system_logs` rows
   (`SMTP send failed`, `error_type`, `smtp_code`) on the environment where it was seen.
2. **Misleading flag.** The settings page reads "configured" as "working". Admins need the last failure and last
   success next to it.

Fix (WP1): treat `SMTPRecipientsRefused` and 5xx `SMTPDataError` codes 550-553 as per-recipient refusals (WARNING
log, no portal alert). Raise `email.delivery_failed` only on connection, TLS, auth and 4xx/421 transport errors.
Track `email_health = {last_success_at, last_failure_at, last_failure_type}` in process memory, updated in
`send_email`, and serve it only to admins (section 5.6).

### 1.4 Announcements and releases are sent without approval

- `POST /notifications/announcements` (`backend/app/routers/notifications.py:96-111`, guard `require_admin`)
  calls `notify("portal.announcement")` and delivers at once to every active, approved user. This is the path behind
  the incident where a test run reached 67 users.
- `download_service.publish` (`backend/app/services/download_service.py:208`) emits `scanner.version_published` to
  everyone at `:313` when the version is new (`version_known` check in the same function).
- `scan_engine_service` emits `scan_engine.rule_pack_published` to everyone (`scan_engine_service.py:501-510`).
- There is no portal version signal: `main.py:187` hardcodes `version="0.1.0"`, and `frontend/package.json:3`
  says `0.1.0`.

### 1.5 Risk acceptance exports

- `GET /projects/{id}/risk-acceptances/report.pdf|csv` (`backend/app/routers/risk_acknowledgements.py:233-246`)
  are `require_admin`. They preview what an acknowledgement batch would attach.
- Rows come from `eligible_items` (`risk_acknowledgement_service.py:64-68`, `status == accepted` only).
  `snapshot` (`:81-108`) builds `AckItem` (`backend/app/models/risk_acknowledgement.py:25-40`), which has **no end
  date, status, requester name or role**.
- CSV writer: `render_csv` (`risk_acknowledgement_service.py:460-466`), formula-safe `_csv_cell` (`:447-457`), BOM.
- PDF: `pdf_report_service.render_risk_acceptance_pdf` (`pdf_report_service.py:272-274`). It is built from tables
  only, with no `<pre>`, per the split-crash note. `_MAX_RISK_ROWS = 2000` (`:232`), `_RISK_COMMENT_MAX_CHARS = 1000`
  (`:233`).
- Frontend: the Risk accepted tab (`frontend/components/vulnerabilities/risk-accepted-panel.tsx:252-270`) shows
  "PDF preview" / "CSV preview" to admins only.

### 1.6 ETA mechanics (requirements 5-7)

- The request carries `risk_expiry_days`, chosen by the user within `1..ws.risk_acceptance_max_days`
  (`finding_review_service.py:178-191`). It is stored as `requested_expires_at = now + days` (`:231`).
- `post_review` and `off` copy it to `expires_at` at once (`:248`, `:279`). An admin acceptance keeps it as the
  ceiling (`_accepted_eta`, `:420-445`), and `shorten_eta` can only lower it (`:447-489`).
- `expire_accepted_risks` runs every tick and at the top of `accepted_exemptions` (`:491-527`, `:663`).
  Warnings go out at 7 days and 1 day before the end date, claimed atomically (`:565-601`).
- Legacy exempt risks with `expires_at = None` **never expire**. The panel shows "No expiry"
  (`risk-accepted-panel.tsx:352`, `review-panel.tsx:105`).
- Settings: `risk_acceptance_max_days: int = 90` (`backend/app/models/workspace_settings.py:66`, schema
  `backend/app/schemas/workspace_settings.py:66`, `:139` with `ge=1, le=365`). `config.risk_acceptance_default_expiry_days = 90`
  (`backend/app/core/config.py:56`).
- Copy sites are listed in section 6.

### 1.7 Admin gating in the frontend (requirement 4)

The full inventory is in section 7.1. The primitives are:

- `useHasRole` (`frontend/lib/hooks/use-has-role.ts:4-6`) returns `false` while loading.
- `RequireRole` (`frontend/components/auth/require-role.tsx:12-13`).
- The dashboard layout returns `null` until `user` is loaded (`frontend/app/(dashboard)/layout.tsx:35`), so no
  role-loading flash is possible under `(dashboard)` today.
- `/admin/*` renders an "Admins only" EmptyState (`frontend/app/(dashboard)/admin/layout.tsx:16-36`).
- `/settings/*` has **no** role guard (`frontend/app/(dashboard)/settings/layout.tsx`).
- `settingsLinks` shows all nine pages to everyone (`frontend/components/layout/nav-links.ts:43-53`,
  `settings-nav.tsx:15`).

---

## 2. Decisions

| # | Decision | Why |
|---|---|---|
| D1.1 | "Portal health" = anything that describes the portal's own infrastructure: SMTP, DB, queue, scanner binary/downloads, advisory feed, webhook delivery, unhandled errors. Every such event is `audience="admin"`. The catalog gains `portal_health: bool`, and a test asserts `portal_health -> audience == "admin"`. | Makes the rule structural, so a new health event cannot ship to projects. |
| D1.2 | `scan.failed` stays a project event; portal-side failures get a generic project body plus new admin event `scan.portal_failure` with the detail. `Scan.error_message` gets the generic text, and the raw text moves to new `Scan.admin_error_detail` (served to portal admins only). | The project still needs to know its scan failed; it must not see infrastructure detail. |
| D1.3 | `ai.budget_threshold` stays with the project owner. | It is project spend against a budget the owner set (CLAUDE.md "AI cost and budgets"), not portal health. Flagged for PO confirmation; the default is to keep it. |
| D1.4 | Email failure alert only on transport-level failures; per-recipient refusals are logged, not alerted (1.3). | The observed false alarm. |
| D2.1 | Every `audience="all"` event is delivered **only** by `broadcast_service` for an approved broadcast. `notify()` refuses an `all` event (logs ERROR, returns 0). | Makes the 67-user incident impossible through any code path, not just the one route. |
| D2.2 | One `Broadcast` document per announcement with states `draft -> sending -> sent / partially_failed`, or `draft -> rejected`. Per-recipient `BroadcastDelivery` rows. Approval is an atomic `find_one_and_update` on `{status: "draft", revision}`. Each email delivery is claimed `pending -> claimed` before sending, so it is at most once. A `claimed` row older than 10 minutes becomes `unknown` and is **never retried**. | Idempotent, crash-safe, truthful. |
| D2.3 | Approval requires `confirm_in_app_count` and `confirm_email_count` equal to the server's count at approval time; otherwise 409 with the fresh preview. The UI makes the admin type the total when it is above 10. | The explicit count step from the lesson. |
| D2.4 | Audiences: `all` (active + approved), `admins`, `projects` (members of up to 20 chosen projects), `test` (the acting admin plus up to 5 named active accounts, no free-text addresses). When `app_env == "development"`, any non-`test` audience is refused with 409 unless `BROADCAST_ALLOW_LIVE_IN_DEV=true`. | QA can never mass-send from dev. Live sends on dev need a deliberate env flag. |
| D2.5 | "Major" = a semver **major or minor** increase over the previous version (a leading `v` is allowed). A patch bump makes no draft. An unparseable version makes a draft (harmless, because a draft sends nothing). First boot with no stored version just records it. Scanner publish takes `announce=auto|always|never` (default `auto`). | Patch releases are noise; drafts are cheap and gated. |
| D2.6 | Portal version comes from env `PORTAL_VERSION`, baked at image build (`ARG PORTAL_VERSION` -> `ENV`) by the release pipeline from the git tag. Default `"0.0.0-dev"`. The FastAPI `version=` reads it. The last seen version is stored in a `BroadcastState` singleton. | The only reliable signal for a release on Azure Container Apps. |
| D2.7 | Auto drafts are made for portal releases, scanner releases and rule-pack publishes. Each has a unique `dedupe_key` (`portal_release:2.3.0`, `scanner_release:1.4.0`, `rule_pack:17`), so replicas and restarts cannot duplicate one. Admins are told through new admin event `broadcast.draft_created`. | "Waits in the admin's Broadcast tab and notification list." |
| D2.8 | Email broadcasts honour a per-user email opt-out: `portal.announcement`, `scanner.version_published` become `emailable=True, default_email=True`, and `scan_engine.rule_pack_published` becomes `emailable=True, default_email=False`. Opted-out users are recorded as `opted_out`. In-app keeps `always_in_app` for announcement and scanner version. | Gives users a real email opt-out. |
| D2.9 | `POST /notifications/announcements` stays for compatibility, but **creates a draft** (201 `{broadcast_id, status: "draft", delivered: 0}`) and is marked deprecated. | Old clients cannot bypass approval. |
| D3.1 | The existing `/risk-acceptances/report.pdf|csv` routes become member-readable (`require_member_or_auditor`, viewers allowed because they are GETs) and take `review_status` like the list route. Exports are audited. | One code path for the admin preview and the member export. |
| D3.2 | Emails are masked in exports (`mask_email`); names are shown. Justifications go through `secret_redaction.redact` and are capped (CSV 2000 chars, PDF 1000). There is no snippet column at all. | Shareable deliverable; org rule on minimum PII. |
| D4.1 | A non-admin opening an admin URL gets the portal's 404 (`notFound()`), not an "Admins only" page. Admin nav, settings entries and sections are filtered out, never badged. | The PO requirement. The server stays the real gate. |
| D4.2 | Auditor: sees `/admin/audit-log` only (unchanged), may call the risk export API, and sees no Broadcast tab and no admin settings. | Narrow read role per `docs/ROLES_AND_ACCESS.md`. |
| D5 | Primary terms: **"Remediation due date"** for the date set by severity at request time; **"Risk accepted until"** for the effective approved end of the exemption; **"Request more time"** for an extension. Wire field names do not change. | Section 6. |
| D6.1 | Per-severity windows: Critical 15, High 30, Medium 90, Low 180 days (Info and unknown count as Low). They are admin-editable workspace policy, each `1..365`, and each `<= risk_acceptance_max_days`. | Section 5.4. |
| D6.2 | The user no longer chooses a duration. `requested_expires_at = requested_at + window(severity at request)`. Severity is snapshotted on the review and never re-derived. | "Fixed by severity." |
| D6.3 | Extra time is a field on the review (`extension`, plus `extension_history`), not a new review. It can be asked at request time or later while exempt. It is decided in the existing admin queue (`needs_action` includes it) and recorded as a thread message. | It keeps one review identity, one thread and one exemption signal. |
| D6.4 | The exemption covers only the approved window. A pending extension does **not** extend CI exemption. If `expires_at` passes while an extension is pending, the review expires as today and the extension becomes `lapsed`. | "Exemption must only cover the approved window." |
| D6.5 | `risk_acceptance_max_days` keeps its name and now means "no single grant, initial or extended, may end more than N days from now". The new-workspace default rises 90 -> 180. A stored value is never raised. | Reconciles the cap with the per-severity windows without loosening an admin's choice. |
| D7.1 | Backfill end date = **deploy time + 14 days**, not original acceptance + 14 days. | Anchoring on the original acceptance would expire most legacy rows on deploy day and break CI with no warning. Deploy + 14 gives everyone the same notice window. |
| D7.2 | Mass-expiry mitigation: a notice at deploy time (one grouped notification per user per project, plus email), the existing 7-day and 1-day warnings, an admin "Ending soon" view grouped by date, an admin bulk-extend (max 100 per call, audited per row) and member extension requests. No random jitter. | The PO said two weeks; jitter would be arbitrary and unexplainable. |

---

## 3. Broadcast center: data model and flow

### 3.1 Models (new `backend/app/models/broadcast.py`, registered in `backend/app/db/mongo.py`)

```python
BroadcastKind = Literal["manual", "portal_release", "scanner_release", "rule_pack"]
BroadcastStatus = Literal["draft", "sending", "sent", "partially_failed", "rejected"]
Channel = Literal["in_app", "email"]

class BroadcastAudience(BaseModel):
    type: Literal["all", "admins", "projects", "test"] = "test"      # default is the SAFE one
    project_ids: list[str] = []                                       # type == projects, 1..20
    test_user_ids: list[str] = []                                     # type == test, 0..5 (acting admin always added)

class BroadcastCounts(BaseModel):
    in_app_delivered: int = 0
    email_sent: int = 0
    email_failed: int = 0
    email_not_configured: int = 0
    email_opted_out: int = 0
    email_unknown: int = 0

class Broadcast(Document):
    kind: BroadcastKind
    status: BroadcastStatus = "draft"
    revision: int = 1                      # optimistic concurrency for edit/approve
    title: str                             # 1..120
    body: str = ""                         # 0..4000, plain text
    link: str | None = None                # relative portal path only
    severity: Literal["info", "warning"] = "info"
    channels: list[Channel] = ["in_app"]   # 1..2
    audience: BroadcastAudience = BroadcastAudience()
    source: dict = {}                      # {"version", "previous_version"} for auto drafts
    dedupe_key: str | None = None          # unique, sparse
    created_by_user_id: str | None = None  # None = system (auto draft)
    created_at: datetime; updated_at: datetime; updated_by_user_id: str | None = None
    approved_by_user_id: str | None = None; approved_at: datetime | None = None
    confirmed_counts: dict | None = None   # {"in_app": n, "email": m} as confirmed
    rejected_by_user_id: str | None = None; rejected_at: datetime | None = None; reject_reason: str | None = None
    sent_at: datetime | None = None
    counts: BroadcastCounts = BroadcastCounts()
    class Settings:
        name = "broadcasts"
        indexes = [IndexModel([("dedupe_key", 1)], unique=True, partialFilterExpression={"dedupe_key": {"$type": "string"}}),
                   IndexModel([("status", 1), ("created_at", -1)])]

class BroadcastDelivery(Document):
    broadcast_id: str
    user_id: str                           # no address stored; looked up at send time
    channel: Channel
    status: Literal["pending", "claimed", "sent", "failed", "not_configured", "opted_out", "unknown"] = "pending"
    error_type: str | None = None          # exception class name only, never the message
    updated_at: datetime
    class Settings:
        name = "broadcast_deliveries"
        indexes = [IndexModel([("broadcast_id", 1), ("user_id", 1), ("channel", 1)], unique=True),
                   IndexModel([("broadcast_id", 1), ("channel", 1), ("status", 1)]),
                   IndexModel([("updated_at", 1)], expireAfterSeconds=365 * 86400)]

class BroadcastState(Document):           # singleton
    last_portal_version: str | None = None
    class Settings:
        name = "broadcast_state"
```

Both collections are portal-wide and not project data, so nothing is added to the project purge list.

### 3.2 Flow (`backend/app/services/broadcast_service.py`, new)

1. **Draft.** Manual drafts come from `POST /admin/broadcasts`. Auto drafts come from `create_auto_draft(kind, version, previous)`,
   which inserts with `dedupe_key` and treats `DuplicateKeyError` as "already drafted". The auto-draft default is
   `audience.type = "all"`, `channels = ["in_app"]`. Copy:
   - Portal: title "thinkShield {version} is live", body "The portal was updated to {version}. Edit this text
     with what changed before you approve it.", link `null`.
   - Scanner: title "Scanner {version} is available", body "zerostrike {version} is published. CI pipelines that
     download `latest` pick it up on their next run."
   - Rule pack: title "Scan Engine rule pack {version} is active", body = the changelog's first 400 characters.

   Writes audit `Broadcast Drafted` (actor system or admin) and notifies admins with
   `broadcast.draft_created` (link `/notifications?tab=broadcasts`).
2. **Preview** `preview(b) -> {in_app, email, email_configured, opted_out_email, by_role, rule}`, computed fresh
   every time:
   - `in_app` = audience users (for `rule_pack`, those whose in-app preference wants it; for the other kinds,
     everyone because of `always_in_app`).
   - `email` = audience users who want the event's email when the `email` channel is selected, else 0.
   - `rule`: for example "Active, approved accounts (all roles)" or "Active, approved members of 2 projects".
   - Audience users are always `is_active == True and approval_status == "approved"`.
3. **Approve** `approve(b, admin, revision, confirm_in_app, confirm_email)`:
   - Refuse unless `status == "draft"`.
   - Refuse the dev guard (D2.4).
   - Recompute the preview; on a mismatch, 409 with the fresh preview.
   - Then `find_one_and_update({_id, status: "draft", revision}, {$set: status "sending", approved_*, confirmed_counts})`.
     No match means 409.
   - Insert `BroadcastDelivery` rows (`insert_many(ordered=False)`, duplicates ignored).
   - In-app: insert `Notification` rows in chunks of 500 through the new
     `notification_service.insert_broadcast_rows(event_key, user_ids, title, body, link, severity)`, then mark those
     deliveries `sent`.
   - Email: if `smtp_host` is unset, mark every email delivery `not_configured` and send nothing. Otherwise leave
     them `pending` for the worker.
   - Audit `Broadcast Approved` (`{broadcast_id, kind, audience, confirmed_counts}`).
   - The event key per kind: manual and portal_release -> `portal.announcement`, scanner_release ->
     `scanner.version_published`, rule_pack -> `scan_engine.rule_pack_published`. This keeps the notification tabs
     right.
4. **Email worker** `tick()`, from the scan queue `poll_loop` next to `finding_review_service.tick()`:
   - For each `sending` broadcast, claim up to `broadcast_email_batch_size` (default 20) deliveries one by one
     (`find_one_and_update` `pending -> claimed`).
   - Send each in a worker thread with `email_service.send_email(timeout=20)`, then mark `sent`, or `failed` with
     `error_type`.
   - Rate is capped at `broadcast_email_per_minute` (default 60), enforced by the per-tick batch and a stored
     `last_batch_at`.
   - Any `claimed` row older than 10 minutes becomes `unknown`, never retried.
   - When no `pending` or `claimed` rows remain: `status = sent`, or `partially_failed` if any `failed` or
     `unknown`. Set `sent_at`, roll up `counts`, audit `Broadcast Sent` with the counts.
   - Transport failures also call `report_email_failure("broadcast")` (admin only).
5. **Reject** `reject(b, admin, reason)`: draft only (409 otherwise). Audit `Broadcast Rejected`. Never deleted:
   history keeps it.
6. **Edit** `update(b, admin, revision, fields)`: draft only. Refused with 409 on a revision mismatch, then
   `revision += 1`. Audit `Broadcast Updated` (metadata lists the field names changed, not their values).

Release hooks:

- `check_portal_release()` runs once in the lifespan, after migrations. It compares `settings.portal_version` with
  `BroadcastState.last_portal_version`, applies D2.5, then stores the new version.
- `download_service.publish` replaces its `scanner.version_published` notify (`download_service.py:313`) with
  `broadcast_service.on_scanner_version(version, announce)`. That compares with the highest other published version
  by semver and applies D2.5.
- `scan_engine_service` replaces its rule-pack notify (`:504`) with `broadcast_service.on_rule_pack(version, changelog)`.

---

## 4. Risk remediation windows, extensions, backfill

### 4.1 `FindingReview` additions (`backend/app/models/vulnerability.py`)

```python
class RiskExtension(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex)
    requested_days: int                       # 1..risk_acceptance_max_days
    justification: str                        # validate_risk_comment (40+ chars)
    requested_by_user_id: str
    requested_at: datetime
    status: Literal["pending", "approved", "rejected", "lapsed"] = "pending"
    granted_days: int | None = None           # approved: 1..requested_days
    decided_by_user_id: str | None = None
    decided_at: datetime | None = None
    decision_comment: str | None = None

# FindingReview gains:
severity_at_request: str | None = None        # lowercased current_severity at request time
window_days: int | None = None                # the policy window applied at request time
extension: RiskExtension | None = None        # the current/last extension
extension_history: list[RiskExtension] = []   # decided ones, oldest first, max 3 approved
eta_backfilled_at: datetime | None = None     # set by the 14-day backfill
```

New index: `IndexModel([("review.extension.status", 1), ("review.requested_at", 1)])` for the queue.

### 4.2 `WorkspaceSettings` additions (`backend/app/models/workspace_settings.py`)

```python
class RiskAcceptanceWindows(BaseModel):
    critical: int = 15
    high: int = 30
    medium: int = 90
    low: int = 180            # also used for info and unknown severities

risk_acceptance_windows: RiskAcceptanceWindows = RiskAcceptanceWindows()
risk_acceptance_max_days: int = 180          # default raised from 90; stored values untouched
risk_windows_v1_applied: bool = False
risk_eta_backfill_v1_at: datetime | None = None
```

Resolver: `workspace_settings_service.risk_window_days(severity, ws)`, which returns
`min(window[severity or "low"], ws.risk_acceptance_max_days)`. It is the only place a window is derived. There is no
project twin (CLAUDE.md: spend-bearing and exemption policy stays admin-only).

### 4.3 Request and extension rules

- `request_review(..., extension_days=None, extension_justification=None)`:
  - `window = risk_window_days(vuln.current_severity)`, `requested_expires_at = now + window`.
  - Store `severity_at_request` and `window_days`.
  - If `extension_days` is given, create `extension = RiskExtension(pending)`.
  - The exemption mode logic is unchanged (`off`, `post_review` -> exempt with `expires_at = requested_expires_at`,
    `pre_approval` -> pending).
  - A pending extension never changes `expires_at` until it is decided.
  - `risk_expiry_days` is dropped from the request schemas (single, bulk). A client still sending it gets 422
    "The remediation due date is set by severity. Use Request more time to ask for longer." That beats silently
    ignoring it.
- `request_extension(vuln, user, days, justification)`, new:
  - Allowed only for `accepted_risk` whose review is exempt (provisional, accepted, in_review-exempt) or pending
    (non-exempt open).
  - Caller must be the requester, a project owner, or a portal admin. A viewer gets 403 from `require_member`.
  - 409 if an extension is already pending ("An extension is already waiting for a decision.").
  - 409 after 3 approved extensions ("This risk acceptance has been extended 3 times. Fix the finding or let it end
    and open a new request.").
  - Bounds: 1..max days (422 "Extra time must be at least 1 day."). The resulting end must satisfy
    `current_end + days <= now + max_days` (422 "Risk can be accepted for at most {max} days from today.").
    `current_end` = `expires_at` if exempt, else `requested_expires_at`.
  - Inserts a thread message (author side requester or admin, body "Requested {n} more days: {justification}"),
    so the conversation carries it.
  - Audit `Risk Acceptance Extension Requested`. Notifies admins (`finding.extension_requested`, admin).
- `decide_extension(vuln, admin, approve, granted_days, comment)`, new:
  - Extension pending only (409 "No extension is waiting for a decision.").
  - Self-approval 403 unless the admin is the sole active admin (same helper as `decide`).
  - Reject needs a comment (422).
  - Approve: `granted_days` defaults to `requested_days` and must be `1..requested_days` (422 "You can approve
    fewer days than requested, never more."). The new end = current end + granted, re-checked against the max (422).
    If exempt, `expires_at` moves; if not yet exempt, `requested_expires_at` moves.
  - Re-arm `expiry_warnings = _armed_warnings(new_end, now)`.
  - Move the extension into `extension_history`.
  - Guarded by `claim()` on `{review.id, review.status, review.extension.id, review.extension.status: "pending"}`.
  - Audit `Risk Acceptance Extension Approved|Rejected` (`{requested_days, granted_days, before, after}`). Notifies
    the extension requester (`finding.review_decided`).
- `decide()` (existing) accepts optional `extension_decision` and `extension_granted_days`, so a `pre_approval`
  request that arrived with an extension is decided in one dialog. If the extension is left undecided on accept, it
  stays pending.
- Expiry: when `expire_accepted_risks` lapses a row with a pending extension, set `extension.status = "lapsed"`,
  move it to history and audit with `{extension_lapsed: true}`.
- Admin bulk extend `bulk_extend(admin, vulnerability_ids<=100, days, comment)`, new:
  - Per row: must be an exempt accepted risk with an end date, and new end <= now + max.
  - Per-row outcome `{id, ok, detail}`.
  - Audit `Finding Review ETA Extended` per row (`{before, after, bulk: true}`). The action name keeps the existing
    "Finding Review ETA ..." family for audit continuity.
  - Notifies each requester once per call (grouped by user).

### 4.4 Backfill migration `finding_review_service.migrate_risk_eta_backfill_v1()` (idempotent)

Runs in the lifespan after `migrate_review_fields_v3`, with a 14-day period:

1. If `ws.risk_eta_backfill_v1_at` is already set, return 0.
2. Exempt accepted risks (`review.kind == "accepted_risk"`, `review.exempt == True`, `review.expires_at == None`):
   set `expires_at = now + 14d`, `expiry_warnings = []`, `eta_backfilled_at = now`.
3. Open non-exempt risks (`status in [pending, in_review]`, `exempt == False`, `requested_expires_at == None`): set
   `requested_expires_at = now + 14d`, `eta_backfilled_at = now`.
4. Each update is conditioned on the null field, so a re-run touches nothing. One audit row per vulnerability,
   `Risk ETA Backfilled` (system, project scoped, `{field, end, days: 14}`), plus one admin-scope row
   `Risk ETA Backfill Completed` (`{rows, end}`).
5. Notifications, grouped: per (project, user) where user is a requester of any touched row or a project owner, one
   `finding.risk_eta_set`:
   - Title "End date set on {n} accepted risks in {project}".
   - Body "These risk acceptances now end on {date} (14 days from today). After that each finding blocks CI again.
     To keep one longer, open it and choose Request more time."
   - Link `/projects/{pid}/vulnerabilities?view=risk`.

   Admins get one `finding.review_requested` ("Risk acceptances backfilled: {rows} now end on {date}", link
   `/admin/finding-reviews?status=ending_soon`).
6. Set `ws.risk_eta_backfill_v1_at = now`, and only after step 5, so a crash before it re-runs with nothing left to
   update and sends no notifications. A crash between 4 and 5 loses the notice, which is acceptable: the 7-day and
   1-day warnings still fire.

`migrate_risk_windows_v1()` (marker `risk_windows_v1_applied`): for a stored singleton whose
`risk_acceptance_max_days` is below a default window, store the windows clamped to the max. Audit
`Workspace Settings Migrated`. Notify admins ("Low and medium windows are capped at {max} days by your maximum;
raise it under Settings > General to use the recommended 180."). It never raises the stored max.

### 4.5 State machine (additions to the existing table in `RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md` section 4)

The review status machine is unchanged. The extension is an orthogonal sub-state. E = `extension.status`.

| # | Review state | Trigger (actor) | E before -> after | exempt | End date effect | Audit | Notifies |
|---|---|---|---|---|---|---|---|
| X1 | none/X/K/E | request with extension (member) | - -> pending | per mode | due = now + window; end unaffected | `Finding Review Requested` / `...Provisionally Accepted` / `...Auto-Accepted` (+`extension_days`) | as today, plus admins `finding.extension_requested` |
| X2 | V / R-exempt / A / P / R-not-exempt | request more time (requester, owner, admin) | none/approved/rejected -> pending | unchanged | none | `Risk Acceptance Extension Requested` | admins `finding.extension_requested` |
| X3 | same | admin approves (granted <= requested) | pending -> approved (history) | unchanged | end += granted; warnings re-armed | `Risk Acceptance Extension Approved` | requester `finding.review_decided` |
| X4 | same | admin rejects (comment) | pending -> rejected (history) | unchanged | none | `Risk Acceptance Extension Rejected` | requester `finding.review_decided` |
| X5 | P / R-not-exempt | admin accepts the request with `extension_decision` | pending -> approved/rejected | -> true | expires_at = due (+ granted) | `Finding Review Accepted` (+extension fields) | requester |
| X6 | exempt | tick: end <= now | pending -> lapsed (history) | -> false | review -> expired, reopen | `Finding Review Expired` (`extension_lapsed`) | requester + owners |
| X7 | exempt risk | admin bulk extend | unchanged | unchanged | end += days | `Finding Review ETA Extended` (`bulk`) | requester (grouped) |
| X8 | exempt or open risk with null end | startup backfill | unchanged | unchanged | end or due = deploy + 14d | `Risk ETA Backfilled` | requester + owners `finding.risk_eta_set` (grouped) |
| X9 | any | admin rejects/revokes the review | pending -> lapsed | per existing rule | per existing rule | existing (+`extension_lapsed`) | existing |

The scanner sees only `accepted_exemptions` (unchanged wire contract, `ExemptionOut {fingerprint, file, kind}`). A
pending extension never changes what CI sees. `needs_action` in the admin queue adds `extension.status == "pending"`.

---

## 5. API contracts

All routes are under `/api/v1`. Datetimes go through `as_utc`. Every message below is shown verbatim by the UI.

### 5.1 Broadcasts (new router `backend/app/routers/admin_broadcasts.py`, `dependencies=[Depends(require_admin)]`)

| Method / path | Body | Success | Refusals |
|---|---|---|---|
| `GET /admin/broadcasts?status=drafts\|history&cursor=&limit=20` | - | 200 `{items: BroadcastOut[], next_cursor, draft_count}` | 422 bad status/cursor |
| `POST /admin/broadcasts` | `{title, body?, link?, severity?, channels, audience}` | 201 `BroadcastOut` (draft, kind manual) | 422 title 1..120, body <=4000, link not a relative path ("Links must be a path inside the portal, e.g. /projects"), empty channels, `projects` with 0 or >20 ids or an unknown id ("Unknown project"), `test` with >5 ids or an inactive/unknown user ("Test recipients must be active portal accounts") |
| `GET /admin/broadcasts/{id}` | - | 200 `BroadcastOut` | 404 "Broadcast not found" |
| `PATCH /admin/broadcasts/{id}` | `{revision, ...fields}` | 200 `BroadcastOut` | 409 "Only a draft can be edited." / 409 "This draft changed since you opened it. Reload and try again." / 422 as POST |
| `GET /admin/broadcasts/{id}/preview` | - | 200 `{in_app, email, email_configured, opted_out_email, by_role: {admin, user, auditor}, rule, live_allowed}` | 404 |
| `POST /admin/broadcasts/{id}/approve` | `{revision, confirm_in_app_count, confirm_email_count}` | 202 `BroadcastOut` (status `sending`, or `sent` when in-app only) | 409 "Only a draft can be approved." / 409 revision / 409 `{detail: "The audience changed. Review the new counts and confirm again.", preview}` / 409 "Live broadcasts are off in development. Use a test audience." |
| `POST /admin/broadcasts/{id}/reject` | `{reason?}` (<=500) | 200 `BroadcastOut` | 409 "Only a draft can be rejected." |
| `GET /admin/broadcasts/{id}/deliveries?channel=&status=&cursor=&limit=50` | - | 200 `{items: [{user_name, user_email_masked, channel, status, error_type, updated_at}], next_cursor, counts}` | 404 |

`BroadcastOut` = every model field except `dedupe_key`, plus `created_by_name`, `approved_by_name`,
`rejected_by_name`. There is no delete route: history is evidence.

`POST /notifications/announcements` (existing, `notifications.py:96`): same body, now creates a manual draft with
audience `test`, the safe default. Returns 201 `{broadcast_id, status: "draft", delivered: 0}`. OpenAPI marks it
`deprecated=True`.

`POST /admin/downloads/zerostrike` gains query `announce: Literal["auto","always","never"] = "auto"`.

### 5.2 Risk extension and admin tools (`backend/app/routers/review_threads.py` and `finding_reviews.py`)

- `POST /projects/{pid}/vulnerabilities/{vid}/review/extension`.
  - Guard: `require_member` (viewer refused), then the requester/owner/admin rule (403 "Only the requester, a
    project owner or a portal admin can ask for more time.").
  - Body `{days: int, justification: str}`. Returns 201 with the thread object (as GET thread) plus `review`.
  - Refusals as in 4.3; 409 "Only an accepted-risk request can be given more time." for a false positive or a
    closed review.
- `POST /admin/finding-reviews/{vid}/extension/decide`.
  - Body `{decision: "approve"|"reject", granted_days?: int, comment?: str}`. Returns 200 `FindingReviewItem`.
  - Refusals as in 4.3.
- `POST /admin/finding-reviews/{vid}/decide` gains optional `extension_decision`, `extension_granted_days`.
- `POST /admin/finding-reviews/bulk-extend`.
  - Body `{vulnerability_ids: [..<=100], days: 1..365, comment: str (1..500)}`.
  - Returns 200 `{results: [{id, ok, detail, expires_at}]}`.
  - 422 on more than 100 ids or a missing comment.
- `GET /admin/finding-reviews?status=` gains the pseudo-statuses `extension_pending` and `ending_soon`.
  - `ending_soon`: exempt risks ending within `within_days` (query, default 14, 1..60), sorted by end ascending.
  - The response adds `ending_by_date: [{date, count}]` when `status=ending_soon`.
  - Like `needs_action`, the pseudo-statuses are handled in the router and **not** added to `_STATUSES` (admin MCP).
- `PATCH .../status` and `POST .../bulk` drop `risk_expiry_days` and gain optional `extension_days` and
  `extension_justification` (both or neither; 422 "Give both the extra days and why they are needed.").

### 5.3 Risk export (changed `backend/app/routers/risk_acknowledgements.py:233-246`)

- Routes: `GET /projects/{pid}/risk-acceptances/report.pdf` and `.../report.csv`.
- Guard: `project_service.require_member_or_auditor` (viewers yes: GET). Non-member: 404 "Project not found" (same
  as other member routes).
- Query: `review_status=all|accepted|provisional|in_review|pending` (default `all`, same as the list route).
- Columns (CSV in this order; the PDF uses the bold subset):

  | Column | Field |
  |---|---|
  | **Finding** | rule name, else rule id |
  | Rule id | |
  | **Severity** | at request; current shown if it changed |
  | **File** | |
  | Fingerprint | first 12 characters |
  | **Status** | label from section 6 |
  | **Requested by** | name |
  | Requester email | masked |
  | **Role** | Owner / Collaborator / Viewer / Portal admin / No longer a member |
  | **Requested at** | |
  | **Remediation due date** | |
  | **Risk accepted until** | blank if not exempt |
  | Days remaining | |
  | Extension | none / pending N days / approved N days |
  | **Approved by** | name |
  | Approved at | |
  | **Justification** | redacted; CSV <=2000 characters, PDF <=1000 |
  | First seen | |
- `AckItem` gains these as optional fields, so acknowledgement batches show the same columns. Old batches render
  blanks.
- Size: CSV and PDF are both capped at `_MAX_RISK_ROWS = 2000`. When truncated, the PDF footer and the last CSV
  line say "Showing the first 2000 of {n} risk acceptances." No `<pre>`; tables only.
- `Content-Disposition` filename: `risk-acceptances-{project-slug}-{YYYYMMDD}.{ext}`.
- Audit `Risk Acceptance Report Exported` (project, `{format, rows, review_status}`).
- Secret findings: there is no snippet or value column. The justification is passed through
  `secret_redaction.redact` before the cap.

### 5.4 Workspace settings

`GET /workspace-settings` adds `risk_acceptance_windows {critical, high, medium, low}`, which every signed-in user
may read: the request dialog needs it.

`PUT` (admin) accepts `risk_acceptance_windows` (each `ge=1, le=365`) and `risk_acceptance_max_days`. Refusals:

- 422 "A severity window cannot be longer than the maximum ({max} days)." when any window is above the resulting max.
- 422 "Critical cannot be longer than High, High than Medium, or Medium than Low." when the windows are not
  non-decreasing by severity.

### 5.5 Notifications catalog changes (`notification_events.py`)

| Key | Category | Audience | Defaults | Emailable | always_in_app | portal_health |
|---|---|---|---|---|---|---|
| `broadcast.draft_created` (new) | portal | admin | in-app on | no | no | no |
| `scan.portal_failure` (new) | scanner | admin | in-app on, email on | yes | no | yes |
| `finding.extension_requested` (new) | project | admin | in-app on, email on | yes | no | no |
| `finding.risk_eta_set` (new) | project | project (narrowed) | in-app on, email on | yes | yes | no |
| `email.delivery_failed` | portal | admin | unchanged | **no** | no | yes |
| `scanner.unhealthy`, `scanner.binary_missing`, `scanner.download_failed`, `advisories.feed_unreachable`, `portal.error` | unchanged | admin | unchanged | unchanged | no | **yes** |
| `portal.announcement`, `scanner.version_published` | unchanged | all (broadcast only) | in-app on, **email on** | **yes** | yes | no |
| `scan_engine.rule_pack_published` | unchanged | all (broadcast only) | in-app on, email off | **yes** | no | no |
| `finding.risk_expiring` | project | unchanged | unchanged | unchanged | unchanged | no (relabelled, section 6) |

### 5.6 Email health (admin only)

`GET /notifications/preferences` keeps `email_delivery_configured` for everyone and adds `email_health` **only for
admins** (`null` otherwise): `{last_success_at, last_failure_at, last_failure_type}`. The admin notification settings
page shows "SMTP host set. Last successful send {t}. Last failure {t} ({type})." Never the recipient.

### 5.7 Scans

`ScanOut` gains `admin_error_detail: str | None`, populated only when the caller is a portal admin (`None` for
everyone else). Portal-side failures set `error_message = "The portal could not run this scan because of a problem
on the portal side. Portal admins have been alerted. Try again later."`.

---

## 6. Wording (requirement 5)

**Choice.** The standards never say "ETA" or "ignore". They talk about deadlines for remediation and about accepting
risk:

- CISA's KEV catalog records a `dueDate`, and BOD 26-04 publishes "Remediation Timelines".
- NIST SP 800-53 RA-5(d) requires remediation within organisation-defined "response times", and CA-5 tracks
  remediation in a plan of action and milestones.
- NIST SP 800-40r4 and SP 800-53 RA-7 name "accept" as a risk response that needs justification, and say exceptions
  must be tracked and reviewed regularly.

Hence:

- **Remediation due date**: the date fixed by severity at request time (the requested date).
- **Risk accepted until**: the effective, approved end of the exemption.
- **Request more time**: the extension.

Wire field names (`requested_expires_at`, `expires_at`, `risk_expiry_days`) and audit action names stay as they are,
for API and audit-trail continuity.

| # | Where | Old | New |
|---|---|---|---|
| 1 | `frontend/components/vulnerabilities/risk-eta-field.tsx:59` | "Ignore in CI for" | "Remediation due date" (read-only value; component renamed `RiskDueDateField`, file kept) |
| 2 | same `:94-96` helper (no date) | "Pick how long CI should ignore this finding (at most {cap} days)." | "Set by severity: {Severity} findings get {n} days. The scanner keeps reporting the finding; CI stops counting it until this date." |
| 3 | same (date) | "Until {date}. After that the finding blocks CI again unless a new request is accepted." | "Due {date}. After that the finding blocks CI again unless more time is approved." |
| 4 | same `:84` | "Custom ETA in days, 1 to {cap}" | "Extra days requested, 1 to {max}" (extension input) |
| 5 | same, presets / "Choose a duration" / "Custom" | duration select | removed; a "Need longer? Request more time" toggle reveals Extra days and Why more time is needed (40+ characters) |
| 6 | `review-panel.tsx:98` | "Ignored in CI until" / "Requested ETA" | "Risk accepted until" / "Remediation due date" |
| 7 | `review-panel.tsx:105` | "No expiry" | "No end date" |
| 8 | `review-panel.tsx:140`, `admin/finding-reviews/page.tsx:276`, `review-decision-dialog.tsx:121`, `:216` | "Shorten ETA" | "Shorten acceptance" |
| 9 | `review-decision-dialog.tsx:112` | "ETA shortened. CI ignores this finding until the new date." | "Risk acceptance shortened. CI counts this finding again after the new date." |
| 10 | `review-decision-dialog.tsx:127` | "An admin can shorten an ETA, never extend it. After the new date the finding blocks CI again." | "Shortening ends the risk acceptance sooner. To give more time, decide an extension request. After the new date the finding blocks CI again." |
| 11 | `review-decision-dialog.tsx:162` | "Ignored in CI until" / "Requested ETA" | "Risk accepted until" / "Remediation due date" |
| 12 | `review-decision-dialog.tsx:184` | "New ETA in days from now" / "Shorten to (days, optional)" | "New end, in days from today" / "Shorten acceptance to (days from today, optional)" |
| 13 | `risk-accepted-panel.tsx:301` | "Ignored until" | "Risk accepted until" |
| 14 | `risk-accepted-panel.tsx:352`, `:363` | "No expiry" / "requested" | "No end date" / "due date, awaiting approval" |
| 15 | `admin/finding-reviews/page.tsx:161`, `:236` | "ETA" / "requested" | "Due / accepted until" / "due date, awaiting approval" |
| 16 | `admin/finding-reviews/page.tsx:83` | "...an accepted risk (any finding, with an ETA)..." | "...an accepted risk (any finding, with a remediation due date set by its severity)..." |
| 17 | `settings/general/page.tsx:59` | "Review mode for risk acceptance, maximum risk ETA" | "Risk acceptance review mode, remediation windows by severity, longest risk acceptance" |
| 18 | `settings/general/page.tsx:263`, `:268`, `:283` | "...and an ETA." / "Maximum risk ETA (days)" / "...ETA but never extend it..." | "...and a remediation due date set by severity." / "Longest risk acceptance (days)" / "No initial window or extension can end later than this many days from today. Lowering it never changes existing risk acceptances." |
| 19 | `lib/api/vulnerabilities.ts:235-236` | "Accepting a risk needs an ETA: how many days CI should ignore it." | removed (no client choice); extension validation "Give both the extra days and why they are needed." |
| 20 | `finding_review_service.py:184`, `:188`, `:190` | ETA 422s | removed; replaced by the 4.3 messages |
| 21 | `finding_review_service.py:431` | "The requested ETA has already passed..." | "The remediation due date has already passed. Ask the requester for a new request." |
| 22 | `finding_review_service.py:441`, `:457` | "An admin can shorten an ETA, never extend it." | "Shortening must end the risk acceptance before its current end date. To give more time, decide an extension request." |
| 23 | `finding_review_service.py:451` | "Only an active accepted-risk exemption has an ETA to shorten." | "Only an active risk acceptance has an end date to shorten." |
| 24 | `finding_review_service.py:481-482` | "Your accepted risk ETA was shortened" / "...is now ignored in CI until {d}." | "Your risk acceptance was shortened" / "{what} is risk-accepted until {d}; CI counts it again after that." |
| 25 | `finding_review_service.py:554` | "...the requested ETA passed before a decision; it still blocks CI..." | "...the remediation due date passed before a decision; it still blocks CI..." |
| 26 | `finding_review_service.py:594-595` | "Accepted risk expires in {n}" / "...stops being ignored in CI on {d}." | "Risk acceptance ends in {n}" / "CI counts {what} again from {d}. Fix it, or ask for more time on the finding page." |
| 27 | `notification_events.py:255-262` | label "Accepted risk expiring", description "An accepted risk's ETA is within 7 days or 1 day..." | "Risk acceptance ending" / "A risk acceptance ends within 7 days or 1 day. After it, the finding blocks CI again." |
| 28 | CSV/PDF headers (`risk_acknowledgement_service._CSV_COLUMNS`, PDF template) | (no date columns) | "Remediation due date", "Risk accepted until", "Days remaining", "Extension" |
| 29 | `frontend/lib/review-labels.ts` status copy | "...not counted in CI" lines from the previous plan | unchanged wording, plus for accepted risk: "Accepted until {date}. Reported by the scanner, not counted in CI." |
| 30 | docs: `docs/FINDING_REVIEW.md`, `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md`, `CLAUDE.md` "ETA" mentions | "ETA" | "remediation due date" / "risk accepted until" (section 11) |

Code comments that say "ETA" (`models/vulnerability.py:60`, `:68`, `:73`, `schemas/*`) are updated by the owning
builder when the file is touched anyway; they are not user-facing.

---

## 7. Admin-only surfaces (requirement 4)

### 7.1 Inventory

| file:line | Element | Today | Target for a non-admin |
|---|---|---|---|
| `frontend/app/(dashboard)/admin/layout.tsx:16-36` | every `/admin/*` page (users, control-panel, auto-fix-requests, finding-reviews, operations, scan-engine, ai-analytics, scanner-status, project-insights) | "Admins only" EmptyState | `notFound()` (auditor keeps `/admin/audit-log`) |
| `frontend/components/layout/nav-links.ts:29-38`, `sidebar.tsx:200-226`, `mobile-nav.tsx:102-121` | admin and auditor links | hidden via `RequireRole` | unchanged (move to the shared filter) |
| `nav-links.ts:43-53`, `settings-nav.tsx:15` | settings: General, AI Provider, Auto-fix, Report Templates, Data Management | shown to all | hidden (`adminOnly: true`) |
| `frontend/app/(dashboard)/settings/general/page.tsx:496-505`, `:53-61`, `:528` | WorkspaceDefaultsCard plus "Portal admin only" badge table | EmptyState / badges | whole page admin-only (404) |
| `settings/ai-provider/page.tsx:666-679` | BYOK / providers panels | EmptyState | whole page admin-only (404) |
| `settings/auto-fix/page.tsx:226-235` | AutoFixPolicyCard (status alert and "How it works" still shown) | EmptyState | whole page admin-only (404) |
| `settings/data/page.tsx:108-118` | whole page | EmptyState | 404 |
| `settings/report-templates/page.tsx` | read-only preview, PUT admin | shown | admin-only (404) |
| `settings/notifications/page.tsx:180-182` | GlobalAlerts, SignupAllowlist, SignupApproval cards | hidden | unchanged |
| `settings/notifications/page.tsx:122-126` | "Admins" badge on event rows | admin-only events are API-filtered | unchanged (only admins see those rows) |
| `settings/integrations/mcp/page.tsx:88`, `:111`; `settings/integrations/page.tsx:16` | UserMcpSwitch, admin tokens | hidden | unchanged |
| `components/projects/project-sidebar.tsx:80`, `:132`, `:180` | project "Audit Log" tab | hidden | unchanged |
| `projects/[projectId]/page.tsx:1250`, `:1400`; `:1380`; `cloud-scan-quota-pill.tsx:149` | ProjectAuditTab; cloud-scan limit edit | hidden | unchanged |
| `projects/[projectId]/project-compliance-config-tab.tsx:115`, `:253-258` | links to `/settings/general` | shown to all | link hidden for non-admins (text stays) |
| `components/vulnerabilities/risk-accepted-panel.tsx:133-147`, `:252-270`, `:431` | ack PDF/CSV, request acknowledgement, resend | hidden | ack actions unchanged; **export buttons shown to all members** (section 8) |
| `components/vulnerabilities/review-panel.tsx:130` | admin decide actions | hidden | unchanged |
| `components/scans/delete-scan-button.tsx:49` | delete scan | hidden | unchanged |
| `app/(dashboard)/notifications/page.tsx:31`, `:54` | AnnouncementDialog | hidden | replaced by the admin-only Broadcasts tab, trigger absent for others |
| `app/(dashboard)/guide/page.tsx:888-890` | "Admin-only controls" guide section | shown | hidden for non-admins |
| scan detail error block (new `admin_error_detail`) | - | - | rendered only when the field is non-null |

Project-role gating (owner vs collaborator: budgets card `project-ai-budget-card.tsx:120-172`, settings tab
`project-settings-tab.tsx:115-117`, compliance save `:122`) is **not** portal-admin gating and is out of scope.

### 7.2 One pattern

- New `frontend/lib/auth/access.ts`:
  - `type Access = "all" | "admin" | "admin_or_auditor"`.
  - `canSee(access, user)`.
  - `filterLinks(links, user)` for entries carrying `access`.
  - `ADMIN_SETTINGS_PATHS` (the five settings paths above).
- `nav-links.ts` entries gain `access`. `sidebar.tsx`, `mobile-nav.tsx` and `settings-nav.tsx` render
  `filterLinks(...)`. The ad hoc `RequireRole` wrappers around the admin and auditor groups are replaced by the filter.
- New `frontend/components/auth/admin-route.tsx` `<AdminRoute allowAuditorPrefix?>`:
  - While `isRestoringSession` or `!user`, render `null`.
  - If not allowed, call `notFound()` from `next/navigation`. The builder confirms client-component support in
    `node_modules/next/dist/docs/` first. If unsupported, render the shared `NotFoundView` extracted from
    `app/not-found.tsx`.
  - Used by `admin/layout.tsx` and by `settings/layout.tsx` (for paths in `ADMIN_SETTINGS_PATHS`).
- **No flash rule:** an admin-only element renders only when `user` is loaded **and** `canSee`. Admin queries use
  `enabled: isAdmin`, so a member never fires an admin request. The `(dashboard)` layout already blocks render until
  `user` exists; `AdminRoute` re-asserts it so the rule does not depend on that layout.
- `RequireRole` stays for inline elements.

### 7.3 Guards

- Frontend vitest `frontend/lib/auth/access.test.ts`:
  - `filterLinks` for a `user` role returns exactly Dashboard, Projects, Notifications plus settings Profile,
    Security, Integrations, Notification settings. Snapshotting this list makes a new unflagged admin link fail.
- Frontend vitest `frontend/app/(dashboard)/admin/layout.test.tsx` (extend):
  - member -> `notFound` called; auditor on `/admin/users` -> `notFound`, on `/admin/audit-log` -> children.
  - Same for `settings/layout` with `ADMIN_SETTINGS_PATHS`.
- Frontend vitest `frontend/lib/auth/admin-pages.test.ts`:
  - Globs `app/(dashboard)/admin/**/page.tsx` and asserts each is under the guarded layout (structural, always
    true).
  - Asserts every `settings/*` page that calls an `/admin` or admin-only API client function (`lib/api/*` functions
    hitting `require_admin` routes, listed in an `ADMIN_API` set in the test) is in `ADMIN_SETTINGS_PATHS` or wraps
    the call in `RequireRole`. Implemented as a source-text scan.
- Backend `tests/test_roles_and_access.py`: classify the new routes:
  - `/admin/broadcasts/**` and `/admin/finding-reviews/bulk-extend`, `.../extension/decide` as admin.
  - `.../review/extension` as member_no_viewer.
  - Export routes as member_or_auditor.
- Backend `tests/test_notification_audiences.py` (new):
  - For every `portal_health` event, a non-admin project member receives nothing (in-app, email) when it fires with
    and without a `project_id`.
  - `notify()` with any `audience="all"` key returns 0 and inserts nothing.

---

## 8. Frontend design

### 8.1 Broadcasts tab

**Route.** `/notifications?tab=broadcasts`. `parseCategory` maps `broadcasts` to `project` for non-admins, and the
`TabsTrigger` is not rendered for them.

**Layout.** Content below the existing tabs, using Signal Room tokens only: no `<style>`, no inline script.

1. **"Waiting for approval ({n})".** One card per draft, showing:
   - Kind chip: "Manual", "Portal release", "Scanner release", "Rule pack".
   - Title and the body (`whitespace-pre-wrap`).
   - Source versions: "{previous} -> {version}".
   - Audience summary, channels, created by / at.
   - Buttons: "Edit", "Review and send", "Reject".
2. **"New broadcast" button**, which opens `broadcast-editor.tsx` (title, body, optional link, severity "Info" /
   "Warning", channels as checkboxes "In-app notification" / "Email", audience).
   - The audience radio defaults to **"Test: only me"**. The other options are "Test: me and chosen accounts" (an
     email search over `/users`, max 5), "Everyone", "Portal admins", "Members of projects" (multi-select, max 20).
   - The editor saves a draft only; it never sends.
3. **"Review and send"** opens `broadcast-approve-dialog.tsx`.
   - It loads `/preview` and shows:
     - "Who receives this: {rule}".
     - "In-app: {in_app} people", or "Email: {email} people ({opted_out} opted out)".
     - When `email_configured` is false: "Email is not configured (no SMTP host). No email will be sent; {email}
       recipients will be recorded as Not configured."
     - When `!live_allowed`: "Live broadcasts are off in this environment. Only test audiences can be sent."
   - Confirmation: for a total <= 10, a checkbox "I confirm this reaches {total} people". Otherwise a text input
     "Type {total} to confirm".
   - Button "Send to {total} people", disabled until confirmed. It posts `{revision, confirm_in_app_count,
     confirm_email_count}`.
   - On 409 with `preview`: refresh the counts, clear the confirmation, toast "The audience changed. Review the new
     counts and confirm again."
4. **"History"** table: title, kind, audience, approved by and when, status, In-app delivered, Email sent / failed /
   not configured / opted out / unknown.
   - A row expands to the deliveries list (paged, masked emails), with a status filter.
   - Status labels: "Sent", "Failed", "Not configured", "Opted out", "Unknown (not retried)", "Pending".
   - The UI says "Sent" only for `sent`.

New files: `frontend/components/notifications/broadcast-panel.tsx`, `broadcast-editor.tsx`,
`broadcast-approve-dialog.tsx`, `frontend/lib/api/broadcasts.ts` (+ `.test.ts`). Delete
`frontend/components/notifications/announcement-dialog.tsx`. Query keys:

- `admin.broadcasts(status)`
- `admin.broadcast(id)`
- `admin.broadcastPreview(id)`
- `admin.broadcastDeliveries(id, filters)`
- `admin.findingReviewsEnding(days)`

### 8.2 Risk UI

- **Request dialog** (`[vulnerabilityId]/page.tsx` StatusDialog and `bulk-action-bar.tsx`), for an accepted risk:
  - Read-only row "Remediation due date: {date} ({n} days, set by {Severity} severity)".
  - Bulk: "Due dates follow each finding's severity: Critical {c}, High {h}, Medium {m}, Low {l} days."
  - A "Need longer? Request more time" toggle with "Extra days" (1..max) and "Why more time is needed" (40+
    characters, counter).
  - Copy under it: "The extra time needs a portal admin's approval. Until then the finding is accepted only until
    the due date."
- **Review panel:** "Request more time" button (requester, owner, admin; exempt or open risk; no pending extension).
  It opens `extension-request-dialog.tsx`.
  - When an extension is pending: "Extra time requested: {n} days, waiting for a portal admin. CI still counts this
    finding again after {date} unless it is approved."
  - History shows as "Extended by {granted} of {requested} days on {date} by {admin}".
- **Admin queue** (`admin/finding-reviews/page.tsx`):
  - Filters "Needs action", "Extra time requested", "Ending soon".
  - "Ending soon" shows a strip "{count} end on {date}" per date, and row checkboxes with "Extend selected" (days +
    comment, max 100).
  - The extension decision dialog has Approve (granted days, default = requested, max = requested), Reject (comment
    required) and Shorten. These are folded into `review-decision-dialog.tsx` as mode `extension`.
- **Risk accepted tab** (`risk-accepted-panel.tsx`): header buttons "Download CSV" and "Download PDF" for every
  member, viewers included.
  - They respect the current `review_status` filter and call the export routes.
  - The admin "PDF preview / CSV preview" buttons are removed (same endpoint).
  - Errors toast the server message.
- **Settings > General** (admin only): "Remediation windows by severity" with four number inputs (Critical, High,
  Medium, Low, 1-365), "Longest risk acceptance (days)", and the source note "Defaults follow CISA BOD 19-02
  (critical 15, high 30 days) and FedRAMP's legacy POA&M timeframes (moderate 90, low 180 days)."

---

## 9. Build split

Order: **WP1 -> WP2 -> (WP3 in parallel with WP4) -> WP5.** File ownership is disjoint. A builder that needs a
change in another package's file asks rather than edits. WP1 adds every catalog key the others emit. WP2 owns
`main.py`, `db/mongo.py` and `scan_queue_service.py` and wires WP1's functions (`broadcast_service.tick`,
`check_portal_release`, model registration).

### WP1: Portal health and broadcast backend (Sonnet)

**Files.**
- Catalog and notifications: `backend/app/core/notification_events.py`,
  `backend/app/services/notification_service.py`, `backend/app/routers/notifications.py`,
  `backend/app/schemas/notification.py`.
- New broadcast files: `backend/app/models/broadcast.py`, `backend/app/services/broadcast_service.py`,
  `backend/app/routers/admin_broadcasts.py`, `backend/app/schemas/broadcast.py`.
- Release hooks: `backend/app/services/download_service.py`, `backend/app/routers/admin_downloads.py`,
  `backend/app/services/scan_engine_service.py` (emission only).
- Portal health: `backend/app/services/email_service.py`, `backend/app/services/alert_service.py`,
  `backend/app/services/cloud_scan_service.py` (`_fail` / portal-side classification only),
  `backend/app/services/pipeline_alert_service.py`, `backend/app/models/scan.py`, `backend/app/schemas/scan.py`,
  `backend/app/routers/scans.py` (serve `admin_error_detail`).
- Config and deploy: `backend/app/core/config.py` (`portal_version`, `broadcast_email_batch_size`,
  `broadcast_email_per_minute`, `broadcast_allow_live_in_dev`), `backend/Dockerfile` and
  `deploy/docker-compose.yml` (`PORTAL_VERSION` arg/env).
- Tests: new `backend/tests/test_broadcasts.py`, new `backend/tests/test_notification_audiences.py`, and extensions
  of `test_notifications.py`, `test_notification_center.py`, `test_downloads*.py`.

**Contract.** Sections 1.2, 1.3, 2 (D1-D2), 3, 5.1, 5.5, 5.6, 5.7. Register the router in a function WP2 calls
from `main.py` (`admin_broadcasts.router`); WP1 lists the exact wiring lines in its report.

**Tests.**
- Every `portal_health` event is admin-audience; a member never receives one (in-app, email, project webhook).
- `notify("portal.announcement")` returns 0 and inserts nothing.
- Draft create:
  - Draft create sends nothing (0 Notification rows).
  - Approve with wrong counts returns 409 with the preview.
  - Approve twice concurrently (two `asyncio.gather` calls) gives exactly one 202 and one 409, with one set of rows.
  - Approve on revision mismatch -> 409; dev guard -> 409 for `all` and 202 for `test`.
  - The `test` audience reaches only the acting admin plus the named accounts.
- In-app-only broadcast ends `sent`.
- Email with `smtp_host=""` gives every email delivery `not_configured`, `counts.email_sent == 0` and status `sent`.
- Email with a stubbed failing `send_email` gives `failed` with `error_type` and status `partially_failed`.
- A `claimed` row older than 10 minutes becomes `unknown` and is not re-sent.
- Opted-out users become `opted_out`.
- Reject works on a draft only; edit on a draft only.
- Audit rows `Broadcast Drafted/Updated/Approved/Sent/Rejected` are written.
- Auto drafts:
  - Portal `0.9.0 -> 1.0.0` and `1.2.0 -> 1.3.0` draft, `1.3.0 -> 1.3.1` does not; first boot only stores.
  - Scanner new minor drafts once across two os/arch uploads; `announce=never` makes none; `always` drafts a patch.
  - Rule pack drafts.
  - A duplicate dedupe key is a no-op.
  - Admins get `broadcast.draft_created`.
- The deprecated announcements route creates a `test`-audience draft and delivers 0.
- `SMTPRecipientsRefused` does not raise `email.delivery_failed`; `SMTPAuthenticationError` does.
- `email_health` is `null` for members.
- A portal-side cloud scan failure gives the members a generic `scan.failed` body and the admins
  `scan.portal_failure`; `admin_error_detail` is `None` for a member and set for an admin.
- `ExemptionOut` is untouched.

### WP2: Risk windows, extensions, export, backfill, wiring (Sonnet)

**Files.**
- Models and settings: `backend/app/models/vulnerability.py`, `backend/app/models/workspace_settings.py`,
  `backend/app/schemas/workspace_settings.py`, `backend/app/routers/workspace_settings.py`,
  `backend/app/services/workspace_settings_service.py` (`risk_window_days` only).
- Review logic: `backend/app/services/finding_review_service.py`,
  `backend/app/services/vulnerability_triage_service.py`, `backend/app/services/review_thread_service.py`.
- Routes and schemas: `backend/app/routers/vulnerabilities.py`, `backend/app/routers/review_threads.py`,
  `backend/app/routers/finding_reviews.py`, `backend/app/schemas/vulnerability.py`,
  `backend/app/schemas/finding_review.py`, `backend/app/schemas/review_thread.py`.
- Export: `backend/app/services/risk_acknowledgement_service.py`, `backend/app/models/risk_acknowledgement.py`,
  `backend/app/routers/risk_acknowledgements.py`, `backend/app/schemas/risk_acknowledgement.py`,
  `backend/app/services/pdf_report_service.py` (risk renderer only).
- Wiring: `backend/app/main.py`, `backend/app/db/mongo.py`, `backend/app/services/scan_queue_service.py`,
  `backend/app/mcp/server.py` (queue tool statuses and docstring).
- Tests: `backend/tests/test_roles_and_access.py` (+ `_route_access.py` if needed), new
  `backend/tests/test_risk_windows.py`, `test_risk_extension.py`, `test_risk_export.py`, `test_risk_eta_backfill.py`;
  extend `test_finding_review.py`, `test_risk_eta.py`, `test_vulnerabilities_api.py`.

**Contract.** Sections 4, 5.2, 5.3, 5.4, and the backend rows 20-28 of section 6.

**Tests.**
- Windows and caps:
  - Window by severity (critical 15 ... low 180, info and unknown -> low), clamped by max.
  - `risk_expiry_days` sent -> 422.
  - Severity changed after the request does not move the due date.
  - PUT windows above max -> 422; non-monotonic -> 422; member PUT -> 403.
- Migrations:
  - `migrate_risk_windows_v1` clamps for a stored max of 90, audits, notifies admins, and runs once.
- Extensions:
  - Extension at request time in `post_review`: exempt only until the due date, extension pending, CI exemption ends
    at the due date (`accepted_exemptions` empty after time travel), then lapsed.
  - Approve granted < requested moves the end by granted; granted > requested -> 422.
  - Self-approve -> 403, except the sole admin.
  - Reject needs a comment.
  - Second pending -> 409; the 4th approved extension -> 409; end beyond max -> 422.
  - A viewer POST extension -> 403; an unrelated collaborator -> 403; the owner -> 201.
  - The thread message is inserted.
- Bulk extend: 101 ids -> 422; mixed results reported per row; one audit row per id.
- `ending_soon` grouping; `extension_pending` filter; neither added to `_STATUSES`.
- Export:
  - A member and a viewer get 200 CSV/PDF; an auditor gets 200; a non-member gets 404; a member of another project
    gets 404.
  - Columns exactly as in 5.3; emails masked.
  - A justification containing a fake AWS-key-shaped string is redacted.
  - 2001 rows -> the truncation note.
  - A `=cmd` justification is formula-defused.
  - The PDF renders with a 1000-character justification and with 2000 rows without the split crash.
  - Audit row written.
- Backfill:
  - Accepted with null `expires_at` -> now+14d.
  - Provisional and in_review-exempt -> same; pending and in_review non-exempt -> `requested_expires_at` now+14d.
  - Rows with an end date are untouched; false positives untouched.
  - The second run touches 0 rows and sends 0 notifications.
  - One grouped `finding.risk_eta_set` per (project, user).
  - Per-row and summary audit rows.
  - The 7-day warning fires 7 days later through `tick()`.

### WP3: Admin visibility and the Broadcasts tab (Sonnet)

**Files.**
- New: `frontend/lib/auth/access.ts` (+ `access.test.ts`), `frontend/lib/auth/admin-pages.test.ts`,
  `frontend/components/auth/admin-route.tsx`.
- Layouts and nav: `frontend/app/(dashboard)/admin/layout.tsx` (+ test), `frontend/app/(dashboard)/settings/layout.tsx`
  (+ new test), `frontend/components/layout/nav-links.ts`, `sidebar.tsx`, `mobile-nav.tsx`, `settings-nav.tsx`.
- Settings pages losing their EmptyState fallbacks: `settings/ai-provider/page.tsx`, `settings/auto-fix/page.tsx`,
  `settings/data/page.tsx`, `settings/report-templates/page.tsx`.
- Other surfaces: `frontend/app/(dashboard)/guide/page.tsx` (section gate),
  `frontend/components/projects/project-compliance-config-tab.tsx` (link gate), the scan detail error block for
  `admin_error_detail` (the file that renders `error_message`; the builder locates it).
- Notifications and broadcasts: `frontend/app/(dashboard)/notifications/page.tsx`, the new
  `frontend/components/notifications/broadcast-*.tsx`, delete `announcement-dialog.tsx`,
  `frontend/lib/api/broadcasts.ts` (+ test), `frontend/lib/api/notifications.ts` (`email_health`),
  `frontend/app/(dashboard)/settings/notifications/page.tsx` (email health line), `frontend/lib/api/query-keys.ts`
  (all new keys, including WP4's `admin.findingReviewsEnding`), `frontend/lib/api/scans.ts` (type field).

**Contract.** Sections 5.1, 5.6, 5.7, 7, 8.1. Read `frontend/AGENTS.md` and the Next docs for `notFound` in client
components before writing `admin-route.tsx`.

**Tests.** The vitest suites in 7.3, `broadcasts.test.ts` (approve payload shape, 409 preview handling), and
`npm run lint` plus `tsc` clean.

### WP4: Risk UI, copy, export buttons (Sonnet)

**Files.**
- Risk components: `frontend/components/vulnerabilities/risk-eta-field.tsx`, `review-panel.tsx`,
  `review-decision-dialog.tsx`, `risk-accepted-panel.tsx`, `bulk-action-bar.tsx`, new
  `extension-request-dialog.tsx`.
- Pages: `frontend/app/(dashboard)/projects/[projectId]/vulnerabilities/[vulnerabilityId]/page.tsx`,
  `frontend/app/(dashboard)/admin/finding-reviews/page.tsx`, `frontend/app/(dashboard)/settings/general/page.tsx`
  (windows; also drop its EmptyState fallback, the layout now 404s).
- API clients: `frontend/lib/api/vulnerabilities.ts` (+ test), `finding-reviews.ts`, `risk-acknowledgements.ts`,
  `workspace-settings.ts`, `frontend/lib/review-labels.ts`.

**Contract.** Sections 4.3, 5.2-5.4, 6 (frontend rows), 8.2. It uses the query keys WP3 adds. If WP3 is not merged
yet, WP4 declares the key inline with a `TODO(WP3)` comment and WP3 replaces it.

**Tests.** `vulnerabilities.test.ts` (no `risk_expiry_days` in payloads; extension both-or-neither),
`risk-eta-field` render test (due date from severity and windows), `review-labels` copy test (no "ETA" or "ignore"
in any user-facing string; grep-style test over the label map), lint and tsc.

### WP5: Docs (Sonnet, after WP1-WP4)

**Files.** `CLAUDE.md`, `docs/FINDING_REVIEW.md`, `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md`,
`docs/NOTIFICATION_CENTER.md`, `docs/ROLES_AND_ACCESS.md`, a new `docs/BROADCASTS.md`, and the status line of this
file. Content per section 11. No code.

---

## 10. Test plan (Haiku browser/e2e testers)

**Setup.**
- Backend on **:8001** from the venv, without `--reload`, restarted after each merge. Confirm the new code via
  `/openapi.json` containing `/api/v1/admin/broadcasts`, `risk_acceptance_windows` and `review/extension`.
- Frontend `npm run dev` on :3000; never `npm run build` while dev runs.
- `APP_ENV=development` and `smtp_host` empty on dev, so email shows "Not configured".
- Use the **dev Atlas cluster only** (memory: dev DB is a separate cluster).
- Accounts: register throwaway QA accounts with placeholder addresses such as `qa-admin@example.test`,
  `qa-owner@example.test`, `qa-member@example.test`, `qa-viewer@example.test`, `qa-auditor@example.test`.
- Promote them the way `tests/test_users.py::_promote_to_admin` does. Keep credentials in the scratchpad only.
- `chrome-devtools` MCP on a non-default Chrome profile. Prefer `evaluate_script` and `get_network_request` over
  screenshots.

**Broadcast QA safety (mandatory).**
1. Never pick any audience other than "Test: only me" or "Test: me and chosen accounts" (QA accounts only).
2. Before approving, assert the preview shows in_app == 1 (or the number of QA accounts) and email == 0 or Not
   configured.
3. After sending, assert `GET /admin/broadcasts/{id}/deliveries` total equals that number.
4. Assert the dev guard: in a test, PATCH the audience to `all`, then approve. Expect 409 "Live broadcasts are off in
   development...". Then reject the draft.
5. Do not set `BROADCAST_ALLOW_LIVE_IN_DEV`.

**Scenarios.**

| # | Role | Steps | Assert (UI + wire) |
|---|---|---|---|
| B1 | admin | `/notifications?tab=broadcasts`; New broadcast (default audience) -> save | POST 201 body has `audience.type == "test"`; no Notification for others (check the member inbox count unchanged) |
| B2 | admin | Review and send without confirming | button disabled; then confirm -> POST approve body has both counts; 202; History row "Sent", in-app 1, email "Not configured" |
| B3 | admin | open approve dialog in two tabs, send in both | one 202, one 409 with a readable toast; deliveries total unchanged |
| B4 | admin | edit a draft in tab A, save in tab B | 409 "This draft changed..." toast |
| B5 | admin | publish a scanner binary with a minor bump via the API (dev) | draft appears in the tab and an admin notification `broadcast.draft_created`; the member inbox has nothing new |
| B6 | admin | Reject the auto draft | status Rejected in History; audit row `Broadcast Rejected` |
| B7 | member / owner / viewer / auditor | `/notifications`, then `/notifications?tab=broadcasts` | no Broadcasts tab in the DOM (`document.querySelector('[role=tab][value=broadcasts]') === null`), URL falls back to Project; `GET /admin/broadcasts` returns 403 |
| H1 | member, owner | sidebar, settings nav | DOM has no links to `/admin/*`, `/settings/general`, `/settings/ai-provider`, `/settings/auto-fix`, `/settings/report-templates`, `/settings/data` |
| H2 | member, owner, viewer | direct URL to each admin path above and `/admin/users` | 404 page; no "Admins only" text; `list_network_requests` shows **no** `/admin/*` API call |
| H3 | auditor | `/admin/audit-log` ok; `/admin/users` -> 404 | as stated |
| H4 | member | hard reload on `/settings/general` with network throttling | no admin content ever appears (`evaluate_script` MutationObserver logging any node with text "Workspace defaults" before the 404) |
| R1 | member | request accepted risk on a High finding | dialog shows "Remediation due date: {today+30}"; no duration select; PATCH body has no `risk_expiry_days` |
| R2 | member | request with "Request more time" 20 days and a 40+ character reason | PATCH body has `extension_days: 20`; the panel shows "Extra time requested..." |
| R3 | admin | queue -> "Extra time requested" -> approve 10 of 20 | the end moves by 10 days; the requester gets a notification; audit `Risk Acceptance Extension Approved` with granted 10 |
| R4 | admin | approve own extension (not sole admin) | 403 toast "You cannot approve your own request" |
| R5 | viewer | finding page | no "Request more time" button; a forced POST returns 403 |
| R6 | admin | Settings > General windows: set Low 400 | 422 toast verbatim; set Critical 40 with High 30 -> 422 monotonic message |
| E1 | member, viewer, owner | Risk accepted tab -> Download CSV, Download PDF | 200, `content-disposition` filename pattern, CSV header row exactly as in 5.3, emails masked (`a***@...`) |
| E2 | auditor | `GET .../risk-acceptances/report.csv` via fetch | 200 |
| E3 | member of another project | same URL | 404 |
| C1 | any | grep the rendered DOM of the finding page, risk tab, admin queue, settings | no text matching `/\bETA\b|Ignore in CI|Ignored until/` |
| N1 | member | trigger an email failure as admin (dev SMTP pointed at a closed port) | admin inbox has "Outbound email is failing", the member inbox does not; the admin settings line shows the last failure |
| N2 | member | cloud scan with `SCANNER_BINARY_PATH` invalid (dev) | the member sees the generic failure text, no path; the admin sees `admin_error_detail` and `scan.portal_failure` |
| M1 | admin | migration test (below) | as below |

Finish every role pass with `list_console_messages` (zero errors) and `list_network_requests` (no unexpected
non-2xx).

**Migration test on the seeded dev DB.**
1. With the backend stopped, run a scratchpad Python script (dev cluster URI from `backend/.env`, never prod) that
   sets, for 3 accepted-risk vulnerabilities in a QA project: `review.expires_at = null`. For 1 pending:
   `review.requested_expires_at = null`. Leave 1 with an existing end date.
2. Unset `risk_eta_backfill_v1_at` on the workspace singleton.
3. Start the backend and assert:
   - The 4 rows have an end date of startup + 14 days (within 1 minute); the row with an end date is unchanged.
   - 4 `Risk ETA Backfilled` audit rows plus 1 `Risk ETA Backfill Completed`.
   - The QA owner and requester inboxes have exactly one "End date set on ..." each.
4. Restart and assert no new audit rows or notifications.
5. Admin queue "Ending soon" shows a strip "4 end on {date}". "Extend selected" by 7 days with a comment changes
   them, and each gets an audit row.

**Pytest per package.** As listed in section 9. Each builder runs only its own new and changed test files plus
`tests/test_roles_and_access.py`, then `ruff check .`. The lead runs the full suite once after WP2 and again after
WP4.

---

## 11. Docs to update (WP5)

- `CLAUDE.md`:
  - Notifications paragraph: `audience="all"` only via approved broadcasts; the `portal_health` flag rule.
  - New "Broadcasts" paragraph: draft -> approve with a count confirmation -> at-most-once delivery; dev guard;
    truthful per-recipient email state.
  - Finding review paragraph: severity windows, extensions, the 14-day backfill, the wording.
  - Roles: export is member-or-auditor.
  - Frontend: the admin surfaces 404 pattern (`AdminRoute`, `filterLinks`).
- `docs/BROADCASTS.md` (new): model, states, safeguards, QA procedure.
- `docs/FINDING_REVIEW.md`, `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md`: wording; the windows table with sources;
  extension flow; export.
- `docs/NOTIFICATION_CENTER.md`: Broadcasts tab; announcement route deprecation; new events.
- `docs/ROLES_AND_ACCESS.md`: admin surfaces now 404; auditor scope; export access.

---

## 12. Severity policy (requirement 6) with sources

| Severity (CVSS qualitative band [S9]) | Default window (days) | Basis |
|---|---|---|
| Critical (9.0-10.0) | **15** | CISA BOD 19-02: critical remediated "within 15 calendar days of initial detection" [S1]. BOD 19-02 is now marked revoked and superseded by BOD 26-04 [S3]; 15 is kept as a widely recognised benchmark, not as a current federal mandate. |
| High (7.0-8.9) | **30** | BOD 19-02: high "within 30 calendar days" [S1]. FedRAMP legacy POA&M guidance: critical and high "within 30 days of discovery" [S5]. PCI DSS v4.0.1 6.3.3: critical security patches within one month of release, per the PCI SSC FAQ [S7]. |
| Medium (4.0-6.9) | **90** | FedRAMP legacy: moderate "within 90 days" [S5]. |
| Low (0.1-3.9), Info, unknown | **180** | FedRAMP legacy: low "within 180 days of discovery" [S5]. |

Framework context:

- NIST SP 800-53r5 RA-5(d) leaves the response times organisation-defined [S4]. CA-5 requires a plan of action and
  milestones [S4]. RA-7 names accepting risk "with appropriate justification or rationale" [S4].
- NIST SP 800-40r4 lists accept, mitigate, transfer and avoid as risk responses, and requires exceptions to be
  tracked and reviewed regularly, with no fixed day counts [S2].
- ISO/IEC 27001:2022 A.8.8 sets no day counts; that is checked only against a secondary source [S8], because the
  standard is paywalled.
- CISA KEV uses a per-entry `dueDate` [S6]. BOD 22-01 set two weeks for KEVs with CVE IDs from 2021 on [S10]
  (revoked by BOD 26-04 [S3]).

That is why the windows are admin-editable policy rather than fixed: a workspace subject to a specific regime sets
its own.

Not verified, so not used as a basis:

- The BOD 26-04 Table 1 cell values (the table is an image).
- The per-class cells of FedRAMP's 2026 VDR PAIN tables [S11].
- The PCI DSS 11.3.x quarterly wording.
- The text of ISO 27001 clause 6.1.3.

Anchor: windows count from the **request time**, not from detection. Standards count from detection [S1], but an
exemption is a new, separately approved deviation. The export shows "First seen" so the detection age stays visible.

---

## 13. Risks

| Risk | Mitigation |
|---|---|
| Mass expiry 14 days after deploy breaks many pipelines the same day | D7.2: notice at deploy, 7-day and 1-day warnings, "Ending soon" grouping, bulk extend, extension requests. Deploy early in a week so day 14 is not a weekend. |
| Dropping `risk_expiry_days` breaks an old frontend tab during rollout | The 422 message explains it; the frontend ships in the same release. |
| The `notify()` refusal of `all` events breaks a caller missed in this audit | `test_notification_audiences.py` asserts that no code path emits an `all` key except `broadcast_service`. The 1.4 grep shows three emitters, all moved. |
| Email worker throughput on a large audience (60/min means 1000 users take about 17 min) | Acceptable for announcements; the History row shows progress counts. The setting can be raised. |
| `notFound()` in a client layout behaves differently in Next 16 | WP3 verifies in `node_modules/next/dist/docs/` first; the fallback is rendering `NotFoundView`. |
| A severity upgrade after the request leaves a long window on a now-critical finding | Snapshot by design (D6.2); admins can shorten. The "Ending soon" and export views show the current severity next to the snapshot. |
| `PORTAL_VERSION` not set in the pipeline gives `0.0.0-dev` and no drafts | Logged at startup; release pipeline task added (WP1 documents it in `docs/BROADCASTS.md`). |
| The process-local `email_health` resets on restart | Documented; it is a hint, the alert and system logs are the record. |

---

## 14. Open item (non-blocking, default applied)

- D1.3: `ai.budget_threshold` stays with the project owner. If the PO wants budget alerts admin-only too, the
  change is one catalog line plus `ai_budget_service.py:130-138` (`only_user_ids` dropped, audience `admin`).

---

## Sources

- [S1] CISA BOD 19-02, Vulnerability Remediation Requirements for Internet-Accessible Systems (page marked Revoked):
  https://www.cisa.gov/news-events/directives/bod-19-02-vulnerability-remediation-requirements-internet-accessible-systems
- [S2] NIST SP 800-40 Rev. 4, Guide to Enterprise Patch Management Planning: https://csrc.nist.gov/pubs/sp/800/40/r4/final
  (PDF https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf)
- [S3] CISA BOD 26-04, Prioritizing Security Updates Based on Risk, and its implementation guidance:
  https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ;
  https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk
- [S4] NIST SP 800-53 Rev. 5 controls RA-5, CA-5, RA-3, RA-7, PM-4 (OSCAL catalog):
  https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
- [S5] FedRAMP legacy POA&M playbook (30/90/180 days, deviation request types):
  https://fedramp.gov/legacy/playbook/csp/authorization/poam/
- [S6] CISA Known Exploited Vulnerabilities catalog schema (`dueDate`):
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json
- [S7] PCI SSC FAQ 1597 (Requirement 6.3.3, 11.3.1 resolution of critical and high):
  https://www.pcisecuritystandards.org/faqs/1597/
- [S8] ISO/IEC 27001:2022 Annex A 8.8 (secondary source; the standard text is paywalled):
  https://advisera.com/iso27001/control-8-8-management-of-technical-vulnerabilities/
- [S9] FIRST CVSS v3.1 and v4.0 specifications (qualitative severity scale):
  https://www.first.org/cvss/v3.1/specification-document ; https://www.first.org/cvss/v4.0/specification-document
- [S10] CISA BOD 22-01, Reducing the Significant Risk of Known Exploited Vulnerabilities:
  https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities
- [S11] FedRAMP Vulnerability Detection and Response standard (2026) and notice 0014:
  https://www.fedramp.gov/2026/reference/vulnerability-detection-and-response/ ; https://www.fedramp.gov/notices/0014/
- [S12] OWASP Vulnerability Management Guide (exceptions, periodic review; no day counts):
  https://owasp.org/www-project-vulnerability-management-guide/OWASP-Vuln-Mgm-Guide-Jul23-2020.pdf
