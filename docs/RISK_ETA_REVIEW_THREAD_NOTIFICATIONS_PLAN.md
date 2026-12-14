# Risk ETA, review threads, three-stage review, notification center: build plan

Status: plan, decision-complete. Written 2026-12-13 against branch `feat/mcp-toggle-and-fingerprint-search`
(HEAD `a8cd6d7`). Planner: read-only on code. Builders follow the work packages in section 6; testers follow
section 7. Where this plan and the code disagree at build time, the code's *current behaviour* wins for anything
this plan does not explicitly change, and the builder records the discrepancy in its report.

Scope, from the product owner:

- **A. Risk acceptance ETA.** A risk request must carry an ETA; the CI exemption lasts only until then; the
  project's Risk accepted tab lists accepted risks with ETA and time remaining.
- **B. Justification visibility and query thread.** On the finding detail page: who asked, when, role, full
  justification, status. A portal admin and the requester converse in an ordered thread, with notifications both
  ways.
- **C. Three-stage false-positive flow** (and risk where sensible): auto-approve, admin can put it "in review"
  with a question, admin finally accepts or rejects.
- **D. Dedicated notifications page** with tabs Project / Portal updates / Scanner updates; the bell popup goes.

---

## 1. Findings from the code (integration points)

### 1.1 Review model and service

| What | Where | Note |
|---|---|---|
| `ReviewKind`, `ReviewStatus` (`pending, accepted, rejected, revoked, expired`) | `backend/app/models/vulnerability.py:33-34` | Status is the only thing that decides exemption today. |
| `FindingReview` embedded model | `backend/app/models/vulnerability.py:37-57` | No id. Overwritten wholesale on a new request (`finding_review_service.py:124`), so a previous request's metadata survives only in the audit log. |
| Review indexes | `backend/app/models/vulnerability.py:126-130` | `(review.status, review.requested_at)`, `(project_id, repo_scope_key, review.status)`, `(project_id, review.kind, review.status)`. |
| Per-kind switch resolver | `backend/app/services/finding_review_service.py:71-73` | `_review_required(kind, ws)`. |
| Acceptance side effects (single helper) | `finding_review_service.py:76-96` | Sets `expires_at = now + (expires_in_days or settings.risk_acceptance_default_expiry_days)`. Expiry counts from **acceptance**, not request. |
| `request_review` | `finding_review_service.py:99-190` | Validates comment (`validate_risk_comment`, `:45-61`); 409 if accepted (`:112`); 409 if a *different* kind is pending (`:114`); a same-kind pending request is silently **overwritten** (`:124`). Auto-accept path `:134-168`, pending path `:170-190`. Admin link `_REVIEW_LINK = "/admin/finding-reviews"` (`:27`). |
| `decide` | `finding_review_service.py:198-258` | Pending only (`:206`); self-approval 403 unless sole active admin (`:211-212`, helper `:193-195`); reject needs comment; audit `self_approved`. |
| `_reopen` | `finding_review_service.py:261-269` | Shared by revoke and expiry. |
| `expire_accepted_risks` | `finding_review_service.py:272-303` | Query `review.status == accepted AND review.expires_at <= now`. Runs **only** at startup (`backend/app/main.py:105-108`) and at the top of `accepted_exemptions` (`:348`). There is no periodic sweep, so a lapsed risk stays "accepted" in the portal until the next CI create-scan or restart. |
| `revoke` | `finding_review_service.py:306-342` | Accepted only. |
| `accepted_exemptions` (single source) | `finding_review_service.py:345-356` | Query `review.status == "accepted"`; returns `{fingerprint, file, kind}`. Consumers: scanner create-scan `backend/app/routers/scanner_scans.py:148-158` (response field `accepted_exemptions`, schema `ExemptionOut` at `backend/app/schemas/finding_review.py:42-47`, `backend/app/schemas/scan.py:186`) and ingestion suppression `backend/app/services/report_ingestion_service.py:320-334`. Azure Classic scripts read the same field (`backend/app/ci_scripts/azure-classic.sh:98`, `.ps1:119`). |
| Migrations | `finding_review_service.py:359-503`; called from `backend/app/main.py:98-104` | `migrate_review_defaults_v2` reads the booleans and the audit log. |
| Config default | `backend/app/core/config.py:56` | `risk_acceptance_default_expiry_days: int = 90` (env, not workspace). |
| Workspace switches | `backend/app/models/workspace_settings.py:42-55` | `finding_review_required`, `risk_acceptance_review_required` (both default True), `review_defaults_v2_applied`. Response/update schemas `backend/app/schemas/workspace_settings.py:61-62, 133-134`; PUT null-guard list `backend/app/routers/workspace_settings.py:90-99`. |

### 1.2 Routes that create or decide reviews

| What | Where |
|---|---|
| Single status PATCH (member, creates requests) | `backend/app/routers/vulnerabilities.py:419-440` -> `vulnerability_triage_service.apply_status_change` |
| Bulk status (<=100) | `backend/app/routers/vulnerabilities.py:239-276`; schema `VulnerabilityBulkRequest` `backend/app/schemas/vulnerability.py:144-159` |
| Status request schema | `backend/app/schemas/vulnerability.py:138-141` (`VulnerabilityStatusUpdateRequest`) |
| Triage rules (FP/risk become requests; 409 moving an accepted row to open) | `backend/app/services/vulnerability_triage_service.py:26-39` |
| Review as served (`FindingReviewOut`, ids -> emails) | `backend/app/schemas/vulnerability.py:25-39`; built in `backend/app/routers/vulnerabilities.py:111-119` |
| Detail route (observations + audit-derived activity) | `backend/app/routers/vulnerabilities.py:328-413` |
| Admin queue / decide / revoke | `backend/app/routers/finding_reviews.py:25` (`_STATUSES`), `:67-82`, `:85-91`, `:94-100`; schemas `backend/app/schemas/finding_review.py:9-17, 20-39` |
| Admin MCP queue tool reuses `_STATUSES` and `_items` | `backend/app/mcp/server.py:855-869` |
| User MCP write tool `mark_false_positive` -> `request_review` | `backend/app/mcp/user_server.py:588-607` |
| Risk accepted tab API | `backend/app/routers/risk_acknowledgements.py:124-220`; row schema `backend/app/schemas/risk_acknowledgement.py:70-91` (no `expires_at` today) |
| Ack eligibility (status accepted) | `backend/app/services/risk_acknowledgement_service.py:64-68`; ack validity keyed on unchanged `reviewed_at` (`:115-128`) |
| Other readers of `review.status == "accepted"` | `backend/app/services/retention_service.py:47`, `backend/app/services/live_alert_service.py:441-447`, `backend/app/services/digest_service.py:147`, `backend/app/services/vulnerability_query_service.py:23` (`REVIEW_STATES`), `:85-88`, `:189` |
| Project purge collection list | `backend/app/services/data_management_service.py:68` |
| Beanie model registration | `backend/app/db/mongo.py:63-93` |
| Poll loop (where periodic review work rides) | `backend/app/services/scan_queue_service.py:204-217` |
| Membership guard (viewer default-deny on non-GET; portal admin resolves to role `"admin"`) | `backend/app/services/project_service.py:16-21, 37-50` |
| Audit classification (substring markers; avoid "role", "member", "user " in new action names) | `backend/app/services/audit_service.py:19-51` |
| User display name | `backend/app/models/user.py:25` (`name`), `:26` (`role`) |

### 1.3 Notifications

| What | Where | Note |
|---|---|---|
| Catalog `EVENTS`, `NotificationEvent` (`key, label, description, audience, default_in_app, default_email, emailable`) | `backend/app/core/notification_events.py:19-205` | `Audience = Literal["project","admin"]` (`:19`). No category field. 26 events. |
| `visible_events`, `defaults_for` | `notification_events.py:214-231` | |
| Recipients by audience | `backend/app/services/notification_service.py:53-77` | |
| `notify()` (never raises; admin audience also hits `alert_service.send_global`; webhook routing) | `notification_service.py:80-163` | `only_user_ids` on an admin event emails regardless of preference (`:149`). |
| Preference check `wants()` | `notification_service.py:40-50` | A user who ever saved preferences has an explicit list, so **any new event key is off for them**. Matters for events a user must not miss. |
| Read side: `list_for_user` (no paging), `unread_count`, `mark_read` (loops `save()`) | `notification_service.py:224-260` | |
| Model (per-recipient row, 90-day TTL) | `backend/app/models/notification.py:28-51` | Index `(user_id, created_at)`, `(user_id, read_at)`. |
| Router `GET /notifications`, `POST /notifications/read` (returns the list), preferences GET/PUT | `backend/app/routers/notifications.py:58-123` | |
| Schemas | `backend/app/schemas/notification.py:19-63` | |
| Bell popup (DropdownMenu, polls 60 s, 20 items) | `frontend/components/layout/notification-bell.tsx:44-167` | Mounted in `frontend/components/layout/sidebar.tsx:17, 145`. |
| API client | `frontend/lib/api/notifications.ts:1-58` | |
| Query keys | `frontend/lib/api/query-keys.ts:165-168` | |
| Nav | `frontend/components/layout/nav-links.ts:23-26` (main), `:49` (settings > Notifications preferences) | Sidebar has no badge support today. |
| Preferences page | `frontend/app/(dashboard)/settings/notifications/page.tsx` | |

**Where "portal updates" and "scanner updates" come from today.** Nothing emits a portal announcement or a
"new scanner version" notification:

- Scanner binaries are published per (version, os, arch) via `POST /admin/downloads/zerostrike`
  (`backend/app/routers/admin_downloads.py:11-31` -> `backend/app/services/download_service.py:208-238`); no
  notification. The only scanner events are admin health alerts (`scanner.unhealthy`, `scanner.binary_missing`,
  `scanner.download_failed`, emitted at `backend/app/main.py:126`, `download_service.py:159, 178`).
- Scan Engine rule-pack publish (`backend/app/services/scan_engine_service.py:500-513`, with a required
  changelog) has no notification.
- There is no announcement model or route.

### 1.4 Frontend surfaces

| What | Where |
|---|---|
| Finding detail page: `ReviewBanner` (one-line justification in quotes, email only, relative time only) | `frontend/app/(dashboard)/projects/[projectId]/vulnerabilities/[vulnerabilityId]/page.tsx:78-124` |
| `StatusDialog` (status select, comment, risk counter) | same file `:137-286`; submit messaging `:356-362`; banner render `:435-440` |
| Types `ReviewStatus`, `FindingReview`, `needsAdminReview`, `statusChangeBlockReason`, `updateVulnerabilityStatus` | `frontend/lib/api/vulnerabilities.ts:18-23, 206, 240, 286` |
| Bulk action bar | `frontend/components/vulnerabilities/bulk-action-bar.tsx` |
| Risk accepted tab | `frontend/app/(dashboard)/projects/[projectId]/vulnerabilities/page.tsx:204-212` -> `frontend/components/vulnerabilities/risk-accepted-panel.tsx:192-340` (columns `:288-293`) |
| Admin queue | `frontend/app/(dashboard)/admin/finding-reviews/page.tsx:50-370`; API `frontend/lib/api/finding-reviews.ts:1-61` |
| Review filters | `frontend/lib/vulnerability-filters.ts` (mirrors backend `REVIEW_STATES`) |
| Workspace review toggles | `frontend/app/(dashboard)/settings/general/page.tsx:87-88, 207-226`; `frontend/lib/api/workspace-settings.ts:11-13, 64-65` |

---

## 2. Decisions (summary; reasoning in section 8)

1. **Exemption becomes a denormalized boolean `review.exempt`**, written only by one helper in
   `finding_review_service`. `accepted_exemptions`, ingestion suppression, live-alert suppression, retention,
   digest and the triage 409 all read `exempt`, never a status list. The scanner wire contract
   (`ExemptionOut {fingerprint, file, kind}`, six-space layout) is **unchanged**.
2. **Two new review statuses**: `provisional` (auto-approved, exempt, awaiting admin confirmation) and
   `in_review` (an admin asked a question; exempt only if it came from `provisional`).
3. **Per-kind review mode replaces the per-kind boolean**: `"post_review" | "pre_approval" | "off"`.
   Defaults: false positive `post_review` (the PO's auto-approve flow), accepted risk `pre_approval`.
4. **ETA is a requester-supplied duration in days** (`risk_expiry_days`), converted at request time to an
   absolute `requested_expires_at = requested_at + days`. Bounds: 1 to the workspace cap
   `risk_acceptance_max_days` (new, default 90, admin-set 1-365, no project twin). An admin can shorten, never
   lengthen.
5. **Expiry runs every poll tick** (indexed query), plus warnings 7 days and 1 day before ETA to requester and
   project owner(s).
6. **Thread is a separate, insert-only collection `review_messages`**, keyed by a new `review.id`. Only portal
   admins and the requester may post; every project member (viewers included) may read.
7. **Admins may question only open reviews** (`pending`, `provisional`, `in_review`). A final `accepted`
   exemption is challenged by revoking it, which keeps risk-acknowledgement semantics intact.
8. **Notification tab = `category` on the catalog event**, derived from the event key at read time (no stored
   field, no backfill). New audience `"all"`. New events for review queries/replies, risk expiry, portal
   announcements, scanner versions and rule-pack publishes. The bell becomes a plain link with an unread badge.

---

## 3. Data model changes and migrations

### 3.1 `FindingReview` (embedded, `backend/app/models/vulnerability.py`)

```python
ReviewStatus = Literal["pending", "provisional", "in_review", "accepted", "rejected", "revoked", "expired"]

class FindingReview(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex)        # NEW: identity of this request (thread key)
    kind: ReviewKind
    status: ReviewStatus = "pending"
    exempt: bool = False                                        # NEW: the ONLY exemption signal
    file_path: str
    requested_by_user_id: str
    requested_at: datetime
    request_comment: str
    requested_expires_at: datetime | None = None                # NEW: accepted_risk only; requester's ETA
    provisional_at: datetime | None = None                      # NEW: when post_review auto-approved it
    queried_from: Literal["pending", "provisional"] | None = None  # NEW: status before in_review
    awaiting: Literal["requester", "admin"] | None = None       # NEW: whose turn in the thread
    message_count: int = 0                                      # NEW: denormalized, for list views
    last_message_at: datetime | None = None                     # NEW
    expiry_warnings: list[Literal["7d", "1d"]] = []             # NEW: durable dedupe of ETA warnings
    reviewed_by_user_id: str | None = None
    reviewed_at: datetime | None = None
    review_comment: str | None = None
    expires_at: datetime | None = None                          # effective ETA while exempt (risk only)
```

Rules:

- `provisional` rows have `reviewed_by_user_id = reviewed_at = None`. Only an admin decision (or mode `off`
  auto-accept, as today) sets them. That keeps `reviewed_at` meaning "a decision", which the risk
  acknowledgement validity check depends on (`risk_acknowledgement_service.py:115-128`).
- `expires_at` is set the moment an accepted-risk review becomes exempt (provisional, accepted, or off-mode
  auto-accept) to `requested_expires_at` (or the legacy default, see 3.4). False positives never get one.
- New index on `Vulnerability`: `IndexModel([("review.exempt", 1), ("review.expires_at", 1)])` (expiry sweep and
  warnings). Replace `(project_id, repo_scope_key, review.status)` with
  `(project_id, repo_scope_key, review.exempt)` (the CI lookup). Keep the other two.

### 3.2 `ReviewMessage` (new collection `review_messages`, `backend/app/models/review_message.py`)

```python
class ReviewMessage(Document):
    vulnerability_id: str
    project_id: str
    review_id: str                       # FindingReview.id at post time
    author_user_id: str
    author_side: Literal["admin", "requester"]
    body: str                            # 1..4000 chars after strip
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    class Settings:
        name = "review_messages"
        indexes = [
            IndexModel([("vulnerability_id", 1), ("review_id", 1), ("created_at", 1)]),
            IndexModel([("project_id", 1)]),
        ]
```

Insert-only: no update or delete route exists. Cap 200 messages per `review_id` (409 above it). No TTL: it is
review evidence and lives as long as the vulnerability. Removed with the project (add to
`data_management_service.purge_project`'s list at `data_management_service.py:68`). `scan_deletion_service`
already keeps any vulnerability with a review, so threads never orphan there.

Why not embedded on `Vulnerability.review`:

1. **Write races.** `Vulnerability` is saved whole by `reconcile_scan` on every ingest and by every review action
   (`vuln.save()`); an appended message embedded in the doc would be lost to a concurrent full save. An insert
   into its own collection cannot be clobbered.
2. **Read cost.** Every work-queue list, facet, summary, digest and exemption query loads `Vulnerability` rows;
   threads would ride along on all of them.
3. **Size.** A 200 x 4000-char thread is ~800 KB, nowhere near 16 MB, but it would be on every row read, and a
   re-request would otherwise have to choose between destroying the old thread and growing without bound.
4. **Immutability.** A separate insert-only collection makes "messages are never edited" structural.

### 3.3 `WorkspaceSettings` (`backend/app/models/workspace_settings.py`)

```python
ReviewMode = Literal["post_review", "pre_approval", "off"]
false_positive_review_mode: ReviewMode = "post_review"
risk_acceptance_review_mode: ReviewMode = "pre_approval"
risk_acceptance_max_days: int = 90            # 1..365, the ETA cap; admin-only, no project twin
review_modes_v3_applied: bool = False         # migration marker
```

`finding_review_required` and `risk_acceptance_review_required` stay in the model (read by
`migrate_review_defaults_v2` and by v3 below) but nothing else reads them. The response schema keeps them as
**derived read-only** values (`mode != "off"`) so the admin MCP runtime-config read and old clients do not break;
the update schema drops them (the frontend moves to the mode fields in the same release).

Mode semantics:

| Mode | Request creates | Exempt immediately | Admin queue |
|---|---|---|---|
| `post_review` | `provisional` | yes | yes (needs confirmation) |
| `pre_approval` | `pending` | no | yes (needs decision) |
| `off` | `accepted` (requester as reviewer, comment "Auto-accepted: admin review is off") | yes | no (visible in Accepted only) |

### 3.4 Migrations (all idempotent, run in `main.py` lifespan after line 104, before the expiry sweep)

1. `finding_review_service.migrate_review_modes_v3()` (marker `review_modes_v3_applied`):
   - `false_positive_review_mode = "post_review" if finding_review_required else "off"`.
   - `risk_acceptance_review_mode = "pre_approval" if risk_acceptance_review_required else "off"`.
   - Writes `Workspace Settings Migrated` (actor system, metadata `{before, after}`) and, when the FP mode became
     `post_review`, notifies admins (`finding.review_requested`, no project) with title "False-positive
     requests are now auto-approved and reviewed after the fact" and link `/settings/general`.
   - No stored singleton: defaults apply on creation; nothing to do.
2. `finding_review_service.migrate_review_fields_v3()`: for every vulnerability with `review != null` and
   `review.exempt` missing (Python loop, not a pipeline update, because mongomock's support for aggregation
   updates is partial): set `review.id = uuid4().hex`, `review.exempt = (review.status == "accepted")`,
   `message_count = 0`, `expiry_warnings = []`. Pending rows stay `pending` whatever the new mode (flipping a
   mode never rewrites rows, same rule as today). Existing accepted risks keep their `expires_at` (null = no
   expiry, as today) and get `requested_expires_at = null`.
3. Legacy ETA default: when an admin accepts a pending risk that has no `requested_expires_at` (pre-feature
   rows), `expires_at = now + min(expires_in_days or settings.risk_acceptance_default_expiry_days,
   ws.risk_acceptance_max_days)` days.

---

## 4. State machine

Statuses: `pending` (P), `provisional` (V), `in_review` (R), `accepted` (A), `rejected` (X), `revoked` (K),
`expired` (E). Terminal: X, K, E (a new request may follow). A is final but revocable.

Exempt column = value of `review.exempt` after the transition. "Reopen" = `_reopen()` (finding back to `open`).

| # | From | Trigger (actor) | To | exempt | Vulnerability effect | Audit action | Notifies |
|---|---|---|---|---|---|---|---|
| 1 | none/X/K/E | request, mode `off` (member) | A | true | `_apply_acceptance` | `Finding Review Auto-Accepted` | requester: `finding.review_decided` |
| 2 | none/X/K/E | request, mode `post_review` (member) | V | true | `_apply_acceptance` | `Finding Review Provisionally Accepted` | requester: `finding.review_decided` ("auto-approved, an admin may follow up"); admins: `finding.review_requested` ("Auto-approved, needs your review") |
| 3 | none/X/K/E | request, mode `pre_approval` (member) | P | false | none | `Finding Review Requested` | admins: `finding.review_requested` |
| 4 | P | admin posts a query | R (`queried_from=pending`, `awaiting=requester`) | false | none | `Finding Review Queried` | requester: `finding.review_query` |
| 5 | V | admin posts a query | R (`queried_from=provisional`, `awaiting=requester`) | **true (kept)** | none | `Finding Review Queried` | requester: `finding.review_query` |
| 6 | R | admin posts again | R (`awaiting=requester`) | unchanged | none | `Finding Review Queried` | requester: `finding.review_query` |
| 7 | R | requester replies | R (`awaiting=admin`) | unchanged | none | `Finding Review Reply Posted` | admins who posted on this review (fallback: all admins): `finding.review_reply` |
| 8 | P/V | requester adds a message (context) | unchanged | unchanged | none | `Finding Review Reply Posted` | same as 7 |
| 9 | P/V/R | admin accepts | A (`awaiting=null`) | true | `_apply_acceptance` if it was not exempt; `expires_at` possibly shortened | `Finding Review Accepted` (`from_status`, `self_approved`) | requester: `finding.review_decided` |
| 10 | P, or R with `queried_from=pending` | admin rejects | X | false | none | `Finding Review Rejected` | requester: `finding.review_decided` |
| 11 | V, or R with `queried_from=provisional` | admin rejects | X | false | **reopen** | `Finding Review Rejected` (`reopened: true`) | requester: `finding.review_decided` |
| 12 | A | admin revokes | K | false | reopen | `Finding Review Revoked` | requester: `finding.review_decided` |
| 13 | V/R(exempt)/A, risk | tick: `expires_at <= now` | E | false | reopen | `Finding Review Expired` (system) | requester + project owner(s): `finding.review_decided` |
| 14 | P/R(not exempt), risk | tick: `requested_expires_at <= now` | E | false | none | `Finding Review Expired` (system, `before_decision: true`) | requester: `finding.review_decided` |
| 15 | V/R(exempt)/A, risk | admin shortens ETA | unchanged | unchanged | `expires_at` lowered | `Finding Review ETA Shortened` (`before`, `after`) | requester: `finding.review_decided` |
| 16 | V/R(exempt)/A, risk | tick: ETA within 7d / 1d, warning not yet claimed | unchanged | unchanged | none | none (notification only) | requester + project owner(s): `finding.risk_expiring` |

Refusals (all `HTTPException`, message is what the UI shows verbatim):

| Case | Status | Message |
|---|---|---|
| New request while P/V/R | 409 | "A request is already open for this finding. Add to its conversation instead." (replaces today's silent same-kind overwrite) |
| New request while A | 409 | "This finding is already exempted." |
| FP on a dependency finding | 422 | unchanged |
| Risk request without `risk_expiry_days` | 422 | "Accepting a risk needs an ETA: how many days CI should ignore it." |
| `risk_expiry_days` > cap | 422 | "The ETA can be at most {cap} days." |
| Admin accepts own request (not sole active admin), from P, V or R | 403 | "You cannot approve your own request" (unchanged) |
| Admin accepts a P/R(not exempt) risk whose `requested_expires_at` has passed | 409 | "The requested ETA has already passed. Ask the requester for a new request." |
| Admin `expires_in_days` would land after the current/requested ETA | 422 | "An admin can shorten an ETA, never extend it." |
| Decide on A/X/K/E | 409 | "This review is not open." |
| Revoke on anything but A | 409 | unchanged |
| Post on A/X/K/E | 409 | A: "This exemption is final. Revoke it to reopen the question." X/K/E: "This review is closed." |
| Post by a member who is neither admin nor requester | 403 | "Only the requester and portal admins can post in this conversation." |
| Post by a viewer | 403 | from `require_member` (default-deny) |
| Requester no longer a project member | 403 | from `require_member` |
| 201st message | 409 | "This conversation has reached its message limit." |
| Concurrent state change (conditional update matched 0) | 409 | "This review changed while you were writing. Reload and try again." |
| Moving an exempt finding to open/in_progress (any of V/R-exempt/A) | 409 | "This finding is exempted. Ask an admin to reject or revoke the exemption." |
| Shorten ETA on a non-exempt or FP review | 409 | "Only an active accepted-risk exemption has an ETA to shorten." |

Self-requests by an admin: if the poster is the requester they post as `requester`, even if they are an admin.

What CI sees per state (answers C's "decide explicitly and justify"):

- `provisional`: **exempt**. That is the point of auto-approval: the developer is unblocked at once.
- `in_review` from `provisional`: **still exempt**. A question is not a verdict; flipping the CI gate when an admin
  asks something would break every pipeline on the repo for a conversation. An admin who believes the exemption
  is wrong rejects it (row 11), which reopens immediately.
- `in_review` from `pending`: **not exempt**, exactly as pending.
- The scanner receives `kind` only; it never sees review status, so no scanner release is needed.

Atomicity: every transition that depends on current state uses a conditional `update_one` on
`{"_id": vid, "review.id": rid, "review.status": <expected>}` and treats `modified_count == 0` as the 409 above.
Transitions that also change `Vulnerability.status` (acceptance, reopen) may keep using `vuln.save()` after the
guarded update re-reads the row, matching current code; message inserts happen only after the guarded update
succeeds.

---

## 5. API contracts

All routes under `/api/v1`. Datetimes serialize through `core.timeutils.as_utc` (offset always present).

### 5.1 Status change (changed)

`PATCH /projects/{project_id}/vulnerabilities/{vulnerability_id}/status` (guard: `require_member`, viewer refused)

```json
{ "status": "accepted_risk", "resolution_comment": "<40+ char justification>", "risk_expiry_days": 30 }
```

`risk_expiry_days: int | None` (`ge=1, le=365` in schema; cap enforced in service). Required for `accepted_risk`,
ignored otherwise. Response `VulnerabilityOut` with the extended `review` (5.3). Same field on
`POST /projects/{project_id}/vulnerabilities/bulk` (`VulnerabilityBulkRequest.risk_expiry_days`), applied to every
item; per-item refusals keep the existing `detail` reporting.

### 5.2 Review thread (new router `backend/app/routers/review_threads.py`)

`GET /projects/{project_id}/vulnerabilities/{vulnerability_id}/review/thread`
Guard: `get_project_or_404` + `require_member` (viewers allowed, GET). 404 "Vulnerability not found" when the
vulnerability is missing or in another project; 404 "No review on this finding" when `review is null` **and**
there are no earlier messages.

```json
{
  "review_id": "4f1c...",
  "status": "in_review",
  "awaiting": "requester",
  "can_post": true,
  "post_as": "requester",
  "messages": [
    { "id": "...", "author_side": "admin", "author_name": "Admin Placeholder", "author_email": "admin@example.test",
      "body": "Which input reaches this sink?", "created_at": "2026-12-13T10:00:00Z" }
  ],
  "earlier": [ { "review_id": "9a2b...", "messages": [ ... ] } ]
}
```

`can_post`/`post_as` are computed server-side with the same rules as POST, so the UI never offers a button the
server refuses. `earlier` groups messages of previous review ids (oldest thread last), newest request first.

`POST /projects/{project_id}/vulnerabilities/{vulnerability_id}/review/messages` -> **201**, body
`{"body": "<1..4000 chars>"}`, response = the same thread object as GET.
Guard: `require_member` (viewer refused) then the poster rule (admin or requester). Side effects per section 4
rows 4-8. 422 on empty/oversize body.

### 5.3 Review as served (changed `FindingReviewOut`, `backend/app/schemas/vulnerability.py`)

Adds: `id`, `exempt`, `requested_expires_at`, `provisional_at`, `queried_from`, `awaiting`, `message_count`,
`last_message_at`, `requested_by_name`, `requested_by_project_role` (`"owner" | "collaborator" | "viewer" |
"admin" | null`, current role via `role_in_project`; null = no longer a member), `reviewed_by_name`.
`expiry_warnings` is not served. The same fields reach `FindingReviewItem.review` (admin queue) via
`model_dump()` plus the two name fields on the item.

### 5.4 Admin queue (changed `backend/app/routers/finding_reviews.py`)

- `GET /admin/finding-reviews?status=` (guard `require_admin`). `status` accepts every real status
  (`_STATUSES` gains `provisional`, `in_review`) **plus** the pseudo-status `needs_action` (default) =
  `pending` OR `provisional` OR (`in_review` AND `awaiting == "admin"`). `needs_action` is handled in the router
  and is **not** added to `_STATUSES` (the admin MCP tool `mcp/server.py:858-860` queries `_STATUSES` values
  straight into Mongo). Response adds `counts: {pending, provisional, in_review, in_review_awaiting_admin}`;
  `pending_count` now means the `needs_action` total (it drives the nav badge). Sort: `needs_action` by
  `review.requested_at` ascending (oldest first); others unchanged.
- `POST /admin/finding-reviews/{id}/decide` body unchanged (`decision`, `comment`, `expires_in_days`); now valid
  from `pending`, `provisional`, `in_review`. Rules in section 4.
- `POST /admin/finding-reviews/{id}/revoke` unchanged.
- **New** `POST /admin/finding-reviews/{id}/expiry` (guard `require_admin`) body
  `{"expires_in_days": 1..365, "comment": "optional"}` -> `FindingReviewItem`. New ETA = now + days, must be
  strictly before the current `expires_at` (422 otherwise) and after now.

### 5.5 Risk accepted tab (changed `GET /projects/{project_id}/risk-acceptances`)

`review_status` pattern becomes `^(all|accepted|provisional|in_review|pending)$`; `all` = those four.
`RiskAcceptanceRow.review_status` widens to the four; adds `expires_at`, `requested_expires_at`, `exempt`,
`awaiting`, `requested_by_name`. Response adds `provisional_count`, `in_review_count`. Ack logic unchanged
(acknowledgement still only covers `accepted`, which is now admin-confirmed only).

### 5.6 Workspace settings (changed)

`GET /workspace-settings` adds `false_positive_review_mode`, `risk_acceptance_review_mode`,
`risk_acceptance_max_days`; keeps the two booleans as derived values. `PUT` (admin) accepts the three new fields
(modes validated by `Literal`, cap `ge=1, le=365`, null -> 422 like the other flags) and no longer accepts the
booleans. Lowering the cap never touches existing rows (same "never rewrite history" rule).

### 5.7 Notifications (changed router `backend/app/routers/notifications.py`)

Catalog: `NotificationEvent` gains `category: Literal["project", "portal", "scanner"]` (required, no default, so
a new event cannot forget it) and `always_in_app: bool = False` (delivered in-app regardless of stored preference;
shown as "Always on" and not toggleable). `Audience` gains `"all"` = every active, approved user; `notify()` does
not call `alert_service.send_global` for it.

| Event | Category | Audience | Defaults | Emailable | always_in_app |
|---|---|---|---|---|---|
| scan.completed, scan.failed, compliance.*, autofix.*, ai.budget_threshold, finding.review_requested, finding.review_decided, risk.acknowledgement_requested, risk.acknowledged, pipeline.upload_stalled, pipeline.silent, dependency.new_advisory | project | unchanged | unchanged | unchanged | no |
| scanner.unhealthy, scanner.binary_missing, scanner.download_failed, scan_engine.rule_noisy | scanner | admin | unchanged | unchanged | no |
| user.signup_requested, email.delivery_failed, advisories.feed_unreachable, portal.error | portal | admin | unchanged | unchanged | no |
| **finding.review_query** (new) | project | project (narrowed to requester) | in-app on, email on | yes | yes |
| **finding.review_reply** (new) | project | admin (narrowed to admins in thread) | in-app on | no | no |
| **finding.risk_expiring** (new) | project | project (narrowed to requester + owners) | in-app on, email on | yes | yes |
| **portal.announcement** (new) | portal | all | in-app on | no | yes |
| **scanner.version_published** (new) | scanner | all | in-app on | no | yes |
| **scan_engine.rule_pack_published** (new) | scanner | all | in-app on | no | no |

Bodies for `finding.review_query` and `finding.risk_expiring` carry rule name and file only, never the message
text or justification (they may be emailed). Links:

- query/reply: `/projects/{pid}/vulnerabilities/{vid}#review-thread`
- risk expiring: `/projects/{pid}/vulnerabilities/{vid}`
- provisional/pending request to admins: `/admin/finding-reviews?status=needs_action`
- scanner version: no link (body: "zerostrike {version} is published. CI pipelines that download `latest` pick
  it up on their next run.")
- rule pack: `/admin/scan-engine` only for admins is not possible per-row, so no link; body = version + changelog
  (first 200 chars).

Category resolution: `category_of(event_key) = BY_KEY[key].category if key in BY_KEY else "portal"`. Rows are
not changed; list filtering uses `event: {"$in": keys_in_category}` (plus `$nin: EVENT_KEYS` for `portal` to
catch retired keys).

Routes (all `get_current_user`, all scoped to the caller):

- `GET /notifications?category=project|portal|scanner&unread_only=false&cursor=&limit=30` (`limit` 1-100;
  omitted category = all) ->
  ```json
  { "items": [ { "id": "...", "event": "finding.review_query", "category": "project", "title": "...", "body": "...",
      "severity": "warning", "project_id": "...", "project_name": "Placeholder Project", "link": "/projects/.../vulnerabilities/...#review-thread",
      "read_at": null, "created_at": "2026-12-13T10:00:00Z" } ],
    "unread_count": 4, "unread_by_category": { "project": 3, "portal": 1, "scanner": 0 }, "next_cursor": "2026-12-12T09:00:00Z|65f..." }
  ```
  Cursor = `"{created_at iso}|{id}"` of the last item; sort `(-created_at, -_id)`; malformed cursor -> 422.
  `project_name` is null for a deleted project (the UI must then not link to it).
- `GET /notifications/unread-count` -> `{ "unread_count", "unread_by_category" }` (cheap; the bell and sidebar
  poll this every 60 s).
- `POST /notifications/read` body `{ "notification_id"?: str, "category"?: str }` (neither = all) ->
  `{ "unread_count", "unread_by_category" }`. **Breaking**: no longer returns the list (its only consumer, the
  bell popup, is removed). Bulk path uses `update_many`.
- `GET /notifications/preferences`: each event adds `category` and `always_in_app`. `PUT` unchanged; keys of
  `always_in_app` events are accepted but have no effect on in-app.
- **New** `POST /notifications/announcements` (guard `require_admin`) body
  `{ "title": 1..120, "body": 0..2000, "link"?: str, "severity": "info"|"warning" }` -> **201**
  `{ "delivered": int }`. `link` must be a relative path: starts with `/`, not `//`, no scheme, no backslash
  (422 "Links must be a path inside the portal, e.g. /projects"). Emits `portal.announcement`; audit
  `Portal Announcement Published` (admin category, metadata `{title}`). Lives in the notifications router so no
  new router registration is needed.

Emission points for scanner updates:

- `download_service.publish`: after a successful insert, if no other `ScannerBinary` row has the same `version`
  (checked before insert), emit `scanner.version_published` once per version. Identical re-uploads (idempotent
  path) emit nothing.
- `scan_engine_service.publish` (and `roll_back`): emit `scan_engine.rule_pack_published` with the version and
  changelog.

---

## 6. Build split (work packages)

Order: **WP1 first** (catalog keys the others emit), then **WP2**; **WP3 and WP4** start once WP1/WP2's
OpenAPI is live (they may start against the contracts above in parallel and finish against the real backend);
**WP5** last. File ownership is disjoint; a builder that needs a change in another package's file asks rather
than edits.

### WP1 - Notification backend (Sonnet)

Files (own): `backend/app/core/notification_events.py`, `backend/app/services/notification_service.py`,
`backend/app/models/notification.py` (no field change; add nothing unless an index is needed),
`backend/app/routers/notifications.py`, `backend/app/schemas/notification.py`,
`backend/app/services/download_service.py` (version-published emission only),
`backend/app/services/scan_engine_service.py` (rule-pack emission only),
`backend/tests/test_notifications.py`, new `backend/tests/test_notification_center.py`.

Contract: section 5.7 exactly, including the six new event keys (the three `finding.*` keys are emitted by WP2,
so they must land first). `notify()` keeps its never-raise contract; `always_in_app` bypasses `wants()` for
in-app only. `_recipients` handles `"all"`.

Tests to add: every event has a valid category (and the set of keys per category matches the table); unknown
category -> 422; cursor paging returns disjoint pages and stops with `next_cursor=null`; `unread_by_category`
counts legacy rows by event; mark-read by category leaves other categories unread; a user with a stored
preference list lacking `portal.announcement` still receives it in-app; announcements: admin 201 with
`delivered` = active approved users, member 403, external/`//` link 422, audit row written; `audience="all"` does
not call `send_global`; scanner `publish` of a new version emits once, a second os/arch of the same version and
an identical re-upload emit nothing; rule-pack publish emits; `project_name` null for a deleted project.

### WP2 - Review backend: modes, ETA, state machine, thread (Sonnet)

Files (own): `backend/app/models/vulnerability.py`, new `backend/app/models/review_message.py`,
`backend/app/db/mongo.py` (register `ReviewMessage`), `backend/app/services/finding_review_service.py`, new
`backend/app/services/review_thread_service.py`, `backend/app/services/vulnerability_triage_service.py`,
`backend/app/services/vulnerability_query_service.py` (`REVIEW_STATES` + facets),
`backend/app/services/retention_service.py:47`, `backend/app/services/live_alert_service.py:441-447`,
`backend/app/services/digest_service.py:147` (read `review.exempt`),
`backend/app/services/data_management_service.py` (purge list), `backend/app/services/scan_queue_service.py`
(add `await finding_review_service.tick()` to `poll_loop` after `retention_service.tick()`),
`backend/app/routers/finding_reviews.py`, `backend/app/routers/vulnerabilities.py`, new
`backend/app/routers/review_threads.py`, `backend/app/routers/risk_acknowledgements.py` (list route only),
`backend/app/routers/workspace_settings.py`, `backend/app/schemas/finding_review.py`,
`backend/app/schemas/vulnerability.py`, `backend/app/schemas/risk_acknowledgement.py`,
`backend/app/schemas/workspace_settings.py`, new `backend/app/schemas/review_thread.py`,
`backend/app/models/workspace_settings.py`, `backend/app/main.py` (migrations + include `review_threads`
router), `backend/app/mcp/server.py` (queue tool docstring/status list), `backend/app/mcp/user_server.py`
(`mark_false_positive` result text: "auto-approved" vs "sent for review"), tests listed below.

Contract: sections 3, 4, 5.1-5.6. Key implementation rules:

- One private helper `_set_state(vuln, status, *, exempt)` is the only writer of `review.status` and
  `review.exempt`. `accepted_exemptions` queries `{"project_id", "repo_scope_key", "review.exempt": True}` and
  returns the same three fields as today.
- `tick()` = `expire_accepted_risks()` (now: `review.exempt` and `expires_at <= now`; plus row 14 for
  not-exempt risks past `requested_expires_at`) + `warn_expiring_risks()` (claim with
  `update_one({..., "review.expiry_warnings": {"$ne": "7d"}}, {"$addToSet": {"review.expiry_warnings": "7d"}})`
  and notify only when `modified_count == 1`; same for `1d`; a risk granted for < 7 days gets only the 1d
  warning, one granted for < 1 day gets none). `accepted_exemptions` keeps calling the expiry at its top.
- `finding.review_reply` recipients: distinct `author_user_id` of `author_side == "admin"` messages on that
  `review_id` who are still active admins; if none, all admins.
- Project owners for expiry: `ProjectMember` rows with `role == "owner"` and a `user_id`.
- New audit action names exactly: `Finding Review Provisionally Accepted`, `Finding Review Queried`,
  `Finding Review Reply Posted`, `Finding Review ETA Shortened`; existing ones keep their names and gain
  `from_status` in metadata where relevant. Query/reply audit metadata: `{review_id, message_id, from_status,
  to_status, body}` with `body` truncated to 500 chars (consistent with existing rows storing the request comment).
- Do not add `needs_action` to `_STATUSES`.

Tests to add (new `backend/tests/test_review_three_stage.py`, `backend/tests/test_review_thread.py`,
`backend/tests/test_risk_eta.py`; extend `test_finding_review.py`, `test_risk_acknowledgement.py`,
`test_vulnerabilities_api.py`):

- Each mode: FP `post_review` -> `provisional`, exempt, appears in create-scan `accepted_exemptions` and is
  suppressed on ingest; `pre_approval` -> `pending`, not exempt; `off` -> `accepted`.
- Every row of the section 4 table, including notifications recipients (`only_user_ids`) and audit action names.
- Exempt kept through V -> R; R from P not exempt; reject from V/R(exempt) reopens; reject from P does not.
- Self-approval 403 from V and R; sole-admin exception still audited `self_approved`.
- Re-request while P/V/R -> 409 (new behaviour), while A -> 409; after X/K/E allowed with a new `review.id` and
  the old messages under `earlier`.
- ETA: missing -> 422; 0 and cap+1 -> 422; cap lowered by admin then request at old cap -> 422;
  `requested_expires_at == requested_at + days`; acceptance from pending uses the requested ETA, not "now + days";
  admin `expires_in_days` beyond requested -> 422, shorter accepted; shorten route rules; expired via tick reopens
  and drops from `accepted_exemptions`; pending risk past its requested ETA becomes `expired`, not exempt, and
  decide -> 409; legacy accepted risk with `expires_at = null` never expires; legacy pending risk accepted without
  requested ETA gets `min(default, cap)`.
- Warnings: 7d and 1d each fire once across repeated ticks (atomic claim); short grants skip as specified.
- Thread: member non-requester POST 403; viewer POST 403 and GET 200; requester POST on A/X -> 409; admin POST on
  A -> 409 with the revoke message; 201st message 409; body empty/4001 -> 422; concurrent decide during a query
  -> one wins, other 409; `can_post`/`post_as` match the POST outcome for admin, requester, other member.
- Migrations: v3 maps booleans to modes once (marker), writes one audit row, notifies admins only when FP moved to
  post_review; fields migration sets `exempt = status == accepted` and a `review.id`, idempotent on second run.
- `tests/test_roles_and_access.py` passes with the new routes (thread POST classified as member, expiry and
  announcement as admin).
- `ExemptionOut` shape unchanged (assert exact keys) so the scanner contract cannot drift.

### WP3 - Notifications page, bell, sidebar (Sonnet)

Files (own): new `frontend/app/(dashboard)/notifications/page.tsx`, new
`frontend/components/notifications/notification-list.tsx`, new
`frontend/components/notifications/announcement-dialog.tsx`, new `frontend/lib/notifications/use-unread.ts`,
`frontend/components/layout/notification-bell.tsx`, `frontend/components/layout/sidebar.tsx`,
`frontend/components/layout/nav-links.ts`, `frontend/lib/api/notifications.ts`,
`frontend/lib/api/query-keys.ts` (WP3 owns it and also adds the key WP4 uses:
`projects.reviewThread(projectId, vulnerabilityId) => ["projects", projectId, "vulnerabilities", vulnerabilityId, "review-thread"]`),
`frontend/app/(dashboard)/settings/notifications/page.tsx` (group by category, "Always on" rows), tests next to
changed lib files (`frontend/lib/api/notifications.test.ts`).

Contract: section 5.7. Read `frontend/AGENTS.md` and `node_modules/next/dist/docs/` for `useSearchParams`
(Suspense boundary requirement) before writing the page.

UX:

- Route `/notifications`, `PageHeader` title "Notifications", description "What happened in your projects, the
  portal and the scanner." Right side: "Mark all read" (scoped to the active tab: label "Mark all read in
  Project", etc.) and a link "Notification settings" to `/settings/notifications`.
- Tabs (`Tabs` + `TabsList variant="line"`, the pattern at `vulnerabilities/page.tsx:204-209`), state in
  `?tab=project|portal|scanner` (default `project`): "Project (3)", "Portal updates (1)", "Scanner updates" (count
  only when > 0, from `unread_by_category`). A switch "Unread only".
- Rows: severity dot (reuse `SEVERITY_DOT` tokens from the old bell: `bg-severity-critical`,
  `bg-severity-medium`, `bg-status-success`, `bg-signal`; transparent when read), title (medium weight when
  unread), full body (no truncation), project name chip in `legend` style when `project_name` is set ("Deleted
  project" and no link when `project_id` is set but `project_name` is null), relative time with absolute time in
  `title`. Clicking a row with a link navigates and marks it read; without a link, clicking marks read.
  `finding.review_query` rows show an inline "Answer" button (same link). 
- "Load more" button using `next_cursor`; no infinite scroll.
- Empty states: Project "No project notifications yet."; Portal "No portal updates yet."; Scanner "No scanner
  updates yet."; with Unread only on: "Nothing unread here."
- Portal updates tab, admins only: "Post announcement" opens `announcement-dialog.tsx` (title, body, optional
  link, severity select with mapped labels "Info"/"Warning", since `SelectValue` renders the raw value). On 201
  toast "Announcement sent to {delivered} people."; on 422 show the server message.
- Bell (`notification-bell.tsx`): becomes a `Link` to `/notifications` with `aria-label="Notifications ({n}
  unread)"`, the existing dot when n > 0. No `DropdownMenu`. Polls `GET /notifications/unread-count` every 60 s
  through `use-unread.ts` (one shared query key `notifications.counts()`).
- Sidebar: add `{ href: "/notifications", label: "Notifications", icon: Bell }` to `mainLinks` after Projects;
  render a mono unread count chip (`font-mono text-[10px] text-signal`) next to that link only, from the same
  hook. Keep `/settings/notifications` in settings links, relabelled "Notification settings".
- Signal Room tokens only; no `<style>`, no inline `<script>`, no `style=` beyond what UI primitives already do.

### WP4 - Review, ETA, thread UI (Sonnet)

Files (own): `frontend/app/(dashboard)/projects/[projectId]/vulnerabilities/[vulnerabilityId]/page.tsx`, new
`frontend/components/vulnerabilities/review-panel.tsx`, new `frontend/components/vulnerabilities/review-thread.tsx`,
new `frontend/components/vulnerabilities/risk-eta-field.tsx`, new `frontend/lib/api/review-threads.ts`,
`frontend/lib/api/vulnerabilities.ts` (+ its test), `frontend/lib/api/finding-reviews.ts`,
`frontend/lib/review-labels.ts` (new: single label/tone map for all seven statuses, used everywhere),
`frontend/app/(dashboard)/admin/finding-reviews/page.tsx`, `frontend/components/vulnerabilities/risk-accepted-panel.tsx`,
`frontend/components/vulnerabilities/bulk-action-bar.tsx`, `frontend/components/vulnerabilities/vulnerability-table.tsx`
(review chip), `frontend/lib/vulnerability-filters.ts` (+ test), `frontend/app/(dashboard)/settings/general/page.tsx`,
`frontend/lib/api/workspace-settings.ts`, `frontend/lib/api/risk-acknowledgements.ts` (row type).

Contract: sections 4, 5.1-5.6; query key `projects.reviewThread` from WP3.

UX:

- **Review panel** (replaces `ReviewBanner`, `page.tsx:100-124`), a `Card` titled "Exemption request" placed
  above the details grid:
  - Status line with tone from `review-labels.ts`:
    pending "Awaiting a portal admin. Still blocks CI." /
    provisional "Auto-approved. Not counted in CI while a portal admin reviews it." /
    in_review exempt "In review: an admin has a question. Still not counted in CI." /
    in_review not exempt "In review: an admin has a question. Still blocks CI." /
    accepted "Accepted. Reported by the scanner in this file, but not counted in CI." /
    rejected "Rejected. Blocks CI." / revoked "Revoked. Blocks CI again." / expired "Expired. Blocks CI again until
    a new request is accepted."
  - Fields (`Field` component): "Requested by" = name, email, and a role chip ("Owner", "Collaborator",
    "Viewer", "Portal admin", or "No longer a member"); "Requested" = absolute local timestamp plus relative;
    "Kind"; "File" (mono); for risk "Ignored in CI until" = date plus "{n} days left" (`text-severity-medium` when
    <= 7 days), or "Requested ETA" while pending; "Decided by" + time + comment when set.
  - "Justification": full text, `whitespace-pre-wrap text-sm`, left border `border-l-2 border-border`, never
    truncated.
- **Thread** (`id="review-thread"`), under the panel, title "Conversation":
  oldest first; each message shows author name, side chip ("Portal admin" / "Requester"), absolute time; empty
  state "No questions yet." Composer only when `can_post`. Copy above the composer:
  admin on pending: "Asking moves this request to In review. It keeps blocking CI until you decide."
  admin on provisional: "Asking moves this request to In review. The exemption stays in effect while you wait."
  requester when `awaiting == "requester"`: banner (severity-medium tint) "A portal admin asked a question. Your
  request stays in review until you answer." Buttons "Send question" (admin) / "Send reply" (requester). On
  mount, if `location.hash === "#review-thread"`, scroll to it after data loads and focus the composer when the
  viewer is the requester. `earlier` threads render collapsed: "Earlier request ({n} messages)".
- **Admin actions on the detail page** (admins only, reusing the admin API): "Accept", "Reject" (comment
  required), "Revoke" (accepted only), "Shorten ETA" (exempt risks only). Same dialogs/copy as the admin queue;
  server refusals shown verbatim in a toast.
- **Status dialog**: when "Accepted risk" is chosen, `risk-eta-field.tsx` renders "Ignore in CI for" as a
  `Select` with presets 7, 14, 30, 60, 90 days filtered to `<= risk_acceptance_max_days` plus "Custom", where
  Custom shows a number input (1..cap). `SelectValue` children = mapped label ("30 days"), never the raw value.
  Helper text "Until {date}. After that the finding blocks CI again unless a new request is accepted." Submit is
  disabled until an ETA is chosen. The cap comes from `GET /workspace-settings` (readable by every signed-in user). Post-submit toast by
  resulting status: provisional "Auto-approved. It stops counting in CI now; a portal admin may follow up.";
  pending "Sent to a portal admin for review. It keeps blocking CI until accepted."; accepted (off) as today.
- **Bulk bar**: same ETA field when the bulk status is accepted risk.
- **Admin queue**: filter options "Needs action" (default), "Pending", "Auto-approved", "In review", "Accepted",
  "Rejected", "Revoked", "Expired" (labels mapped). Row shows requester name + role, requested time, ETA, a
  "Waiting on: Requester/Admin" chip for in_review, and the first 200 chars of justification with "Open finding"
  link to the detail page `#review-thread`. Accept dialog for risk shows the requested ETA and an optional
  "Shorten to" days input bounded by it.
- **Risk accepted tab**: columns add "Ignored until" (date + "{n}d left") and status chip for
  provisional/in_review; filter options gain "Auto-approved" and "In review".
- **Vulnerability table**: a compact review chip (label from `review-labels.ts`) whose tooltip is
  "{name}: {first 120 chars of justification}"; clicking goes to the detail page.
- **Settings > General**: replace the two checkboxes with two `Select`s ("False-positive requests",
  "Accepted-risk requests"), options "Auto-approve, then admin reviews" (`post_review`), "Admin approves first"
  (`pre_approval`), "No admin review" (`off`), plus a number input "Maximum risk ETA (days)" 1-365. Copy under
  each: "Changing this never touches requests that already exist."

### WP5 - Docs (Sonnet, after WP1-WP4 merge)

Files (own): `CLAUDE.md`, `docs/FINDING_REVIEW.md`, `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md`, new
`docs/NOTIFICATION_CENTER.md`, `frontend/app/(dashboard)/guide/page.tsx` (only the notifications link text
near line 925, if the guide mentions the bell). Content in section 9.

---

## 7. Test plan

### 7.1 Gate before browser QA

Each WP: `./.venv/Scripts/pytest` for the touched test files plus `tests/test_roles_and_access.py`,
`./.venv/Scripts/ruff check .`; frontend `npx tsc --noEmit`, `npm run lint`, vitest for changed `lib/` files.
Do not `npm run build` while `npm run dev` runs.

### 7.2 Browser/e2e (Haiku testers, chrome-devtools MCP, per CLAUDE.md "browser QA" gate)

Setup: backend restarted on **:8001** with no `--reload`; confirm live code by checking `/openapi.json` contains
`risk_expiry_days` and `/notifications/unread-count`. Accounts (credentials only in the scratchpad):
`qa-admin@example.test` (promoted to admin as in `tests/test_users.py::_promote_to_admin`),
`qa-admin2@example.test` (second admin, so self-approval rules are real), `qa-member@example.test`
(collaborator on a QA project), `qa-viewer@example.test` (viewer). A project API key for create-scan calls.
Time travel: a scratchpad Python script run with the backend venv that sets `review.expires_at` /
`review.requested_expires_at` on one vulnerability id in the **dev** database; never in the repo.

Scenarios (each asserts the network request body and status with `get_network_request`, not only pixels):

1. **FP auto-approve (post_review)**. Member marks a SAST finding false positive. Wire: PATCH body has
   `status: "resolved", resolution_reason: "false_positive"`; response `review.status == "provisional"`,
   `review.exempt == true`. UI shows "Auto-approved..." panel with name, role chip "Collaborator", absolute time,
   full justification. `POST /api/v1/scans` with the project key returns `accepted_exemptions` containing that
   `{fingerprint, file, kind: "false_positive"}`.
2. **Admin queries**. Admin opens Notifications > Project, sees "Auto-approved, needs your review", clicks
   through to the queue (`?status=needs_action`), opens the finding, sends a question. Wire: POST
   `.../review/messages` 201, thread `status: "in_review"`, `awaiting: "requester"`. Create-scan still lists the
   exemption.
3. **Requester answers via notification**. Member's Notifications page shows the query in the Project tab with
   "Answer"; clicking lands on `#review-thread`, composer focused; reply 201, `awaiting: "admin"`; the item is
   marked read (unread count drops on the wire from `/notifications/unread-count`). Admin gets
   `finding.review_reply`.
4. **Admin accepts** (second admin) -> `accepted`; requester notified; exemption still present.
5. **Reject from in_review (exempt)** on another finding -> finding status `open`, create-scan no longer lists
   it.
6. **Refusals**: viewer POST message -> 403 rendered as a readable toast, and viewer still sees the thread (GET
   200); another collaborator POST -> 403; requester posting on an accepted review -> 409 toast; admin posting on
   accepted -> 409 "Revoke it to reopen"; member re-requesting while provisional -> 409; admin accepting own
   request (with qa-admin2 active) -> 403; moving an exempt finding to Open -> 409.
7. **Risk with ETA (pre_approval)**: member picks "Accepted risk", ETA preset 14 days. Wire: body carries
   `risk_expiry_days: 14`; response `pending`, `requested_expires_at` = request time + 14 d. Submit is disabled
   with no ETA. Custom 400 days -> 422 shown verbatim (or the input bound stops it; then send a raw request with
   `evaluate_script` to prove the server refuses). Admin accepts with "Shorten to" 7 -> `expires_at` ~ now + 7 d;
   "Shorten to" 30 -> 422 "never extend". Risk accepted tab shows "Ignored until {date} · 7d left".
8. **ETA expiry reopen**: script sets `review.expires_at` 1 minute in the past; within one poll interval the
   detail page shows "Expired", finding `open`; create-scan no longer lists it; requester and owner have a
   notification. Second variant: no wait, call create-scan directly and confirm the sweep at its top already
   dropped it.
9. **Expiry warnings**: set `expires_at` to now + 6 days -> exactly one `finding.risk_expiring` after two poll
   ticks (dedupe); set to now + 20 hours -> the 1d warning once.
10. **Pending risk whose requested ETA passed**: script sets `requested_expires_at` in the past -> tick makes it
    `expired`; admin decide on a fresh copy before the tick -> 409 toast.
11. **Mode settings**: admin sets FP mode "Admin approves first" -> PUT body `false_positive_review_mode:
    "pre_approval"`; a new FP is `pending`; existing provisional rows unchanged. Cap set to 30 -> the ETA presets
    stop at 30.
12. **Notifications page**: tabs show the right events (scan completed in Project; announcement in Portal
    updates; scanner version in Scanner updates after an admin publishes a binary of a **new** version through
    the admin publish endpoint; a second os/arch of the same version adds nothing). "Mark all read in Project"
    POSTs `{category: "project"}` and leaves Portal unread counts intact. "Load more" fetches with `cursor` and
    appends without duplicates. Deleted-project notification renders "Deleted project" with no link. Bell is a
    link (no popup opens) and its badge matches `unread_count`. Member does not see "Post announcement"; a raw
    POST from the member session returns 403. Announcement with `link: "https://example.test"` -> 422 toast.
13. **Preferences page**: events grouped by category; the four `always_in_app` events show "Always on" for
    in-app.
14. Finish: `list_console_messages` (zero errors, no CSP violations) and `list_network_requests` (no unexpected
    non-2xx). Record what the pass caught.

---

## 8. Risks and decisions

1. **FP auto-approval loosens the gate for every existing workspace** (v3 maps `finding_review_required=true`
   to `post_review`). This is the product owner's explicit request; it contradicts the earlier "an upgrade never
   loosens review" stance, so the migration is audited, admins are notified, and Settings > General can restore
   `pre_approval` in one click. Accepted risk keeps `pre_approval` because it applies to any severity and has no
   scanner evidence behind it.
2. **Exemption while in review** (kept when it came from provisional). Decided for pipeline stability; the reject
   action is the immediate brake. Risk: a requester ignores a question forever and the FP stays exempt.
   Mitigation: the `needs_action` queue shows age, the requester gets an email-capable notification; no
   auto-timeout in this release.
3. **ETA as days, fixed at request time.** Timezone-free and matches "how long to ignore". The ETA clock runs
   from the request, not the approval, so a slow admin shortens the effective window. That is intended: the
   requester's ETA is a commitment date.
4. **No requester-side extension or withdrawal.** Extending = let it expire (or ask an admin to revoke) and file a
   new request; this keeps "admin can shorten, never lengthen" trivially true. A requester who auto-approved an FP
   by mistake asks an admin to reject it in the thread.
5. **Re-request while open is now 409** (it used to overwrite a same-kind pending request). Needed so a thread is
   never orphaned mid-conversation.
6. **Risk acknowledgement covers admin-accepted risks only.** Provisional risks are exempt but not acknowledgeable
   until an admin confirms them; that keeps `reviewed_at` meaning "a decision" and avoids superseding batches when
   an admin merely asks a question (admins cannot question an `accepted` review).
7. **Members reading the ETA cap.** `GET /workspace-settings` is readable by any signed-in user
   (`backend/app/routers/workspace_settings.py:75-76`, `get_current_user`), so the status dialog and bulk bar read
   `risk_acceptance_max_days` from it; the server's 422 stays the authority.
8. **`always_in_app` events cannot be muted.** Accepted for low-volume, action-required or announcement events;
   none of them email by default except the two finding events, which honour email preferences.
9. **Category derived, not stored.** No migration and legacy rows classify correctly; cost is an `$in` filter per
   page, fine at per-user scale with the 90-day TTL.
10. **Scanner wire contract unchanged** (`ExemptionOut`, six-space layout); an exemption that expires mid-run lasts
    until that run ends, because the scanner fetches the list once at create-scan. Documented, not fixed.
11. **Data protection.** Thread bodies and justifications may contain code context; they stay in the portal.
    Email bodies for query/expiry notifications carry rule and file only. Audit rows truncate message bodies to
    500 chars. Flag for NDA/MSA review as before if SMTP goes to an external relay.
12. **`POST /notifications/read` response change is breaking** for any external caller; the only known consumer
    is the removed popup.

No blocking questions.

---

## 9. Documentation to update (WP5)

- `CLAUDE.md` > "Finding review: admin-accepted CI exemptions": replace the toggle description with the three
  modes and defaults; state that `review.exempt` is the only exemption signal and that `provisional` and
  provisional-origin `in_review` are exempt; add the ETA rule (requester days, cap `risk_acceptance_max_days`,
  admin shorten-only, expiry and 7d/1d warnings on the poll tick); add the 409 on re-request while open; add
  the thread (`review_messages`, insert-only, admin + requester post, members read).
- `CLAUDE.md` > "Risk acknowledgement": acknowledgement covers admin-accepted risks only, not provisional.
- `CLAUDE.md` > "Notifications": `category` and `always_in_app` on events, audience `"all"`, the
  `/notifications` page replacing the popup, unread-count endpoint, announcements route, scanner/rule-pack
  emissions.
- `CLAUDE.md` > "Audit log": new action names (none hit privilege markers).
- `CLAUDE.md` > "Roles": thread POST is member-guarded and default-denies viewers; announcements and ETA
  shortening are admin-only.
- `docs/FINDING_REVIEW.md`: rewrite "Admin review is a workspace setting", "The workflow", "Expiry", "Migration"
  sections to match sections 3-4 here; keep "What exempt means" and the layout contract verbatim.
- `docs/RISK_ACCEPT_REVIEW_AND_VULN_REDESIGN.md`: ETA, risk tab columns, ack scope.
- New `docs/NOTIFICATION_CENTER.md`: catalog table from 5.7, tab mapping, paging, the "updates" sources.
- After shipping, invoke the `notion-tracker` skill (CLAUDE.md definition of done).
