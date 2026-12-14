# Notification center

The portal's notifications live on one page, `/notifications` (sidebar: Notifications). The old bell popup is gone: the
bell in the header is a plain link to the page with an unread dot, and the sidebar link carries an unread count. Both read
`GET /api/v1/notifications/unread-count` every 60 seconds.

Code: `backend/app/core/notification_events.py` (the catalog), `backend/app/services/notification_service.py` (delivery and
read side), `backend/app/routers/notifications.py` (API), `frontend/app/(dashboard)/notifications/page.tsx`.

## Tabs

Three tabs, held in `?tab=project|portal|scanner` (default `project`), each with its own unread count:

| Tab | What lands there |
|---|---|
| Project | Events about projects: scans, compliance, auto-fix, AI budgets, finding reviews and their conversation, risk acknowledgements and expiry, pipeline alerts, dependency advisories |
| Portal updates | Admin-approved broadcasts (announcements, portal releases), plus admin-only portal health (signup requests, email delivery, advisory feed, portal errors) and admin-only broadcast drafts. Admins also get a Broadcasts tab here |
| Scanner updates | Approved broadcasts about new scanner versions and rule packs, and admin-only scanner health, portal-side scan failures and noisy-rule alerts |

The tab is the event's required `category` in the catalog. It is **derived from the event key when read and never stored on
a row**, so notifications created before categories existed classify correctly with no backfill. A row whose event has left
the catalog falls into Portal updates. A switch limits the list to unread; "Load more" pages with a cursor; "Mark all read"
is scoped to the open tab. Admins also see a **Broadcasts** tab (`?tab=broadcasts`, with a draft-count badge) that is absent from the DOM for everyone else; a non-admin who opens `?tab=broadcasts` lands on the default tab. See `docs/BROADCASTS.md`.

## Event catalog

Audience decides who can receive an event before per-user preference: `project` = members of the named project, `admin` =
active, approved portal admins, `all` = every active, approved user, **delivered only by an approved broadcast**: `notify()` refuses an `all` event (ERROR log, nothing sent). "Always on" means delivered in-app whatever the user's
saved preference says (email still follows preference). Email default is the out-of-the-box setting for a user who never
saved preferences; "no" under Emailable means the event is in-app only. Email delivery itself is inert while `smtp_host`
is unset.

| Key | Category | Audience | Always on | Email default | Emailable |
|---|---|---|---|---|---|
| `scan.completed` | project | project | no | off | yes |
| `scan.failed` | project | project | no | on | yes |
| `compliance.audit_completed` | project | project | no | off | yes |
| `compliance.controls_failing` | project | project | no | on | yes |
| `autofix.proposal_created` | project | project | no | off | yes |
| `autofix.apply_failed` | project | project | no | on | yes |
| `autofix.quota_exhausted` | project | project | no | off | yes |
| `ai.budget_threshold` | project | project | no | on | yes |
| `autofix.quota_requested` | project | admin | no | on | yes |
| `finding.review_requested` | project | admin | no | on | yes |
| `finding.review_decided` | project | project | no | off | no |
| `finding.review_query` | project | project (the requester) | yes | on | yes |
| `finding.review_reply` | project | admin (admins in the thread) | no | off | no |
| `finding.risk_expiring` | project | project (requester and owners) | yes | on | yes |
| `finding.extension_requested` | project | admin | no | on | yes |
| `finding.risk_eta_set` | project | project (requester and owners) | yes | on | yes |
| `risk.acknowledgement_requested` | project | project (owner) | no | off | no |
| `risk.acknowledged` | project | admin | no | off | no |
| `pipeline.upload_stalled` | project | project | no | off (in-app off) | yes |
| `pipeline.silent` | project | project | no | off (in-app off) | yes |
| `dependency.new_advisory` | project | project | no | on | yes |
| `user.signup_requested` | portal | admin | no | on | yes |
| `email.delivery_failed` | portal | admin (portal health; transport failures only) | no | off | no |
| `advisories.feed_unreachable` | portal | admin | no | on | yes |
| `portal.error` | portal | admin | no | off (in-app off) | yes |
| `portal.announcement` | portal | all (broadcast only) | yes | on | yes |
| `broadcast.draft_created` | portal | admin | no | off | no |
| `scanner.unhealthy` | scanner | admin | no | on | yes |
| `scanner.binary_missing` | scanner | admin | no | on | yes |
| `scanner.download_failed` | scanner | admin | no | off (in-app off) | yes |
| `scan_engine.rule_noisy` | scanner | admin | no | off | yes |
| `scanner.version_published` | scanner | all (broadcast only) | yes | on | yes |
| `scan.portal_failure` | scanner | admin (portal health) | no | on | yes |
| `scan_engine.rule_pack_published` | scanner | all (broadcast only) | no | off | yes |

Notes on the review-related events (`docs/FINDING_REVIEW.md`): `finding.review_query` and `finding.risk_expiring` carry the
rule and file only, never the message text or justification, because they may be emailed. Links: query and reply go to
`/projects/{id}/vulnerabilities/{vid}#review-thread`; risk expiring to the finding; requests to admins to
`/admin/finding-reviews?status=needs_action`.

### Where the "updates" come from

Nothing emits these on a timer; each has one source.

- `portal.announcement`: an approved broadcast of kind `manual` or `portal_release`. Nothing reaches users until an admin approves a draft (`docs/BROADCASTS.md`).
- `scanner.version_published`: `download_service.publish` makes a **draft** broadcast, once per *new version* (a second os/arch of the same
  version and an idempotent re-upload emit nothing), and by default only for a major or minor increase (`announce=auto|always|never`). It is delivered only when an admin approves it. Body: "zerostrike {version} is published. CI pipelines that download `latest`
  pick it up on their next run."
- `scan_engine.rule_pack_published`: a Scan Engine rule-pack publish or rollback makes a draft (title "Scan Engine rule pack v{n} is active", body the first 400
  characters of the changelog), delivered only on approval.

## API

All routes are under `/api/v1/notifications`, authenticated as the calling user and scoped to that user's own rows; no route
takes a user id.

| Route | Purpose |
|---|---|
| `GET /notifications?category=&unread_only=&cursor=&limit=` | One page, newest first (`limit` 1-100, default 30). Items carry `category`, `project_id`, `project_name` (null when the project is gone, so the UI must not link it) and `link`. Also returns `unread_count`, `unread_by_category` and `next_cursor` (null on the last page). A malformed cursor is 422 |
| `GET /notifications/unread-count` | `{unread_count, unread_by_category}`; the cheap poll behind the bell and sidebar |
| `POST /notifications/read` | Body `{notification_id?, category?}`; neither = every unread row, `category` scopes it to a tab. Returns the **counts only** (the previous list response is gone). A single id is re-checked against the caller, so a guessed id cannot mark someone else's row |
| `POST /notifications/announcements` | **Deprecated.** Admin only. Same body as before; it now only creates a manual in-app draft with the `test` audience (the calling admin) and returns 201 `{delivered: 0, broadcast_id, status: "draft"}`. Review and approve it under `/admin/broadcasts` |
| `GET /notifications/preferences`, `PUT /notifications/preferences` | Per-event in-app and email switches; each event carries `category` and `always_in_app`. `email_delivery_configured` means only that an SMTP host is set; admins also get `email_health` `{last_success_at, last_failure_at, last_failure_type}` (process-local, resets on restart, never a recipient), other users get `null` |

The cursor is `"{created_at iso}|{id}"` of the last item; ordering is `(created_at, _id)` descending so rows sharing a
timestamp page stably. Rows are per recipient with a 90-day TTL.

## Unread counts

`unread_by_category` is computed from the unread rows grouped by event key and mapped through the catalog, so it matches
what each tab lists, legacy rows included. `unread_count` is the sum.

## Preferences

Preference is per user (`User.notify_in_app`, `User.notify_email`): `None` means never chose and resolves to the catalog
defaults; an empty list is a deliberate opt-out. Do not collapse the two. A user who saved a list never receives a newer
event key unless it is `always_in_app`, which is exactly what that flag is for: events a person must not miss
(a question on their request, an expiring risk, an announcement, a new scanner version) reach the portal regardless. The
settings page (`/settings/notifications`) groups events by category and shows "Always on" rows as fixed. Admin-audience
events are hidden from non-admins, and a non-admin cannot persist a subscription to one.

`notify()` never raises into the scan, audit or fix that triggered it; the `"all"` audience does not post to the legacy
admin alert webhook, while named webhook channels route on the event key as before.

## Portal health is admin-only

Every event that describes the portal's own infrastructure carries `portal_health` in the catalog and must have
`audience="admin"` (a test enforces it): `scanner.unhealthy`, `scanner.binary_missing`, `scanner.download_failed`,
`email.delivery_failed`, `advisories.feed_unreachable`, `portal.error` and `scan.portal_failure`. A cloud scan that fails for a
portal-side reason (scanner binary unavailable, low disk, unexpected exception) still raises the project event `scan.failed`,
but with a generic message; the raw cause is stored in `Scan.admin_error_detail`, served only to portal admins, and sent to
admins as `scan.portal_failure`. "Outbound email is failing" is raised only for transport faults (connection, TLS, auth,
4xx); one refused recipient (`SMTPRecipientsRefused` or a 550-553 reply) is logged at WARNING only.
