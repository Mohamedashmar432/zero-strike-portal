# Broadcasts: admin guide, API and safety model

Status: built 2026-12-13 (plan: `docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md`, section 3). Where the two differ, the code
wins; the differences are listed at the end.

A broadcast is a message to many portal users (an announcement, a portal release note, a new scanner version, a new rule
pack). **Nothing reaches a user until a portal admin approves it with the exact recipient count confirmed.** This exists
because an earlier announcement route delivered immediately to every active account, so a test run reached real users.

## Who can do what

Portal admins only. The routes are `require_admin`; the Broadcasts tab is absent for everyone else (members, project owners,
viewers and auditors), and `?tab=broadcasts` falls back to the normal tab. There is no delete route and no "send now".

## Lifecycle

```
draft --approve--> sending --> sent | partially_failed
draft --reject---> rejected
```

- **Draft.** Sends nothing. Editable (title 1-120, body up to 4000 plain text, optional portal-relative link, severity
  `info|warning`, channels `in_app` and/or `email`, audience). Each edit needs the current `revision`; a stale one is a 409.
- **Approve.** Needs `revision`, `confirm_in_app_count` and `confirm_email_count` equal to the server's fresh preview. In the UI
  the admin ticks a box for up to 10 people and types the total above that. A mismatch is a 409 with the new preview and
  nothing is sent. The claim `draft -> sending` is one atomic update on `{status: draft, revision}`, so two approvals can never
  both win.
- **Sending.** In-app notifications are written in chunks of 500. Email is sent by a worker (below).
- **Sent / partially_failed.** `partially_failed` when any delivery is `failed` or `unknown`. Audit rows: `Broadcast Drafted`,
  `Updated` (field names only), `Approved` (audience, channels, confirmed counts), `Rejected`, `Sent` (counts).
- **Rejected.** Draft only; kept as history.

## Audiences

| Type | Who | Notes |
|---|---|---|
| `test` (default) | The acting admin plus up to 5 named active, approved accounts | No free-text addresses |
| `admins` | Active, approved portal admins | |
| `projects` | Active, approved members of 1 to 20 chosen projects | Unknown project is 422 |
| `all` | Every active, approved account, all roles | |

The default is the safe one. **Dev guard:** when `APP_ENV=development`, approving any audience other than `test` is refused with
409 "Live broadcasts are off in development. Use a test audience." unless `BROADCAST_ALLOW_LIVE_IN_DEV=true`. The preview
reports `live_allowed`.

## Delivery and what the states mean

Per recipient and channel there is one `BroadcastDelivery` row (no address stored; looked up at send time; 365-day TTL).

| Status | Meaning |
|---|---|
| `pending` | Email waiting for the worker |
| `claimed` | The worker took it and is sending. Claimed before the send so a crash cannot cause a second send |
| `sent` | In-app row written, or the mail relay accepted the message. It does not prove the mailbox received it |
| `failed` | The send raised; only the exception class name is stored, never the message |
| `not_configured` | `smtp_host` is unset, so nothing was sent |
| `opted_out` | The user turned this event's email off |
| `unknown` | A claim older than 10 minutes that never resolved. **Never retried**, so email is at most once |

Email preferences are honoured (`portal.announcement` and `scanner.version_published` default to email on,
`scan_engine.rule_pack_published` to off; in-app is always on for the first two). The worker, `broadcast_service.tick()`, rides
the scan queue poll loop: `BROADCAST_EMAIL_BATCH_SIZE` (default 20) per tick and `BROADCAST_EMAIL_PER_MINUTE` (default 60), 20 s
send timeout. A transport failure raises the admin-only "Outbound email is failing" alert; one refused recipient does not.

## Automatic drafts

Each has a unique `dedupe_key`, so replicas and restarts cannot duplicate one, defaults to audience `all` and channel `in_app`,
and tells admins through `broadcast.draft_created` (link `/notifications?tab=broadcasts`). The text is a starting point to edit.

| Trigger | Draft | `dedupe_key` |
|---|---|---|
| Portal start with a different `PORTAL_VERSION`, major or minor increase | "thinkShield {version} is live" | `portal_release:{version}` |
| Scanner binary publish of a new version | "Scanner {version} is available" | `scanner_release:{version}` |
| Rule pack publish or rollback | "Scan Engine rule pack v{n} is active" (changelog, first 400 characters) | `rule_pack:{n}` |

"Major" means a semver major or minor increase (a leading `v` is allowed); a patch bump or a downgrade makes none; an
unparseable version does (a draft sends nothing). The first boot with no stored version only records it. Scanner publish takes
`announce=auto|always|never` on `POST /admin/downloads/zerostrike` (default `auto`).

**`PORTAL_VERSION`** is baked into the image (`ARG PORTAL_VERSION`, passed by `deploy/docker-compose.yml`, default
`0.0.0-dev`) from the release tag by the pipeline, and is also the FastAPI `version`. If unset, startup logs a warning and no
portal draft is ever made. This is a release-pipeline task.

## API (all under `/api/v1`, admin only)

| Route | Notes |
|---|---|
| `GET /admin/broadcasts?status=drafts\|history&cursor=&limit=` | `limit` 1-100 (default 20); returns `items`, `next_cursor`, `draft_count` |
| `POST /admin/broadcasts` | 201 draft. 422 for bad title/body, a link that is not a path inside the portal, empty channels, bad audience |
| `GET /admin/broadcasts/{id}` | 404 "Broadcast not found" |
| `PATCH /admin/broadcasts/{id}` | `{revision, ...fields}`; 409 if not a draft or changed |
| `GET /admin/broadcasts/{id}/preview` | `{in_app, email, email_configured, opted_out_email, by_role, rule, live_allowed}`, computed fresh |
| `POST /admin/broadcasts/{id}/approve` | `{revision, confirm_in_app_count, confirm_email_count}`; 202. 409 variants: not a draft, changed, audience changed (with `preview`), live off in dev |
| `POST /admin/broadcasts/{id}/reject` | `{reason?}` up to 500; 409 if not a draft |
| `GET /admin/broadcasts/{id}/deliveries?channel=&status=&cursor=&limit=` | Masked emails, per-status `counts` over the whole broadcast |
| `POST /notifications/announcements` | **Deprecated.** Creates a manual `test`-audience in-app draft and returns `{delivered: 0, broadcast_id, status}` |

## Safety model in one place

1. `notify()` refuses every `audience="all"` event, so no other code path can mass-send.
2. Approval needs the confirmed counts, recomputed server-side at approval time.
3. One atomic claim per approval; one claim per email delivery; stale claims become `unknown`, never retried.
4. Default audience is `test`; dev refuses live audiences unless explicitly allowed.
5. Email status is never "sent" unless the relay accepted it; `not_configured` is its own state.
6. No recipient addresses or message bodies in audit rows beyond title, kind, audience and counts.

## QA-safe test procedure

Use a non-production environment or `APP_ENV=development` (live audiences are refused there), and only throwaway accounts.

1. Sign in as an admin. Notifications, Broadcasts tab, create a draft with audience `test` (leave it on the default) and the
   `in_app` channel. Confirm the list shows it under Drafts and that no notification appeared for anyone else.
2. Open the approve dialog. Confirm it shows 1 in-app recipient (you) and, with `email` selected and `smtp_host` unset, an email
   count that explains email is not configured. Approve. Expect status `sent` and one notification for you.
3. Check Deliveries: the in-app row is `sent`; email rows are `not_configured` or `opted_out`, never `sent`.
4. In development, create a draft with audience `all`, open the dialog: Send must stay disabled or the approve call must return the
   409 "Live broadcasts are off in development". Reject that draft.
5. Edit a draft in two tabs: the second save returns the 409 "changed since you opened it".
6. Sign in as a member and as an auditor: no Broadcasts tab, and `GET /admin/broadcasts` returns 403 or the UI shows nothing.
7. Check the audit log for `Broadcast Drafted`, `Approved`, `Sent`, `Rejected`.

Never run an `all` or `projects` audience against a production-like database during testing, and never test email against real
addresses.

## Plan-vs-code differences

- The deprecated announcement route always forces channels `["in_app"]` and audience `test`, ignoring any other body fields.
- `approve` returns 202 with the final `BroadcastOut`, which is already `sent` when only in-app is selected.
- `scan_engine.rule_pack_published` is `emailable` with email default off; `scanner.download_failed` was not changed.
- `last_batch_at` (the email rate gate) is stored on the `Broadcast` document.
