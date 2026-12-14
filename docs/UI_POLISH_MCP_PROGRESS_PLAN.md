# UI polish, review fixes, MCP progress tools: build plan

Status: planned 2026-12-13 (Opus). Builders: Sonnet. Testers: Sonnet/Haiku in the browser (chrome-devtools MCP or
Claude in Chrome). Desktop only, no phone widths. Read `CLAUDE.md` and `frontend/AGENTS.md` first. Backend for QA runs
on **:8001** (frontend `.env.local` points there), started without `--reload`: restart after backend edits and confirm the
new field in `/openapi.json`. Never `npm run build` while `npm run dev` runs. Each package ends with the
`notion-tracker` skill (Definition of done in `CLAUDE.md`).

The tree has uncommitted work from earlier today (review thread, risk ETA, broadcasts, notifications). Build on it;
do not revert or reformat it.

## 0. Findings that drive the plan (from reading the code)

| Area | Fact | Where |
|---|---|---|
| A1 | The server already enforces the right cap: `current_end + days <= now + risk_acceptance_max_days` (`_validate_extension_days`). The **client** offers `1..risk_acceptance_max_days`, ignoring the current end date. | `finding_review_service.py:200`, `risk-eta-field.tsx` (`parseExtensionDays`, `RiskDueDateField`), `extension-request-dialog.tsx` |
| A1 | At request time the end is `now + window`, so headroom is `max_days - window_days`; a Low finding with max 180 and window 180 has **0** headroom but the form still offers 1..180. | `windowDaysFor` |
| A3 | The Change status dialog computes `blockReason` (including `extensionBlockReason`) but never renders it; Submit is just disabled. Same in the bulk status dialog. | `vulnerabilities/[vulnerabilityId]/page.tsx:139`, `bulk-action-bar.tsx:126` |
| A2 | `GET /projects/{id}/risk-acceptances` uses `require_member` (auditor 403); the PDF/CSV exports use `require_member_or_auditor` (auditor 200). The header shows the raw id because `GET /projects/{id}` is member-only, and the breadcrumb falls back to `projectId`. | `routers/risk_acknowledgements.py:124,241,257`, `vulnerabilities/page.tsx` breadcrumb |
| A4 | `POST /projects/{id}/compliance-audits` is `require_member` (viewers refused on a POST, auditors too). "Run Audit" and "Run an audit" render for everyone. | `project-compliance-frameworks-section.tsx:158`, `project-overview-hub.tsx:484` |
| B | Root cause of narrow dialogs: `DialogContent` defaults to `sm:max-w-sm` (384px), `p-4`, no max height, no scroll region. `DialogFooter` hard-codes `-mx-4 -mb-4` to cancel that padding. Labels use the `legend` utility (10px mono, uppercase, tracked), which produced "DAYS TO GRANT (1-10, BLANK GRANTS 10)". | `components/ui/dialog.tsx`, `review-decision-dialog.tsx` |
| C | `TableCell` defaults to `whitespace-nowrap`; the table wrapper scrolls horizontally. `max-w-*` on a `<td>` is **ignored** by auto table layout, so `truncate` inside those cells never triggers and long paths widen the column. | `components/ui/table.tsx`, `risk-accepted-panel.tsx:324,353`, `admin/finding-reviews/page.tsx:267,302`, `vulnerability-table.tsx:131` |
| D | User MCP has one write tool (`mark_false_positive`); there is **no** accept-risk tool. `list_scans` requires a `project_id`. | `mcp/user_server.py` |
| E1 | Admin `list_scans` already gives a project's full history: `project_id`, `repo_url`, `since`/`until`, `status`, `scan_type`, pages of up to 500 with `total`/`has_more`. **No new tool needed**; document it. | `mcp/server.py:673` |
| E5 | "Fixed" exists only as current state: `Vulnerability.status="resolved"`, `resolution_reason="fixed"`, `resolved_at`, `fixed_scan_id` (set by `vulnerability_service.reconcile_scan` when a fingerprint vanishes from a comparable scan). A reopen sets `resolved_at=None`, so history is lost. `ReconciliationResult` (new/fixed/reopened per scan) is **not persisted**. | `vulnerability_service.py:355-385`, `report_ingestion_service.py:471` |
| F | `GET /projects/{id}/scan-history` already takes `repo_id`, `since`, `until`, `status`, `scan_type`, `page`, `page_size`; the UI only exposes repo and From/To. No backend change. | `routers/projects.py:555`, `project-history-tab.tsx` |
| Tests | Exact tool-set assertions: `tests/test_mcp_admin_tools.py:147` (`len(NEW_TOOLS) == 23`), `tests/test_mcp_oauth.py:246` (literal set of 10 user tools), `tests/test_mcp.py:177` (derived from `NEW_TOOLS`, updates itself). | |

## 1. Work packages and order

```
WP1 dialog primitive ──► WP2 dialog copy/layout ──┐
WP3 review fixes (A1-A4, backend+frontend) ───────┤──► WP9 browser QA (all) ──► WP10 MFA live run
WP4 overflow fixes (C) ───────────────────────────┤
WP5 scan history filters (F) ─────────────────────┘
WP6 user MCP (D)        ┐
WP7 admin MCP (E1-E4)   ├─ backend only, parallel with everything; WP8 needs nothing but lands after WP7
WP8 admin MCP progress  ┘   (shared NEW_TOOLS list and doc counts)
```

Parallel: WP1, WP3, WP4, WP5, WP6, WP7 can start together. WP2 waits for WP1. WP3's dialog edits touch the same
files as WP2 (`extension-request-dialog.tsx`, `review-decision-dialog.tsx`, `risk-eta-field.tsx`): **do WP3 first in
those files, then WP2**, or give both to one builder. WP8 rebases on WP7 (same `NEW_TOOLS` list, same docs lines).

---

## WP1. Shared dialog primitive (frontend)

Files: `frontend/components/ui/dialog.tsx`, `frontend/app/globals.css`, `frontend/components/notifications/broadcast-editor.tsx`
(remove its own `max-h-[90vh] overflow-y-auto`).

1. `DialogContent` gains `size?: "sm" | "md" | "lg"`, default `"md"`:
   - `sm` = `sm:max-w-md` (448px): confirmations.
   - `md` = `sm:max-w-lg` (512px): short forms.
   - `lg` = `sm:max-w-2xl` (672px): decision, editor and multi-field dialogs.
   A `className` with its own `sm:max-w-*` still wins (tailwind-merge); existing `sm:max-w-2xl`/`sm:max-w-xl` overrides
   are replaced by `size` in WP2.
2. Popup layout: `flex flex-col gap-5 p-6 max-h-[calc(100dvh-4rem)] overflow-y-auto` (keep position, ring, radius,
   animation classes). Close button `top-3 right-3`.
3. New `DialogBody` export: `min-h-0 flex-1 overflow-y-auto -mx-6 px-6 space-y-5`. With it, header and footer stay in
   view and only the body scrolls. Without it (unmigrated dialog) the popup itself scrolls, so nothing clips.
4. `DialogHeader`: `shrink-0 gap-1.5 pr-8` (room for the close button). `DialogTitle` unchanged size; `DialogDescription`
   `text-sm text-muted-foreground`.
5. `DialogFooter`: `shrink-0 -mx-6 -mb-6 px-6 py-4 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end border-t bg-muted/50 rounded-b-xl`.
   **The negative margins must equal the popup padding** (this coupling is the main regression risk).
6. `globals.css`: `@utility no-spinner` hiding number-input spinners (`appearance: textfield` plus the two
   `::-webkit-*-spin-button` rules). No inline `<style>` (CSP).
7. New `frontend/components/ui/segmented.tsx`: `Segmented<T>({ value, onChange, options: {value,label}[], ariaLabel })`,
   `role="radiogroup"`, each option a `role="radio"` button, `aria-checked`, `gap-1 p-1 rounded-md bg-muted`, option
   `px-3 h-8 text-sm`, selected `bg-background text-foreground shadow-none ring-1 ring-border`. Arrow-key navigation.

Acceptance: `npx tsc --noEmit`, `npm run lint`, `npx vitest run` green. A new `components/ui/dialog.test.tsx`: renders
`DialogContent size="lg"` and asserts the `sm:max-w-2xl` class, default renders `sm:max-w-lg`, and `DialogFooter`
carries `-mx-6`. `segmented.test.tsx`: click and ArrowRight change the value, `aria-checked` follows.

Regression check (tester, WP9): open every dialog in the inventory below once at 1440px; the footer spans the full
width with no gap at the sides or bottom, the close button does not overlap the title.

## WP2. Every dialog: size, body, copy (frontend; after WP1)

Rules for all dialogs: title only, plus **one** description line only when it states the consequence of the action
(destructive or outbound). No explanatory paragraphs. Labels: plain `<Label>` (sentence case, `text-sm font-medium`),
never the `legend` utility, on one line, no ranges in the label. A hint, when needed, is one line `text-xs
text-muted-foreground` under the input. Inputs `w-full` (numbers: `w-full sm:w-40 no-spinner`, `inputMode="numeric"`).
Footer order: secondary (Cancel / outline) then destructive then primary, right-aligned. Body inside `DialogBody`.

### Inventory and size (all 31 `DialogContent` uses; 2 `SheetContent` uses are out of scope)

| File | Dialog | size | Copy change |
|---|---|---|---|
| `components/vulnerabilities/review-decision-dialog.tsx` | Review / revoke / shorten / decide extension | lg | table B1 |
| `components/vulnerabilities/extension-request-dialog.tsx` | Request more time | lg | table B2 |
| `components/vulnerabilities/bulk-extend-dialog.tsx` | Extend N risk acceptances | lg | table B3 |
| `components/vulnerabilities/bulk-action-bar.tsx:200` | Change status of N findings | lg | table B4 |
| `app/(dashboard)/projects/[projectId]/vulnerabilities/[vulnerabilityId]/page.tsx:147` | Change status (incl. request risk / false positive) | lg | table B5 |
| `components/vulnerabilities/risk-eta-field.tsx` (inside B4/B5) | Remediation due date + Request more time | n/a | table B6 |
| `components/vulnerabilities/request-ack-dialog.tsx` (3 steps) | Request acknowledgement | lg | table B7 |
| `components/notifications/broadcast-editor.tsx` | New broadcast / Edit draft | lg | table B8 |
| `components/notifications/broadcast-approve-dialog.tsx` | Review and send | lg | table B8 |
| `components/control-panel/channel-dialog.tsx` | Add/Edit webhook channel | lg (was xl) | none |
| `app/(dashboard)/admin/scan-engine/page.tsx:64` | false-positive tags | lg (was 2xl class) | none |
| `components/settings/integrations/use-mcp-token-integrations.tsx:49` | Copy this token now | lg (was 2xl class) | none |
| `app/(dashboard)/settings/ai-provider/page.tsx` | Add/Edit provider | lg | none |
| `app/(dashboard)/projects/[projectId]/page.tsx:707,763` | Re-authenticate repository, Change branch | md | none |
| `app/(dashboard)/projects/[projectId]/scans/[scanId]/page.tsx` | Re-scan repository | md | none |
| `app/(dashboard)/admin/auto-fix-requests/page.tsx` | Review project request | md | none |
| `components/auto-fix/auto-fix-quota-meter.tsx` | Auto-fix allowance | md | none |
| `components/settings/integrations/use-credential-integrations.tsx` (2) | Edit / Reconnect integration | md | none |
| `components/settings/integrations/use-mcp-token-integrations.tsx:104,167` | Edit token / Reconnect | md | none |
| `app/(dashboard)/admin/scan-engine/page.tsx:136` | generic confirm | sm | none |
| `components/common/confirm-dialog.tsx` (11 call sites) | ConfirmDialog | sm | none |
| `components/settings/integrations/confirm-dialog.tsx` | confirm | sm | none |
| `app/(dashboard)/admin/users/page.tsx` (2) | Decline access request, Delete user | sm | none |
| `app/(dashboard)/settings/data/page.tsx` | Delete portal data | sm | none |
| `components/projects/project-settings-tab.tsx` (2) | Archive / Delete project | sm | none |
| `components/scans/delete-scan-button.tsx` | Delete this scan? | sm | none |
| `components/auto-fix/batch-approve-bar.tsx`, `fix-actions.tsx` | Create pull request(s)? | md | none |

"none" = only `size` and `DialogBody`; their descriptions state consequences and stay.

### B1. Review decision dialog (`review-decision-dialog.tsx`)

Layout: a summary block (rule in `font-semibold`, file path on its own line `font-mono text-xs [overflow-wrap:anywhere]`,
"Reason" line, the justification, the date line), then the controls, each full width.

| mode | Title | Description | Controls (label / hint) | Buttons |
|---|---|---|---|---|
| decide | `Review false positive request` / `Review accepted risk request` | none | Comment / hint `Required to reject. Shown to the requester.` | Cancel, Reject (destructive), Accept |
| decide, extension pending | same | none | Segmented label `Extra time` options `Decide later`, `Approve`, `Reject`; when Approve: `Days to grant` / hint `Up to {n}. Blank grants {n}.` | same |
| decide, risk | same | none | `Shorten to (days from today)` / hint `Optional. 1 to {max}.` | same |
| revoke | `Revoke exemption` | `The finding blocks CI again from the next run.` | Comment / hint `Required.` | Cancel, Revoke (destructive) |
| shorten | `Shorten acceptance` | `The finding blocks CI again after the new date.` | `New end (days from today)` / hint `1 to {max}.`; Comment / hint `Optional.` | Cancel, Shorten |
| extension | `Decide request for more time` | none | summary shows `Asks for {n} more days` + justification; `Days to grant` / hint `Up to {n}. Blank grants {n}.`; Comment / hint `Required to reject.` | Cancel, Reject (destructive), Approve |

Summary block lines: `Reason from {name} ({role})`, then justification; risk adds `Due {date} ({n days left})` or
`Accepted until {date} ({n days left})`. Error lines (one line, `role="alert"`): `Grant 1 to {n} days.`,
`Enter 1 to {max} days.`. Toast texts unchanged.

### B2. Request more time (`extension-request-dialog.tsx`, also A1/A3)

Title `Request more time`. Description `The end date moves only if a portal admin approves.` Summary line:
`Currently ends {date}`. Fields: `Extra days` (hint `Up to {headroom} days.`), `Why more time is needed` (placeholder
`What blocks the fix, and when will it land?`, counter `{n}/40 characters` under it). When headroom is 0: no fields, one
line `No extra time is available: this already ends at the {max}-day limit.` and Submit hidden. Block hint (A3) above
the footer when Submit is disabled with something typed. Buttons: Cancel, `Request more time`.

### B3. Bulk extend (`bulk-extend-dialog.tsx`)

Title `Extend {n} risk acceptance(s)`. Description `Rows the rules refuse are listed; the rest apply.` Fields `Extra days`
(hint `Capped per row at the {max}-day limit.`), `Comment` (hint `Required. Shown to each requester.`). Buttons Cancel,
`Extend`.

### B4/B5. Change status (bulk and single)

Title `Change status of {n} findings` / `Change status`. Description: bulk `Rows the rules refuse are listed; the rest
apply.`, single none. Fields `Status`, `Resolution reason`, `Comment` (hint `Required.` or `Optional.`; for accepted risk
`At least 40 characters: why it is safe for now and the fix plan.`). Replace the 4-line `forReview` paragraph with one
line: `Needs admin review under the workspace setting.` Render `blockReason` (A3) as one `text-xs text-muted-foreground`
line right above the footer, `aria-live="polite"`. Buttons Cancel, `Submit` (review) or `Save`.

### B6. `RiskDueDateField`

Label `Remediation due date`; value `{date} ({n} days, {Severity} severity)`; delete the two explanatory sentences. Bulk
variant: one line `Critical {c}, High {h}, Medium {m}, Low {l} days.` Checkbox label `Request more time`. Inside: `Extra
days` (hint `Up to {headroom} days.`), `Why more time is needed`, counter. Delete the trailing "needs a portal admin's
approval" paragraph (B5's one-line review note covers it). Headroom 0: checkbox hidden, one line `No extra time is
available: {Severity} findings already use the {max}-day limit.`

### B7. Request acknowledgement (`request-ack-dialog.tsx`)

Step 1 title `Request acknowledgement`, description `Emails the project owner the {n} accepted risk(s) as PDF and CSV.`;
fields `Extra recipients` (hint `Optional, up to {MAX}.`), `Message` (hint `Optional.`); buttons Cancel, `Continue`.
Step 2 title `Send to {total} people?`, description unchanged first sentence only; buttons Back, `Send`. Step 3 unchanged.

### B8. Broadcasts

Editor: title `New broadcast` / `Edit draft`, description `Saves a draft. Nothing is sent until you approve it.` Fields
`Title`, `Message` (hint `Optional.`), `Link` (hint `Optional.`), `Severity` as `Segmented`, audience controls unchanged.
Buttons Cancel, `Save draft`. Approve: title `Review and send`, description = the broadcast title; recipient counts as a
two-column `dl`; buttons Cancel, Reject (destructive), `Send`.

### Review thread composer (`review-thread.tsx`, not a dialog)

Composer hint stays one line (`composerHint` strings are already one sentence each: shorten any over 90 chars). Textarea
full width, `min-h-24`. Send button right-aligned under it.

Acceptance WP2: `tsc`, lint, vitest green; update `risk-eta-field.test.ts` for the new signatures (below). Copy grep:
`rg -n "legend" frontend/components/vulnerabilities/*dialog*.tsx` returns no `<Label` lines.

## WP3. Review fixes A1-A4 (backend + frontend)

### A1 headroom (single source on the server)

Backend:
- `finding_review_service.extension_headroom(review, max_days, now) -> tuple[int | None, str | None]`, pure:
  returns `(None, reason)` when not applicable, else `(max(0, floor((now + max_days - current_end) / 1 day)), reason_if_0)`.
  Not applicable: not `accepted_risk`; status not in open-or-accepted; a pending extension (`"A request for more time is
  already waiting."`); 3 approved (`"Extended 3 times already."`); no end date; already ended. 0 headroom reason:
  `"This already ends at the {max}-day limit."`. Use `_current_end`, `_pending_extension`, `MAX_APPROVED_EXTENSIONS`
  so it cannot drift from `request_extension`.
- `FindingReviewOut` gains `extension_max_days: int | None` and `extension_unavailable_reason: str | None`.
  `_review_out` (routers/vulnerabilities.py) takes `max_days`; both callers (`vulnerabilities.py:82`,
  `review_threads.py:65`) load workspace settings once per request.
- No change to `_validate_extension_days` (it is already correct).

Frontend:
- `risk-eta-field.tsx`: `parseExtensionDays(days, max)` unchanged in meaning (max is now headroom). New pure
  `requestHeadroom(severity, windows, maxDays) = maxDays - windowDaysFor(...)` (>= 0). `RiskDueDateField` and
  `extensionBlockReason(draft, headroom)` use it; bulk uses `maxDays - windows.critical` as the form cap (server refuses
  per row).
- `ExtensionRequestDialog` takes `maxDays={review.extension_max_days}` and `unavailableReason` from the review;
  `review-panel.tsx` hides "Request more time" when `extension_max_days === null` and shows the reason as a one-line
  `text-xs` note instead.
- `extensionBlockReason` copy: `Extra days: 1 to {headroom}.` and the existing justification message.

Tests:
- `backend/tests/test_risk_extension.py`: `extension_headroom` for: due date 20 days out, max 180 -> 160; at the cap -> 0
  with reason; pending extension -> None; 3 approved -> None; GET vulnerability returns both fields.
- `frontend/components/vulnerabilities/risk-eta-field.test.ts`: `requestHeadroom("low", FALLBACK_WINDOWS, 180) === 0`,
  `("high", ..., 180) === 150`; `extensionBlockReason({open:true, days:"151", ...}, 150)` matches `/1 to 150/`. Existing
  `/1 to 180/` assertions still pass (they call with 180).

### A2 auditor on Risk accepted (decision)

Decision: **open the list to auditors**, do not hide the tab. Reason: `docs/ROLES_AND_ACCESS.md` keeps the auditor
narrow, but `CLAUDE.md` already grants auditors the risk acceptance export (`require_member_or_auditor`, "every member,
viewer and auditor"); the list shows the same rows with the same masking, so refusing it adds no protection and leaves a
broken page. Hiding the tab would also hide the working export.

- `routers/risk_acknowledgements.py: list_risk_acceptances` -> `require_member_or_auditor`. For an auditor (and any
  non-admin) emails stay masked (`svc.mask_email`, already the case); for an auditor additionally pass `comment` and any
  ack recipient text through `secret_redaction.redact` and clip at 2000 chars, mirroring the export.
- `docs/ROLES_AND_ACCESS.md`: add `GET /projects/{id}/risk-acceptances` (+ both report routes, which were missing) to the
  auditor list and the route table ("also auditor (read)").
- Frontend `vulnerabilities/page.tsx`: auditor (`useHasRole("auditor")`) sees only the Risk accepted tab (the "All
  findings" tab is absent, view forced to `risk`); breadcrumb label = `project?.name ?? nameFromProjectsList ?? "Project"`,
  never the raw id. `nameFromProjectsList`: `useQuery(queryKeys.projects.list..., listProjects)` (auditors may list all
  projects), only enabled when `getProject` failed. Acknowledgement actions stay admin/owner only (already `isAdmin`/`isOwner`).
- Tests: `backend/tests/test_risk_export.py` (has an auditor fixture): auditor GET list -> 200 with masked emails and a
  redacted secret-shaped string in `comment`; auditor POST to any risk-acknowledgement route -> 403. Extend
  `test_roles_and_access.py::test_auditor_reads_...` with the list 200.
- Out of scope, recorded as a known gap: an auditor opening `/projects/{id}` (overview) still gets 403 from `GET
  /projects/{id}`.

### A3 disabled Submit reason

Render the computed block reason as one line above the footer in: Change status (single), Change status (bulk),
Request more time, Bulk extend. Only when the user has typed into the incomplete section (do not nag on open).
Copy examples: `Extra days: 1 to 150.`, `Justification: 12 of 40 characters.`

### A4 Run Audit for viewers

- `ProjectComplianceTab` and `ProjectComplianceFrameworksSection` take `canRun: boolean` (required); `page.tsx` passes
  `project.my_role !== "viewer" && project.my_role !== "auditor"`. When false the Run Audit button is **absent** (house
  rule: absent, not disabled); Configure stays.
- `project-overview-hub.tsx`: empty state for read-only roles has no action button; description `No compliance audit has
  been run yet.`
- Test: `project-overview-hub.test.tsx` add a viewer case asserting no "Run an audit" button.

Acceptance WP3: `pytest tests/test_risk_extension.py tests/test_risk_export.py tests/test_roles_and_access.py
tests/test_risk_eta.py tests/test_finding_review*.py`, `ruff check .`, frontend vitest/tsc/lint green.

## WP4. Overflow and wrapping (C)

Fix pattern (apply exactly; do not change `components/ui/table.tsx` defaults, they serve every table):

1. Cells that must cap width: move the cap onto an inner element: `<TableCell className="whitespace-normal"><div
   className="w-64 min-w-0">...</div></TableCell>`. Paths: `font-mono text-[11px] [overflow-wrap:anywhere]` (two lines
   max via `line-clamp-2`) with `title={path}`. Rule names: `truncate` + `title` inside the capped div.
2. Flex rows that hold a badge and text: `flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0`, text child `min-w-0`.
3. Emails and author names: `[overflow-wrap:anywhere]` (no `truncate`; an email cut in half reads wrong).
4. Free text (justification, thread messages, comments): `whitespace-pre-wrap [overflow-wrap:anywhere]`.
5. Button groups next to filters: `flex flex-wrap gap-2`; the filter `role="group"` gets `flex-wrap`.

Per surface:

| Surface | File:lines | Change |
|---|---|---|
| Risk accepted tab | `risk-accepted-panel.tsx` 103-122 (batch row), 165 (recipients), 233 (status group), 324-352 (Finding cell), 353 (Justification), 356 (Requested), 390 (Approved) | Finding: inner `w-64`; Justification: inner `w-80 line-clamp-4` + "Show all" not needed (full text is on the detail page) with `title`; status group `flex-wrap`; emails anywhere; batch `created_by_email` span `min-w-0 [overflow-wrap:anywhere]` |
| Project Vulnerabilities table | `vulnerability-table.tsx:131-140` | inner `w-80 min-w-0` for rule + path |
| Admin Finding Reviews queue | `admin/finding-reviews/page.tsx` 267-275 (Finding), 302 (Reason), 340-349 (status notes) | Finding: inner `w-72`, the badge row per rule 2; Reason: inner `w-96 line-clamp-4 whitespace-pre-wrap [overflow-wrap:anywhere]`; status notes `max-w-56` move to inner div |
| Finding detail review panel | `review-panel.tsx` 96-140 | `Field` already has `min-w-0` + anywhere; add `[overflow-wrap:anywhere]` to the status headline `p` and the request comment block; file field `font-mono text-xs` keeps anywhere |
| Review thread | `review-thread.tsx:38-49`, 186 | message body anywhere; header row `min-w-0`; author span anywhere; composer row `flex-wrap` |

Acceptance: the browser overflow script (section 3) returns `[]` for each surface at 1280, 1440 and 1920 with seeded
long data: a file path of 180 chars with no spaces, a 64-hex fingerprint, an email of 60 chars, a justification with a
200-char URL. Seed via the UI (request risk with that justification on a finding whose file is long) or Mongo on the
**dev** cluster only.

## WP5. Scan history filters (F)

File: `frontend/components/projects/project-history-tab.tsx`; new `frontend/lib/scan-history-period.ts` (+ test).

Toolbar: one row, `flex flex-wrap items-center gap-2`, groups separated by `gap-4`:
`[Repo select] | Period: [Segmented All time / Day / Month / Range] [the matching input(s)] | [Status select] [Type select] | [Reset]`
The count (`{total} scans match`) stays in the card title.

- State: `period: "all" | "day" | "month" | "range"`, `day: string` (YYYY-MM-DD), `month: string` (YYYY-MM), `fromDay`,
  `toDay`, `status`, `scanType`. Only the active mode's input renders, so Day, Month and From-To are mutually exclusive
  by construction; switching mode clears the others.
- `periodBounds(mode, value)` (pure): day -> `[local midnight, next local midnight)`; month -> `[new Date(y, m-1, 1),
  new Date(y, m, 1))`; range -> existing `localMidnightIso(from)`, `localMidnightIso(to, 1)`; ISO strings, same as the
  audit-log page. Day defaults to today, Month to the current month when first selected.
- Inputs: Day `<Input type="date" max={today}>`, Month `<Input type="month" max={thisMonth}>` (`w-40`), Range = the two
  existing date inputs. Status select: All statuses, Queued, Pending, Running, Completed, Failed (values from
  `ScanStatus`); Type: All types, Cloud, CI/CD. Use explicit `SelectValue` children (base-ui renders the raw value
  otherwise; see memory note).
- Reset: visible when any filter differs from default; clears all and `page=1`. Every change sets `page=1`.
- Paging and the total unchanged; params go through `getProjectScanHistory` (already supports status/scanType).
- Month dividers: hide when `period` is `day` or `month`.

Tests: `lib/scan-history-period.test.ts`: month 2026-02 -> since `new Date(2026,1,1).toISOString()`, until March 1;
December rolls into January next year; day bounds span 24h except DST days (assert next local midnight, not +24h).
Browser: wire check that picking Month 2026-11 sends `since`/`until` equal to the local midnights and `page=1`.

## WP6. User MCP (D) — `backend/app/mcp/user_server.py`

### D1. Accept risk, two tools

`get_risk_acceptance_terms(vulnerability_id: str)` (read-only). Returns:
`vulnerability_id, rule, file, severity, window_days, due_date (YYYY-MM-DD, UTC), due_at (ISO), max_days,
extension_max_days (requestHeadroom on the server), review_mode (pre_approval|post_review|off), what_happens (one
sentence per mode), existing_review_status | null, can_request (bool), cannot_request_reason | null,
terms_token, agent_instructions`.
`agent_instructions` (fixed text): "Show the developer the due date and severity window. Ask: do you need more time than
this, and why? Ask for the remediation plan (what blocks the fix and when it will land, at least 40 characters). Then
call request_risk_acceptance with their answers. Do not invent answers."
`terms_token`: JWT signed with `settings.jwt_secret`, claims `type="risk_terms"`, `sub=user id`, `vid`, `due` (date),
`exp=15 min`. `can_request` false for: viewer role, open or accepted review, no file location.

`request_risk_acceptance(vulnerability_id: str, terms_token: str, justification: str, developer_confirmed_due_date: str,
needs_more_time: bool, extension_days: int | None = None, extension_justification: str | None = None)`
(`readOnlyHint=False`, registered beside `mark_false_positive`). `needs_more_time` has **no default**, so the schema
requires it. Docstring opens with: "Before calling: call get_risk_acceptance_terms, show the developer the due date, and
ask whether they need more time and why. Never call this with values the developer did not give."
Order of checks and exact refusals (`ToolError`):
1. `_vulnerability` membership ("Vulnerability not found"); viewer -> "Viewers have read-only access to this project
   and cannot request risk acceptance".
2. Token missing, bad, expired, other user or other finding -> "Call get_risk_acceptance_terms first and show the
   developer the due date. This terms_token is missing, expired or for another finding."
3. Recompute today's due date; differs from the token's `due` -> "The terms changed. Call get_risk_acceptance_terms
   again." Differs from `developer_confirmed_due_date` -> "developer_confirmed_due_date does not match the due date
   {due}. Show the developer that date and ask again."
4. `needs_more_time=true` without both extension fields -> "needs_more_time is true: ask the developer how many extra
   days (1 to {headroom}) and why, then send extension_days and extension_justification." Headroom 0 -> "No extra time
   is available: the due date is already at the {max}-day limit." `false` with either field -> "needs_more_time is false:
   do not send extension_days or extension_justification."
5. `finding_review_service.request_review(v, "accepted_risk", justification, user, extension_days,
   extension_justification)`; `HTTPException` -> `ToolError(detail)` (gives the 40-char, 409 open-request and
   over-cap messages verbatim). Review modes therefore apply unchanged.
Returns `vulnerability_id, review_status, exempt, outcome ("auto-approved" | "sent for review" | "accepted, review
off"), due_date, extension_status | null`.
Audit: `_tool` must **not** record `terms_token` in `metadata.arguments` (add a skip set `{"terms_token"}`).
Dependency (SCA) findings are allowed (accepted risk applies to any kind). Update `mark_false_positive`'s docstring: point
to `get_risk_acceptance_terms` instead of "use the portal's Vulnerabilities page".

### D2. `list_my_recent_scans(days: int = 15, project_id: str | None = None, status: str | None = None, limit: int = 50, offset: int = 0)`

Read-only. `days` 1..15 else `ToolError("days must be 1 to 15")`. Projects = `_member_project_ids(user)` (admin: all,
as today); `project_id` outside it -> "Project not found". `limit` capped at 100, `offset >= 0`. Sort `-created_at`.
Item: `scan_id, project_id, project_name, status, scan_type, repo_url, branch, git_commit (12 chars), created_at,
completed_at, severity (counts), finding_count`. Result: `since, until, total, returned, offset, has_more, items`.
Severity via `project_stats_service.get_severity_by_scan_ids` (one call per page).

Tests (`backend/tests/test_mcp_oauth.py`): update the literal tool set (+3 names) and annotations
(`request_risk_acceptance` readOnlyHint False, the other two True). New:
- terms then request (review mode `pre_approval`) -> `pending`, review has `window_days`; `off` -> accepted.
- request without token / with another finding's token / expired token (freeze time) / wrong confirmed date ->
  each refusal text; nothing written (vulnerability.review still None).
- `needs_more_time=true` w/o days; `false` with days; headroom 0 (Low severity, max 180) -> refusal.
- justification of 39 chars -> refusal; viewer -> refusal; non-member -> "Vulnerability not found".
- audit row exists and has no `terms_token` key.
- recent scans: scans in a non-member project never appear; 16 days -> refusal; a scan 16 days old excluded at
  `days=15`; `limit=500` returns at most 100 and `has_more` true when more exist.
Docs: `docs/USER_MCP_OAUTH.md` tool table + the protocol; `CLAUDE.md` User MCP sentence ("11 read-only ... plus two
write tools, `mark_false_positive` and `request_risk_acceptance`").

## WP7. Admin MCP E1-E4 — `backend/app/mcp/server.py`

All new tools: `@_safe_tool` (audit row per call, redaction, clipping), `limit` capped at `MAX_LIMIT` 200, paging fields
via `_paged`, member emails through `risk_acknowledgement_service.mask_email`. Append to `NEW_TOOLS`.

E1: no new tool. In `docs/ADMIN_MCP.md` add a "Project scan history" recipe: `list_scans(project_id=..., brief=true,
limit=500, offset=...)` until `has_more=false`; `list_scan_reports` for counts.

E2 `get_finding_review(vulnerability_id: str)`: project id/name, rule, file, severity, `review` = `FindingReviewOut`
fields (via `routers.vulnerabilities._review_out`) with requester/decider emails masked, `request_comment` and
`review_comment` redacted and clipped, `extension` + `extension_history` (days, status, justification redacted,
requested/decided at, decider masked), and `thread`: `message_count`, `last_message_at`, last 20 messages
`{at, side, author (masked), body (redacted, 500 chars)}`. Secret findings: no snippet, no message text beyond the
redacted body.
E2b `list_project_reviews(project_id: str, status: str = "all", kind: str | None = None, limit: int = 50, offset: int = 0)`:
rows `vulnerability_id, rule, file, severity, kind, status, exempt, requested_by (masked), requested_at, reviewed_by
(masked), reviewed_at, due_or_until, extension_status`. `status` in `_STATUSES` or `all`.

E3 `get_project_audit_trail(project_id: str, since: str | None = None, until: str | None = None, days: int = 7, category:
str | None = None, limit: int = 50, offset: int = 0)`: calls `project_insights_service.audit_overview` (same window rule as
`admin_project_insights.get_project_audit_overview`, `days` 1..366) and returns its `kpis`, `active_now_minutes`, `users`
(emails masked), `timeline` (actor email masked), `timeline_total`, `dropped`, `truncated`.

E4 `list_project_members(project_id: str)`: per member `user_id, email (masked), name, role, accepted, joined_at,
last_seen_at, active_now (last ACTIVE_NOW_MINUTES), active_days_30` from `ProjectMember` + `user_activity_days`; pending
invites as `{invited_email (masked), invited_at}` with no token fields.

Tests (`backend/tests/test_mcp_admin_tools.py`): `len(NEW_TOOLS) == 27`; each new tool: masked email shape
`a***@e***.com`, a secret-shaped string in a comment comes back redacted, an audit row `MCP tool called` per call,
invalid id -> ToolError, `limit=1000` capped at 200.

## WP8. Admin MCP E5 progress — `get_project_progress` (after WP7)

`get_project_progress(project_id: str | None = None, limit: int = 50, offset: int = 0)` -> one project, or all projects
paged (sorted by open critical desc, then high). Periods in **UTC**: this week = Monday 00:00 to now, last week = the
full previous Monday-Monday, this month = 1st 00:00 to now, last month = the full previous month. Output states
`timezone: "UTC"` and each period's bounds.

Per project and period, computed in Mongo (`Vulnerability`, `Scan` collections):

| Metric | Definition |
|---|---|
| `fixed` | `status="resolved"`, `resolution_reason="fixed"`, `resolved_at` in period. Split `fixed_by_scan` (`fixed_scan_id != null`, the scanner proved it gone) and `fixed_manual` (marked fixed by a person). |
| `dismissed` | resolved with any other reason in period (false_positive, duplicate, wont_fix, not_reproducible). **Never counted as fixed.** |
| `risk_accepted` | `review.kind="accepted_risk"`, `review.exempt=true`, `review.reviewed_at` in period. Not fixed. |
| `new` | `first_seen_at` in period. |
| `reopened` | `reopened_at` in period (only the latest reopen per row is stored). |
| `net_change` | `new - fixed - dismissed`. |
| `scans` | scans `created_at` in period, by status (completed, failed, other) and type. |
| `mttr_days` | mean and median of `resolved_at - first_seen_at` over `fixed` rows in the period; `mttr_sample` = n; `null` when n = 0. |
| `trend` | per metric `{this, last, delta}`; `delta_percent` only when `last > 0`, else `null`. |

Snapshot (now): `open_by_severity` from `project_stats_service.get_projects_stats` (the same current-exposure numbers
the dashboard and digest show), `open_total`, `exempt_now`, `last_scan_at`, `last_scan_status`.

Honesty rules (put them in the tool output as `notes`, and in the docstring):
- `fixed` counts findings that are **still** fixed: a reopen clears `resolved_at`, so a finding fixed last week and
  reopened this week is not in last week's count. Note: "Counts reflect current state; a later reopen removes a past fix."
- `first_seen_at` is when the portal first saw the finding, not when it was introduced: MTTR is "time from first
  detection".
- `data_since` = the project's earliest `first_seen_at`; a period starting before it gets `partial_period: true`.
- A project with no completed scan in a period: `scans.completed = 0` and `fixed_by_scan` is reported as `0` with note
  "No completed scan in this period, so no scanner-verified fixes were possible." Never interpolate or estimate.

Optional, separate commit, only if the user approves (it changes the ingest path): persist `ReconciliationResult`
(`new, fixed, reopened, unchanged`) on `Scan.reconcile_counts` in `report_ingestion_service.ingest`, and have the tool
report `per_scan_counts_since` so future trends do not lose reopened fixes.

Tests (`backend/tests/test_mcp_progress.py`, new): seeded vulnerabilities across the four periods with frozen time:
fixed this week 3 (2 by scan, 1 manual), last week 1, a reopened row excluded, a wont_fix row in `dismissed` not
`fixed`, an accepted risk in `risk_accepted`; `delta_percent` null when last = 0; MTTR mean/median exact; all-projects
mode pages with `has_more`; a non-existent project id -> ToolError; output carries `notes` and `timezone`.

Docs for WP7+WP8: `docs/ADMIN_MCP.md` tool table and count, `CLAUDE.md` Admin MCP sentence: **43 read-only tools (15
diagnostic, 28 full-portal)**; list the five new names. `len(NEW_TOOLS) == 28` after WP8.

---

## 2. Tests that assert copy or counts and will need updates

| Test | Why |
|---|---|
| `backend/tests/test_mcp_admin_tools.py:147` | `len(NEW_TOOLS) == 23` -> 27 (WP7), 28 (WP8) |
| `backend/tests/test_mcp_oauth.py:246-260` | literal user tool set: add `get_risk_acceptance_terms`, `request_risk_acceptance`, `list_my_recent_scans` |
| `backend/tests/test_mcp.py:177` | derived from `NEW_TOOLS`; no edit, but it now expects the new names |
| `frontend/components/vulnerabilities/risk-eta-field.test.ts` | new `requestHeadroom`; `extensionBlockReason` message text (keep "1 to N" phrasing so `/1 to 180/` holds) |
| `frontend/components/projects/project-overview-hub.test.tsx` | fixture `project.my_role` decides whether "Run an audit" renders |
| `backend/tests/test_roles_and_access.py` | auditor test gains the list 200; guard-label test unaffected (`member_or_auditor` already a label) |

No backend refusal text changes, so no backend copy assertions break. Grep before finishing:
`rg -n "Extra days requested|Days to grant \(|Shorten acceptance to|Need longer\?" frontend` must return nothing.

## 3. Browser QA (WP9)

Accounts (throwaway, credentials in the scratchpad, never in the repo or Notion): `qa-admin` (portal admin, promoted as
`tests/test_users.py::_promote_to_admin` does), `qa-owner` (project owner), `qa-member` (collaborator), `qa-viewer`
(viewer on the same project), `qa-auditor` (role `auditor`). One project with: a Low-severity finding, a High finding with
an accepted risk due within 20 days, a risk at the cap, a pending extension, seeded long strings (WP4).

Widths: `resize_page` to 1280x900, 1440x900, 1920x1080 for each page. Before each check confirm the backend serves the
new code: `GET http://localhost:8001/openapi.json` contains `extension_max_days`.

Overflow script (run with `evaluate_script` on each page and with any dialog open; expect `[]`):

```js
() => {
  const roots = [...document.querySelectorAll('main, [role="dialog"]')];
  const out = [];
  const label = (el) => `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}.${[...el.classList].slice(0, 3).join('.')} "${(el.textContent || '').trim().slice(0, 40)}"`;
  for (const root of roots) {
    for (const el of root.querySelectorAll('*')) {
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      const scrolls = ['auto', 'scroll'].includes(cs.overflowX);
      const ellipsis = cs.textOverflow === 'ellipsis' && el.title;
      if (!scrolls && !ellipsis && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0)
        out.push({ kind: 'overflow', el: label(el), over: el.scrollWidth - el.clientWidth });
      if (scrolls && el.matches('[data-slot="table-container"], .scroll-shadow-x') && el.scrollWidth > el.clientWidth + 1)
        out.push({ kind: 'table-hscroll', el: label(el), over: el.scrollWidth - el.clientWidth });
      if (['flex', 'inline-flex', 'grid'].includes(cs.display)) {
        const kids = [...el.children].filter((k) => k.getClientRects().length).map((k) => [k, k.getBoundingClientRect()]);
        for (let i = 0; i < kids.length; i++) for (let j = i + 1; j < kids.length; j++) {
          const [a, ra] = kids[i], [b, rb] = kids[j];
          const w = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left);
          const h = Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top);
          if (w > 2 && h > 2) out.push({ kind: 'overlap', a: label(a), b: label(b) });
        }
      }
    }
  }
  return out.slice(0, 50);
}
```

A `table-hscroll` at 1280 is acceptable only for the admin queue (8 columns); report it with its width, do not hide it.

Pages and checks (as the role listed; `{p}` project id, `{v}` vulnerability id):

| Page | Role(s) | Checks |
|---|---|---|
| `/projects/{p}/vulnerabilities?view=risk` | owner, viewer, auditor | overflow script = []; auditor: list loads (200 on the wire), only the Risk accepted tab, breadcrumb shows the project name, CSV/PDF download 200 and emails masked in the table |
| `/projects/{p}/vulnerabilities` | member | overflow []; open bulk Change status with Accepted risk: dialog `getBoundingClientRect().width` >= 640 at 1440; type 5 in Extra days with no justification -> one-line reason visible, Submit disabled; Low severity selected alone -> "No extra time is available" line, no checkbox |
| `/projects/{p}/vulnerabilities/{v}` (risk at 20 days, max 180) | requester | Request more time: hint says `Up to 160 days`; enter 161 -> Submit disabled + reason; 160 + 40-char reason -> POST 200 body `{days:160,...}`; review panel + thread overflow [] |
| same, risk at the cap | requester | "Request more time" button absent, one-line reason shown |
| `/admin/finding-reviews` (needs_action, ending_soon, all) | admin | overflow []; open Review dialog: width >= 640, labels sentence case (`evaluate_script`: no `.legend` inside `[role=dialog] label`), segmented control options >= 4px apart, footer Cancel / Reject / Accept order right-aligned; approve fewer days -> 200; more -> blocked client-side |
| any dialog in the WP2 inventory (one per file) | admin | opens, footer flush, body scrolls when the window is 700px tall (`resize_page 1280x700`), close button clear of the title |
| `/projects/{p}?tab=compliance` and overview | viewer, auditor, member | viewer/auditor: no Run Audit / Run an audit button (`evaluate_script` text search); member: button present, POST `{}` 201 |
| `/projects/{p}?tab=history` | member | Day picker -> request `since`/`until` 24h local; Month 2026-11 -> month bounds; switching to Range clears Month; Status Failed + Type CI/CD -> query params present; Reset clears all; page 2 then a filter change -> `page=1`; total updates |
| `/notifications` broadcast editor/approve (admin) | admin | dialog widths and copy per B8 |

Finish every page with `list_console_messages` (no errors, no CSP violations) and `list_network_requests` (no
unexpected non-2xx; the expected refusals are listed in the row). Record what the pass caught in the WP's Notion ticket.

MCP checks (backend, no browser): with a real `tsmcp_` token on :8001, `tools/list` shows 43 tools; call each new admin
tool once and check masked emails. With a user OAuth grant (`/mcp/user`, kill switch on), run the D1 protocol end to end
once with a seeded finding; confirm the refusal when skipping the terms call.

## 4. MFA verification (WP10, after WP9; needs the user present)

Automated first: `./.venv/Scripts/pytest tests/test_mfa.py tests/test_auth_flow.py tests/test_roles_and_access.py -q` (17 MFA
tests: enrol/activate, step-up, replay, rate limits per user and IP, recovery single use, disable, regenerate, admin
reset, privilege classification, workspace flag). All must pass before the live run.

Live run. Account: a new throwaway `qa-mfa-20261213@<an allowed registration domain>` registered on :3000 (approve it as
`qa-admin` if approval is on). **Never the user's own account.** Keep the password and recovery codes in the scratchpad
only; delete that file at the end. The setup key and QR are secrets: do not paste them into chat logs, Notion or the repo.

| # | Step | Expected | Tester |
|---|---|---|---|
| 1 | Sign in as qa-mfa, Settings > Security, start MFA setup | QR and setup key shown; `POST /auth/mfa/enroll` 200 | |
| 2 | **STOP. Ask the user** to scan the QR (or type the setup key) into their authenticator and read the current 6-digit code | | ask |
| 3 | Enter the code to activate | `POST /auth/mfa/activate` 200; 10 recovery codes shown once; copy 2 into the scratchpad | |
| 4 | Reload Security page | codes not shown again; status shows MFA on and remaining count only | |
| 5 | Sign out, sign in with password | `POST /auth/login` returns `mfa_required: true` and `mfa_token`, no access/refresh tokens; code prompt shown | |
| 6 | **STOP. Ask the user** for a fresh code; enter it | `POST /auth/mfa/verify` 200, signed in | |
| 7 | Sign out, sign in again and immediately re-enter the code from step 6 (no need to ask) | 401, generic message (replay refused) | |
| 8 | Enter 5 wrong codes (`000000` ...) | 401 x5 then 429 on the next attempt; message readable, no dead button | |
| 9 | Wait 5 minutes (or restart the backend: the limiter is in memory unless `distributed_locks_enabled`) | | |
| 10 | Sign in, use recovery code 1 | 200; audit log shows `MFA Recovery Code Used` | |
| 11 | Sign out, sign in, use recovery code 1 again | 401 | |
| 12 | Settings > Security > Disable with password only | refused (needs a code) | |
| 13 | **STOP. Ask the user** for a fresh code; disable with password + code | 200; `MFA Disabled` audit row; next login has no MFA step | |
| 14 | `/admin/audit-log` (as qa-admin), category Privilege | Enrolled, Activated, Verify Failed, Recovery Code Used, Disabled present; no codes in metadata | |
| 15 | Ask the user to remove the qa-mfa entry from their authenticator; delete the scratchpad file; deactivate qa-mfa | | ask |

Not covered by MFA, state it in the QA report: MCP and OAuth consent (`tsmcp_`/`tsoa_` tokens and the consent step
never ask for a second factor), SSO (none exists), passkeys, scanner API keys; forced enrolment is advisory only.

## 5. Risks

- **Shared dialog primitive**: 31 dialogs inherit the new padding, width and flex layout. `DialogFooter` negative margins
  are coupled to the popup padding; any dialog that sets its own padding (`p-0`, `p-4`) breaks the footer. Grep
  `DialogContent className=".*p-` before merging; WP9 opens one dialog per file.
- `broadcast-editor` sets its own `max-h-[90vh] overflow-y-auto`; leaving it creates double scrollbars.
- `type="month"` input: Chrome and Edge render a picker; Firefox desktop shows a text box. Validate `^\d{4}-\d{2}$`
  and show `Use YYYY-MM.` when it fails.
- Opening the risk-acceptance list to auditors widens the auditor role by one read route; it shows nothing the export
  does not already give. The auditor's project overview still 403s (out of scope, recorded).
- User MCP OAuth scope is still the single `mcp:read`; this adds a second write tool under it (same precedent as
  `mark_false_positive`). A separate `mcp:write` scope is a later design.
- The terms token is a bearer of nothing but a date; keep it out of audit metadata anyway.
- Progress "fixed" counts lose fixes that were later reopened; the tool says so. The optional `reconcile_counts`
  change touches the ingest hot path and needs approval.
- Exact tool-count tests (section 2) fail until updated; WP7 and WP8 both edit `NEW_TOOLS` and the same doc lines, so
  merge them in order.
- QA in dev: backend without `--reload` serves stale code; orphaned workers hold ports (see memory notes). Frontend
  `.env.local` points at :8001.
