# Risk acceptance windows, extensions and the 14-day backfill

Status: built 2026-12-13 (plan: `docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md`, sections 4 and 12). Workflow context:
`docs/FINDING_REVIEW.md`.

## Terms

| Term | Meaning | Wire field |
|---|---|---|
| Remediation due date | The date fixed by the finding's severity when the request is made | `review.requested_expires_at` |
| Risk accepted until | The effective, approved end of the CI exemption | `review.expires_at` |
| Request more time | An extension, decided by an admin | `review.extension` |

Audit action names keep the old `Finding Review ETA ...` spelling for continuity.

## Policy table

The requester no longer picks a duration. The window comes from the severity at request time (info and unknown count as low) and
is stored on the review (`severity_at_request`, `window_days`); a later severity change does not move it. Windows count from the
**request**, not from detection (standards that give day counts count from detection; an exemption is a separately approved
deviation, and the export shows "First seen" so the age stays visible).

| Severity | Default window (days) | Basis |
|---|---|---|
| Critical | 15 | CISA BOD 19-02: critical within 15 calendar days of initial detection. |
| High | 30 | BOD 19-02: high within 30 calendar days. FedRAMP legacy POA&M guidance: critical and high within 30 days of discovery. PCI DSS v4.0.1 requirement 6.3.3: critical security patches within one month of release, per the PCI SSC FAQ. |
| Medium | 90 | FedRAMP legacy POA&M guidance: moderate within 90 days. |
| Low, info, unknown | 180 | FedRAMP legacy POA&M guidance: low within 180 days of discovery. |

Caveats, stated plainly:

- **BOD 19-02 is marked revoked on CISA's page and superseded by BOD 26-04** (Prioritizing Security Updates Based on Risk, dated
  2026-06-10). BOD 22-01 (two weeks for Known Exploited Vulnerabilities from 2021 on) is also revoked by BOD 26-04. BOD 26-04 sets
  timelines from exposure, KEV listing, exploit and impact criteria rather than one fixed number per severity. The 15 and 30 day
  figures are kept as widely recognised benchmarks, not as a current federal mandate.
- The 90 and 180 day figures come from FedRAMP's **legacy** POA&M guidance.
- NIST SP 800-53 Rev. 5 RA-5(d) leaves response times organisation-defined, CA-5 requires a plan of action and milestones, and RA-7
  names accepting risk with appropriate justification. NIST SP 800-40 Rev. 4 lists accept, mitigate, transfer and avoid as risk
  responses and wants exceptions tracked and reviewed regularly, with no fixed day counts. ISO/IEC 27001:2022 Annex A 8.8 sets no
  day counts (checked against a secondary source only, because the standard is paywalled).
- Not verified and therefore not used as a basis: the BOD 26-04 Table 1 cell values (the table is an image), the per-class cells
  of FedRAMP's 2026 Vulnerability Detection and Response tables, the PCI DSS 11.3.x quarterly wording, and the text of ISO 27001
  clause 6.1.3.

That is why the windows are admin policy and not fixed: a workspace subject to a specific regime sets its own. These defaults are a
starting point, not a compliance conclusion.

Sources:

- CISA BOD 19-02: https://www.cisa.gov/news-events/directives/bod-19-02-vulnerability-remediation-requirements-internet-accessible-systems
- CISA BOD 26-04 and implementation guidance: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk and https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk
- CISA BOD 22-01: https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities
- FedRAMP legacy POA&M playbook: https://fedramp.gov/legacy/playbook/csp/authorization/poam/
- PCI SSC FAQ 1597: https://www.pcisecuritystandards.org/faqs/1597/
- NIST SP 800-40 Rev. 4: https://csrc.nist.gov/pubs/sp/800/40/r4/final
- NIST SP 800-53 Rev. 5 (OSCAL catalog): https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
- ISO/IEC 27001:2022 A.8.8 (secondary source): https://advisera.com/iso27001/control-8-8-management-of-technical-vulnerabilities/
- FIRST CVSS v3.1 and v4.0 (qualitative severity scale): https://www.first.org/cvss/v3.1/specification-document and https://www.first.org/cvss/v4.0/specification-document

## How to change the policy

Settings, General (portal admins only). `PUT /workspace-settings` accepts `risk_acceptance_windows` `{critical, high, medium, low}` and
`risk_acceptance_max_days`. Rules, enforced in the router:

- each window 1 to 365 days;
- no window above `risk_acceptance_max_days` (422 "A severity window cannot be longer than the maximum ({max} days).");
- windows must not decrease with lower severity (422 "Critical cannot be longer than High, High than Medium, or Medium than Low.").

`risk_acceptance_max_days` caps any single grant: no initial window or extension may end more than that many days from now. A new
workspace defaults to 180; an existing stored value is never raised, and the resolver clamps a window to it. Changing a window or
the maximum never changes an existing risk acceptance. Every signed-in user can read the windows (the request dialog shows them);
only admins change them. There is no project-level override.

## Request and extension flow

1. A member requests an accepted risk (comment of 40+ characters). The due date is set from the severity window. The review mode
   decides the rest: `pre_approval` waits for an admin, `post_review` is exempt at once until the due date, `off` is accepted at once.
2. The exemption covers only that window. A pending request that passes its due date expires and the finding still blocks CI.
3. **Request more time** can be asked at request time or later, while the risk is exempt or waiting: days (at least 1, and the
   new end within the maximum) and a justification of 40+ characters. Allowed for the requester, a project owner or a portal admin;
   one at a time; **at most 3 approved** extensions per risk acceptance (then fix the finding or let it end and open a new request).
   A viewer cannot ask.
4. An admin decides in the Finding Reviews queue (it counts as needing action). Approving may grant **fewer days than requested,
   never more**; rejecting needs a comment. The end date moves by exactly the granted days and the 7 and 1 day warnings are
   re-armed. An admin cannot approve their own request unless they are the only active admin.
5. **A pending extension never extends CI exemption.** If the risk reaches its end date first, it expires as normal and the extension
   is marked `lapsed`.
6. An admin can still shorten an acceptance (new end in days from today, earlier than the current one).

## Deploy and backfill runbook

On first boot after this release (startup, after the earlier review migrations, failures logged without stopping boot):

1. `migrate_risk_windows_v1` stores the windows on the workspace, clamped to a stored maximum below a default (for example a
   stored 90 caps the low window at 90). It never raises the maximum and tells admins when it capped something. To use the
   recommended 180 low window, raise the maximum under Settings, General.
2. `migrate_risk_eta_backfill_v1` gives every risk acceptance with no end date one of **deploy time + 14 days**: exempt accepted
   risks get `expires_at`, open not-yet-exempt risks get a due date. This is deliberately not 14 days from the original acceptance,
   which would end most legacy rows on deploy day with no warning. It runs once (marker `risk_eta_backfill_v1_at`, set last), and
   each update is conditioned on the field being empty, so a restart changes nothing.
3. Notices: each requester and project owner gets one grouped notification per project ("End date set on {n} accepted risks in
   {project}", also emailed by default), and admins get one notice linking the Ending soon view. Audit: one `Risk ETA Backfilled`
   row per risk and one `Risk ETA Backfill Completed`.

**What happens 14 days after deploy.** The poll loop expires every backfilled risk that has not been extended: the review becomes
`expired`, the finding reopens and blocks CI again, and the requester and owners are told. Warnings go out 7 days and 1 day before.
Because every legacy row ends on the same day, deploy early in a week so day 14 is not a weekend, and work the list before then.

Working the list (admins):

- Finding Reviews, **Ending soon** (`GET /admin/finding-reviews?status=ending_soon&within_days=14`, 1-60, up to 500 rows, soonest
  first) with a per-day count (`ending_by_date`).
- **Bulk extend** (`POST /admin/finding-reviews/bulk-extend`, up to 100 per call, 1-365 days, a comment): each row is checked on its
  own (must be an exempt accepted risk with an end date, and the result within the maximum), each is audited as
  `Finding Review ETA Extended`, and each requester is told once per project. Check the per-row results; failures do not stop the
  rest.
- Members can ask for more time on any individual risk acceptance.

## Plan-vs-code differences

- Bulk extend notifies each requester once per (project, requester), not once per call.
- The bulk-extend call does not itself notify admins; the audit rows are the record.
- `ending_soon` returns at most 500 rows, so a very large backlog needs more than one pass (extend, then reload).
- Extension requests require a future end date: a risk acceptance that has already ended cannot be extended (409).
