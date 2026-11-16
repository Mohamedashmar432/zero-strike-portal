# DAST portal integration plan

Status: design proposal, 2026-11-16. Planned with Fable 5.5 from the portal and scanner repos. Nothing here is built.
Items tagged [VERIFY-AZURE] are assumptions about Azure limits and must be checked against current Azure documentation and `az containerapp show` output before committing.

## 0. Evidence base and facts that change the design

Read from files: portal `CLAUDE.md`, `backend/Dockerfile`, `deploy/docker-compose.yml`, `docs/KEYVAULT_BYOK.md`, `docs/DEPLOYMENT_OPTIONS.md`, the scan/finding/vulnerability/report models and services, `core/job_queue.py`, `routers/scans.py`; scanner `README.md`, `docs/{SPEC,FLAGS,BENCHMARK}.md`, `THIRD_PARTY_NOTICES.md` and `src/thinkshield_dast/*`.

Not found: the repo holds no Azure Container Apps definition (no bicep, terraform or YAML). `deploy/` is only the single-VM Compose stack, so the live app's CPU, memory, plan type, environment type and revision mode are unknown.

Facts that change the design:

1. **The queue would mis-claim DAST scans.** `core/job_queue.py: claim_next` filters only on `{"status": "queued"}`. A DAST row with `status="queued"` would be claimed by the cloud drainer. Fix this before any DAST row exists.
2. **"Passive" is not passive in traffic terms.** Passive runs sent 5,837 to 24,730 requests (scanner `docs/BENCHMARK.md`, Nov 10 baseline). Ownership verification must gate every profile.
3. **Authenticated scanning is unproven.** All six `*_auth` benchmark runs exited 2 in 9 to 19 s.
4. **The scanner emits no progress and handles no signals.** Live stage progress needs a small scanner change; cancellation must be a process-tree kill by the worker.
5. **Scanner docs disagree with scanner code** (FLAGS P1-1, P1-2, P1-5, P1-12 and the README stubs list). Each must be confirmed fixed in code before production.
6. **The scanner already scrubs its engines' environment** (`runner.py: scrub_env`). The portal does not: `cloud_scan_service._scan_and_ingest` passes no env and `_clone` starts from `os.environ.copy()`. That is Notion ticket 27.
7. **The report contract was built for the portal.** SPEC section 6 emits `GoReportIn`-compatible keys with `Kind: "dast"`, but `GoFindingIn` uses `extra="ignore"`, so `Http`, `Complete` and `Target` are dropped today.

## 1. Placement

### 1.1 Measured footprint (WSL Docker, 50 rps, whole process tree, Nov 10 baseline)

| Profile | Wall time | Requests | Peak RSS | CPU seconds |
|---|---|---|---|---|
| passive | 168 to 666 s | 5.8k to 24.7k | 528 to 1,130 MB | 76 to 186 |
| standard | 261 to 1,427 s | 7.5k to 33.8k | 397 to 1,156 MB | 75 to 239 |
| active | 684 to 1,324 s | 17k to 35k | 844 to 1,035 MB | 139 to 299 |

Engines run sequentially, so the per-scan peak is the largest engine (nuclei about 1.16 GB, ZAP 0.47 to 0.57 GB with a 1 GB heap cap, Chromium 0.41 to 0.48 GB). Average CPU is 0.2 to 0.55 core. The default total timeout is 3,600 s. Worker image estimate: 1.8 to 2.3 GB uncompressed (an estimate, not a measurement).

These numbers are the Nov 10 baseline. The Nov 15-16 benchmark with the XSS stage and coffinxp pack is in `thinkshield-dast-scanner/docs/BENCHMARK.md` and should replace them once reviewed.

### 1.2 Options

| Option | Fits? | Where it breaks |
|---|---|---|
| A. Subprocess inside the backend container (the SAST pattern) | Only with about 1.5 GiB headroom beyond today's peak | Every portal deploy kills a 10 to 25 minute scan. Image grows about 2 GB. Chromium, a JVM and attack tooling share a uid with `MONGODB_URI`, `JWT_SECRET`, `OAUTH_ENCRYPTION_KEY`; an env scrub does not isolate a same-uid process. Contradicts ticket 28. **Rejected.** |
| B. Extra container (sidecar) in the same Container App | Yes if the replica total stays under the plan cap [VERIFY-AZURE: about 4 vCPU / 8 GiB per replica on Consumption] | Shares the replica lifecycle, so a deploy still kills the scan. Shares the network namespace (can reach `localhost:8000`). Identity and ephemeral disk are shared [VERIFY-AZURE]. |
| C. Separate long-running Container App polling for work | Yes | Always-on cost; its own deploys kill scans; its filesystem persists across tenants. |
| D. ACA Job, one execution per scan, same environment | Yes: own CPU/memory, image, identity, fresh filesystem, hard timeout; unaffected by portal deploys; billed only while running | A separate Azure resource, so not literally the same container app. Backend needs permission to start executions [VERIFY-AZURE]. Cold start includes an image pull. |
| E. Second revision of the same app | No | Revisions are versions of one template, not a way to run a different workload. |

### 1.3 Decision

**Primary: option D**, sized 2 vCPU / 4 GiB, one scan per execution, replica timeout 75 minutes. It is the only option where a portal deploy does not kill a scan, tenants do not share a filesystem, and the attack tooling holds no portal identity. It satisfies ticket 28.

**Fallback and first step that keeps the "same container app" wish: option B**, running the identical worker image in loop mode, under these conditions:
- passive and standard profiles only;
- one concurrent scan;
- the sidecar receives no portal secrets;
- a scan killed by a deploy is requeued once (active scans are never auto-retried);
- deploys are avoided while a DAST scan runs (the operations view shows this).

Moving from B to D is a deployment change, not a code change, because both use the same worker-pull HTTP contract (section 4.2) and the worker never touches Mongo, Blob or Key Vault.

Check before choosing B: `az containerapp show` for CPU/memory, plan type, revision mode and `terminationGracePeriodSeconds`; whether the environment is VNet-integrated; whether backend plus 2 vCPU / 4 GiB fits the plan cap.

| Event | A | B | D |
|---|---|---|---|
| Portal deploy or revision swap | Killed | Killed [VERIFY-AZURE: grace period] | Unaffected |
| Backend crash or OOM | Killed | Probably survives; heartbeats fail until the backend returns | Unaffected; worker retries |
| Worker OOM | Takes the portal down | Sidecar restarts; scan reaped and requeued | Execution fails; scan reaped |
| Backend down longer than the reap window | n/a | Scan reaped on return | Worker retries upload for 10 minutes, then gives up |

## 2. Security

### 2.1 Target ownership verification (every profile)
- `DastTarget` per project, keyed by normalized origin. No ad hoc URLs.
- Two methods: DNS TXT at `_thinkshield-challenge.<host>` with `thinkshield-verify=<token>`, or `GET https://<host>/.well-known/thinkshield-verify.txt` containing the token.
- The well-known fetch must be SSRF-safe: no redirects, public addresses only, 5 s timeout, 4 KB cap. Extract the address rules from `cloud_scan_service.validate_repo_url` into a shared `core/net_guard.py`.
- Verification binds to the exact host (subdomains not covered), expires after 90 days, and is re-checked at scan creation for active scans and when the resolved address set changes.
- No admin override in v1 (open question 6).

### 2.2 SSRF and private addresses
The scanner's scope guard (`scope.py`, `pipeline.py`) accepts http/https only, rejects non-global addresses, re-checks before each stage, never exempts secondary hosts, and the browser aborts out-of-scope requests. It does not close DNS rebinding for nuclei, ZAP and Chromium, which resolve DNS themselves.

Portal rules: `allow_private` is always false (the worker refuses a job spec that sets it, and a test asserts generated configs never contain `true`); no tenant-supplied `scope_include` in v1, only length-capped `scope_exclude` patterns; the portal validates URL and addresses at target creation and at claim. The real control is network egress (2.6).

### 2.3 Authorization

| Action | Who |
|---|---|
| Add or verify a target, edit scope excludes | owner or admin |
| Set or replace target credentials | owner or admin |
| Run passive or standard | any member, verified target |
| Run active | owner or admin; workspace `dast_active_enabled` on (default off); typed confirmation |
| Cancel | starter, owner or admin |
| View findings and evidence | any member |
| Create an external share link | owner or admin |
| Kill switch, quotas, rps ceiling | admin only, no project twin |

### 2.4 Limits, quotas, kill switch
- `max_concurrent_dast_scans` (default 1); one live scan per target (409 on a second); monthly per-project limit mirroring `cloud_scan_quota_service` (suggest 10, nullable override; portal-caused failures `quota_exempt`).
- Workspace `dast_max_rate_limit_rps` (suggest 10); a project may only lower it. ZAP's spiders ignore the rate limit (FLAGS P2-6), so the UI must not promise a hard cap.
- Create endpoint limited to 5 per user per hour.
- Kill switch: `WorkspaceSettings.dast_enabled` (default false) plus env `DAST_ENABLED`, checked at create and claim and returned in every heartbeat so a running scan stops within 30 s.

### 2.5 Credentials for authenticated scans
Stored on `DastTarget.auth_encrypted` via `security.encrypt_secret` (same Fernet path as `RepoCredential.pat_encrypted`), never returned by any API (only `auth_mode` and `has_credentials`). Delivered to the worker only in the claim response; the worker writes a 0600 file, passes `--auth-file`, and deletes it in `finally`. Never in argv, env or logs. The UI tells users to supply a dedicated low-privilege test account. Authenticated scans ship last (phase 5), gated on the scanner's auth benchmark runs passing.

### 2.6 Isolation and egress
- Ticket 27 first: allow-list env for the portal's scanner subprocess in `cloud_scan_service._run_sync`.
- The worker holds no Mongo URI, JWT secret, encryption key, Key Vault or Storage role; only a worker token (and, for D, its own identity with no role assignments). Non-root, writable work dir only.
- Egress [VERIFY-AZURE: needs a VNet-integrated environment]: deny RFC1918, 169.254.0.0/16, 100.64.0.0/10 and the environment's internal range; allow public 80/443 and the portal worker endpoint.
- Fixed outbound IP (NAT gateway), published on the scan creation page.
- With option B the sidecar can reach `localhost:8000`, so worker endpoints authenticate by token only.

### 2.7 Redaction of evidence
Text: after the scanner's redaction, run `services/secret_redaction.redact` over request, response, curl, snippet and URL query values at ingest. Screenshots cannot be reliably redacted (FLAGS P1-14): member-only, excluded from external links by default, capped at 25 per scan, per-target "no screenshots" switch, retention-limited. The HTML report is target-controlled content and is never rendered inline on the portal origin.

### 2.8 Audit and consent
Audit rows via `audit_service.record` for target added/verified/failed, consent, credentials set/cleared, scan started/cancelled, share link created/revoked/used, bundle downloaded, kill switch or quota changed. Worker-path rows use a non-user `actor_type` (the 2026-08-28 defect). Consent is versioned, accepted per target by an owner or admin and re-prompted on version change; the wording needs legal review.

## 3. Data model and API

### 3.1 Decisions
- Reuse `Scan` with `scan_type: "cloud" | "cicd" | "dast"`; reuse `Finding` and `Vulnerability` with `kind: "dast"`.
- New collections: `dast_targets`, `dast_artifacts`, `dast_share_links`, `dast_workers`.
- Cancellation: `ScanStatus` has no `cancelled`; v1 uses `failed` plus `Scan.cancelled_at` and `cancelled_by` (decision in section 8).

### 3.2 Fields
- `Scan`: `dast_target_id`, `dast {profile, engines, auth_mode, rate_limit_rps, complete, incomplete_engines, requests_sent, peak_rss_mb, worker_id, coverage_signature}`, `cancel_requested_at`, `cancelled_at`, `cancelled_by`; stages `waiting_worker`, `scanning:<engine>`, `uploading`.
- `DastTarget`: `project_id`, `origin`, `label`, `environment`, `verification {method, token, status, verified_at, verified_by, expires_at, resolved_ips}`, `consent`, `auth_mode`, `auth_encrypted`, `scope_exclude`, `openapi_url`, `rate_limit_rps`, `screenshots_enabled`; unique on `(project_id, origin)`.
- `Finding`: `http {method, url, parameter, attack, request, response, curl_command}`, `dast {engines, confirmed, screenshot_artifact_id, screenshot_kind, template_source}`.
- `DastArtifact`: `scan_id`, `project_id`, `kind`, `screenshot_kind`, `finding_fingerprint`, `blob_key`, `size`, `sha256`, `content_type`, `created_at`, `expires_at`.
- `schemas/report.py`: add `GoHttpIn`, `GoTargetIn` and `complete` on `GoReportIn`.

### 3.3 Report mapping
Severity, confidence, CWE, OWASP, references, remediation, rationale, rule id/name, category, message map to the same-named `Finding` fields. `Location.File` (`"<METHOD> <path template>"`) is stored verbatim; skip `normalize_finding_path` and `scrub_root_from_text` for `kind == "dast"`. `Http.*` goes to `finding.http`, re-redacted. `Metadata.engines` and `template_source` go to `finding.dast`. `Metadata.screenshot` resolves to `screenshot_artifact_id` after upload. `screenshot_kind` values `xss-proof`, `exposed-file-masked`, `error-highlighted` map to the "proof" badge; `page` maps to "context". "Confirmed" is shown only when `Metadata.confirmed` is true (FLAGS P1-9). `Complete` and `Target.IncompleteEngines` go to `scan.dast`. `core/priority.py` needs a rule for `kind="dast"` (suggest a boost when confirmed).

### 3.4 Dedupe, lifecycle, exemptions
- Fingerprint: `sha256(rule-family | METHOD | path template | parameter)`; excludes the host.
- `Vulnerability.repo_scope_key = "dast:<target_id>"`; `project_stats_service.repo_key_resolver` needs a DAST branch or findings land under "Unlinked".
- New and reopened: `vulnerability_service.reconcile_scan` works unchanged.
- **Fixed** is weak evidence for DAST (incomplete scans, and FLAGS P1-10 recorded 22% fingerprint overlap between two runs). Use `detect_fixed=False` unless the report is `Complete`, the scan's `coverage_signature` equals or exceeds the one that last saw the vulnerability, and the vulnerability was also absent from the previous qualifying scan (new `Vulnerability.missed_scans` counter). Otherwise say why nothing was marked fixed.
- Exemptions: fingerprint AND target, key `(fingerprint, "dast:<target_id>")`; `accepted_exemptions()` must not return DAST rows to the SAST scanner. Recommend allowing false positives for DAST under the same admin-review toggle (product decision).

### 3.5 API
Portal (JWT), new `routers/dast.py`: targets CRUD, `POST /dast/targets/{id}/verify`, credentials PUT/DELETE, consent, `POST /projects/{id}/dast/scans`, `POST /scans/{id}/cancel`, artifacts list/download, share links, quota. Existing `GET /scans/{id}`, `/findings`, `/report` work for DAST with the new fields.
Worker (worker token), new `routers/dast_worker.py` with its own dependency `get_dast_worker_context`, never shared with JWT or API-key handlers: `claim`, `heartbeat`, artifact `PUT`, `complete`.
Public: `GET /dast/shared/{token}` for external reviewers.

## 4. Execution pipeline

### 4.1 Queue
- Reuse `Scan` and `core/job_queue.py` with a separate DAST service and capacity. Add an `extra_filter` argument to `claim_next` (cloud passes `{"scan_type": "cloud"}`, DAST `{"scan_type": "dast"}`); confirm `reap_stuck` is scoped by type.
- `services/dast_scan_service.py`: `claim_for_worker()` under `job_queue.drain_lock("dast_scan")`, checking concurrency, kill switch and target verification.
- The worker pulls; for option D the backend starts a Job execution when a scan is queued.
- Reaping: `dast_scan_timeout_seconds` (default 3,600) plus 10 minutes; heartbeat every 30 s; a reaped passive or standard scan is requeued once, an active scan fails.

### 4.2 Worker contract
- Claim response: `{scan_id, config, auth, limits, callback_token}` (single-scan, short-lived token).
- Invocation uses the config file only (never mix flags, FLAGS P1-8): `thinkshield-dast scan --config /work/cfg.json --auth-file /work/auth.json -o /work/report.json --evidence-dir /work/evidence --html-report /work/report.html --tools-dir /opt/thinkshield-dast/tools`. Never `--allow-private` or `--fail-on-incomplete`.
- Own process group, allow-listed env, wall timeout = config total + 10 minutes.

| Exit | Meaning | Portal result |
|---|---|---|
| 0 | No findings | Ingest, completed |
| 1 | Findings | Ingest, completed |
| 2 | Bad config, unreachable, auth failed, scope refusal; no report | Failed with the redacted stderr line; counts against quota |
| 3 | Every engine failed | Failed, `quota_exempt` |
| killed / timeout | OOM or wall timeout | Failed, `quota_exempt`, cause named |

Incomplete scans (`Complete: false`) complete with an "incomplete" badge and never mark anything fixed. Heartbeat response is `{cancel: bool}`; on cancel the worker kills the process group. Progress v1 is elapsed time; add `--progress-file` to the scanner later. Completion order: upload artifacts, then post the report; ingest stays idempotent per `scan_id`.

### 4.3 Image
- Separate worker image, never the backend image: `dast-worker/Dockerfile` in the portal repo plus a small stdlib-plus-`httpx` worker package.
- Build stage: install the scanner at a pinned git ref, run `thinkshield-dast tools install` (pins nuclei 3.11.1, templates v10.5.1, ZAP 2.17.0, Playwright 1.64.1), run `tools check` as a build gate, and run a smoke scan of the bundled `testbed/vulnapp` that must produce a known finding.
- Runtime: `python:3.12-slim-bookworm`, headless JRE, Chromium system libraries, non-root. No runtime downloads (nuclei `-duc -ni`, no ZAP addon updates).
- Stamp `DAST_BUILD_REF` and tool versions into the image; the worker reports them at claim.
- **coffinxp pack:** the upstream repo declares no licence. Baking it into an image is redistribution in a way an install-time fetch on a developer machine is not. Default to `--packs none` in the image until the user, with legal input, decides.

### 4.4 Health and operations
`dast_workers` rows; `/health` reports DAST enabled, worker last seen and build ref; `operations_service.QUEUES` gains `_Queue("dast_scan", ...)`; the admin page shows the worker's `peak_rss_mb` per scan; check the admin MCP `_safe_tool` strips `auth_encrypted`.

## 5. Evidence in Azure Blob Storage

### 5.1 Who uploads
Recommended for v1: the worker sends artifacts to the backend and the backend writes to Blob with its managed identity. A worker identity with write access could read or overwrite every project's evidence, and the worker processes hostile content. Artifacts are small (at most 25 screenshots plus two reports). If they grow, use a backend-minted, create-only, per-blob user-delegation SAS.

### 5.2 Account and layout
- Account: public blob access disabled, shared-key access disabled, TLS 1.2 minimum, soft delete 7 days, Microsoft-managed encryption at rest.
- Roles: backend identity gets `Storage Blob Data Contributor` on the container (and `Storage Blob Delegator` only if SAS is enabled) [VERIFY-AZURE].
- Container `dast-evidence`, keys by ids only: `p/{project_id}/s/{scan_id}/report.json`, `report.html`, `shots/{n}.png`. No hostnames, URLs or user names in keys.
- Backend-enforced caps: 5 MB per screenshot, 30 screenshots, 25 MB HTML, 5 MB JSON, 100 MB per scan; PNG magic-byte check; fixed name patterns.
- Request and response samples stay in Mongo on `Finding.http`; no HAR files.

### 5.3 Code
`backend/app/storage/` exists and is empty. Add an `EvidenceStore` protocol (`put`, `open_stream`, `delete_prefix`, `sas_url`) with Azure Blob (`azure-storage-blob` plus `DefaultAzureCredential`), local-directory and in-memory implementations. Empty `settings.azure_storage_account_url` means local (same convention as `azure_key_vault_url`); in production with DAST enabled an empty value refuses to boot. No test reaches Azure.

### 5.4 Access
- **Members:** stream through the backend with `require_member`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`. The HTML report is always `Content-Disposition: attachment` with `Content-Security-Policy: sandbox`.
- **External reviewers:** a portal share link rather than a raw SAS. `DastShareLink` stores the token sha256-hashed and carries it in the URL fragment (the `risk_acknowledgement_service` pattern). Created by owner or admin; default expiry 24 hours, maximum 7 days; scoped to one scan's chosen artifacts; screenshots off unless selected; revocable; download count cap; an audit row per use.
- **SAS** is an optional mode for large bundles (user-delegation, read-only, single blob, 15 minutes or less), off by default: it cannot be revoked individually, needs public network access to the account, and puts a signature in a query string.
- Never public containers, never account-key SAS.

### 5.5 Retention and cost
`WorkspaceSettings.dast_evidence_retention_days` (suggest 90; a project may only shorten it); a daily sweep deletes expired blobs and artifact rows while findings stay; a 400-day lifecycle rule is the backstop [VERIFY-AZURE]; project deletion and `data_management_service.purge` delete the `p/{project_id}/` prefix. Estimate 10 to 50 MB per scan, a few US dollars a month at 1,000 scans in hot LRS [VERIFY-AZURE: pricing]; Job compute dominates.

## 6. Frontend

Routes under `frontend/app/(dashboard)/`, API wrappers in `frontend/lib/api/`, Signal Room conventions, read `frontend/AGENTS.md` first.

| Screen | Data |
|---|---|
| Scan type choice (`scans/new`) | Code scan or DAST; DAST hidden when `dast_enabled` is false |
| Target setup and verification | Origin, label, environment; challenge token for both methods; "check now" result; consent text and version; write-only credentials form; scope excludes; rate limit; screenshots switch |
| DAST scan creation | Verified target picker; profile descriptions with measured request ranges; active disabled with a reason for collaborators; quota remaining; source IP |
| Scan detail (DAST variant) | Status, stage, elapsed time; incomplete banner naming engines; findings table (severity, rule, method and path, parameter, engines, confirmed); finding drawer with request, response, curl, screenshot; evidence gallery with proof or context badge; downloads; share links panel; cancel |
| Project DAST tab | Targets with verification state and expiry; last scan per target; open DAST vulnerabilities by severity; quota |
| Vulnerabilities | `kind` filter gains DAST; detail shows target and HTTP evidence |
| Admin operations and control panel | DAST queue, worker last seen and versions; kill switch, active toggle, concurrency, monthly default, rps ceiling, retention |

Pass `ScanStatusBadge scanId=...` on every new DAST list. Notification events to add: `dast.scan_incomplete` (project), `dast.verification_expiring` (project), `dast.active_scan_started` (admin), `dast.worker_unhealthy` (admin), `dast.share_link_created` (admin). Reuse `scan.completed` and `scan.failed` with the scan type in the payload.

## 7. Rollout

Every phase ends with the browser QA gate from `CLAUDE.md` and a Notion tracker update.

| Phase | Scope | Acceptance |
|---|---|---|
| 0. Prerequisites | Ticket 27 env allow-list; `claim_next` type filter; read the live ACA config; reconcile scanner `FLAGS.md` with code (P1-1, P1-2, P1-12); licence decision | A queued `scan_type="dast"` row is never claimed by the cloud drainer; scanner subprocess env holds no portal secret; written answers to 7.4 |
| 1. Thin slice | Target, verification, consent; passive anonymous scan; worker loop as a local process; local evidence store; ingest; findings on the scan page | Passive scan of the verified local testbed completes with findings and one screenshot; unverified target gets 409; owner and collaborator tested in the browser |
| 2. Blob and evidence | Blob store, artifact endpoints, gallery, downloads, retention sweep, share links | Non-member gets 404 on an artifact; HTML report downloads and does not render; expired or revoked link refused; sweep deletes blobs |
| 3. Profiles and controls | Standard and active, roles, quotas, rps ceiling, kill switch, cancel, operations view, notifications, progress file | Collaborator refused active with a readable message; kill switch stops a running scan within one heartbeat; cancel kills the process tree; quota 409 renders as a toast |
| 4. Lifecycle | Scope key, reconcile rules, exemptions, project DAST tab, vulnerability filters | Incomplete scan marks nothing fixed; two complete misses mark fixed; accepted risk on target A does not suppress target B; SAST exemptions unaffected |
| 5. Authenticated | Credentials, auth file, login failure handling | Scanner auth benchmark runs pass first; credentials absent from argv, logs, report and API responses (canary grep tests) |
| 6. Production placement | Sidecar or Job per 1.3, egress rules, fixed outbound IP, image pipeline | Scan survives a portal deploy (Job) or is requeued once (sidecar); worker cannot reach a private address or the metadata range (negative test from inside the container) |

Tests needing no network: fixture DAST report ingest through `GoReportIn`; the mapping table; fixed and exemption rules; queue claim isolation; the worker contract with a fake scanner executable per exit code; the evidence store against the in-memory implementation; verification with an injected resolver and fetcher; upload caps; share-link expiry; config generation never emitting `allow_private: true`.

Risks: a scan from our IP harms a third party if verification is bypassed or DNS changes; screenshots may carry personal data or tokens with masking unverified (P1-14); nuclei non-determinism makes "fixed" unreliable (P1-10); a blocked target can read as a clean scan (P1-4, confirm `probe_health` covers it); image size and cold start are unmeasured on Azure.

### 7.4 Open questions for the user
1. What are the live app's CPU, memory, plan type, environment type and revision mode?
2. Is a second resource in the same environment (the Job) acceptable as "same deployment", or must it be literally one Container App?
3. coffinxp pack: bake it into the image, or ship `--packs none`?
4. May internal or private targets ever be scanned? (Different network design; out of scope here.)
5. Should false positives be allowed for DAST findings?
6. Is an admin "attested ownership" override wanted?
7. Should external sharing of screenshots be possible at all?
8. Who approves the consent wording?

## 8. Effort and work items

Rough days for one engineer, excluding review and Azure provisioning lead time: phase 0 2 to 3, phase 1 8 to 10, phase 2 4 to 5, phase 3 5 to 6, phase 4 4 to 5, phase 5 4 to 5 (plus the scanner fix), phase 6 4 to 6. Total 31 to 40 days.

**SIMPLE (Sonnet can build):** `claim_next` `extra_filter`; env allow-list in `_run_sync`; `GoHttpIn`, `GoTargetIn` and the field additions; target, artifact, share-link and worker documents with CRUD routers; `EvidenceStore` local and in-memory stores; quota service (copy of `cloud_scan_quota_service`); operations queue entry; notification catalog entries; audit rows; frontend wrappers, schemas, forms, tables, gallery, control-panel fields; scanner `--progress-file`.

**HARD (senior decision named):** placement (sidecar versus Job, after the live config is known); worker trust boundary (backend-mediated uploads versus worker identity on Blob); "fixed" semantics; exemption key and false positives for DAST; cancellation representation (new `cancelled` status versus `failed` plus fields); verification policy; external sharing and whether screenshots may leave; egress design and fixed outbound IP; priority scoring for DAST findings; licence position on template packs; retry policy for scans killed mid-run.

**TESTABLE-BY (Haiku):** fixture-driven ingest mapping tests; exit-code tests with a fake executable; upload cap and name-pattern tests; role matrix tests for every endpoint in 3.5; canary-credential grep tests; config-generation property test; share-link expiry and revocation tests; retention sweep test; queue isolation test; frontend unit tests for the new API wrappers.
