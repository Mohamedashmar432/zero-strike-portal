# DAST portal integration, V3 (temporary plan)

Status: temporary plan, 16 Nov 2026, produced by a Fable planning pass over the code. To be implemented after the SAST code-hardening branch is merged. Treat as a proposal; where it disagrees with the code, the code wins. Supersedes the drafts `DAST_PORTAL_INTEGRATION.md` and `DAST_PORTAL_INTEGRATION_V2.md` for phase 1. Phase 2 follows `SCAN_ISOLATION_ACA_JOBS_PLAN.md`.

Phase 1 runs DAST inside the existing backend container (no new Azure resources). Phase 2 moves it to a dedicated Container Apps Job environment as a runner swap.

## 1. Phase 1 design

**Data model: reuse `Scan` with `scan_type="dast"`, plus one new `DastTarget` document.** `Finding` and `Report` key on `scan_id`, `Vulnerability` on `(project_id, repo_scope_key, fingerprint)`, and reviews hang off `Vulnerability`. The scanner's report already uses `GoReportIn` keys (`Kind: "dast"`), so a separate `DastScan` would duplicate lists, lifecycle and review. Reuse needs four fixes, which ship before any DAST row exists:

- **Queue mis-claim.** `core/job_queue.py: claim_next` filters only `{"status": "queued"}` and `run_cloud_scan` returns silently for non-cloud rows, stranding them `running`. Add `extra_filter` to `claim_next` and `reap_stuck`; cloud passes `{"scan_type": "cloud"}`.
- **Kind is dropped.** `_map_finding` sets `kind=None` for anything outside `_KINDS`. Add `"dast"` there and to the `Finding.kind` and `Vulnerability.current_kind` literals, `compliance_catalog.FINDING_KINDS` and the PDF kind labels.
- **Scope key.** `project_stats_service.repo_key_resolver` would put DAST in the unlinked bucket, where `reconcile_scan` treats an empty scan as full coverage, so a clean DAST run would mark every unlinked SAST vulnerability fixed. Add `Scan.dast_target_id` and resolve it to `dast:<target_id>` first.
- **Fixed detection.** Pass `detect_fixed=report.Complete`; an incomplete run proves nothing.

**Trigger.** New `routers/dast.py`: `POST /projects/{id}/dast/scans {target_id, profile}`. Do not overload `create_scan`, which is repo-shaped.

**Queue.** New `services/dast_queue_service.py` on the same primitives, with `drain_lock("dast_scan")`, its own `poll_loop` in `main.py`, and a fifth `_Queue("dast_scan", ..., {"scan_type": "dast"})` in `operations_service.QUEUES`. It does not consume `max_concurrent_cloud_scans`. `drain_lock` is per-process, so enforce "one DAST run" with a Mongo lease like `AdvisoryWatchState.lease_owner/lease_until`, extended by the heartbeat.

**Invocation.** `thinkshield-dast scan --config <wd>/cfg.json -o <wd>/report.json --tools-dir <dir>`.
- The portal writes the config: `allow_private: false`, profile, `rate_limit_rps`, `timeouts.total_seconds`.
- The report is read from the file, not stdout.
- Exit 0 or 1 ingests; 2 fails with the redacted stderr tail; 3 or a kill fails with `quota_exempt`.
- It needs its own runner, not `_run_sync`: the POSIX `_kill_tree` kills only the direct child, which would orphan Chromium, the JVM and nuclei. Use `start_new_session=True` and `os.killpg`.
- Pass an allowlisted `env`; the scanner scrubs its engines' env, not its own.

**Ingestion.** `report_ingestion_service.ingest()` stays the single point, branching on `scan.scan_type == "dast"`:
- Add `GoHttpIn`, `complete` and `target` to `schemas/report.py` and `Finding.http`.
- Run `secret_redaction.redact` over `Http.*` and URL query values; the scanner's `_scrub_finding` does not redact `f.url`.
- Skip `enqueue_auto_audit`.
- `Location.File` is `"<METHOD> <path template>"` with no line.

**Fingerprints and exemptions.** The fingerprint is `sha256(rule|METHOD|path template|parameter)`, host excluded. `accepted_exemptions(project_id, repo_scope_key)` and the fingerprint-and-file rule work unchanged, with the file being the method and path. The target scope key keeps DAST rows out of the SAST CI response.

**UI.** A project "DAST targets" card (add, verify, run), DAST rows in the scan list, and an HTTP evidence panel plus an "incomplete" badge on the scan detail page.

## 2. Backend image impact

A Dockerfile stage is not a new Azure resource.

- **Install.** The scanner goes in its own venv (`/opt/thinkshield-dast`) so its pins (playwright 1.64.1, schemathesis 4.33.1, cryptography) never meet the backend's. Add `default-jre-headless`, Chromium with system libraries, and `tools install --packs none` (nuclei 3.11.1, templates v10.5.1, ZAP 2.17.0).
- **Size.** Measured baked tools with `--packs none`: about 534 MB (nuclei 139, templates 86, ZAP 309). With Chromium, the JRE and the venv, growth is roughly 1.2 to 1.6 GB uncompressed; the exact figure comes from the Linux build.
- **Load.** The Juice Shop benchmark shows peak RSS of 578 to 825 MB and 101 to 263 CPU-seconds over 187 to 1,576 s.
- **Risks.**
  - Attack tooling runs under the same uid as `MONGODB_URI` and `JWT_SECRET`.
  - Every deploy or scale-in kills a 3 to 26 minute run.
  - Scan CPU competes with the API and feeds autoscale.
  - Chromium's sandbox may not start as uid 10001.

**Phase 1 limits:**
- One DAST run fleet-wide, and one live scan per target (409).
- Anonymous, `passive` and `standard` profiles only; 10 rps.
- Scanner total timeout 1,800 s, portal kill at +120 s.
- A psutil watchdog kills the tree above 1.5 GB RSS.
- No `--evidence-dir`, so no screenshots.
- Never `--allow-private`.
- Kill switch `WorkspaceSettings.dast_enabled`, default off.
- The URL is vetted with `core/repo_url.resolve_vetted_ips` at target creation and at claim.

## 3. Authorization and safety

**Ownership proof.** `DastTarget(project_id, origin, token_hash, verified_at, verified_by, expires_at)`, unique on `(project_id, origin)`. The owner serves the token at `https://<host>/.well-known/thinkshield-verify.txt`. The portal fetches it with httpx: no redirects, connection pinned to the vetted IP, 5 s, 4 KB cap. It binds to the exact origin, expires after 90 days and is re-checked at claim. DNS TXT is deferred (no DNS library in `pyproject.toml`).

**Who.** `require_owner_or_admin` adds, verifies and (in phase 1) triggers; members only view.

**Audit rows** via `audit_service.record`: target added, verification succeeded or failed, scan started (user), scan completed, failed or killed (`actor_type="system"`), kill switch changed.

## 4. Phase 2 migration

Build the seam now:
- `DastJobSpec`: a pure, JSON-serializable config.
- `dast_runner.execute(spec, workdir) -> (exit_code, report_bytes, stderr_tail)`: no Mongo and no `settings` beyond paths.
- Ingestion as a separate step.
- `settings.dast_execution_mode = local | job`.

Phase 2 then adds the claim endpoint from the isolation plan, returning the same spec. A worker entrypoint calls the same `execute` and posts the report; a launcher starts it. The lease becomes the job cap and the DAST tooling leaves the API image. Heartbeat and stage writes stay in the caller, never in `execute`.

## 5. Work breakdown (one engineer, about 13.5 days)

| # | Task | Days | Proving test |
|---|---|---|---|
| 1 | `extra_filter` on `claim_next` and `reap_stuck` | 0.5 | A queued DAST scan is not claimed by `scan_queue_service.drain_queue` |
| 2 | Model, schema and kind additions | 1 | Scanner fixture `bench/out/vulnapp_standard_anon.json` ingests as `kind="dast"` with `http` populated |
| 3 | `DastTarget`, verification, audit | 2 | Verify fails on a private-resolving host and on a missing token; passes with a stubbed fetch |
| 4 | `DastJobSpec`, `execute`, group kill, watchdog, scrubbed env | 2 | A fake scanner that spawns a sleeping child is killed as a group and the scan fails with the timeout message |
| 5 | Queue service, lease, poll loop, operations entry | 1 | Two queued DAST scans leave exactly one running |
| 6 | Ingest branches | 1.5 | An empty DAST scan leaves unlinked SAST vulnerabilities open; an accepted risk suppresses only on the same target |
| 7 | `routers/dast.py`, kill switch | 1 | Unverified target returns 409; member trigger returns 403 |
| 8 | Dockerfile stage with build-time smoke scan of `testbed/vulnapp` | 1.5 | The image build fails when the known finding is absent |
| 9 | Frontend | 2 | Browser QA as admin and member, asserted on the wire |
| 10 | Staging run against a verified test target | 1 | Peak container memory and API p95 recorded during a standard run |

**Blocked on the scanner repo:**
- Task 8 needs a tagged scanner ref. The scanner tree had 18 modified files at version 0.1.0, and `install.sh` has never been run on Linux.
- Task 10 needs the Juice Shop benchmark accepted; recall was 6 to 9 of 25.

**Not blocking phase 1:** login detection (authenticated scans only), the screenshot replay bug and proof screenshots (evidence only).

## 6. Open questions

1. Is production really 1 to 10 autoscaled replicas at 2 vCPU / 4 Gi, and is it acceptable that deploys and scale-in kill DAST runs in phase 1?
2. In phase 1, do portal admins only trigger, or project owners too?
3. Which scanner ref is pinned, can the image build reach that repo, and is the unlicensed coffinxp pack excluded?
4. Is the well-known file check sufficient, or do customers need DNS TXT from day one?
5. In phase 2, does the worker use the same image with a different command (isolation plan) or a separate image?
