# DAST portal integration v2: isolated workers, capacity and resources

Status: design addendum, 2026-11-16, planned with Fable 5.5 from the live production configuration (read-only `az` access) and a read of the code. It supersedes sections 1.2, 1.3, 2.6, 4.1, 4.2 and phase 6 of `DAST_PORTAL_INTEGRATION.md` where they conflict. Nothing here is built.
Tags: [VERIFY-AZURE] = platform limit or behaviour recalled from memory, confirm in current docs or with the Azure admin. [VERIFY-CODE] = inferred, not traced end to end.

## V2.0 What changed since v1

Live production facts (resource group `Security-and-Compliance`, South India):
- `tb-sast-be`: 2.0 vCPU, 4 Gi, 8 Gi ephemeral, single revision mode, min 1 / max 10 replicas, scale rules cpu 80, memory 80, http 10. `MAX_CONCURRENT_CLOUD_SCANS=3`, `SCAN_TIMEOUT_SECONDS=900`, clones in `/tmp/zs-clones`. The SAST scanner runs as a subprocess inside this container.
- `tb-sast-fe`: 0.25 vCPU, 0.5 Gi, min 1 / max 10.
- One environment, `tb-security-compliance-env`: Consumption profile only, **no VNet**, shared with unrelated apps (`tb-ciso*`, `ai-tracker`, `tb-visitor*`). The only storage account in the group belongs to another app.
- 7-day metrics for `tb-sast-be` (max per 12 h): working set 0.48 to 1.30 GB (peak 32% of 4 Gi); CPU reached about 2.06 cores, the full limit, in 6 of 14 windows; replicas peaked at 3; restarts 0.
- Delivery: GitHub `zero-strike-portal` is the source of truth; the Azure DevOps mirror `tb-SAST-portal` holds `azure-pipeline-be.yml` (build and push to `tbcisoacr`, then `az containerapp update --cpu 2.0 --memory 4.0Gi --min-replicas 1 --max-replicas 10`). No bicep or terraform exists.

Consequences:
1. **Production runs 2 to 3 backend replicas and the queue is only exact on one.** `core/job_queue.py: drain_lock` is an `asyncio.Lock` per process; `scan_queue_service._capacity()` counts running scans in Mongo then claims, so the read and write are not atomic across replicas. `claim_next` itself cannot double-claim (one atomic `find_one_and_update`).
2. **CPU is the constraint, not memory.** One scan runs 2 scanner workers and can use about 2 cores, so one scan saturates a replica.
3. **The sidecar fallback (v1 option B) is withdrawn.** With CPU autoscaling to 10 replicas every replica would carry a sidecar, scan CPU would feed scale metrics, and scale-in would kill scans.
4. **No VNet means no egress control and no fixed outbound IP** in the current environment.
5. **SAST gets the same isolation as DAST** through one unified worker mechanism (Notion tickets 27 and 28).

Code facts verified:
- A DAST row would be mis-claimed by the cloud drainer: `claim_next` has no type filter, and `run_cloud_scan` returns silently on `scan_type != "cloud"`, leaving a running row until reaped.
- `reap_stuck_scans` is not type-scoped. The reap window is 900 x 3 = 2,700 s with `max_attempts = 1`.
- A killed cloud scan cannot be retried, because the plaintext repo token lives only in the claiming process.
- The scanner subprocess inherits portal secrets (ticket 27).
- `lifespan` cancels the poll loops only, so an in-flight scan is left running until the reaper.
- The scanner binary stays in the backend image after SAST moves, because rule validation and auto-fix apply call it in-process.

## V2.1 Placement, validated

**Verdict:** one ACA Job execution per scan is the only recommended placement, for SAST and for DAST. A Job does not need a VNet. What the current environment cannot give is network-level egress control and a stable source IP.

Job behaviour in a Consumption, no-VNet environment [VERIFY-AZURE for all]: manual-trigger Jobs are supported; 4 vCPU / 8 Gi per replica ceiling; memory at 2 Gi per vCPU; ephemeral 4 Gi at 1 vCPU and 8 Gi above; `replicaTimeout` configurable; use `replicaRetryLimit 0`, `parallelism 1`, `replicaCompletionCount 1`; per-execution template overrides at start; concurrency bounded by the environment core quota (believed 100 cores); logs go to `tb-security-compliance-law`; no ingress, so workers pull; no NSG, UDR or firewall without a VNet; outbound IPs not guaranteed stable and shared with every app in the environment.

**Real isolation gap:** apps in one environment share an internal network. A DAST worker there sits beside other apps, and nuclei, ZAP and Chromium resolve DNS themselves, so the scanner's scope guard is not backed by a network control. SAST Jobs are fine in the existing environment (git is pinned to the vetted IP with redirects disabled). DAST in the existing environment is acceptable only for passive and standard profiles on ownership-verified targets with the kill switch available. Active scans, the published source IP and external-tenant use wait for a dedicated environment.

**New VNet-integrated environment:** needed for egress deny rules and a fixed IP, not needed on day one. A VNet cannot be added to the existing environment in place [VERIFY-AZURE]. The two apps do **not** have to migrate: workers reach the backend over its public HTTPS ingress, so only the Jobs move. Cost of a Jobs-only environment: VNet, subnet (at least /27, delegated to `Microsoft.App/environments`) and NSG are free; a NAT gateway plus a static public IP is about USD 35 to 45 a month; about 1 admin day to create and 0.5 engineer day to repoint settings.

| Step | Placement | Needs from Azure |
|---|---|---|
| Phase 0 | In-process, hardened (V2.3) | Nothing |
| Phase 2 | SAST Job `tb-sast-scan-job` in the existing environment | Job, pull identity, role assignment |
| Phase 3 | DAST Job `tb-sast-dast-job` in the existing environment, passive and standard only | Job, storage account, role assignments |
| Phase 5 | Both Jobs recreated in `tb-sast-jobs-env` (VNet, NSG, NAT); active DAST and the source IP unlock | New environment and network resources |

Rejected: the sidecar; a long-running worker app (always-on cost, filesystem shared across tenants); an event-driven Job with a KEDA queue scaler (extra resource and credentials, loses the per-execution claim token).

## V2.2 Unified worker contract (SAST and DAST)

- One Python package `worker/thinkshield_worker/` with `sast` and `dast` adapters, standard library plus `httpx`, never importing `app.*`. One `worker/Dockerfile` with two targets: `sast-worker` (Go scanner, git, worker; about 0.3 GB) and `dast-worker` (about 2 GB). Attack tooling never shares an image or execution with a repo token. Two Jobs, because image, size, timeout and risk differ.
- The worker holds no Mongo URI, JWT secret, encryption key, Key Vault role or Storage role. It receives a single-use claim token (10-minute TTL) and, after claiming, a per-scan session token.
- Shared helpers (`core/repo_url.py`, `core/git_ref.py`, the clone command builder and `git_hardening_entries`, `_run_sync` and `_kill_tree`, `workdir_hygiene`) move into a small `runner` package imported by both backend and worker. This is the one refactor with regression risk.

Protocol (contract v1), in `routers/worker.py` under `/api/v1/worker` with its own `get_worker_context` dependency:

| Step | Call | Notes |
|---|---|---|
| Dispatch | Backend starts an execution with env `TS_WORKER_API`, `TS_SCAN_ID`, `TS_CLAIM_TOKEN`, `TS_KIND` | Env is visible in ARM execution history, so it carries only the single-use token, never a repo token or target credential |
| Claim | `POST /worker/claim` | One atomic `find_one_and_update` on the claim-token hash; unsets the hash and `repo_token`; returns `{spec, secrets, limits, session_token, heartbeat_seconds}` |
| Heartbeat | `POST /worker/scans/{id}/heartbeat` | Sets stage and `updated_at`; returns `{cancel}`, which also carries the kill switch |
| Artifact | `PUT /worker/scans/{id}/artifacts/{name}` | DAST only; caps per v1 section 5.2 |
| Complete | `POST /worker/scans/{id}/complete` | gzip report plus exit code, commit, `custom_rules_ran` |
| Fail | `POST /worker/scans/{id}/fail` | Enum code; `detail` length-capped and passed through `secret_redaction.redact` |

SAST spec: repo URL, branch, scan options, exclude dirs, inline custom rules, worker count, timeouts, clone size cap; secrets `{repo_token, auth_scheme}`. The worker re-validates the URL and re-resolves and pins the address itself. DAST spec: config and limits; secrets `{auth}`. A compromised worker can affect only its own scan, and its report passes the same `GoReportIn` validation as a CI upload. Report size: 200 MB decompressed cap on the endpoint; stage in Blob with a create-only SAS only if ingress limits bite [VERIFY-AZURE].

Launcher: a `JobLauncher` protocol (`start`, `status`, `stop`) with `InProcessRunner` (today's path, rollback switch, SAST only), `LocalProcessLauncher` (dev default), `DockerLauncher` and `AcaJobLauncher` (production, ARM `jobs/start` with the backend's identity), selected by `SCAN_EXECUTION_MODE` and `DAST_EXECUTION_MODE`. In production, `aca_job` with a missing Job ID or `WORKER_API_PUBLIC_URL` refuses to boot.

Service changes:
- `core/job_queue.py` gains `claim_next(extra_filter)`, `reap_stuck(extra_filter)` and `mongo_lease(queue, ttl)` (the atomic-lease pattern already used by `AdvisoryWatchState`), taken by every drain after the process lock. That makes all four queue caps exact across replicas.
- `scan_queue_service` becomes a dispatcher: capacity under the lease, claim with `{"scan_type": "cloud"}`, mint the claim token, `launcher.start`; on a start failure the row reverts to queued with backoff.
- `cloud_scan_service` splits into `build_sast_spec`, the shared runner helpers, and `run_cloud_scan` kept as the in-process runner.
- `report_ingestion_service.ingest()` is unchanged for SAST; for DAST it skips path normalisation and maps `Http` and `Target`.
- New `dast_scan_service` with its own lease and cap.
- `models/scan.py` gains `"dast"`, `claim_token_hash`, `claim_token_expires_at`, `worker_session_hash`, `execution_ref`, `dispatch_attempts` and stages `waiting_worker` and `uploading`; `max_attempts = 2` becomes safe because the token survives until claim.
- Ticket 27 stays as phase 0, because remediation apply and rule validation keep an in-process scanner (moving them to a job kind is T15, deferred).

## V2.3 Capacity and coexistence

### Today, one replica (2.0 vCPU, 4 Gi, 8 Gi disk, cap 3, 2 scanner workers per scan, clone and scan timeouts 900 s each, clone cap 2 GB)

| Resource | Arithmetic | Scans per replica |
|---|---|---|
| CPU | A scan runs 2 workers and can use about 2 cores; 2.0 / 2 | **1 at full speed.** With 3 claimed, 6 runnable threads on 2 cores: each scan about 3x slower against a fixed 900 s timeout, and the API shares the same cores |
| Memory | Idle about 0.48 GB, observed peak 1.30 GB, so scans added at most about 0.8 GB; (4.0 - 0.5 - 0.5) / 0.4 to 0.8 GB | About 4 to 7 typical scans; not the limit (a very large repo is unbounded) |
| Ephemeral disk | 3 clones x 2 GB = 6 GB plus one remediation clone up to 2 GB = 8 GB; preflight checks free space per clone, not the sum | 3 worst-case scans plus one auto-fix apply reach the limit; exceeding it evicts the replica [VERIFY-AZURE] |

### Today, fleet-wide
- The cap counts across all replicas, so nominal concurrency is 3 however many replicas exist. Scale-out does not spread scans: a running scan cannot move, and the replica that handled the create request drains first.
- Overshoot: with R replicas draining at once and nothing running, each sees capacity 3 and claims 3. Worst case is `R x cap`: 9 at the observed peak of 3 replicas and 30 at the maximum of 10. The same overshoot applies to the other three queues; remediation (cap 1) is the costly one.

### Today, crash and loss risks

| Risk | Effect | Likelihood |
|---|---|---|
| Scale-in kills a scan (replica removed after the 300 s cooldown; default 30 s grace) | Scan sits running for 45 minutes, then fails "worker crashed", `quota_exempt`, no retry | High: replicas move between 1 and 3 most days |
| Deploy kills scans (single revision mode) | Same 45-minute stall for every in-flight scan | Every deploy during a scan |
| Cap overshoot | CPU starvation, 900 s timeouts, disk pressure | Medium, after bursts and Repo Sync |
| Timeouts from CPU starvation | Customer-visible "too large" failure that counts against quota | Medium |
| Disk exhaustion or OOM | Replica lost with all its scans | Low |
| Operations page shows only the answering replica's CPU and memory | Wrong tuning decisions | Certain with more than one replica |
| Scans drive HTTP and CPU autoscale | Up to 10 x 2 vCPU billed for work extra replicas cannot take | Observed (2 to 3 replicas) |

### Phase 0 settings (in-process, hardened)

| Setting | Value | Reason |
|---|---|---|
| Queue lease on all four drains | on | Exact caps across replicas |
| `MAX_CONCURRENT_CLOUD_SCANS` | 3, now exact | Fleet cap |
| New `MAX_CLOUD_SCANS_PER_REPLICA` | 1 | A replica has 2 cores and a scan uses 2; makes scale-out useful (counted from `_in_flight`) |
| `SCANNER_MAX_WORKERS` | 2, set explicitly in the pipeline | Matches the vCPU count |
| Graceful shutdown | On SIGTERM stop claiming, kill scanner trees, fail in-flight scans at once with a plain message and `quota_exempt` | A 45-minute stall becomes an immediate honest failure |
| Scale rules | unchanged in phase 0 | The CPU rule is what brings a second replica for the second scan |

Result: 3 scans fleet-wide at full speed when 3 replicas exist, no overshoot, no 45-minute stalls. Scale-in can still kill a scan; only Jobs remove that.

### Proposed design: per-execution sizing

| Kind | CPU / memory / disk | Arithmetic |
|---|---|---|
| SAST | 2.0 vCPU / 4 Gi / 8 Gi | Identical to a whole backend replica today, now dedicated to one scan |
| DAST passive and standard | 1.0 vCPU / 2 Gi / 4 Gi | Peak RSS 1,156 MB of 2,048 MB is 56%; mean CPU 0.13 to 0.55 core across benchmark runs (for example 231.5 / 1,576 = 0.15; 101.45 / 187 = 0.54); throttling only slows a scan, memory is what kills |
| DAST active (phase 5) | 2.0 vCPU / 4 Gi via start override | Headroom for active scanning |

Raise DAST to 1.5 vCPU / 3 Gi if worker-reported `peak_rss_mb` exceeds 1,500 or any execution is OOM-killed. The benchmark numbers come from WSL Docker, not Azure.

### Proposed design: concurrency, quota, cost

| Setting | Value | Arithmetic |
|---|---|---|
| `MAX_CONCURRENT_CLOUD_SCANS` | 3 | 3 x 2.0 = 6 vCPU, 12 Gi |
| `MAX_CONCURRENT_DAST_SCANS` | 1 for two weeks, then 2 | 2 x 1.0 = 2 vCPU, 4 Gi; one live scan per target |
| Peak Job demand | 8 vCPU / 16 Gi | Against a believed 100-core environment quota [VERIFY-AZURE] |
| Backend ceiling in the environment | Now 10 x 2.0 + 10 x 0.25 = 22.5 cores; after retune 3 x 2.0 = 6 | Ask the admin for current core usage |
| SAST throughput | 3 slots x 3,600 / (180 s + about 45 s cold start) | About 48 scans an hour (the 180 s is the queue's default estimate, not a measurement) |
| DAST throughput | 2 slots x 3,600 / (600 to 1,500 s) | About 5 to 12 scans an hour |
| Queue caps | `MAX_QUEUED_CLOUD_SCANS=50`, `MAX_QUEUED_DAST_SCANS=20`; beyond that a 429 with a readable message | The existing 409 for a live scan of the same repo and branch, and the monthly quota of 30 per project, already bound depth |

Cost (rates assumed at about USD 0.000024 per vCPU-second and 0.000003 per GiB-second [VERIFY-AZURE]): a 225 s SAST execution is about USD 0.0135 (1,000 scans a month about USD 14); a 1,500 s DAST execution is about USD 0.045 (200 a month about USD 9). One always-on backend replica at 2 vCPU / 4 Gi costs about USD 156 a month, so removing one scan-driven extra replica pays for the Jobs several times over.

### Timeouts, reaping, backpressure

| Item | SAST | DAST |
|---|---|---|
| Worker internal budget | Clone 900 s + scan 900 s + upload 300 s | Scanner total 3,600 s + 600 s grace + upload 300 s |
| Job `replicaTimeout` | 2,400 s | 4,500 s |
| `replicaRetryLimit` | 0 (claim token is single-use) | 0 |
| Claim deadline after dispatch | 300 s | 420 s (2 GB image pull) |
| Heartbeat | 30 s | 30 s |
| Reap rule | No heartbeat for 150 s and `launcher.status` not running, or wall time over `replicaTimeout + 120 s` | Same |
| Retry on reap | Requeue once (`max_attempts = 2`), then fail `quota_exempt` | Passive and standard requeue once; active never |

Degrading to queueing instead of crashing:
1. Capacity full: scans wait in Mongo as queued, with the position tag.
2. Queue full: a 429 at creation.
3. A failed start call returns the row to queued with backoff 15, 30, 60, 120, 240 s; after 5 attempts it fails `quota_exempt` and notifies admins (`worker.dispatch_failed`); after 3 consecutive failures the dispatcher pauses 2 minutes.
4. A worker that never claims is stopped and requeued once.
5. A dead worker is reaped within about 150 s instead of 45 minutes.
6. A backend down or mid-deploy is ridden out by worker retries for 10 minutes, because all state is in Mongo.
7. Cancel and the kill switch arrive in the next heartbeat and the worker kills its process group.

### Backend sizing once scans leave
After phase 2 and two weeks of metrics: remove the cpu and memory scale rules, keep http at 30 concurrent requests, max replicas 3, and resize to 1.0 vCPU / 2 Gi if p95 CPU is under 50% and working set under 1.2 GB. Pin the flags in `azure-pipeline-be.yml` (whether a scale-rule update replaces the full set is [VERIFY-AZURE]).

### Does SAST slow DAST, and the reverse

| Model | SAST running, effect on DAST | DAST running, effect on SAST |
|---|---|---|
| (a) In-process | Severe: the scanner takes both cores; DAST engines stall and time out | Moderate: pushes scans toward the 900 s timeout; API latency rises with either; a deploy or scale-in kills both |
| (b) Sidecar (withdrawn) | Little direct stealing, but shared lifecycle, disk and scale metrics; scale-in kills the DAST scan | DAST CPU triggers scale-out |
| (c) Separate Jobs | None: each execution has its own CPU, memory and disk | None. Shared points are only the environment core quota (8 of a believed 100), report ingest on the backend and Mongo; in the existing environment also the shared outbound addresses |

In (c) the queues are independent: a full SAST queue never delays a DAST dispatch.

## V2.4 New Azure resources (region South India, RG `Security-and-Compliance`)

The developer has read-only `az` access, so "admin" is the Azure administrator.

| # | Resource or permission | Proposed name | Purpose | Phase | Created by | Cost |
|---|---|---|---|---|---|---|
| 1 | ACR repository | `sast-worker` in `tbcisoacr` | SAST worker image | 2 | Pipeline | Storage |
| 2 | ACR repository | `dast-worker` in `tbcisoacr` | DAST worker image (about 2 GB per tag) | 3 | Pipeline | Storage; tag retention |
| 3 | User-assigned identity | `tb-sast-worker-pull-id` | ACR pull for both Jobs, hidden from the containers | 2 | Admin | Free |
| 4 | Role assignment | `AcrPull` for #3 on `tbcisoacr` | Image pull; it can pull every repository in the shared registry, so it must not be visible in the container (alternative: a repository-scoped ACR token) [VERIFY-AZURE] | 2 | Admin | Free |
| 5 | Container Apps Job | `tb-sast-scan-job` | SAST executions: manual trigger, 2.0 vCPU / 4 Gi, timeout 2,400 s, retry 0, no secrets | 2 | Admin or pipeline from checked-in YAML | Per use |
| 6 | Container Apps Job | `tb-sast-dast-job` | DAST executions: 1.0 vCPU / 2 Gi, timeout 4,500 s, retry 0 | 3 | Same | Per use |
| 7 | Role assignment | `Container Apps Jobs Operator` for the `tb-sast-be` identity, scoped to each Job | Start, stop, read executions; else a custom role with `jobs/read`, `jobs/start/action`, `jobs/stop/action`, `jobs/executions/read` [VERIFY-AZURE] | 2, 3 | Admin | Free |
| 8 | Storage account | `tbsastevidence` (StorageV2, Standard LRS, hot) | DAST evidence; not `tbcompliancestorage`; public blob access off, shared-key off, TLS 1.2 minimum, soft delete 7 days | 3 | Admin | Low |
| 9 | Blob container | `dast-evidence` | Layout per v1 section 5.2 | 3 | Admin | Included |
| 10 | Lifecycle rule | `dast-evidence-backstop` | Delete blobs older than 400 days (the portal sweep is the real retention) | 3 | Admin | Free |
| 11 | Role assignment | `Storage Blob Data Contributor` for the `tb-sast-be` identity, scoped to container #9 | Backend reads and writes evidence; the worker gets no storage role | 3 | Admin | Free |
| 12 | Role assignment (optional) | `Storage Blob Delegator` on #8 | Only if SAS downloads are ever enabled | Later | Admin | Free |
| 13 | Pipeline definition | `azure-pipeline-worker.yml` in `tb-SAST-portal` | Build, push, update Job image, smoke test | 2 | Developer writes; a DevOps project admin registers it | Build minutes |
| 14 | Service-connection rights | `TB-CISO-Connection` and the subscription connection | Push to the new repositories; create and update Jobs and start executions in the RG | 2 | Admin to confirm | Free |
| 15 | Backend settings | `SCAN_EXECUTION_MODE`, `DAST_EXECUTION_MODE`, `ACA_SAST_JOB_ID`, `ACA_DAST_JOB_ID`, `WORKER_API_PUBLIC_URL`, `AZURE_STORAGE_ACCOUNT_URL`, `MAX_CONCURRENT_DAST_SCANS`, `MAX_CLOUD_SCANS_PER_REPLICA`, `SCANNER_MAX_WORKERS` | Configuration only, no secrets | 0 to 3 | Pipeline or admin | Free |
| 16 | Log Analytics | Existing `tb-security-compliance-law` | Job logs arrive automatically; two saved queries scoped to `tb-sast-*` | 2 | Developer (read) | Ingestion |
| 17 | Alerts and action group | `tb-sast-job-failures`, `tb-sast-job-timeouts`, `tb-sast-alerts-ag` | More than 3 failed executions in 15 minutes; any execution reaching its timeout | 4 | Admin | Low |
| 18 | Key Vault | Existing `thinkbridge-IT` | No new secret and no worker access | n/a | n/a | n/a |
| 19 | VNet and subnet | `tb-sast-jobs-vnet`, `snet-aca-jobs` (at least /27, delegated) | Network for the Jobs-only environment | 5 | Admin | Free |
| 20 | NSG | `tb-sast-jobs-nsg` | Deny outbound to 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10; allow 80 and 443 and required platform tags [VERIFY-AZURE] | 5 | Admin | Free |
| 21 | NAT gateway and public IP | `tb-sast-jobs-nat`, `tb-sast-jobs-pip` | Fixed outbound IP, published on the DAST scan page | 5 | Admin | About USD 35 to 45 a month plus data |
| 22 | Container Apps environment | `tb-sast-jobs-env` (Consumption profile on #19, logs to the existing workspace) | Isolated home for both Jobs | 5 | Admin | No fixed fee [VERIFY-AZURE] |
| 23 | Recreated Jobs and role assignments | Same names as #5 to #7, in #22 | Move the Jobs; delete the old ones after one clean week | 5 | Admin and pipeline | Per use |

Questions for the Azure admin:
1. Create items 3 to 11 (and later 17 to 23), or grant the pipeline a role to do it?
2. Can the existing service principal create role assignments? The backend pipeline already falls back to a warning for the Key Vault role, which suggests not.
3. What are the current Consumption core usage and quota for the environment?
4. Do `identitySettings` lifecycle `None` and `Container Apps Jobs Operator` exist?
5. Is a second environment within quota?
6. Is the name `tbsastevidence` available?

## V2.5 Local development without Azure

| Setting | Dev default | Production |
|---|---|---|
| `APP_ENV` | `development` | `production` |
| `MONGODB_URI` | Dev Atlas cluster (separate from production) or local `mongod` | Production cluster |
| `SCAN_EXECUTION_MODE` | `local_process` | `aca_job` (`inprocess` as rollback) |
| `DAST_EXECUTION_MODE` | `docker` | `aca_job` |
| `EVIDENCE_STORE` | `local`, root `./.data/evidence` | `azure` |
| `AZURE_STORAGE_ACCOUNT_URL` | empty | Account URL; empty with DAST enabled refuses to boot |
| `AZURE_STORAGE_CONNECTION_STRING` | Only for the optional Azurite profile; refused when `APP_ENV=production` | Not allowed |
| `WORKER_API_PUBLIC_URL` | `http://localhost:8000/api/v1/worker` (`host.docker.internal` for the docker launcher) | Backend public URL |
| `DAST_ALLOW_PRIVATE_TARGETS` | `true`, so the local testbed is scannable | Refused when `APP_ENV=production`, same rule as `advisory_feed_base_url` |
| `DAST_ENABLED` | `true` | `false` until rollout |

Evidence store: an `EvidenceStore` protocol (`put`, `open_stream`, `delete_prefix`, `exists`, `sas_url` raising `NotSupported` off Azure) with `InMemoryEvidenceStore` (unit tests), `LocalDirEvidenceStore` (dev default, no extra process, works on Windows, rejects any key outside the fixed id-based pattern) and `AzureBlobEvidenceStore` (production, `DefaultAzureCredential`). Azurite is optional, only to exercise the Azure adapter; it does not exercise managed identity or RBAC.

Workers: the SAST worker is a local child process (needs git and the scanner binary, which `SCANNER_BINARY_PATH` provides). The DAST worker runs as a compose service or via the `docker` launcher (the scanner benchmarks ran in WSL Docker; native Windows is [VERIFY-CODE]). A new `deploy/docker-compose.dev.yml` adds `dast-worker`, `vulnapp` (built from the scanner repo's testbed) and an `azurite` profile. In dev, seed a verified `DastTarget` for the testbed origin with a script beside `seed_dev_users.py`. Tests stay on `mongomock_motor`; confirm the lease test against mongomock's `find_one_and_update` [VERIFY-CODE].

Tests needing no Azure:
- **Queue:** type isolation both ways, two concurrent drains never exceed the cap, per-replica cap, type-scoped reap, dispatch failure with backoff and dead-letter.
- **Contract:** claim single-use, expired token refused, session token bound to one scan, wrong-kind claim refused, `repo_token` unset exactly at claim, contract version mismatch refused readably.
- **Worker:** fake launcher and fake scanner per exit code, cancel kills the tree, complete retried across a simulated backend outage, canary repo token never in argv, logs, report or fail detail.
- **Launcher:** allow-listed env; ARM request shape and 429/5xx mapping on a stub transport.
- **Ingest and evidence:** existing SAST ingest tests unchanged through the worker router, DAST fixture mapping, evidence caps, key pattern, PNG magic bytes, `delete_prefix`.
- **End to end locally:** SAST and DAST as owner and as collaborator.
- **Shutdown:** SIGTERM fails in-flight scans at once (run on Linux).

Needs a first production smoke: the ARM start permission, pull-identity hiding, image pull time, ingress limits for large uploads.

## V2.6 Delivery

Added to `zero-strike-portal` and synced to `tb-SAST-portal`: `worker/thinkshield_worker/`; `worker/Dockerfile` (targets `sast` and `dast`, each with a build-time smoke gate); `scanner.ref` (single source for the SAST scanner pin, currently v0.44.0, passed as `--build-arg SCANNER_REF` by both pipelines) and `dast-scanner.ref`; `deploy/azure/job-sast.yaml` and `job-dast.yaml` (reviewed job definitions, since there is no bicep); `deploy/docker-compose.dev.yml`. `azure-pipeline-worker.yml` lives only in the mirror like the two existing pipeline files (confirm the sync does not delete mirror-only files [VERIFY-CODE]).

`azure-pipeline-worker.yml`:
1. Trigger on `main` with path filters `worker/**`, `scanner.ref`, `dast-scanner.ref`, `deploy/azure/**`; add path filters to the backend pipeline too.
2. Build and push both targets to `tbcisoacr` via `TB-CISO-Connection`, tagged with the build id only (no `latest`).
3. `az containerapp job update --image` for each Job (or create from the YAML).
4. Smoke: start an execution with `TS_SMOKE=1` that scans a baked fixture, contacts no API and exits 0; the pipeline polls up to 5 minutes.
5. On failure, set the Job image back to the previous tag and fail.

Compatibility: each worker sends `contract` at claim; the backend accepts the current and previous version and refuses others with a readable failure on the scan. Changes are additive within a version; deploy the backend first and the worker second; a breaking change bumps the version and the backend serves both for one release. The worker reports `build_ref` and tool versions at claim, shown on `/health` and the Operations page so drift between the backend's and the worker's scanner is visible.

Rollback:
- Bad worker image: set the Job image back to the previous tag (running executions keep the image they started with).
- Job path itself broken: set `SCAN_EXECUTION_MODE=inprocess`. The in-process runner stays for one full release after phase 2 is stable, and the cpu scale rule stays until then.
- DAST problem: `DAST_ENABLED=false` or the workspace kill switch.
- Bad backend release: redeploy the previous tag (token and scan fields are additive).

A backend deploy does not affect running Jobs. During the revision swap the worker's heartbeat and complete calls may fail briefly and are retried for up to 10 minutes; all dispatch and token state is in Mongo, and the dispatcher lease expires by TTL (30 s) if the old replica dies holding it.

## V2.7 Notion tracker proposal (not yet written to Notion)

| # | Title | Type | Component | Priority | Scope |
|---|---|---|---|---|---|
| T1 | Exact queue caps across replicas (Mongo lease) | Bug | Backend API | P1 | `mongo_lease` in `job_queue`, used by all four drains; two-drainer test |
| T2 | Type-scoped claim and reap | Bug | Backend API | P1 | `extra_filter` on `claim_next` and `reap_stuck`; cloud passes `scan_type=cloud` |
| T3 | Per-replica cloud-scan cap and explicit worker count | Task | Backend API | P1 | `MAX_CLOUD_SCANS_PER_REPLICA=1`; `SCANNER_MAX_WORKERS` set in the pipeline |
| T4 | Fail in-flight scans on shutdown | Bug | Backend API | P1 | SIGTERM path kills process trees and fails scans at once, `quota_exempt` |
| T5 | Shared runner package | Task | Backend API | P2 | Extract URL, git and subprocess helpers so the worker never imports `app.*` |
| T6 | Worker API and unified contract v1 | Feature | Backend API | P1 | `routers/worker.py`, claim and session tokens, heartbeat, complete, fail |
| T7 | Job launcher abstraction | Feature | Backend API | P1 | `JobLauncher` with in-process, local-process, docker and ACA implementations; settings and production validator |
| T8 | Worker package and SAST image | Feature | Infra / DB | P1 | `worker/` package, `sast` Dockerfile target with smoke gate |
| T9 | Dispatcher, heartbeat reaper and retry for cloud scans | Feature | Backend API | P1 | Dispatcher in `scan_queue_service`, token kept until claim, `max_attempts=2`, queued caps |
| T10 | Azure: SAST Job, pull identity, role assignments | Task | Infra / DB | P1 | Resource list items 1, 3, 4, 5, 7; admin request |
| T11 | Worker pipeline in the mirror repo | Task | CI/CD | P1 | `azure-pipeline-worker.yml`, `scanner.ref`, path filters on the backend pipeline |
| T12 | Backend scale rules and sizing after scans leave | Task | Infra / DB | P2 | Remove cpu and memory rules, http 30, max 3; resize on two weeks of metrics |
| T13 | DAST worker image and Job | Feature | Infra / DB | P2 | `dast` target, Job at 1.0 vCPU / 2 Gi, passive and standard only |
| T14 | Evidence storage account and `EvidenceStore` | Feature | Backend API, Infra / DB | P2 | Items 8 to 11; local, in-memory and Azure stores |
| T15 | Move auto-fix verification scans to a job kind | Task | Backend API | P3 | Removes the last in-process scanner use; needs its own design |
| T16 | Dedicated Jobs environment with VNet, NSG and NAT | Task | Infra / DB | P2 | Items 19 to 23; unlocks active DAST and the published source IP |
| T17 | Job alerts and Operations page for executions | Task | Backend API, Infra / DB | P3 | Item 17; execution state and dispatch failures per queue; drop per-replica load figures for scan work |
| T18 | Local dev stack for workers | Task | CI/CD | P2 | `docker-compose.dev.yml`, testbed seeding, local setup doc update |
| T19 | Azure fact check | Task | Infra / DB | P1 | Resolve every [VERIFY-AZURE] in this document with the admin |

Existing tickets: ticket 27 (scrubbed subprocess env) is unchanged and is phase 0; extend its scope to `git_workspace.py` and `scan_engine_service.py`, which also start the scanner or git with the full environment. Ticket 28 (dedicated isolated worker, no portal secrets, restricted egress) becomes the parent of T5 to T11 for "no portal secrets", and its "restricted egress" clause is delivered by T16. T1 to T4 are new defects found in this review, independent of DAST. The v1 phase 0 item "read the live ACA config" is done, and the v1 phase 6 "sidecar or Job" decision is closed in favour of Jobs.

## V2.8 Updated phased plan

Days are for one engineer, excluding review and Azure lead time. Each phase ends with the browser QA gate and a tracker update.

| Phase | Scope | Days | Azure needed | Acceptance |
|---|---|---|---|---|
| 0. Harden today | T1 to T4, ticket 27 | 3 to 4 | None | Two drainers never exceed a cap; a queued dast row is never claimed; SIGTERM fails scans immediately; scanner env holds no portal secret |
| 1. Contract and local worker | T5 to T9, T18 | 8 to 10 | None | A cloud scan runs end to end through the local-process worker in dev; `inprocess` still works; contract tests pass |
| 2. SAST on a Job | T10, T11, T19, then T12 | 4 to 5 plus admin lead time | Items 1 to 7, 13 to 16 | A production scan survives a backend deploy; a killed execution is reaped within 3 minutes and retried once; rollback switch proven |
| 3. DAST thin slice on a Job | v1 phases 1 and 2 on the worker contract; T13, T14 | 12 to 15 | Items 2, 6, 8 to 11 | Passive scan of a verified target completes with evidence; SAST and DAST run concurrently with no effect on each other's duration |
| 4. DAST controls and lifecycle | v1 phases 3 and 4; T17 | 9 to 11 | Item 17 | As v1 |
| 5. Network isolation | T16; active profile; source IP on the scan page | 2 to 3 plus about 1 admin day | Items 19 to 23 | From inside a Job, a private address and 169.254.169.254 are unreachable; the outbound IP matches the NAT address |
| 6. Authenticated DAST | v1 phase 5 | 4 to 5 | None | As v1 |
| Later | T15 | Not estimated | None | No scanner subprocess left in the backend |

Total 42 to 53 days, against 31 to 40 in v1. The increase is the SAST migration and the queue fixes.

SIMPLE (Sonnet can build): `extra_filter` on claim and reap; per-replica cap from `_in_flight`; env allow-list (ticket 27); settings and production validator; `LocalProcessLauncher`; local and in-memory evidence stores; operations queue entry; Job YAML files; pipeline YAML; dev compose file; `scanner.ref` plumbing.
HARD (senior decision named): lease design and its TTL and renewal during a slow ARM call; token model (single-use claim, per-scan session) and what the start payload may carry; extracting the runner package without changing clone hardening; SIGTERM behaviour in uvicorn with worker threads; how long an encrypted repo token may sit on a queued row; large-report transport (API versus Blob staging); running passive DAST in the shared environment before the VNet; the NSG rule set and platform service tags.
TESTABLE-BY (Haiku): the two-drainer cap test; claim isolation by type; single-use claim and expiry; exit-code matrix with fake executables; canary-token grep; launcher env allow-list; ARM request-shape test on a stub transport; dispatch backoff and dead-letter; evidence caps; the smoke execution in the pipeline.

### Decisions still needed from the user
1. Accept two Jobs in the existing environment as the day-one placement, with the sidecar option dropped?
2. Accept passive and standard DAST in the shared environment before the dedicated one exists, or hold all DAST until phase 5?
3. Approve asking the admin for the Jobs-only VNet environment now so phase 5 is not blocked by lead time (about USD 35 to 45 a month once the NAT gateway is on)?
4. Approve the phase 0 behaviour change: a scan interrupted by a deploy or scale-in fails immediately instead of after 45 minutes?
5. Approve keeping the encrypted repo token on the scan row until the worker claims it (minutes instead of seconds), which makes one automatic retry possible?
6. DAST size: start at 1.0 vCPU / 2 Gi and raise on evidence, or start at 1.5 vCPU / 3 Gi?
7. Backend downsizing to 1.0 vCPU / 2 Gi after two weeks of metrics, or stay at 2.0 / 4 Gi while auto-fix apply runs in-process?
8. Who is the Azure admin contact for the V2.4 list, and may the pipeline's service principal create role assignments?
9. v1 open questions 3 to 8 (template pack licence, private targets, false positives for DAST, attested ownership, external screenshots, consent wording) are still open; questions 1 and 2 are answered by this addendum.

### Unverified claims
[VERIFY-AZURE]: per-replica ceiling and CPU-to-memory ratio; ephemeral storage tiers and eviction behaviour; `replicaTimeout` maximum; resource overrides at start; environment core quota and any execution-count limit; pull-identity hiding; built-in role name for starting Jobs; repository-scoped ACR tokens; whether a VNet can be added in place; outbound IP stability; required NSG service tags; maximum termination grace period; scale-rule replacement semantics on update; ingress body and timeout limits; all prices.
[VERIFY-CODE]: the exact SIGTERM sequence for in-flight scan tasks; mongomock behaviour for the lease test; whether the DAST scanner runs natively on Windows; how the mirror sync treats mirror-only files; whether the scanner sends an identifiable request marker on all engines (only a `thinkshield-dast` User-Agent in `engines/nuclei.py` was seen).
