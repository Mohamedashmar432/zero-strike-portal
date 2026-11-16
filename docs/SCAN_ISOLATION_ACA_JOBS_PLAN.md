# Isolated cloud-scan execution on Azure Container Apps Jobs

Status: plan, 16 Nov 2026. Target: 18 Dec 2026 (20 Dec is a Sunday). Tickets: #27, #28, with #19, #29, #31 alongside.

## Problem

Cloud scans run as a subprocess inside the backend container (`cloud_scan_service.py`: `git clone` then the scanner binary). That process shares the container's environment (Mongo URI, JWT secret, OAuth key), its network (private ranges, metadata endpoint) and its memory with the API. A malicious repository, or a scanner bug, runs next to every secret the portal has.

## Target design

The API container keeps the queue, ingestion and all secrets. A scan executes in a separate Container Apps Job execution that holds no portal secrets and can reach only the public internet.

1. `scan_queue_service.drain_queue()` still claims the oldest `queued` scan atomically. When `SCAN_EXECUTION_MODE=job` it starts a job execution instead of calling `run_cloud_scan`. `local` stays the default so rollback is one setting.
2. The execution receives only `PORTAL_URL`, `SCAN_ID` and a one-time claim token (sha256-hashed in Mongo, same pattern as `hash_token`, expires with the scan timeout).
3. The worker calls `POST /api/v1/internal/scan-jobs/{id}/claim`. The portal returns repo URL, branch, repo token, resolved scan options and rule-pack rules, then invalidates the claim. The repo token therefore never sits in the ARM start request or the job definition.
4. The worker does the SSRF validation, clone, and scanner run with the existing code, then posts the report to the portal. Ingestion stays in the portal, so the worker never touches Mongo. Stage updates and heartbeat go through the same API.
5. The poll loop's stuck-scan reaper keeps working unchanged (it keys on `updated_at`). It also calls `jobs.stop_execution` for a reaped scan.

The worker uses the same backend image with a different command (`python -m app.worker.scan_job`). No second Dockerfile.

## Azure resources

Answer to "is it a switch or a new resource": a Container Apps Job is a **new resource** (`Microsoft.App/jobs`) inside a Container Apps Environment. It is not a toggle on the existing app. The VNet is the harder part: **an environment's VNet integration is fixed at creation and cannot be added later**, so if the current environment was created without a custom VNet, a new environment is needed.

First action (30 min, portal): Container Apps Environment, Overview, check "Virtual network" and "Environment type". The answer decides the path below.

| Resource | Needed | Notes |
|---|---|---|
| VNet and subnet | Yes, if the environment has none | Workload-profiles environment, dedicated subnet delegated to `Microsoft.App/environments`, /27 minimum, /26 or larger recommended |
| New Container Apps Environment (workload profiles, VNet-integrated) | Yes, if current one has no VNet | The API app and the job should live here together; moving the API means a short cutover (new app revision, DNS or ingress change) |
| Container Apps Job | Yes | Manual trigger, `replicaTimeout` = `SCAN_TIMEOUT_SECONDS`, retries 0, 2 vCPU / 4 GiB to start (matches the OOM hint in the code) |
| Job managed identity | Yes | `AcrPull` only. No Key Vault, no Mongo, no storage roles |
| API app role | Yes | A role allowing start and stop on that one job (custom role or Container Apps Jobs Contributor scoped to the job) so the backend can call `begin_start` |
| Egress control | Yes | See below |
| Log Analytics | Existing | Route job console logs to the same workspace; scanner stderr must stay free of snippets (#41) |
| ACR | Existing | Same image tag as the API |

Egress options, cheapest first:
- **NAT Gateway plus NSG** (recommended for 18 Dec): NSG on the job subnet denies RFC1918, 100.64.0.0/10, 169.254.0.0/16 and the metadata IP, allows internet and the portal. Fixed outbound IP. Roughly 30 to 40 USD per month. Does not filter by hostname.
- **Azure Firewall with FQDN allowlist** (hardening, ticket #19 residual): allow only github.com, dev.azure.com, gitlab.com, bitbucket.org plus admin-added hosts. Roughly 300 USD per month (Basic) to 900 USD (Standard); confirm current pricing before committing. Breaks self-hosted GitHub Enterprise or Azure DevOps Server unless the host is added.

## Code changes

- `config.py`: `scan_execution_mode`, `aca_subscription_id`, `aca_resource_group`, `aca_job_name`, `scan_job_claim_ttl`.
- New `services/scan_job_launcher.py`: start and stop via `azure-mgmt-appcontainers` with `DefaultAzureCredential` (already a dependency path via Key Vault).
- New `routers/internal_scan_jobs.py`: claim endpoint plus status/report upload bound to the claim token. A third principal type, so it gets its own dependency in `core/deps.py`, never shared with JWT or API key handlers.
- New `app/worker/scan_job.py`: reuses `_clone`, `validate_repo_url`, scanner invocation. Refactor `_scan_and_ingest` so "build argv and run" is separate from "ingest".
- Ticket #27 first (days 1 to 2, independent): pass a scrubbed `env` to the scanner and git subprocesses (allowlist: PATH, HOME, TMPDIR, the GIT_CONFIG_* entries). This protects `local` mode and the worker.
- Tests: claim is single-use and expires; worker image env contains no `MONGODB_URI`/`JWT_SECRET`; scrubbed env test; mode `local` unchanged.

## Schedule (one engineer, working days from Mon 16 Nov)

| Days | Work |
|---|---|
| 1 to 2 | #27 scrubbed env, shipped. Check environment/VNet in portal, decide new environment or not |
| 2 to 4 | Infra: VNet, environment, job, identity, roles, NAT and NSG (needs Azure owner rights or a request to whoever has them) |
| 4 to 9 | Claim endpoint, launcher, worker entrypoint, mode flag, tests |
| 10 to 12 | Staging run: scan a hostile fixture repo, verify no portal secrets, no private-range reach, timeout and OOM paths, reaper |
| 12 to 13 | Production cutover on a flag; keep `local` as rollback for one week |
| 14 to 16 | #19 provider base_url allowlist and #29 workspace AI allowlist |
| 17 to 24 | #31 redaction and path exclusions |
| 25 | Buffer (18 Dec) |

#33 retention, #34 resilience and #35 supply chain do not fit one engineer before 18 Dec. With a second engineer from day 1 they take roughly 24 more engineer-days and would also land by about 18 Dec, with no buffer.

## Risks

- Azure permissions: creating a VNet-integrated environment needs subscription or resource-group owner rights. Request them on day 1.
- Cold start of a job execution adds 10 to 30 seconds per scan; queue countdown estimates self-correct from recent runs.
- Concurrency: `max_concurrent_cloud_scans` still applies; jobs add a separate environment quota to check.
- The claim endpoint is internet-reachable; it is protected by the single-use hashed token and the scan id, and rate limited like other scanner routes.
- Moving the API into a new environment changes its outbound IP; update any Mongo Atlas IP allowlist before cutover.
