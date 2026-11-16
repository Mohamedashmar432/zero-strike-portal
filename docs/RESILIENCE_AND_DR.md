# Resilience, multi-replica safety and disaster recovery

Ticket #34. This document has two halves: what the code does about running more than one backend
replica (implemented), and a disaster-recovery runbook skeleton plus recovery objectives (**not**
implemented, **not** approved, to be completed by operations and the business).

## 1. Multi-replica safety

### The switch

`DISTRIBUTED_LOCKS_ENABLED` (`settings.distributed_locks_enabled`, default `false`). Off, the
backend behaves exactly as before: per-process drain locks, rate limits and alert dedupe, which are
exact on a single replica. On, three Mongo-backed mechanisms are used. It must be turned on before
the replica count goes above one; turning it on with one replica is harmless.

| Concern | Off (default) | On | Collection |
| --- | --- | --- | --- |
| Queue drain (cloud scan, AI analysis, auto-fix, compliance) | `asyncio.Lock` per process | Same local lock in front of a Mongo lease (`core/mongo_lock.py`, 60 s TTL, renewed every 20 s, owner-checked release, expires if the process dies) | `locks` |
| Auth, MFA, API-key, repo-sync and public-endpoint rate limits | per-process timestamps | Atomic `$inc` on bucketed counters, sliding window approximated from the current and previous bucket | `rate_limits` |
| Alert dedupe (`scan.failed`, `portal.error`, `pipeline.silent`, `scanner.download_failed`) | per-process dict | Insert-or-claim by unique `_id`; group caps as a per-window counter | `dedupe_keys` |

All three collections get a TTL index on `expires_at` at startup (`db.mongo.ensure_distributed_indexes`).
Expiry is also checked in each query, so the index is housekeeping and a slow TTL sweep cannot extend
a lock or a dedupe window.

Behaviours worth knowing:

- A rate-limit check in Mongo mode costs two to three round trips.
- Mongo-mode rate limiting is a two-bucket approximation of a sliding window, so a burst straddling a
  bucket edge can differ from the in-memory limiter by a hit or so. It never over-counts across
  replicas, which is the point.
- Dedupe fails open: if Mongo errors, the alert is sent rather than swallowed.
- A drain waiting on another replica's lease polls every 200 ms; a crashed holder blocks it for at
  most the 60 s lease.
- `mongomock` applies TTL indexes on read, so tests must use realistic timestamps.

### Background tasks started in the `main.py` lifespan

| Task | Multi-replica status |
| --- | --- |
| Scan, AI analysis, auto-fix and compliance `poll_loop` (claiming) | Safe: the claim is one atomic `find_one_and_update`; the capacity read-then-claim is guarded by the drain lock (Mongo lease when enabled). |
| Same `poll_loop`s (stuck-job reaping) | Needs-lease, minor: two replicas reaping the same stuck job in the same instant can both increment `retry_count`. The window is one poll interval and the effect is one extra retry consumed. |
| Stalled-upload alert (rides the scan loop) | Safe: durable atomic `Scan.stalled_alerted_at` claim. |
| Silent-pipeline alert (rides the scan loop) | Safe once dedupe is on (`dedupe_keys`); otherwise once per replica per day. |
| `digest_service.scheduler_loop` | Safe: claims the period with one atomic `find_one_and_update` on `last_sent_for`. |
| `live_alert_service.watch_loop` | Safe: atomic lease on the `AdvisoryWatchState` singleton, all writes conditioned on `lease_owner`. |
| `pricing_service.refresh_loop` | Safe: idempotent daily price-map download per replica; wasteful, not incorrect. |
| `log_sink.flush_loop` | Safe: each replica persists its own log records. |
| Startup: project findings-counter reconcile | Safe: idempotent. |
| Startup: `sweep_stale_workdirs` | Safe: only touches this replica's local temp directory. |
| Audit log sequence number | Safe: `counters` collection `$inc` (existing). |

Still per-process regardless of the switch (harmless duplicates, not correctness problems): the user
activity seen-set (the upsert is idempotent), the webhook-channel fallback list used when Mongo is
down, and cloud-scan working directories (a scan runs wholly on the replica that claimed it). The MCP
streamable-HTTP session state is also per process; verify sticky routing or stateless mode before
scaling beyond one replica.

Only stuck-job reaping is a candidate for a lease if the retry double-count ever matters; it was left
out to keep this change small.

## 2. Disaster recovery runbook (skeleton, to be completed by operations)

Nothing below has been exercised. Each step needs an owner, a tested command and a date of last drill.

### Scenario: data loss or corruption in MongoDB Atlas

1. Declare the incident and stop writes: scale the backend to zero replicas. Record the time of the
   last known-good state.
2. Choose the restore point (a timestamp before the damage) and whether to restore in place or to a
   new cluster. Prefer a new cluster for anything but trivial damage.
3. Run the Atlas point-in-time restore of the portal database to that timestamp. Owner: TBD. Expected
   duration: TBD (measure in a drill).
4. Point the backend at the restored cluster (connection string secret, see below), keeping the
   database name.
5. Start one replica with `DISTRIBUTED_LOCKS_ENABLED` as in production and run the cutover checks.
6. Reconcile what the restore lost: scans and uploads accepted after the restore point, in-flight
   cloud scans and auto-fix jobs (reset to their restored status), audit-log rows (verify the hash
   chain with the audit verify endpoint and record any gap), pending invites and tokens.
7. Notify affected customers and admins per the incident policy. Owner: TBD.
8. Scale back up, then write the post-incident review.

### Scenario: region or hosting loss

1. Re-create the Azure Container Apps environment from infrastructure definitions in the target
   region (owner and source of truth: TBD).
2. Re-provision secrets (below) and deploy the last released backend and frontend images.
3. Restore or fail over MongoDB per the scenario above; cross-region options depend on the Atlas tier.
4. Update DNS or front-door routing and confirm `TRUSTED_PROXY_HOPS` for the new ingress.

### Secrets to re-provision (names only; values stay in the secret store)

`MONGODB_URI`, `JWT_SECRET`, `OAUTH_ENCRYPTION_KEY`, SMTP settings (`SMTP_HOST` and related), any AI
provider keys held in the environment, and the registry credentials for the container images. The
backend crash-loops in production without `OAUTH_ENCRYPTION_KEY`, and losing it makes stored OAuth
tokens, repo credentials and encrypted webhook URLs unrecoverable, so it must be backed up separately
from the database. Provider keys saved through the UI live encrypted in MongoDB and return with a
restore.

### Cutover checks

- `/openapi.json` shows the expected backend version and the health endpoint is green.
- A login works, and an MFA user can complete step-up (proves `JWT_SECRET` and the user data).
- An OAuth-connected repo can list branches (proves `OAUTH_ENCRYPTION_KEY`).
- A cloud scan queues, runs and ingests; the queue page shows sane positions.
- The audit-log verify endpoint reports an intact chain from the restore point forward.
- A scanner CI upload with an existing API key succeeds (proves keys and project scoping).
- The digest and live-alert status pages show a current lease and the next scheduled send.
- No unexpected non-2xx in the logs for 15 minutes.

## 3. Recovery objectives (PROPOSED, not approved)

These are proposals for the business to approve. **No objective below is claimed to be met**; none has
been measured or drilled.

| Scenario | Proposed RPO | Proposed RTO | Depends on |
| --- | --- | --- | --- |
| Single backend instance or replica failure | 0 (no data held in the process) | 5 minutes | Container Apps restart or a second replica; `DISTRIBUTED_LOCKS_ENABLED` on for more than one |
| Logical data loss or corruption in MongoDB | 15 minutes | 4 hours | Atlas tier with continuous backup (PITR) and its retention window; an exercised restore procedure |
| Loss of the Atlas cluster or its region | 1 hour | 8 hours | Atlas tier supporting cross-region backup copy or a multi-region cluster; infrastructure as code for the hosting environment |
| Loss of the Azure region hosting the backend | 1 hour | 8 hours | Reproducible deployment in a second region, container images available there, DNS or front-door failover |
| Loss of `OAUTH_ENCRYPTION_KEY` | Not recoverable without a separate key backup | n/a | An offline, access-controlled copy of the key |

Approval, the Atlas tier choice and cost, and a drill schedule are open items for the business and
operations; until they are settled these remain proposals.
