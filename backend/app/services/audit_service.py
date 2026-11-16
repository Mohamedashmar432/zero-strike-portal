import asyncio
import hashlib
import json
import time
from datetime import datetime, timezone

from pymongo import ReturnDocument

from app.core import request_context
from app.core.timeutils import as_utc
from app.db.mongo import get_database
from app.models.audit_log import AuditLog

CATEGORIES = ("privilege", "project", "admin")

# Substrings that mean "someone's access changed" — who can sign in, who holds a key, who is
# a member and with what role. Deliberately matched against the action name rather than
# stored as a field on AuditLog, so the rows already written classify too.
_PRIVILEGE_MARKERS = (
    "login",
    "logout",
    "register",
    "password",
    "user ",
    "member",
    "role",
    "api key",
    "mcp app",
    "credential",
    "invited",
    "mfa",
)


def classify(action: str, project_id: str | None) -> str:
    """Which bucket an audit row belongs to: `privilege`, `project` or `admin`.

    Privilege wins over the other two: a role change inside a project is an access event
    first and a project event second, and the whole reason to separate the buckets is to let
    someone read the access changes without the scan traffic burying them.

    ponytail: substring match on the action name, no stored category. A stored field would
    only classify rows written after it shipped, and would need a backfill to be useful for
    the history that matters most. Revisit if action names stop being human-readable.
    """
    lowered = action.lower()
    if any(marker in lowered for marker in _PRIVILEGE_MARKERS):
        return "privilege"
    if action == "Cloud Scan Limit Changed":
        return "admin"  # an admin acting on a project, not project activity
    return "project" if project_id else "admin"


def effective_project_id(log: AuditLog) -> str | None:
    """The row's project, falling back to metadata for rows written before callers passed
    `project_id` as a field."""
    return log.project_id or (log.metadata or {}).get("project_id")


def is_failure(action: str) -> bool:
    """Whether the action records something that did not succeed. Cross-cutting — a failure
    is still one of the three categories."""
    return "fail" in action.lower()


# How long a writer waits for the row at seq-1 to land before it gives up and records a chain gap.
_PREV_WAIT_SECONDS = 2.0
_PREV_POLL_SECONDS = 0.01
_COUNTER_ID = "audit_logs_seq"


def _canonical_metadata(metadata: dict | None) -> dict:
    """JSON-only form of the metadata. It is both hashed and stored, so what verify_chain reads
    back from Mongo (no tuples, datetimes or ObjectIds) hashes identically to what was written."""
    return json.loads(json.dumps(metadata or {}, default=str, sort_keys=True))


def _iso(dt: datetime) -> str:
    """Millisecond UTC form: Mongo keeps milliseconds only, so anything finer would never verify."""
    return as_utc(dt).astimezone(timezone.utc).isoformat(timespec="milliseconds")


def compute_hash(log: AuditLog) -> str:
    payload = json.dumps(
        [
            log.seq,
            log.prev_hash,
            _iso(log.created_at),
            log.action,
            log.actor_type,
            log.actor_user_id,
            log.project_id,
            log.target_type,
            log.target_id,
            log.metadata,
        ],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


async def _next_seq() -> int:
    raw = await get_database()["counters"].find_one_and_update(
        {"_id": _COUNTER_ID},
        {"$inc": {"value": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(raw["value"])


async def _hash_of(seq: int) -> str | None:
    """Hash of the row at `seq`, waiting a bounded time for a concurrent writer that took that
    number first but has not inserted yet. None when it never shows up."""
    deadline = time.monotonic() + _PREV_WAIT_SECONDS
    while True:
        row = await AuditLog.find_one(AuditLog.seq == seq)
        if row is not None and row.hash:
            return row.hash
        if time.monotonic() >= deadline:
            return None
        await asyncio.sleep(_PREV_POLL_SECONDS)


async def record(
    action: str,
    *,
    actor_type: str = "user",
    actor_user_id: str | None = None,
    project_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    metadata: dict | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    if actor_type != "system":
        ctx_ip, ctx_agent = request_context.current()
        ip_address = ip_address or ctx_ip
        user_agent = user_agent or ctx_agent
    # seq first, so concurrent writers each own a distinct slot; the chain is then linked by seq,
    # not by insertion order. Failures here propagate exactly as the insert's always did.
    seq = await _next_seq()
    meta = _canonical_metadata(metadata)
    prev_hash = None
    if seq > 1:
        prev_hash = await _hash_of(seq - 1)
        if prev_hash is None:
            meta["chain_gap"] = True  # predecessor never landed: say so rather than fail the request
    now = datetime.now(timezone.utc)
    log = AuditLog(
        actor_type=actor_type,
        actor_user_id=actor_user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        project_id=project_id,
        metadata=meta,
        ip_address=ip_address,
        user_agent=user_agent,
        seq=seq,
        prev_hash=prev_hash,
        created_at=now.replace(microsecond=now.microsecond // 1000 * 1000),
    )
    log.hash = compute_hash(log)
    await log.insert()


async def verify_chain(limit: int = 10_000) -> dict:
    """Walk the hashed rows in seq order, recomputing every hash and checking linkage.

    Detects an edited row, a deleted middle row and a spliced-in row. It cannot detect truncation
    of the newest rows or a rewrite of the whole chain by someone with database write access:
    that needs the latest hash exported somewhere the database cannot reach (see
    docs/AUDIT_EVIDENCE_MAP.md)."""
    legacy = await AuditLog.find({"seq": None}).count()
    rows = await AuditLog.find({"seq": {"$ne": None}}).sort("seq").limit(limit).to_list()
    result: dict = {
        "checked": 0,
        "first_seq": rows[0].seq if rows else None,
        "last_seq": None,
        "ok": True,
        "first_break": None,
        "legacy_unhashed_rows": legacy,
    }
    prev: AuditLog | None = None
    for row in rows:
        reason = None
        if prev is not None and row.seq != prev.seq + 1:
            result["first_break"] = {"seq": prev.seq + 1, "reason": "missing_row"}
            break
        if compute_hash(row) != row.hash:
            reason = "hash_mismatch"
        elif (prev is not None or row.seq == 1) and row.prev_hash != (prev.hash if prev else None):
            reason = "chain_gap" if (row.metadata or {}).get("chain_gap") else "prev_hash_mismatch"
        if reason:
            result["first_break"] = {"seq": row.seq, "reason": reason}
            break
        result["checked"] += 1
        result["last_seq"] = row.seq
        prev = row
    result["ok"] = result["first_break"] is None
    return result
