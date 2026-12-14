"""Admin broadcasts: drafts, the approval step, and the at-most-once delivery worker.

The rule that shapes this module: **nothing reaches a user until an admin approves it, with the exact
recipient counts confirmed.** `notification_service.notify` refuses every `audience="all"` event, so this
is the only door. A draft sends nothing; `approve` is one atomic `find_one_and_update` on
`{status: "draft", revision}` so two approvals can never both win; every delivery is claimed
`pending -> claimed` before it is attempted, and a claim that never resolves becomes `unknown` and is
never retried. Email is truthful: `not_configured` while `smtp_host` is unset, `sent` only for a send the
relay accepted. See docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md section 3.

State machine:  draft -> sending -> sent | partially_failed   and   draft -> rejected.
"""

import asyncio
import re
from datetime import datetime, timedelta, timezone

import structlog
from beanie import PydanticObjectId
from beanie.operators import In
from fastapi import HTTPException, status
from pymongo import ReturnDocument
from pymongo.errors import BulkWriteError, DuplicateKeyError

from app.core.config import settings
from app.core.notification_events import BY_KEY
from app.core.timeutils import as_utc
from app.models.broadcast import (
    Broadcast,
    BroadcastAudience,
    BroadcastDelivery,
    BroadcastKind,
    BroadcastState,
)
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.user import User
from app.services import audit_service, email_service, notification_service

logger = structlog.get_logger(__name__)

# The notification tab each kind lands in, and the preference that governs it.
EVENT_KEY: dict[str, str] = {
    "manual": "portal.announcement",
    "portal_release": "portal.announcement",
    "scanner_release": "scanner.version_published",
    "rule_pack": "scan_engine.rule_pack_published",
}

MAX_PROJECTS = 20
MAX_TEST_USERS = 5
CLAIM_STALE = timedelta(minutes=10)
EMAIL_TIMEOUT_SECONDS = 20
LIVE_OFF_MESSAGE = "Live broadcasts are off in development. Use a test audience."
CHANGED_MESSAGE = "This draft changed since you opened it. Reload and try again."
AUDIENCE_CHANGED_MESSAGE = "The audience changed. Review the new counts and confirm again."


class BroadcastError(Exception):
    """A refusal the router turns into an HTTP response. `preview` rides along on a count mismatch."""

    def __init__(self, status_code: int, message: str, preview: dict | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.preview = preview


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _oid(value: str) -> PydanticObjectId | None:
    try:
        return PydanticObjectId(value)
    except Exception:
        return None


async def get(broadcast_id: str) -> Broadcast | None:
    oid = _oid(broadcast_id)
    return await Broadcast.get(oid) if oid else None


def live_allowed() -> bool:
    return settings.app_env != "development" or settings.broadcast_allow_live_in_dev


# --- audience -------------------------------------------------------------------------------------


def _approved_active():
    return (User.is_active == True, User.approval_status == "approved")  # noqa: E712


async def validate_audience(audience: BroadcastAudience) -> BroadcastAudience:
    """Raises 422 for an audience the plan refuses; returns it with ids de-duplicated."""
    unprocessable = status.HTTP_422_UNPROCESSABLE_ENTITY
    if audience.type == "projects":
        ids = list(dict.fromkeys(audience.project_ids))
        if not 1 <= len(ids) <= MAX_PROJECTS:
            raise HTTPException(unprocessable, f"Choose between 1 and {MAX_PROJECTS} projects")
        oids = [_oid(i) for i in ids]
        if any(o is None for o in oids) or await Project.find(In(Project.id, oids)).count() != len(ids):
            raise HTTPException(unprocessable, "Unknown project")
        return BroadcastAudience(type="projects", project_ids=ids)
    if audience.type == "test":
        ids = list(dict.fromkeys(audience.test_user_ids))
        if len(ids) > MAX_TEST_USERS:
            raise HTTPException(unprocessable, f"At most {MAX_TEST_USERS} test recipients")
        if ids:
            oids = [_oid(i) for i in ids]
            ok = not any(o is None for o in oids) and await User.find(
                In(User.id, oids), *_approved_active()
            ).count() == len(ids)
            if not ok:
                raise HTTPException(unprocessable, "Test recipients must be active portal accounts")
        return BroadcastAudience(type="test", test_user_ids=ids)
    return BroadcastAudience(type=audience.type)


async def audience_users(audience: BroadcastAudience, admin: User) -> list[User]:
    """Everyone the audience resolves to right now: always active AND approved, de-duplicated."""
    if audience.type == "all":
        return await User.find(*_approved_active()).to_list()
    if audience.type == "admins":
        return await User.find(User.role == "admin", *_approved_active()).to_list()
    if audience.type == "projects":
        members = await ProjectMember.find(In(ProjectMember.project_id, audience.project_ids)).to_list()
        oids = {o for m in members if m.user_id and (o := _oid(m.user_id)) is not None}
        return await User.find(In(User.id, list(oids)), *_approved_active()).to_list() if oids else []
    # test: the acting admin plus the named accounts. Never anyone else.
    oids = {o for i in audience.test_user_ids if (o := _oid(i)) is not None}
    oids.add(admin.id)
    return await User.find(In(User.id, list(oids)), *_approved_active()).to_list()


def _rule(audience: BroadcastAudience, n_users: int) -> str:
    if audience.type == "all":
        return "Active, approved accounts (all roles)"
    if audience.type == "admins":
        return "Active, approved portal admins"
    if audience.type == "projects":
        n = len(audience.project_ids)
        return f"Active, approved members of {n} project{'' if n == 1 else 's'}"
    named = len(audience.test_user_ids)
    return f"Test audience: you and {named} chosen account{'' if named == 1 else 's'}"


async def compute_preview(b: Broadcast, admin: User) -> tuple[dict, list[User], list[User], list[User]]:
    """(preview, audience users, in-app recipients, email recipients). Fresh every call, never cached."""
    users = await audience_users(b.audience, admin)
    key = EVENT_KEY[b.kind]
    event = BY_KEY[key]
    in_app = [u for u in users if "in_app" in b.channels and notification_service.wants(u, key, "in_app")]
    emailing = "email" in b.channels and event.emailable
    email = [u for u in users if emailing and notification_service.wants(u, key, "email")]
    opted_out = len(users) - len(email) if emailing else 0
    by_role = {"admin": 0, "user": 0, "auditor": 0}
    for u in users:
        by_role[u.role] += 1
    preview = {
        "in_app": len(in_app),
        "email": len(email),
        "email_configured": bool(settings.smtp_host),
        "opted_out_email": opted_out,
        "by_role": by_role,
        "rule": _rule(b.audience, len(users)),
        "live_allowed": live_allowed(),
    }
    return preview, users, in_app, email


# --- audit / notify helpers -----------------------------------------------------------------------


async def _audit(action: str, b: Broadcast, actor: User | None, extra: dict | None = None) -> None:
    try:
        await audit_service.record(
            action,
            actor_type="user" if actor else "system",
            actor_user_id=str(actor.id) if actor else None,
            target_type="broadcast",
            target_id=str(b.id),
            metadata={"kind": b.kind, "title": b.title, **(extra or {})},
        )
    except Exception:
        logger.exception("broadcast audit failed", action=action, broadcast_id=str(b.id))


# --- drafts ---------------------------------------------------------------------------------------


async def create_draft(
    admin: User,
    *,
    title: str,
    body: str = "",
    link: str | None = None,
    severity: str = "info",
    channels: list[str] | None = None,
    audience: BroadcastAudience | None = None,
) -> Broadcast:
    """A manual draft. Sends nothing; the default audience is 'test' (the acting admin only)."""
    audience = await validate_audience(audience or BroadcastAudience())
    b = Broadcast(
        kind="manual",
        title=title,
        body=body,
        link=link,
        severity=severity,  # type: ignore[arg-type]
        channels=channels or ["in_app"],  # type: ignore[arg-type]
        audience=audience,
        created_by_user_id=str(admin.id),
    )
    await b.insert()
    await _audit("Broadcast Drafted", b, admin, {"audience": audience.type, "channels": b.channels})
    return b


async def create_auto_draft(
    kind: BroadcastKind,
    *,
    dedupe_key: str,
    title: str,
    body: str,
    source: dict,
    link: str | None = None,
) -> Broadcast | None:
    """The draft a release makes. Unique per `dedupe_key`, so replicas and restarts cannot duplicate one:
    an existing key (checked, then enforced by the unique index) is a no-op and returns None. Admins are
    told through `broadcast.draft_created`. Never sends to users. Never raises."""
    try:
        if await Broadcast.find_one(Broadcast.dedupe_key == dedupe_key) is not None:
            return None
        b = Broadcast(
            kind=kind,
            title=title[:120],
            body=body[:4000],
            link=link,
            channels=["in_app"],
            audience=BroadcastAudience(type="all"),
            source=source,
            dedupe_key=dedupe_key,
            created_by_user_id=None,
        )
        try:
            await b.insert()
        except DuplicateKeyError:
            return None
        await _audit("Broadcast Drafted", b, None, {"audience": "all", "auto": True, "source": source})
        await notification_service.notify(
            "broadcast.draft_created",
            title=f"Broadcast draft waiting: {b.title}",
            body="A draft announcement for the whole portal needs your review. Nothing is sent until you approve it.",
            link="/notifications?tab=broadcasts",
            severity="info",
        )
        return b
    except Exception:
        logger.exception("auto broadcast draft failed", dedupe_key=dedupe_key)
        return None


async def update(broadcast_id: str, admin: User, revision: int, fields: dict) -> Broadcast:
    """Edit a draft. Optimistic: refused when the revision moved on, and `revision` increments."""
    b = await get(broadcast_id)
    if b is None:
        raise BroadcastError(404, "Broadcast not found")
    if b.status != "draft":
        raise BroadcastError(409, "Only a draft can be edited.")
    if b.revision != revision:
        raise BroadcastError(409, CHANGED_MESSAGE)

    changes = {k: v for k, v in fields.items() if k in {"title", "body", "link", "severity", "channels", "audience"}}
    if "audience" in changes and changes["audience"] is not None:
        aud = changes["audience"]
        aud = aud if isinstance(aud, BroadcastAudience) else BroadcastAudience(**aud)
        changes["audience"] = (await validate_audience(aud)).model_dump()
    elif "audience" in changes:
        del changes["audience"]
    for required in ("title", "severity", "channels"):
        if required in changes and changes[required] is None:
            del changes[required]
    if "body" in changes and changes["body"] is None:
        changes["body"] = ""

    claimed = await Broadcast.get_pymongo_collection().find_one_and_update(
        {"_id": b.id, "status": "draft", "revision": revision},
        {
            "$set": {**changes, "updated_at": _now(), "updated_by_user_id": str(admin.id)},
            "$inc": {"revision": 1},
        },
        return_document=ReturnDocument.AFTER,
    )
    if claimed is None:
        fresh = await get(broadcast_id)
        raise BroadcastError(
            409, "Only a draft can be edited." if fresh is None or fresh.status != "draft" else CHANGED_MESSAGE
        )
    updated = await get(broadcast_id)
    assert updated is not None
    await _audit("Broadcast Updated", updated, admin, {"fields": sorted(changes)})
    return updated


async def reject(broadcast_id: str, admin: User, reason: str | None) -> Broadcast:
    """Reject a draft. Never deleted: the history is evidence."""
    b = await get(broadcast_id)
    if b is None:
        raise BroadcastError(404, "Broadcast not found")
    claimed = await Broadcast.get_pymongo_collection().find_one_and_update(
        {"_id": b.id, "status": "draft"},
        {
            "$set": {
                "status": "rejected",
                "rejected_by_user_id": str(admin.id),
                "rejected_at": _now(),
                "reject_reason": (reason or "").strip() or None,
                "updated_at": _now(),
            }
        },
    )
    if claimed is None:
        raise BroadcastError(409, "Only a draft can be rejected.")
    rejected = await get(broadcast_id)
    assert rejected is not None
    await _audit("Broadcast Rejected", rejected, admin, {"reason_given": bool(rejected.reject_reason)})
    return rejected


# --- approval -------------------------------------------------------------------------------------


def _chunks(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


async def _insert_deliveries(rows: list[BroadcastDelivery]) -> None:
    for chunk in _chunks(rows, 500):
        try:
            await BroadcastDelivery.insert_many(chunk)
        except BulkWriteError:
            pass  # a duplicate (broadcast, user, channel) is already recorded: exactly what the index is for


async def approve(
    broadcast_id: str, admin: User, revision: int, confirm_in_app: int, confirm_email: int
) -> Broadcast:
    """Approve a draft and start sending, or raise BroadcastError. The order is the safety:

    1. draft only, revision current, dev guard (a live audience is refused in development);
    2. fresh recipient counts must equal what the admin confirmed;
    3. ONE atomic claim `draft -> sending`. Only its winner proceeds, so a send can never double-run;
    4. deliveries are recorded, in-app rows are written, email is left for the worker (or marked
       `not_configured` at once while smtp_host is unset).
    """
    b = await get(broadcast_id)
    if b is None:
        raise BroadcastError(404, "Broadcast not found")
    if b.status != "draft":
        raise BroadcastError(409, "Only a draft can be approved.")
    if b.revision != revision:
        raise BroadcastError(409, CHANGED_MESSAGE)
    if b.audience.type != "test" and not live_allowed():
        raise BroadcastError(409, LIVE_OFF_MESSAGE)

    preview, users, in_app, email = await compute_preview(b, admin)
    if confirm_in_app != preview["in_app"] or confirm_email != preview["email"]:
        raise BroadcastError(409, AUDIENCE_CHANGED_MESSAGE, preview)

    confirmed = {"in_app": confirm_in_app, "email": confirm_email}
    now = _now()
    claimed = await Broadcast.get_pymongo_collection().find_one_and_update(
        {"_id": b.id, "status": "draft", "revision": revision},
        {
            "$set": {
                "status": "sending",
                "approved_by_user_id": str(admin.id),
                "approved_at": now,
                "confirmed_counts": confirmed,
                "updated_at": now,
                "updated_by_user_id": str(admin.id),
            },
            "$inc": {"revision": 1},
        },
    )
    if claimed is None:
        fresh = await get(broadcast_id)
        raise BroadcastError(
            409, "Only a draft can be approved." if fresh is None or fresh.status != "draft" else CHANGED_MESSAGE
        )

    approved = await get(broadcast_id)
    assert approved is not None
    await _audit(
        "Broadcast Approved",
        approved,
        admin,
        {"audience": b.audience.type, "channels": b.channels, "confirmed_counts": confirmed},
    )

    try:
        await _record_and_deliver(approved, users, in_app)
    except Exception:
        # The claim is spent, so nothing may retry it. Say so rather than leave it "sending" forever.
        logger.exception("broadcast delivery setup failed", broadcast_id=str(approved.id))
        await Broadcast.get_pymongo_collection().update_one(
            {"_id": approved.id, "status": "sending"}, {"$set": {"status": "partially_failed", "sent_at": _now()}}
        )
        raise BroadcastError(500, "The broadcast could not be fully sent. See its delivery list.")

    await _finalize(approved.id)
    final = await get(broadcast_id)
    assert final is not None
    return final


async def _record_and_deliver(b: Broadcast, users: list[User], in_app: list[User]) -> None:
    key = EVENT_KEY[b.kind]
    event = BY_KEY[key]
    bid = str(b.id)
    rows = [BroadcastDelivery(broadcast_id=bid, user_id=str(u.id), channel="in_app") for u in in_app]
    if "email" in b.channels:
        for u in users:
            if not event.emailable or not notification_service.wants(u, key, "email"):
                state = "opted_out"
            elif not settings.smtp_host:
                state = "not_configured"
            else:
                state = "pending"
            rows.append(
                BroadcastDelivery(broadcast_id=bid, user_id=str(u.id), channel="email", status=state)  # type: ignore[arg-type]
            )
    await _insert_deliveries(rows)

    # In-app, chunk by chunk, claim -> write -> sent, so a crash between the two can never double-insert.
    col = BroadcastDelivery.get_pymongo_collection()
    user_ids = [str(u.id) for u in in_app]
    for chunk in _chunks(user_ids, 500):
        scope = {"broadcast_id": bid, "channel": "in_app", "user_id": {"$in": chunk}}
        await col.update_many({**scope, "status": "pending"}, {"$set": {"status": "claimed", "updated_at": _now()}})
        try:
            await notification_service.insert_broadcast_rows(
                key, chunk, b.title, b.body, b.link, b.severity  # type: ignore[arg-type]
            )
        except Exception as exc:
            logger.exception("broadcast in-app write failed", broadcast_id=bid)
            await col.update_many(
                {"broadcast_id": bid, "channel": "in_app", "status": "pending"},
                {"$set": {"status": "failed", "error_type": type(exc).__name__, "updated_at": _now()}},
            )
            await col.update_many(
                {**scope, "status": "claimed"},
                {"$set": {"status": "unknown", "error_type": type(exc).__name__, "updated_at": _now()}},
            )
            return
        await col.update_many({**scope, "status": "claimed"}, {"$set": {"status": "sent", "updated_at": _now()}})


async def _finalize(oid) -> bool:
    """Close a `sending` broadcast once no delivery is pending or claimed. Atomic, so Sent is audited once."""
    bid = str(oid)
    dcol = BroadcastDelivery.get_pymongo_collection()
    if await dcol.count_documents({"broadcast_id": bid, "status": {"$in": ["pending", "claimed"]}}):
        return False
    groups = await dcol.aggregate(
        [{"$match": {"broadcast_id": bid}}, {"$group": {"_id": {"c": "$channel", "s": "$status"}, "n": {"$sum": 1}}}]
    ).to_list(length=None)
    tally = {(g["_id"]["c"], g["_id"]["s"]): g["n"] for g in groups}
    counts = {
        "in_app_delivered": tally.get(("in_app", "sent"), 0),
        "email_sent": tally.get(("email", "sent"), 0),
        "email_failed": tally.get(("email", "failed"), 0),
        "email_not_configured": tally.get(("email", "not_configured"), 0),
        "email_opted_out": tally.get(("email", "opted_out"), 0),
        "email_unknown": tally.get(("email", "unknown"), 0),
    }
    troubled = any(n for (_c, s), n in tally.items() if s in ("failed", "unknown"))
    final = "partially_failed" if troubled else "sent"
    won = await Broadcast.get_pymongo_collection().find_one_and_update(
        {"_id": oid, "status": "sending"},
        {"$set": {"status": final, "sent_at": _now(), "counts": counts, "updated_at": _now()}},
    )
    if won is None:
        return False
    b = await Broadcast.get(oid)
    if b is not None:
        await _audit("Broadcast Sent", b, None, {"status": final, "counts": counts})
    return True


# --- email worker ---------------------------------------------------------------------------------


def _absolute(link: str | None) -> str:
    return f"\n\n{settings.frontend_origin.rstrip('/')}{link}" if link else ""


async def _advance(b: Broadcast) -> None:
    dcol = BroadcastDelivery.get_pymongo_collection()
    bid = str(b.id)
    now = _now()
    # A claim that never resolved (a crash mid-send) is unknown, never retried: at most once.
    await dcol.update_many(
        {"broadcast_id": bid, "status": "claimed", "updated_at": {"$lt": now - CLAIM_STALE}},
        {"$set": {"status": "unknown", "updated_at": now}},
    )
    if not settings.smtp_host:
        await dcol.update_many(
            {"broadcast_id": bid, "channel": "email", "status": "pending"},
            {"$set": {"status": "not_configured", "updated_at": now}},
        )
    else:
        batch = max(1, settings.broadcast_email_batch_size)
        per_minute = max(1, settings.broadcast_email_per_minute)
        gap = timedelta(seconds=60.0 * batch / per_minute)
        last = as_utc(b.last_batch_at)
        if last is None or now - last >= gap:
            claimed: list[dict] = []
            for _ in range(batch):
                row = await dcol.find_one_and_update(
                    {"broadcast_id": bid, "channel": "email", "status": "pending"},
                    {"$set": {"status": "claimed", "updated_at": _now()}},
                )
                if row is None:
                    break
                claimed.append(row)
            if claimed:
                await Broadcast.get_pymongo_collection().update_one({"_id": b.id}, {"$set": {"last_batch_at": now}})
                await _send_batch(b, claimed, dcol)
    await _finalize(b.id)


async def _send_batch(b: Broadcast, claimed: list[dict], dcol) -> None:
    subject = f"[thinkShield] {b.title}"
    text = f"{b.body or b.title}{_absolute(b.link)}"
    transport_error: BaseException | None = None
    for row in claimed:
        user = None
        oid = _oid(row["user_id"])
        if oid is not None:
            user = await User.get(oid)
        if user is None or not user.is_active:
            await dcol.update_one(
                {"_id": row["_id"]}, {"$set": {"status": "failed", "error_type": "UserUnavailable", "updated_at": _now()}}
            )
            continue
        try:
            await asyncio.to_thread(
                email_service.send_email, user.email, subject, text, timeout=EMAIL_TIMEOUT_SECONDS
            )
        except Exception as exc:
            if not email_service.is_recipient_refusal(exc) and transport_error is None:
                transport_error = exc
            await dcol.update_one(
                {"_id": row["_id"]},
                {"$set": {"status": "failed", "error_type": type(exc).__name__, "updated_at": _now()}},
            )
        else:
            await dcol.update_one({"_id": row["_id"]}, {"$set": {"status": "sent", "updated_at": _now()}})
    if transport_error is not None:
        await notification_service.report_email_failure("broadcast", transport_error)


async def tick() -> None:
    """Advance every `sending` broadcast: send a rate-limited batch of email, reap stale claims, close
    finished ones. Rides the scan queue's poll loop; never raises."""
    try:
        for b in await Broadcast.find(Broadcast.status == "sending").to_list():
            try:
                await _advance(b)
            except Exception:
                logger.exception("broadcast advance failed", broadcast_id=str(b.id))
    except Exception:
        logger.exception("broadcast tick failed")


# --- release hooks --------------------------------------------------------------------------------

_VERSION = re.compile(r"^[vV]?(\d+)\.(\d+)(?:\.(\d+))?")


def parse_version(value: str | None) -> tuple[int, int, int] | None:
    m = _VERSION.match((value or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def is_major_or_minor_increase(new: str, previous: str | None) -> bool:
    """Plan D2.5: a semver major or minor increase drafts; a patch does not. An unparseable version
    drafts (a draft sends nothing, so over-drafting is harmless); a downgrade does not."""
    n = parse_version(new)
    p = parse_version(previous)
    if n is None or p is None:
        return True
    return (n[0], n[1]) > (p[0], p[1])


async def check_portal_release() -> None:
    """Run once at startup. First boot only records the version; a major or minor change drafts."""
    try:
        current = settings.portal_version
        if current == "0.0.0-dev":
            logger.warning("PORTAL_VERSION is unset (0.0.0-dev): releases will not draft a broadcast")
        state = await BroadcastState.find_one()
        if state is None:
            try:
                await BroadcastState(last_portal_version=current).insert()
            except Exception:
                logger.warning("broadcast state already created", exc_info=True)
            return
        previous = state.last_portal_version
        if previous == current:
            return
        if previous is None or is_major_or_minor_increase(current, previous):
            await create_auto_draft(
                "portal_release",
                dedupe_key=f"portal_release:{current}",
                title=f"thinkShield {current} is live",
                body=(
                    f"The portal was updated to {current}. "
                    "Edit this text with what changed before you approve it."
                ),
                source={"version": current, "previous_version": previous},
            )
        state.last_portal_version = current
        await state.save()
    except Exception:
        logger.exception("portal release check failed")


async def on_scanner_version(version: str, announce: str = "auto") -> None:
    """A new scanner version was published (once per version). Drafts per `announce`: never / always / auto
    (major or minor over the highest other published version). Never raises."""
    try:
        if announce == "never":
            return
        if announce != "always":
            from app.models.scanner_binary import ScannerBinary

            others = [
                v
                for v in await ScannerBinary.get_pymongo_collection().distinct("version")
                if v != version and parse_version(v) is not None
            ]
            previous = max(others, key=lambda v: parse_version(v)) if others else None  # type: ignore[arg-type]
            if previous is not None and not is_major_or_minor_increase(version, previous):
                return
        await create_auto_draft(
            "scanner_release",
            dedupe_key=f"scanner_release:{version}",
            title=f"Scanner {version} is available",
            body=(
                f"zerostrike {version} is published. CI pipelines that download `latest` "
                "pick it up on their next run."
            ),
            source={"version": version},
        )
    except Exception:
        logger.exception("scanner release broadcast hook failed", version=version)


async def on_rule_pack(version: int, changelog: str) -> None:
    try:
        await create_auto_draft(
            "rule_pack",
            dedupe_key=f"rule_pack:{version}",
            title=f"Scan Engine rule pack v{version} is active",
            body=(changelog or "")[:400],
            source={"version": version},
        )
    except Exception:
        logger.exception("rule pack broadcast hook failed", version=version)


# --- read side ------------------------------------------------------------------------------------


def encode_cursor(b: Broadcast) -> str:
    return f"{b.created_at.isoformat()}|{b.id}"


def decode_cursor(cursor: str) -> tuple[datetime, PydanticObjectId]:
    stamp, sep, oid = cursor.partition("|")
    if not sep:
        raise ValueError("bad cursor")
    try:
        when = datetime.fromisoformat(stamp)
        if when.tzinfo is not None:
            when = when.astimezone(timezone.utc).replace(tzinfo=None)
        return when, PydanticObjectId(oid)
    except Exception as exc:
        raise ValueError("bad cursor") from exc


async def list_page(view: str, cursor: str | None, limit: int) -> tuple[list[Broadcast], str | None, int]:
    q: dict = {"status": "draft"} if view == "drafts" else {"status": {"$ne": "draft"}}
    if cursor is not None:
        when, oid = decode_cursor(cursor)
        q = {"$and": [q, {"$or": [{"created_at": {"$lt": when}}, {"created_at": when, "_id": {"$lt": oid}}]}]}
    rows = await Broadcast.find(q).sort([("created_at", -1), ("_id", -1)]).limit(limit + 1).to_list()
    more = len(rows) > limit
    rows = rows[:limit]
    drafts = await Broadcast.find(Broadcast.status == "draft").count()
    return rows, (encode_cursor(rows[-1]) if more and rows else None), drafts


async def names_for(ids: set[str | None]) -> dict[str, str]:
    oids = [o for i in ids if i and (o := _oid(i)) is not None]
    if not oids:
        return {}
    return {str(u.id): u.name for u in await User.find(In(User.id, oids)).to_list()}


async def delivery_page(
    broadcast_id: str, channel: str | None, status_filter: str | None, cursor: str | None, limit: int
) -> tuple[list[tuple[BroadcastDelivery, User | None]], str | None, dict[str, dict[str, int]]]:
    q: dict = {"broadcast_id": broadcast_id}
    if channel:
        q["channel"] = channel
    if status_filter:
        q["status"] = status_filter
    if cursor is not None:
        oid = _oid(cursor)
        if oid is None:
            raise ValueError("bad cursor")
        q["_id"] = {"$gt": oid}
    rows = await BroadcastDelivery.find(q).sort("_id").limit(limit + 1).to_list()
    more = len(rows) > limit
    rows = rows[:limit]
    user_oids = [o for o in (_oid(r.user_id) for r in rows) if o is not None]
    users = {str(u.id): u for u in await User.find(In(User.id, user_oids)).to_list()} if user_oids else {}
    groups = await BroadcastDelivery.get_pymongo_collection().aggregate(
        [
            {"$match": {"broadcast_id": broadcast_id}},
            {"$group": {"_id": {"c": "$channel", "s": "$status"}, "n": {"$sum": 1}}},
        ]
    ).to_list(length=None)
    counts: dict[str, dict[str, int]] = {}
    for g in groups:
        counts.setdefault(g["_id"]["c"], {})[g["_id"]["s"]] = g["n"]
    return [(r, users.get(r.user_id)) for r in rows], (str(rows[-1].id) if more and rows else None), counts
