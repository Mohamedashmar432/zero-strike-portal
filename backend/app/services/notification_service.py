"""Notification fan-out: resolve recipients, honour their preferences, deliver in-app and
by email.

The one rule that shapes this module: **notifying must never break the thing that was being
notified about.** A scan that produced a valid report has completed whether or not anyone
could be told. Every public entry point therefore catches its own exceptions and logs them;
nothing here raises into a caller.

Email goes through the existing `email_service`, which no-ops with a warning when
`settings.smtp_host` is unset — the default in every environment today. Email delivery is
wired and inert rather than absent, so configuring SMTP is the only step needed to turn it on.
"""

import asyncio
import time
from datetime import datetime, timezone

import structlog
from beanie import PydanticObjectId
from beanie.operators import In

from app.core.notification_events import (
    ALWAYS_IN_APP,
    BY_KEY,
    CATEGORIES,
    DEFAULT_EMAIL,
    DEFAULT_IN_APP,
    category_of,
    keys_in_category,
)
from app.models.notification import Notification, NotificationSeverity
from app.models.project_member import ProjectMember
from app.models.user import User
from app.services import email_service

logger = structlog.get_logger(__name__)

# asyncio holds only a weak reference to a running task, so a bare create_task() can be
# garbage-collected mid-send. Same guard the queue services use.
_in_flight: set[asyncio.Task] = set()

# Monotonic time of the last email-failure alert; None until one is sent. Module-level so a
# dead SMTP host alerts admins once an hour instead of once per failed message.
_EMAIL_FAILURE_ALERT_INTERVAL = 3600.0
_last_email_failure_alert: float | None = None


def wants(user: User, event_key: str, channel: str) -> bool:
    """Whether `user` has this event switched on for this channel.

    `None` on the user means they never touched their preferences, so the catalog default
    applies. An explicit empty list means they turned everything off and must stay off.
    An `always_in_app` event reaches the portal regardless; email still honours preference.
    """
    if channel != "email" and event_key in ALWAYS_IN_APP:
        return True
    if channel == "email":
        chosen = user.notify_email if user.notify_email is not None else DEFAULT_EMAIL
    else:
        chosen = user.notify_in_app if user.notify_in_app is not None else DEFAULT_IN_APP
    return event_key in chosen


async def _recipients(event_key: str, project_id: str | None) -> list[User]:
    """Who is eligible for this event, before per-user preferences are applied."""
    event = BY_KEY[event_key]
    if event.audience == "all":
        return await User.find(
            User.is_active == True, User.approval_status == "approved"  # noqa: E712
        ).to_list()
    if event.audience == "admin":
        # An admin still awaiting signup approval is not yet trusted with operational alerts.
        return await User.find(
            User.role == "admin", User.is_active == True, User.approval_status == "approved"  # noqa: E712
        ).to_list()

    if project_id is None:
        return []
    members = await ProjectMember.find(ProjectMember.project_id == project_id).to_list()
    # Invited-but-unaccepted members have no user_id yet; an id that no longer parses belongs
    # to a deleted user. Both are skipped rather than producing undeliverable rows.
    object_ids = []
    for member in members:
        if not member.user_id:
            continue
        try:
            object_ids.append(PydanticObjectId(member.user_id))
        except Exception:
            continue
    if not object_ids:
        return []
    return await User.find(In(User.id, object_ids), User.is_active == True).to_list()  # noqa: E712


async def notify(
    event_key: str,
    *,
    project_id: str | None = None,
    title: str,
    body: str = "",
    link: str | None = None,
    severity: NotificationSeverity = "info",
    only_user_ids: list[str] | None = None,
    email_message: tuple[str, str, str | None] | None = None,
    facts: list[tuple[str, str]] | None = None,
) -> int:
    """Deliver one event to everyone eligible who wants it. Returns the in-app row count.

    `only_user_ids` narrows an admin event to admins someone chose explicitly; those users are
    emailed regardless of their own email preference, because being picked is the opt-in.
    `email_message` is (subject, text, html) and replaces the generic "[thinkShield] title"
    email — used where an admin has customised the wording.

    Never raises. An unknown event key is a programming error and is logged as one rather
    than thrown, because the alternative is a background task dying on a typo in a string.
    """
    try:
        if event_key not in BY_KEY:
            logger.error("unknown notification event", event_key=event_key)
            return 0
        if BY_KEY[event_key].audience == "all":
            # Everyone-events reach users only through an approved broadcast (broadcast_service). Refusing
            # here, not just at the routes, is what makes an unapproved mass send impossible from any path.
            logger.error("refused notify() for an all-users event; use a broadcast", event_key=event_key)
            return 0

        # Webhook/mailbox alerts are independent of who has an account or what they subscribed to.
        # Local import: alert_service pulls in workspace settings, which imports back into services.
        from app.services import alert_service

        if BY_KEY[event_key].audience == "admin":
            await alert_service.send_global(title, body, link)
        elif event_key == "scan.failed" and project_id:
            await alert_service.on_scan_failed(project_id, title, body, link)

        # Named webhook channels: independent of accounts and preferences, like the above.
        # Local import for the same cycle reason; route() never raises and delivers in the background.
        from app.services import webhook_channel_service

        await webhook_channel_service.route(
            event_key, project_id=project_id, title=title, body=body, link=link, facts=facts
        )

        users = await _recipients(event_key, project_id)
        if only_user_ids is not None:
            users = [u for u in users if str(u.id) in only_user_ids]
        if not users:
            return 0

        rows = [
            Notification(
                user_id=str(u.id),
                event=event_key,
                title=title,
                body=body,
                severity=severity,
                project_id=project_id,
                link=link,
            )
            for u in users
            if wants(u, event_key, "in_app")
        ]
        if rows:
            await Notification.insert_many(rows)

        email_targets = [
            u.email
            for u in users
            if BY_KEY[event_key].emailable and (only_user_ids is not None or wants(u, event_key, "email"))
        ]
        if email_targets:
            # smtplib is blocking; the whole batch goes to one worker thread so a slow or
            # unreachable SMTP host cannot stall the event loop.
            task = asyncio.create_task(
                _send_emails(email_targets, title, body, link, email_message, event_key)
            )
            _in_flight.add(task)
            task.add_done_callback(_in_flight.discard)

        return len(rows)
    except Exception:
        logger.exception("notification delivery failed", event_key=event_key, project_id=project_id)
        return 0


async def _send_emails(
    addresses: list[str],
    title: str,
    body: str,
    link: str | None,
    message: tuple[str, str, str | None] | None = None,
    event_key: str | None = None,
) -> None:
    def _send() -> int:
        text = body or title
        if link:
            text = f"{text}\n\n{link}"
        subject, text, html = message or (f"[thinkShield] {title}", text, None)
        failures = 0
        for address in addresses:
            try:
                email_service.send_email(address, subject, text, html)
            except Exception as exc:
                if email_service.is_recipient_refusal(exc):
                    # One bad mailbox is not "outbound email is failing": log it, do not alert admins.
                    logger.warning("notification email refused for one recipient", error_type=type(exc).__name__)
                    continue
                failures += 1
                logger.warning("notification email failed", exc_info=True)
        return failures

    try:
        failures = await asyncio.to_thread(_send)
    except Exception:
        logger.exception("notification email batch failed")
        return
    # The alert itself is an email event; reporting its own failure would loop.
    if failures and event_key != "email.delivery_failed":
        await report_email_failure("notification")


async def report_email_failure(context: str, exc: BaseException | None = None) -> None:
    """Tell admins outbound email is failing, at most once an hour. Never raises.

    The body names the kind of email, never a recipient. Pass the exception when there is one: a
    per-recipient refusal (`email_service.is_recipient_refusal`) is not a portal fault and raises nothing.
    """
    global _last_email_failure_alert
    try:
        if exc is not None and email_service.is_recipient_refusal(exc):
            logger.warning("email refused for one recipient", context=context, error_type=type(exc).__name__)
            return
        now = time.monotonic()
        last = _last_email_failure_alert
        if last is not None and now - last < _EMAIL_FAILURE_ALERT_INTERVAL:
            return
        _last_email_failure_alert = now
        await notify(
            "email.delivery_failed",
            title="Outbound email is failing",
            body=f"The portal could not send a {context} email. Check SMTP settings and the server log.",
            link="/settings/notifications",
            severity="error",
        )
    except Exception:
        logger.exception("email failure alert failed")


async def insert_broadcast_rows(
    event_key: str,
    user_ids: list[str],
    title: str,
    body: str = "",
    link: str | None = None,
    severity: NotificationSeverity = "info",
) -> int:
    """Insert one in-app row per user, in chunks of 500. The ONLY writer of an `audience="all"` event's
    rows, and called only by `broadcast_service` after an admin approved the recipient counts. No
    preference filtering here: the caller already resolved who is to receive it. Raises on failure so
    the broadcast can record it; returns the number of rows written."""
    if event_key not in BY_KEY:
        raise ValueError(f"unknown notification event: {event_key}")
    written = 0
    for i in range(0, len(user_ids), 500):
        chunk = user_ids[i : i + 500]
        await Notification.insert_many(
            [
                Notification(user_id=uid, event=event_key, title=title, body=body, severity=severity, link=link)
                for uid in chunk
            ]
        )
        written += len(chunk)
    return written


# --- read side ---------------------------------------------------------------


def _scope(user_id: str, category: str | None = None, *, unread_only: bool = False) -> dict:
    """Mongo filter for one user's rows, optionally narrowed to a category tab.

    Category is derived from the event key, never stored, so legacy rows classify correctly.
    "portal" also takes any key that has left the catalog.
    """
    q: dict = {"user_id": user_id}
    if category == "portal":
        q["$or"] = [
            {"event": {"$in": keys_in_category("portal")}},
            {"event": {"$nin": [k for c in CATEGORIES for k in keys_in_category(c)]}},
        ]
    elif category is not None:
        q["event"] = {"$in": keys_in_category(category)}  # type: ignore[arg-type]
    if unread_only:
        q["read_at"] = None
    return q


def encode_cursor(row: Notification) -> str:
    return f"{row.created_at.isoformat()}|{row.id}"


def decode_cursor(cursor: str) -> tuple[datetime, PydanticObjectId]:
    """Raises ValueError on anything malformed (the router turns that into a 422)."""
    stamp, sep, oid = cursor.partition("|")
    if not sep:
        raise ValueError("bad cursor")
    try:
        when = datetime.fromisoformat(stamp)
        if when.tzinfo is not None:
            when = when.astimezone(timezone.utc).replace(tzinfo=None)  # Mongo returns naive UTC
        return when, PydanticObjectId(oid)
    except Exception as exc:  # bson's InvalidId is not a ValueError
        raise ValueError("bad cursor") from exc


async def list_page(
    user_id: str,
    *,
    category: str | None = None,
    unread_only: bool = False,
    cursor: str | None = None,
    limit: int = 30,
) -> tuple[list[Notification], str | None]:
    """One page, newest first, ordered (created_at, _id) so equal timestamps page stably."""
    q = _scope(user_id, category, unread_only=unread_only)
    if cursor is not None:
        when, oid = decode_cursor(cursor)
        after = {"$or": [{"created_at": {"$lt": when}}, {"created_at": when, "_id": {"$lt": oid}}]}
        q = {"$and": [q, after]}
    rows = await Notification.find(q).sort([("created_at", -1), ("_id", -1)]).limit(limit + 1).to_list()
    more = len(rows) > limit
    rows = rows[:limit]
    return rows, (encode_cursor(rows[-1]) if more and rows else None)


async def project_names(project_ids: set[str]) -> dict[str, str]:
    """id -> name for projects that still exist; a deleted project is simply absent."""
    from app.models.project import Project

    oids = []
    for pid in project_ids:
        try:
            oids.append(PydanticObjectId(pid))
        except Exception:
            continue
    if not oids:
        return {}
    projects = await Project.find(In(Project.id, oids)).to_list()
    return {str(p.id): p.name for p in projects}


async def unread_by_category(user_id: str) -> dict[str, int]:
    cursor = Notification.get_pymongo_collection().aggregate(
        [{"$match": _scope(user_id, unread_only=True)}, {"$group": {"_id": "$event", "n": {"$sum": 1}}}]
    )
    groups = await cursor.to_list(length=None)
    out = {c: 0 for c in CATEGORIES}
    for g in groups:
        out[category_of(g["_id"])] += g["n"]
    return out


async def unread_count(user_id: str) -> int:
    return await Notification.find(
        Notification.user_id == user_id, Notification.read_at == None  # noqa: E711
    ).count()


async def mark_read(
    user_id: str, notification_id: str | None, category: str | None = None
) -> int:
    """Mark one notification read, or every unread one (optionally one category tab's).

    The single-id path re-checks user_id rather than trusting the id, so a guessed or
    leaked id cannot mark someone else's notification read.
    """
    now = datetime.now(timezone.utc)
    if notification_id is not None:
        try:
            row = await Notification.get(notification_id)
        except Exception:
            return 0
        if row is None or row.user_id != user_id or row.read_at is not None:
            return 0
        row.read_at = now
        await row.save()
        return 1

    query = Notification.find(_scope(user_id, category, unread_only=True))
    count = await query.count()
    if count:
        await query.update({"$set": {"read_at": now}})
    return count
