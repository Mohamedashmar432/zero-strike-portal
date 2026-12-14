"""Per-user notification inbox and preferences.

Everything here is scoped to the calling user — there is no admin view of someone else's
inbox, and no endpoint takes a user_id. Who receives which event is decided by
notification_service from project membership and portal role, not by a request parameter.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.config import settings
from app.core.deps import get_current_user, require_admin
from app.core.notification_events import (
    category_of,
    defaults_for,
    visible_events,
)
from app.core.timeutils import as_utc
from app.models.notification import Notification
from app.models.user import User
from app.schemas.notification import (
    AnnouncementRequest,
    AnnouncementResponse,
    Category,
    MarkReadRequest,
    EmailHealthOut,
    NotificationEventOut,
    NotificationListResponse,
    NotificationOut,
    NotificationPreferencesResponse,
    NotificationPreferencesUpdateRequest,
    UnreadCountsResponse,
)
from app.models.broadcast import BroadcastAudience
from app.services import broadcast_service, email_service, notification_service

router = APIRouter(prefix="/notifications", tags=["notifications"])


def _to_out(n: Notification, names: dict[str, str]) -> NotificationOut:
    return NotificationOut(
        id=str(n.id),
        event=n.event,
        category=category_of(n.event),
        title=n.title,
        body=n.body,
        severity=n.severity,
        project_id=n.project_id,
        project_name=names.get(n.project_id) if n.project_id else None,
        link=n.link,
        # Motor returns naive datetimes; without as_utc the JSON has no offset and the
        # browser's `new Date(...)` reads it as local time -- a notification from a minute
        # ago renders as hours old (see core.timeutils).
        read_at=as_utc(n.read_at),
        created_at=as_utc(n.created_at),
    )


async def _counts(user_id: str) -> dict:
    by_category = await notification_service.unread_by_category(user_id)
    return {"unread_count": sum(by_category.values()), "unread_by_category": by_category}


@router.get("", response_model=NotificationListResponse)
async def list_notifications(
    category: Category | None = None,
    unread_only: bool = False,
    cursor: str | None = None,
    limit: int = Query(30, ge=1, le=100),
    user: User = Depends(get_current_user),
):
    try:
        rows, next_cursor = await notification_service.list_page(
            str(user.id), category=category, unread_only=unread_only, cursor=cursor, limit=limit
        )
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid cursor")
    names = await notification_service.project_names({n.project_id for n in rows if n.project_id})
    return NotificationListResponse(
        items=[_to_out(n, names) for n in rows],
        next_cursor=next_cursor,
        **await _counts(str(user.id)),
    )


@router.get("/unread-count", response_model=UnreadCountsResponse)
async def get_unread_count(user: User = Depends(get_current_user)):
    return await _counts(str(user.id))


@router.post("/read", response_model=UnreadCountsResponse)
async def mark_notifications_read(
    payload: MarkReadRequest, user: User = Depends(get_current_user)
):
    await notification_service.mark_read(str(user.id), payload.notification_id, payload.category)
    return await _counts(str(user.id))


@router.post(
    "/announcements",
    response_model=AnnouncementResponse,
    status_code=status.HTTP_201_CREATED,
    deprecated=True,
)
async def post_announcement(payload: AnnouncementRequest, admin: User = Depends(require_admin)):
    """Deprecated: kept so an old client cannot bypass approval. It creates a manual DRAFT with the safe
    'test' audience (only the calling admin) and delivers nothing; an admin reviews and approves it under
    /admin/broadcasts."""
    draft = await broadcast_service.create_draft(
        admin,
        title=payload.title,
        body=payload.body,
        link=payload.link,
        severity=payload.severity,
        channels=["in_app"],
        audience=BroadcastAudience(type="test"),
    )
    return AnnouncementResponse(delivered=0, broadcast_id=str(draft.id), status=draft.status)


def _preferences(user: User) -> NotificationPreferencesResponse:
    """Scoped to what this user can actually receive — see notification_events.visible_events.

    Stored subscriptions are filtered the same way, so an admin who is later demoted stops
    being shown switches for events that no longer reach them, without their stored
    preference being rewritten behind their back.
    """
    is_admin = user.role == "admin"
    allowed = {e.key for e in visible_events(is_admin=is_admin)}
    stored_in_app = user.notify_in_app
    stored_email = user.notify_email
    return NotificationPreferencesResponse(
        events=[
            NotificationEventOut(
                key=e.key, label=e.label, description=e.description, audience=e.audience,
                category=e.category, emailable=e.emailable, always_in_app=e.always_in_app
            )
            for e in visible_events(is_admin=is_admin)
        ],
        in_app=(
            [k for k in stored_in_app if k in allowed]
            if stored_in_app is not None
            else defaults_for(is_admin=is_admin, channel="in_app")
        ),
        email=(
            [k for k in stored_email if k in allowed]
            if stored_email is not None
            else defaults_for(is_admin=is_admin, channel="email")
        ),
        email_delivery_configured=bool(settings.smtp_host),
        email_health=(
            EmailHealthOut(**{k: as_utc(v) if k != "last_failure_type" else v
                              for k, v in email_service.get_email_health().items()})
            if is_admin
            else None
        ),
    )


@router.get("/preferences", response_model=NotificationPreferencesResponse)
async def get_notification_preferences(user: User = Depends(get_current_user)):
    return _preferences(user)


@router.put("/preferences", response_model=NotificationPreferencesResponse)
async def update_notification_preferences(
    payload: NotificationPreferencesUpdateRequest, user: User = Depends(get_current_user)
):
    changed = payload.model_dump(exclude_unset=True)
    if "in_app" in changed:
        # An empty list is stored as an empty list, not as None: "I turned everything off"
        # must not decay back into "never chose" and re-subscribe on the next default change.
        user.notify_in_app = changed["in_app"] or []
    if "email" in changed:
        user.notify_email = changed["email"] or []
    await user.save()
    return _preferences(user)
