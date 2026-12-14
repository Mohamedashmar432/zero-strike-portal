from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.core.notification_events import EVENT_KEYS


def _known_events(v: list[str] | None) -> list[str] | None:
    """Reject event keys that nothing emits — a saved subscription to a non-existent event
    is a switch the user believes is doing something."""
    if v is None:
        return v
    bad = sorted(set(v) - EVENT_KEYS)
    if bad:
        raise ValueError(f"Unknown notification events: {bad}")
    return list(dict.fromkeys(v))


Category = Literal["project", "portal", "scanner"]


class NotificationOut(BaseModel):
    id: str
    event: str
    category: Category
    title: str
    body: str
    severity: str
    project_id: str | None
    # None when the project no longer exists: the UI must not link to it.
    project_name: str | None = None
    link: str | None
    read_at: datetime | None
    created_at: datetime


class UnreadCountsResponse(BaseModel):
    unread_count: int
    unread_by_category: dict[str, int]


class NotificationListResponse(UnreadCountsResponse):
    items: list[NotificationOut]
    next_cursor: str | None = None


class NotificationEventOut(BaseModel):
    key: str
    label: str
    description: str
    audience: str
    category: Category
    emailable: bool = True
    always_in_app: bool = False


class EmailHealthOut(BaseModel):
    """Process-local hint (resets on restart). Never carries a recipient. Admins only."""

    last_success_at: datetime | None = None
    last_failure_at: datetime | None = None
    last_failure_type: str | None = None


class NotificationPreferencesResponse(BaseModel):
    events: list[NotificationEventOut]
    in_app: list[str]
    email: list[str]
    # Email is built and wired but no-ops until SMTP is configured. Surfaced so the page can
    # say so instead of implying mail is going out.
    email_delivery_configured: bool
    # Last send outcome. Present ONLY for portal admins (null for everyone else): "an SMTP host is set"
    # is not "mail is getting through", and a member has no use for the relay's health.
    email_health: EmailHealthOut | None = None


class NotificationPreferencesUpdateRequest(BaseModel):
    in_app: list[str] | None = None
    email: list[str] | None = None

    _check_in_app = field_validator("in_app")(_known_events)
    _check_email = field_validator("email")(_known_events)


class MarkReadRequest(BaseModel):
    # Neither set marks every unread notification read; `category` scopes that to one tab.
    notification_id: str | None = None
    category: Category | None = None


class AnnouncementRequest(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(default="", max_length=2000)
    link: str | None = None
    severity: Literal["info", "warning"] = "info"

    @field_validator("title")
    @classmethod
    def _title(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("A title is required")
        return v

    @field_validator("link")
    @classmethod
    def _link(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip()
        if (
            not v.startswith("/")
            or v.startswith("//")
            or "\\" in v
            or any(ord(ch) < 32 for ch in v)
        ):
            raise ValueError("Links must be a path inside the portal, e.g. /projects")
        return v


class AnnouncementResponse(BaseModel):
    # Deprecated route: it now creates a DRAFT (nothing is delivered until an admin approves it).
    delivered: int
    broadcast_id: str | None = None
    status: str | None = None
