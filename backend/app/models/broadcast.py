"""Admin broadcasts: one announcement to a chosen audience, sent only after an admin approves it.

`Broadcast` is the announcement and its state machine; `BroadcastDelivery` is one row per (user, channel)
so a send is auditable and at-most-once; `BroadcastState` is a singleton remembering the last portal
version seen, so a release makes one draft and a restart never repeats it. Nothing here is project data,
so none of it is on the project purge list. See docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md section 3.
"""

from datetime import datetime, timezone
from typing import Literal

from beanie import Document
from pydantic import BaseModel, Field
from pymongo import IndexModel

BroadcastKind = Literal["manual", "portal_release", "scanner_release", "rule_pack"]
BroadcastStatus = Literal["draft", "sending", "sent", "partially_failed", "rejected"]
Channel = Literal["in_app", "email"]
AudienceType = Literal["all", "admins", "projects", "test"]
DeliveryStatus = Literal["pending", "claimed", "sent", "failed", "not_configured", "opted_out", "unknown"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


class BroadcastAudience(BaseModel):
    # The default is the SAFE one: a draft reaches only the acting admin until someone widens it.
    type: AudienceType = "test"
    project_ids: list[str] = Field(default_factory=list)  # type == projects, 1..20
    test_user_ids: list[str] = Field(default_factory=list)  # type == test, 0..5 (the acting admin is always added)


class BroadcastCounts(BaseModel):
    in_app_delivered: int = 0
    email_sent: int = 0
    email_failed: int = 0
    email_not_configured: int = 0
    email_opted_out: int = 0
    email_unknown: int = 0


class Broadcast(Document):
    kind: BroadcastKind
    status: BroadcastStatus = "draft"
    revision: int = 1  # optimistic concurrency for edit/approve
    title: str
    body: str = ""
    link: str | None = None  # a path inside the portal only
    severity: Literal["info", "warning"] = "info"
    channels: list[Channel] = Field(default_factory=lambda: ["in_app"])
    audience: BroadcastAudience = Field(default_factory=BroadcastAudience)
    source: dict = Field(default_factory=dict)  # {"version", "previous_version"} for auto drafts
    dedupe_key: str | None = None  # unique when set: one auto draft per release
    created_by_user_id: str | None = None  # None = system (an auto draft)
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    updated_by_user_id: str | None = None
    approved_by_user_id: str | None = None
    approved_at: datetime | None = None
    confirmed_counts: dict | None = None  # {"in_app": n, "email": m} exactly as the approver confirmed
    rejected_by_user_id: str | None = None
    rejected_at: datetime | None = None
    reject_reason: str | None = None
    sent_at: datetime | None = None
    counts: BroadcastCounts = Field(default_factory=BroadcastCounts)
    # Rate limit bookkeeping for the email worker (broadcast_email_per_minute); not exposed.
    last_batch_at: datetime | None = None

    class Settings:
        name = "broadcasts"
        # Unset fields are not stored, so a manual draft has no `dedupe_key` at all (the unique index is sparse,
        # and a stored null would still collide).
        keep_nulls = False
        indexes = [
            # Sparse + keep_nulls=False: only auto drafts carry a key, and a key is unique.
            IndexModel([("dedupe_key", 1)], unique=True, sparse=True),
            IndexModel([("status", 1), ("created_at", -1)]),
        ]


class BroadcastDelivery(Document):
    broadcast_id: str
    user_id: str  # no address stored: it is looked up at send time
    channel: Channel
    status: DeliveryStatus = "pending"
    error_type: str | None = None  # exception class name only, never the message
    updated_at: datetime = Field(default_factory=_now)

    class Settings:
        name = "broadcast_deliveries"
        indexes = [
            IndexModel([("broadcast_id", 1), ("user_id", 1), ("channel", 1)], unique=True),
            IndexModel([("broadcast_id", 1), ("channel", 1), ("status", 1)]),
            IndexModel([("updated_at", 1)], expireAfterSeconds=365 * 86400),
        ]


class BroadcastState(Document):
    """Singleton."""

    last_portal_version: str | None = None

    class Settings:
        name = "broadcast_state"
