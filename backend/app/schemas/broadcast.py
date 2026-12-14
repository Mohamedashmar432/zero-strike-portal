from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.models.broadcast import BroadcastCounts, BroadcastKind, BroadcastStatus, Channel

_BROADCAST_LINK_MESSAGE = "Links must be a path inside the portal, e.g. /projects"


def clean_link(v: str | None) -> str | None:
    if v is None or not v.strip():
        return None
    v = v.strip()
    if not v.startswith("/") or v.startswith("//") or "\\" in v or any(ord(ch) < 32 for ch in v):
        raise ValueError(_BROADCAST_LINK_MESSAGE)
    return v


def _clean_title(v: str) -> str:
    v = v.strip()
    if not v:
        raise ValueError("A title is required")
    return v


class AudienceIn(BaseModel):
    type: Literal["all", "admins", "projects", "test"] = "test"
    project_ids: list[str] = Field(default_factory=list)
    test_user_ids: list[str] = Field(default_factory=list)


class BroadcastCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(default="", max_length=4000)
    link: str | None = None
    severity: Literal["info", "warning"] = "info"
    channels: list[Channel] = Field(default_factory=lambda: ["in_app"], min_length=1, max_length=2)
    audience: AudienceIn = Field(default_factory=AudienceIn)

    @field_validator("title")
    @classmethod
    def _t(cls, v: str) -> str:
        return _clean_title(v)

    @field_validator("link")
    @classmethod
    def _l(cls, v: str | None) -> str | None:
        return clean_link(v)

    @field_validator("channels")
    @classmethod
    def _unique_channels(cls, v: list[Channel]) -> list[Channel]:
        return list(dict.fromkeys(v))


class BroadcastUpdateRequest(BaseModel):
    revision: int
    title: str | None = Field(default=None, min_length=1, max_length=120)
    body: str | None = Field(default=None, max_length=4000)
    link: str | None = None
    severity: Literal["info", "warning"] | None = None
    channels: list[Channel] | None = Field(default=None, min_length=1, max_length=2)
    audience: AudienceIn | None = None

    @field_validator("title")
    @classmethod
    def _t(cls, v: str | None) -> str | None:
        return None if v is None else _clean_title(v)

    @field_validator("link")
    @classmethod
    def _l(cls, v: str | None) -> str | None:
        return clean_link(v)

    @field_validator("channels")
    @classmethod
    def _unique_channels(cls, v: list[Channel] | None) -> list[Channel] | None:
        return None if v is None else list(dict.fromkeys(v))


class ApproveRequest(BaseModel):
    revision: int
    confirm_in_app_count: int = Field(ge=0)
    confirm_email_count: int = Field(ge=0)


class RejectRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class BroadcastOut(BaseModel):
    id: str
    kind: BroadcastKind
    status: BroadcastStatus
    revision: int
    title: str
    body: str
    link: str | None
    severity: str
    channels: list[str]
    audience: AudienceIn
    source: dict
    created_by_user_id: str | None
    created_by_name: str | None = None
    created_at: datetime
    updated_at: datetime
    updated_by_user_id: str | None
    approved_by_user_id: str | None
    approved_by_name: str | None = None
    approved_at: datetime | None
    confirmed_counts: dict | None
    rejected_by_user_id: str | None
    rejected_by_name: str | None = None
    rejected_at: datetime | None
    reject_reason: str | None
    sent_at: datetime | None
    counts: BroadcastCounts


class BroadcastListResponse(BaseModel):
    items: list[BroadcastOut]
    next_cursor: str | None = None
    draft_count: int


class ByRole(BaseModel):
    admin: int = 0
    user: int = 0
    auditor: int = 0


class BroadcastPreview(BaseModel):
    in_app: int
    email: int
    email_configured: bool
    opted_out_email: int
    by_role: ByRole
    rule: str
    live_allowed: bool


class DeliveryOut(BaseModel):
    user_name: str | None
    user_email_masked: str | None
    channel: str
    status: str
    error_type: str | None
    updated_at: datetime


class DeliveryListResponse(BaseModel):
    items: list[DeliveryOut]
    next_cursor: str | None = None
    # Over the whole broadcast (ignores the filters): {channel: {status: n}}.
    counts: dict[str, dict[str, int]]
