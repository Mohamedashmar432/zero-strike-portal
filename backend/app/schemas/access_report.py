from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class AccessReportMember(BaseModel):
    member_id: str
    user_id: str | None
    email: str
    name: str | None
    role: Literal["owner", "collaborator", "viewer"]
    status: Literal["pending", "accepted"]
    # "self": the member created the project; "invited": someone with access invited them.
    joined_via: Literal["self", "invited"]
    invited_by_email: str | None
    invited_at: datetime
    accepted_at: datetime | None
    last_activity_day: str | None  # YYYY-MM-DD (UTC), from user_activity_days
    api_keys_created: int
    active_oauth_grants: int  # AI-client connections (Connected Apps) the user holds, portal-wide


class AccessReportApiKeys(BaseModel):
    """Counts and timestamps only. Key material (prefix, hash, token) is never part of this report."""

    total: int
    active: int
    last_used_at: datetime | None


class AccessReportResponse(BaseModel):
    project_id: str
    project_name: str
    generated_at: datetime
    members: list[AccessReportMember]
    api_keys: AccessReportApiKeys
