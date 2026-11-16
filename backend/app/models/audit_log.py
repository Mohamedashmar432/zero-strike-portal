from datetime import datetime, timezone
from typing import Literal

from beanie import Document, Indexed
from pydantic import Field
from pymongo import IndexModel


class AuditLog(Document):
    actor_type: Literal["user", "api_key", "system", "anonymous"]
    actor_user_id: str | None = None
    action: str
    target_type: str | None = None
    target_id: str | None = None
    project_id: Indexed(str) | None = None  # type: ignore[valid-type]
    metadata: dict = Field(default_factory=dict)
    ip_address: str | None = None
    user_agent: str | None = None
    # Hash chain (audit_service.record is the only writer). Rows written before the chain existed
    # keep all three as None and are skipped, then counted, by verify_chain.
    seq: int | None = None
    prev_hash: str | None = None
    hash: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    class Settings:
        name = "audit_logs"
        indexes = [
            "created_at",
            "actor_user_id",
            "action",
            "seq",  # verify_chain walks in seq order; the counter, not this index, guarantees uniqueness
            IndexModel([("project_id", 1), ("created_at", -1)]),  # "actions for project, newest first"
        ]
