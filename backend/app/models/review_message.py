"""One message in the conversation on a finding's exemption request (docs/FINDING_REVIEW.md).

Insert-only on purpose: no route edits or deletes a message, so a thread is structural evidence. A separate
collection (not embedded on Vulnerability.review) because Vulnerability is saved whole on every ingest and
review action, so an appended embedded message could be lost to a concurrent save; an insert cannot.
"""

from datetime import datetime, timezone
from typing import Literal

from beanie import Document
from pydantic import Field
from pymongo import IndexModel


class ReviewMessage(Document):
    vulnerability_id: str
    project_id: str
    # FindingReview.id at post time.
    review_id: str
    author_user_id: str
    author_side: Literal["admin", "requester"]
    body: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    class Settings:
        name = "review_messages"
        indexes = [
            IndexModel([("vulnerability_id", 1), ("review_id", 1), ("created_at", 1)]),
            IndexModel([("project_id", 1)]),
        ]
