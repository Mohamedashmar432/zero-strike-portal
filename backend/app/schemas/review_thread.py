from datetime import datetime
from typing import Literal

from pydantic import BaseModel, field_validator

from app.schemas.vulnerability import FindingReviewOut

MAX_MESSAGE_CHARS = 4000


class ReviewMessageIn(BaseModel):
    body: str

    @field_validator("body")
    @classmethod
    def _body_length(cls, v: str) -> str:
        v = (v or "").strip()
        if not v or len(v) > MAX_MESSAGE_CHARS:
            raise ValueError(f"A message must be 1 to {MAX_MESSAGE_CHARS} characters")
        return v


class ReviewMessageOut(BaseModel):
    id: str
    author_side: Literal["admin", "requester"]
    author_name: str | None = None
    author_email: str | None = None
    body: str
    created_at: datetime


class EarlierThread(BaseModel):
    review_id: str
    messages: list[ReviewMessageOut]


class ReviewThreadOut(BaseModel):
    review_id: str | None
    status: str | None
    awaiting: Literal["requester", "admin"] | None = None
    #: Computed with the same rules as the POST, so the UI never offers a button the server refuses.
    can_post: bool
    post_as: Literal["admin", "requester"] | None = None
    messages: list[ReviewMessageOut]
    #: Threads of this finding's earlier requests, newest request first.
    earlier: list[EarlierThread] = []


class ExtensionRequestIn(BaseModel):
    #: Bounds are checked by the service (1..the workspace maximum, with the readable message).
    days: int
    justification: str


class ExtensionRequestOut(ReviewThreadOut):
    """The conversation after the request, plus the review so the page can show the pending extension."""

    review: FindingReviewOut
