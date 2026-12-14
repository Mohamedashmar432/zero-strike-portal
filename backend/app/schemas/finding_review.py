from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.models.finding import LocationEmbedded
from app.models.vulnerability import FindingReview


class FindingReviewDecision(BaseModel):
    decision: Literal["accept", "reject"]
    comment: str | None = None
    # Accepted risks only: shorten the end date to this many days from now. Never later than the remediation
    # due date (or current end); omitted keeps it.
    expires_in_days: int | None = Field(default=None, ge=1, le=365)
    # Accepted risks that arrived with a request for more time: decide it in the same step. Omitted leaves the
    # extension pending. An approval may grant fewer days than asked, never more.
    extension_decision: Literal["approve", "reject"] | None = None
    extension_granted_days: int | None = Field(default=None, ge=1, le=365)


class FindingReviewShortenEta(BaseModel):
    expires_in_days: int = Field(ge=1, le=365)
    comment: str | None = None


class ExtensionDecision(BaseModel):
    decision: Literal["approve", "reject"]
    #: Approve only: days to grant, 1..requested (default: all that was asked).
    granted_days: int | None = Field(default=None, ge=1, le=365)
    comment: str | None = None


class BulkExtendRequest(BaseModel):
    vulnerability_ids: list[str] = Field(min_length=1, max_length=100)
    days: int = Field(ge=1, le=365)
    comment: str = Field(min_length=1, max_length=500)


class BulkExtendResult(BaseModel):
    id: str
    ok: bool
    detail: str | None = None
    #: The end date after the call (unchanged for a refused row).
    expires_at: datetime | None = None


class BulkExtendResponse(BaseModel):
    results: list[BulkExtendResult]


class FindingReviewRevoke(BaseModel):
    comment: str


class FindingReviewItem(BaseModel):
    vulnerability_id: str
    project_id: str
    project_name: str | None
    fingerprint: str
    severity: str | None
    kind_of_finding: str | None
    rule_id: str | None
    rule_name: str | None
    message: str | None
    location: LocationEmbedded | None
    vulnerability_status: str
    review: FindingReview
    requested_by_email: str | None = None
    requested_by_name: str | None = None
    requested_by_project_role: Literal["owner", "collaborator", "viewer", "admin"] | None = None
    reviewed_by_email: str | None = None
    reviewed_by_name: str | None = None


class FindingReviewCounts(BaseModel):
    pending: int
    provisional: int
    in_review: int
    in_review_awaiting_admin: int
    #: Risk acceptances with a request for more time waiting on a decision.
    extension_pending: int = 0


class EndingDate(BaseModel):
    date: str
    count: int


class FindingReviewListResponse(BaseModel):
    items: list[FindingReviewItem]
    #: The `needs_action` total (pending + provisional + in_review awaiting an admin): the nav badge.
    pending_count: int
    counts: FindingReviewCounts
    #: Only for status=ending_soon: how many risk acceptances end on each (UTC) date, soonest first.
    ending_by_date: list[EndingDate] | None = None


class ExemptionOut(BaseModel):
    """One accepted exemption as the scanner receives it: skip a finding only when both match."""

    fingerprint: str
    file: str
    kind: Literal["false_positive", "accepted_risk"]
