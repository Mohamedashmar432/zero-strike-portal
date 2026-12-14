"""Admin review queue for findings members asked to stop blocking CI (docs/FINDING_REVIEW.md).

Members create a request through the vulnerability status route; deciding is portal-admin only,
because an accepted review exempts the finding from every later CI gate on that repo.
"""

from collections import Counter
from datetime import datetime, timedelta, timezone

from beanie import PydanticObjectId
from beanie.operators import In
from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.deps import require_admin
from app.core.timeutils import as_utc
from app.models.project import Project
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.schemas.finding_review import (
    BulkExtendRequest,
    BulkExtendResponse,
    EndingDate,
    ExtensionDecision,
    FindingReviewCounts,
    FindingReviewDecision,
    FindingReviewItem,
    FindingReviewListResponse,
    FindingReviewRevoke,
    FindingReviewShortenEta,
)
from app.services import finding_review_service

router = APIRouter(tags=["finding-reviews"])

# Real review statuses only. `needs_action` is a pseudo-status handled in the list route and deliberately NOT
# here: the admin MCP tool queries these values straight into Mongo.
_STATUSES = ("pending", "provisional", "in_review", "accepted", "rejected", "revoked", "expired")
_NEEDS_ACTION = {
    "$or": [
        {"review.status": {"$in": ["pending", "provisional"]}},
        {"review.status": "in_review", "review.awaiting": "admin"},
        {"review.extension.status": "pending"},
    ]
}
# Also pseudo-statuses, handled in the list route and not in _STATUSES for the same reason.
_PSEUDO = ("needs_action", "extension_pending", "ending_soon")


async def _items(rows: list[Vulnerability]) -> list[FindingReviewItem]:
    project_ids = [PydanticObjectId(p) for p in {v.project_id for v in rows} if PydanticObjectId.is_valid(p)]
    projects = {str(p.id): p.name for p in await Project.find(In(Project.id, project_ids)).to_list()}
    user_ids = set()
    for v in rows:
        user_ids.add(v.review.requested_by_user_id)
        if v.review.reviewed_by_user_id:
            user_ids.add(v.review.reviewed_by_user_id)
    valid = [PydanticObjectId(u) for u in user_ids if PydanticObjectId.is_valid(u)]
    emails = {str(u.id): u.email for u in await User.find(In(User.id, valid)).to_list()} if valid else {}
    names, roles = await finding_review_service.review_people(rows)
    return [
        FindingReviewItem(
            vulnerability_id=str(v.id),
            project_id=v.project_id,
            # A project deleted since the request has no name to show, and must not be linked.
            project_name=projects.get(v.project_id),
            fingerprint=v.fingerprint,
            severity=v.current_severity,
            kind_of_finding=v.current_kind,
            rule_id=v.current_rule_id,
            rule_name=v.current_rule_name,
            message=v.current_message,
            location=v.current_location,
            vulnerability_status=v.status,
            review=v.review.model_dump(),
            requested_by_email=emails.get(v.review.requested_by_user_id),
            requested_by_name=names.get(v.review.requested_by_user_id),
            requested_by_project_role=roles.get((v.project_id, v.review.requested_by_user_id)),
            reviewed_by_email=emails.get(v.review.reviewed_by_user_id or ""),
            reviewed_by_name=names.get(v.review.reviewed_by_user_id or ""),
        )
        for v in rows
    ]


async def _get_reviewed_or_404(vulnerability_id: str) -> Vulnerability:
    v = await Vulnerability.get(vulnerability_id) if PydanticObjectId.is_valid(vulnerability_id) else None
    if v is None or v.review is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Review not found")
    return v


@router.get("/admin/finding-reviews", response_model=FindingReviewListResponse)
async def list_finding_reviews(
    status_filter: str = Query(default="needs_action", alias="status"),
    within_days: int = Query(default=14, ge=1, le=60),
    user: User = Depends(require_admin),
):
    if status_filter not in _PSEUDO and status_filter not in _STATUSES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown status filter")
    now = datetime.now(timezone.utc)
    ending_by_date = None
    if status_filter == "needs_action":
        # Oldest first: the queue is worked from the front.
        query = Vulnerability.find(_NEEDS_ACTION).sort("review.requested_at")
    elif status_filter == "extension_pending":
        query = Vulnerability.find({"review.extension.status": "pending"}).sort("review.requested_at")
    elif status_filter == "ending_soon":
        # Exempt risk acceptances whose end date falls within the window, soonest first.
        query = Vulnerability.find(
            {
                "review.kind": "accepted_risk",
                "review.exempt": True,
                "review.expires_at": {"$gt": now, "$lte": now + timedelta(days=within_days)},
            }
        ).sort("review.expires_at")
    else:
        query = Vulnerability.find({"review.status": status_filter}).sort("-review.requested_at")
    rows = await query.limit(500).to_list()
    if status_filter == "ending_soon":
        per_day = Counter(as_utc(v.review.expires_at).date().isoformat() for v in rows)
        ending_by_date = [EndingDate(date=d, count=c) for d, c in sorted(per_day.items())]
    # Always the full queue depth, so the nav badge is right while browsing another tab.
    count = lambda q: Vulnerability.find(q).count()  # noqa: E731
    awaiting_admin = await count({"review.status": "in_review", "review.awaiting": "admin"})
    pending = await count({"review.status": "pending"})
    provisional = await count({"review.status": "provisional"})
    return FindingReviewListResponse(
        items=await _items(rows),
        pending_count=await count(_NEEDS_ACTION),
        counts=FindingReviewCounts(
            pending=pending,
            provisional=provisional,
            in_review=await count({"review.status": "in_review"}),
            in_review_awaiting_admin=awaiting_admin,
            extension_pending=await count({"review.extension.status": "pending"}),
        ),
        ending_by_date=ending_by_date,
    )


@router.post("/admin/finding-reviews/{vulnerability_id}/decide", response_model=FindingReviewItem)
async def decide_finding_review(
    vulnerability_id: str, payload: FindingReviewDecision, user: User = Depends(require_admin)
):
    v = await _get_reviewed_or_404(vulnerability_id)
    v = await finding_review_service.decide(
        v,
        payload.decision == "accept",
        payload.comment,
        user,
        expires_in_days=payload.expires_in_days,
        extension_decision=payload.extension_decision,
        extension_granted_days=payload.extension_granted_days,
    )
    return (await _items([v]))[0]


@router.post("/admin/finding-reviews/bulk-extend", response_model=BulkExtendResponse)
async def bulk_extend_finding_reviews(payload: BulkExtendRequest, user: User = Depends(require_admin)):
    """Give up to 100 exempt risk acceptances more time at once (the "Ending soon" view). Each row is audited."""
    results = await finding_review_service.bulk_extend(user, payload.vulnerability_ids, payload.days, payload.comment)
    return BulkExtendResponse(results=results)


@router.post("/admin/finding-reviews/{vulnerability_id}/extension/decide", response_model=FindingReviewItem)
async def decide_finding_review_extension(
    vulnerability_id: str, payload: ExtensionDecision, user: User = Depends(require_admin)
):
    v = await _get_reviewed_or_404(vulnerability_id)
    v = await finding_review_service.decide_extension(
        v, user, payload.decision == "approve", payload.granted_days, payload.comment
    )
    return (await _items([v]))[0]


@router.post("/admin/finding-reviews/{vulnerability_id}/revoke", response_model=FindingReviewItem)
async def revoke_finding_review(
    vulnerability_id: str, payload: FindingReviewRevoke, user: User = Depends(require_admin)
):
    v = await _get_reviewed_or_404(vulnerability_id)
    v = await finding_review_service.revoke(v, payload.comment, user)
    return (await _items([v]))[0]


@router.post("/admin/finding-reviews/{vulnerability_id}/expiry", response_model=FindingReviewItem)
async def shorten_finding_review_eta(
    vulnerability_id: str, payload: FindingReviewShortenEta, user: User = Depends(require_admin)
):
    v = await _get_reviewed_or_404(vulnerability_id)
    v = await finding_review_service.shorten_eta(v, payload.expires_in_days, payload.comment, user)
    return (await _items([v]))[0]
