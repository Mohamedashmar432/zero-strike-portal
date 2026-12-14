"""The conversation on a finding's exemption request (docs/FINDING_REVIEW.md).

Only a portal admin and the requester post; every project member (viewers included) reads. An admin's
message on an open request is a *question*: it moves the review to `in_review` (a provisional exemption
stays exempt, a pending request stays blocking) and hands the turn to the requester. Messages live in the
insert-only `review_messages` collection; the review row only carries the counters and whose turn it is.
"""

from datetime import datetime, timezone

from beanie import PydanticObjectId
from beanie.operators import In
from fastapi import HTTPException, status

from app.models.review_message import ReviewMessage
from app.models.user import User
from app.models.vulnerability import OPEN_REVIEW_STATUSES, Vulnerability
from app.schemas.review_thread import EarlierThread, ReviewMessageOut, ReviewThreadOut
from app.services import audit_service, finding_review_service, notification_service, project_service

MAX_MESSAGES = 200


def post_side(vuln: Vulnerability, user: User, project_role: str | None) -> str | None:
    """Which side `user` would post as, or None when they may not post at all. The requester posts as the
    requester even when they are also an admin; a viewer never posts."""
    review = vuln.review
    if review is None or project_role in (None, "viewer"):
        return None
    if str(user.id) == review.requested_by_user_id:
        return "requester"
    if user.role == "admin":
        return "admin"
    return None


def _refusal(vuln: Vulnerability) -> HTTPException | None:
    review = vuln.review
    if review.status == "accepted":
        return HTTPException(status.HTTP_409_CONFLICT, "This exemption is final. Revoke it to reopen the question.")
    if review.status not in OPEN_REVIEW_STATUSES:
        return HTTPException(status.HTTP_409_CONFLICT, "This review is closed.")
    if review.message_count >= MAX_MESSAGES:
        return HTTPException(status.HTTP_409_CONFLICT, "This conversation has reached its message limit.")
    return None


async def _out(messages: list[ReviewMessage]) -> list[ReviewMessageOut]:
    ids = [PydanticObjectId(m.author_user_id) for m in messages if PydanticObjectId.is_valid(m.author_user_id)]
    users = {str(u.id): u for u in await User.find(In(User.id, ids)).to_list()} if ids else {}
    return [
        ReviewMessageOut(
            id=str(m.id),
            author_side=m.author_side,
            author_name=(users[m.author_user_id].name or users[m.author_user_id].email)
            if m.author_user_id in users
            else None,
            author_email=users[m.author_user_id].email if m.author_user_id in users else None,
            body=m.body,
            created_at=m.created_at,
        )
        for m in messages
    ]


async def thread(vuln: Vulnerability, user: User) -> ReviewThreadOut:
    """The thread as `user` sees it. 404 when the finding never had a review."""
    all_messages = (
        await ReviewMessage.find(ReviewMessage.vulnerability_id == str(vuln.id)).sort("created_at").to_list()
    )
    review = vuln.review
    if review is None and not all_messages:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No review on this finding")
    current_id = review.id if review else None
    current = [m for m in all_messages if m.review_id == current_id]
    earlier_by_id: dict[str, list[ReviewMessage]] = {}
    for m in all_messages:
        if m.review_id != current_id:
            earlier_by_id.setdefault(m.review_id, []).append(m)
    # Newest request first: order the earlier threads by their latest message.
    ordered = sorted(earlier_by_id.items(), key=lambda kv: kv[1][-1].created_at, reverse=True)
    role = await project_service.role_in_project(vuln.project_id, user)
    side = post_side(vuln, user, role) if review else None
    can_post = side is not None and _refusal(vuln) is None
    return ReviewThreadOut(
        review_id=current_id,
        status=review.status if review else None,
        awaiting=review.awaiting if review else None,
        can_post=can_post,
        post_as=side if can_post else None,  # type: ignore[arg-type]
        messages=await _out(current),
        earlier=[EarlierThread(review_id=rid, messages=await _out(ms)) for rid, ms in ordered],
    )


async def post(vuln: Vulnerability, user: User, body: str) -> ReviewThreadOut:
    """Add one message. Permission, then state, then the guarded review update, then the insert -- so a
    message exists only for a review that really was open when it was written."""
    review = vuln.review
    if review is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No review on this finding")
    role = await project_service.role_in_project(vuln.project_id, user)
    side = post_side(vuln, user, role)
    if side is None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only the requester and portal admins can post in this conversation."
        )
    refusal = _refusal(vuln)
    if refusal is not None:
        raise refusal

    now = datetime.now(timezone.utc)
    from_status = review.status
    to_status = from_status
    fields: dict = {"last_message_at": now}
    if side == "admin":
        # A question. A provisional exemption stays exempt through it (exempt is not touched); a pending
        # request stays blocking.
        if from_status in ("pending", "provisional"):
            to_status = "in_review"
            fields["queried_from"] = from_status
        fields["awaiting"] = "requester"
    elif from_status == "in_review":
        fields["awaiting"] = "admin"
    if to_status != from_status:
        fields["status"] = to_status
    vuln = await finding_review_service.claim(vuln, from_status, fields, inc={"message_count": 1})
    review = vuln.review

    message = ReviewMessage(
        vulnerability_id=str(vuln.id),
        project_id=vuln.project_id,
        review_id=review.id,
        author_user_id=str(user.id),
        author_side=side,  # type: ignore[arg-type]
        body=body,
        created_at=now,
    )
    await message.insert()

    await audit_service.record(
        "Finding Review Queried" if side == "admin" else "Finding Review Reply Posted",
        actor_type="user",
        actor_user_id=str(user.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={
            "review_id": review.id,
            "message_id": str(message.id),
            "from_status": from_status,
            "to_status": to_status,
            "body": body[:500],
        },
    )
    # Notification bodies carry the rule and file only, never the message text (they may be emailed).
    what = f"{vuln.current_rule_name or vuln.current_rule_id} in {review.file_path}"
    link = f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}#review-thread"
    if side == "admin":
        await notification_service.notify(
            "finding.review_query",
            project_id=vuln.project_id,
            title="A portal admin asked a question about your exemption request",
            body=f"{what}: answer in the conversation on the finding.",
            link=link,
            severity="warning",
            only_user_ids=[review.requested_by_user_id],
        )
    else:
        await notification_service.notify(
            "finding.review_reply",
            project_id=vuln.project_id,
            title="New message on an exemption request",
            body=f"{what}: the requester posted in the conversation.",
            link=link,
            severity="info",
            only_user_ids=await _admins_in_thread(review.id),
        )
    return await thread(vuln, user)


async def _admins_in_thread(review_id: str) -> list[str] | None:
    """Admins who posted on this review and are still active admins; None (= all admins) when there are none."""
    posted = {
        m.author_user_id
        for m in await ReviewMessage.find(
            ReviewMessage.review_id == review_id, ReviewMessage.author_side == "admin"
        ).to_list()
    }
    valid = [PydanticObjectId(u) for u in posted if PydanticObjectId.is_valid(u)]
    if not valid:
        return None
    admins = await User.find(In(User.id, valid), User.role == "admin", User.is_active == True).to_list()  # noqa: E712
    ids = [str(a.id) for a in admins]
    return ids or None
