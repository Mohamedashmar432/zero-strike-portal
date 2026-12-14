"""Admin-reviewed exemptions: a finding stops blocking CI only after a portal admin accepts it.

A project member asks (`request_review`) -- false positive for code findings, accepted risk for any
finding -- with a comment. A risk gets a remediation due date fixed by its severity at request time
(`workspace_settings_service.risk_window_days`); more time is a separate, admin-decided extension
(`request_extension` / `decide_extension`) that never moves the end date until approved. The workspace review mode decides what the
request becomes: `post_review` -> `provisional` (exempt at once, an admin confirms later), `pre_approval`
-> `pending` (blocks until an admin decides), `off` -> `accepted`. A portal admin can question an open
request (review_thread_service), accept or reject it (`decide`), revoke an acceptance (`revoke`) and
shorten a risk's end date (`shorten_eta`) or extend a batch of them (`bulk_extend`). `tick()` lapses expired risks
and sends the 7-day and 1-day warnings.

An *exempt* review (`review.exempt`, the only exemption signal) is an *exemption*: `accepted_exemptions` is the single source both consumers
read -- report ingestion (portal counts) and the scanner create-scan response (the CI gate) -- so
the two can never disagree. An exemption is (fingerprint, file): the fingerprint has no path in it,
so matching it alone would also silence the same snippet in another file of the repo.

See docs/FINDING_REVIEW.md.
"""

import re
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import structlog
from beanie import PydanticObjectId
from beanie.operators import In
from fastapi import HTTPException, status

from app.core.config import settings
from app.core.timeutils import as_utc
from app.models.audit_log import AuditLog
from app.models.project_member import ProjectMember
from app.models.user import User
from app.models.vulnerability import (
    OPEN_REVIEW_STATUSES,
    FindingReview,
    ReviewKind,
    RiskExtension,
    Vulnerability,
)
from app.models.workspace_settings import WorkspaceSettings
from app.services import audit_service, notification_service, workspace_settings_service

logger = structlog.get_logger(__name__)

_REVIEW_LINK = "/admin/finding-reviews?status=needs_action"
MAX_APPROVED_EXTENSIONS = 3


def normalize_path(path: str | None) -> str:
    """The comparison form of a scanner-reported path: forward slashes, no leading "./"."""
    p = (path or "").replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


# Accepting a risk is a standing exemption from the CI gate, so its justification has to say something.
# Mirrored in the frontend's status dialog (its live counter).
MIN_RISK_COMMENT_CHARS = 40
_MIN_RISK_COMMENT_WORDS = 6
_PLACEHOLDER_COMMENTS = frozenset({"n/a", "na", "none", "test", "testing", "asdf", "todo", "tbd", "ok", "accepted"})


def validate_risk_comment(comment: str | None) -> str:
    """The trimmed justification for an accepted risk, or a 422. At least MIN_RISK_COMMENT_CHARS, six
    words of two or more letters, and not a placeholder or one word repeated."""
    text = (comment or "").strip()
    words = re.findall(r"[^\W\d_]{2,}", text)
    if (
        len(text) < MIN_RISK_COMMENT_CHARS
        or len(words) < _MIN_RISK_COMMENT_WORDS
        or text.lower() in _PLACEHOLDER_COMMENTS
        or len({w.lower() for w in words}) < 3
    ):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"Accepting a risk needs a real justification: at least {MIN_RISK_COMMENT_CHARS} characters "
            f"and {_MIN_RISK_COMMENT_WORDS} words explaining why it is acceptable.",
        )
    return text


def kinds_allowed(vuln: Vulnerability) -> tuple[ReviewKind, ...]:
    """The review kinds a finding may get. Any finding can be accepted as a risk; only code findings
    can be called a false positive, because a dependency finding is a published advisory against the
    installed version -- almost always real."""
    return ("accepted_risk",) if vuln.current_kind == "sca" else ("false_positive", "accepted_risk")


def _label(kind: ReviewKind) -> str:
    return "false positive" if kind == "false_positive" else "accepted risk"


def _what(vuln: Vulnerability, path: str | None = None) -> str:
    return f"{vuln.current_rule_name or vuln.current_rule_id} in {path or (vuln.review.file_path if vuln.review else '')}"


def _mode(kind: ReviewKind, ws) -> str:
    """The workspace review mode for this kind (post_review | pre_approval | off)."""
    return ws.risk_acceptance_review_mode if kind == "accepted_risk" else ws.false_positive_review_mode


def _set_state(review: FindingReview, status_: str, *, exempt: bool) -> None:
    """The only in-memory writer of `review.status` and `review.exempt` (the guarded writers in `claim`
    set the same pair in Mongo). Keeping them together is what stops the two from drifting."""
    review.status = status_  # type: ignore[assignment]
    review.exempt = exempt


def _exemption_fields(review: FindingReview, now: datetime) -> dict:
    """What an exemption does to the vulnerability, shared by an admin's `decide` and the immediate
    exemption in `request_review` (provisional / off) so the two can never drift. Sets the same
    status/reason a direct triage used to, so every existing reader (fix_status, the Scan Engine's
    false-positive stats, reconcile's "dispositional reason" rule) keeps working."""
    if review.kind == "false_positive":
        fields: dict = {
            "status": "resolved",
            "resolution_reason": "false_positive",
            "resolved_at": now,
            "resolved_by_user_id": review.requested_by_user_id,
        }
    else:
        fields = {"status": "accepted_risk", "resolution_reason": None, "resolved_at": None, "resolved_by_user_id": None}
    fields["resolution_comment"] = review.request_comment
    fields["updated_at"] = now
    return fields


def _reopen_fields(now: datetime) -> dict:
    """Put an exempted finding back in the gate; shared by reject-from-exempt, `revoke` and expiry."""
    return {
        "status": "open",
        "resolution_reason": None,
        "resolution_comment": None,
        "resolved_at": None,
        "resolved_by_user_id": None,
        "reopened_at": now,
        "updated_at": now,
    }


def _armed_warnings(expires_at: datetime | None, now: datetime) -> list[str]:
    """The end-date warnings that would be meaningless when an exemption starts (or is shortened): a risk with
    up to 7 days left gets only the 1-day warning, one with up to a day left gets none."""
    if expires_at is None:
        return []
    left = as_utc(expires_at) - now
    if left <= timedelta(days=1):
        return ["7d", "1d"]
    if left <= timedelta(days=7):
        return ["7d"]
    return []


async def claim(
    vuln: Vulnerability,
    expected: str,
    review_fields: dict,
    vuln_fields: dict | None = None,
    inc: dict | None = None,
    match: dict | None = None,
) -> Vulnerability:
    """Atomically move this review out of `expected`: a conditional update on (id, review.id, review.status)
    that sets `review_fields` (and optionally vulnerability fields), then returns the fresh row. Two admins
    deciding at once, or a decision racing a thread post, resolve to one winner and a 409 for the other. `match` adds extra conditions to the filter (for example that an
    extension is still pending)."""
    update: dict = {"$set": {**{f"review.{k}": v for k, v in review_fields.items()}, **(vuln_fields or {})}}
    if inc:
        update["$inc"] = {f"review.{k}": v for k, v in inc.items()}
    res = await Vulnerability.get_pymongo_collection().update_one(
        {"_id": vuln.id, "review.id": vuln.review.id, "review.status": expected, **(match or {})}, update
    )
    if res.matched_count == 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This review changed while you were writing. Reload and try again."
        )
    fresh = await Vulnerability.get(vuln.id)
    return fresh if fresh is not None else vuln


async def _owner_ids(project_id: str) -> list[str]:
    members = await ProjectMember.find(ProjectMember.project_id == project_id, ProjectMember.role == "owner").to_list()
    return [m.user_id for m in members if m.user_id]


async def _check_noisy(vuln: Vulnerability) -> None:
    from app.services import scan_engine_service

    await scan_engine_service.check_rule_noisy(vuln.current_rule_id)


def _max_days_error(max_days: int) -> HTTPException:
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_ENTITY, f"Risk can be accepted for at most {max_days} days from today."
    )


def _validate_extension_days(days: int, current_end: datetime, now: datetime, ws) -> None:
    """The bounds of an extension: at least a day, and the resulting end within the workspace maximum."""
    if days < 1:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Extra time must be at least 1 day.")
    if current_end + timedelta(days=days) > now + timedelta(days=ws.risk_acceptance_max_days):
        raise _max_days_error(ws.risk_acceptance_max_days)


async def request_review(
    vuln: Vulnerability,
    kind: ReviewKind,
    comment: str,
    user: User,
    extension_days: int | None = None,
    extension_justification: str | None = None,
) -> Vulnerability:
    if kind not in kinds_allowed(vuln):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Dependency findings cannot be marked as false positive. Request accepted risk instead.",
        )
    if kind == "accepted_risk":
        comment = validate_risk_comment(comment)
    else:
        comment = (comment or "").strip()
        if not comment:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A comment explaining why is required")
    # Only a closed review (rejected, revoked, expired) may be asked again: an open one would orphan its
    # conversation, and an accepted one is a live exemption.
    if vuln.review and vuln.review.status in OPEN_REVIEW_STATUSES:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A request is already open for this finding. Add to its conversation instead."
        )
    if vuln.review and vuln.review.status == "accepted":
        raise HTTPException(status.HTTP_409_CONFLICT, "This finding is already exempted.")
    file_path = normalize_path(vuln.current_location.file if vuln.current_location else None)
    if not file_path:
        raise HTTPException(status.HTTP_409_CONFLICT, "This finding has no file location to exempt")

    ws = await workspace_settings_service.get_workspace_settings()
    mode = _mode(kind, ws)

    now = datetime.now(timezone.utc)
    # The remediation due date is fixed by the finding's severity right now and never re-derived.
    days = workspace_settings_service.risk_window_days(vuln.current_severity, ws) if kind == "accepted_risk" else None
    extension: RiskExtension | None = None
    if extension_days is not None or extension_justification:
        if kind != "accepted_risk":
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Only an accepted-risk request can ask for more time."
            )
        if extension_days is None or not extension_justification:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Give both the extra days and why they are needed."
            )
        _validate_extension_days(extension_days, now + timedelta(days=days), now, ws)
        extension = RiskExtension(
            requested_days=extension_days,
            justification=validate_risk_comment(extension_justification),
            requested_by_user_id=str(user.id),
            requested_at=now,
        )
    review = vuln.review = FindingReview(
        kind=kind,
        file_path=file_path,
        requested_by_user_id=str(user.id),
        requested_at=now,
        request_comment=comment,
        requested_expires_at=now + timedelta(days=days) if days else None,
        severity_at_request=((vuln.current_severity or "unknown").lower() if kind == "accepted_risk" else None),
        window_days=days,
        extension=extension,
    )
    label = _label(kind)
    what = _what(vuln, file_path)
    meta = {"kind": kind, "file": file_path, "rule_id": vuln.current_rule_id or "", "comment": comment}
    if days:
        meta["window_days"] = days
    if extension:
        meta["extension_days"] = extension.requested_days
    link = f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}"

    if mode == "off":
        # Admin review is off for this kind: the request is its own acceptance. Nothing is pending, so no
        # admin is asked.
        _set_state(review, "accepted", exempt=True)
        review.reviewed_by_user_id = str(user.id)
        review.reviewed_at = now
        off = "admin review is off" if kind == "false_positive" else "admin review of risk acceptance is off"
        review.review_comment = f"Auto-accepted: {off}"
        review.expires_at = review.requested_expires_at
        review.expiry_warnings = _armed_warnings(review.expires_at, now)  # type: ignore[assignment]
        for k, v in _exemption_fields(review, now).items():
            setattr(vuln, k, v)
        await vuln.save()
        await audit_service.record(
            "Finding Review Auto-Accepted",
            actor_type="user",
            actor_user_id=str(user.id),
            project_id=vuln.project_id,
            target_type="vulnerability",
            target_id=str(vuln.id),
            metadata=meta,
        )
        await notification_service.notify(
            "finding.review_decided",
            project_id=vuln.project_id,
            title=f"Your {label} request was accepted",
            body=f"{what}: accepted -- it no longer blocks CI ({off}).",
            link=link,
            severity="info",
            only_user_ids=[str(user.id)],
        )
        if kind == "false_positive":
            await _check_noisy(vuln)
        await _notify_extension_requested(vuln, user)
        return vuln

    if mode == "post_review":
        # Auto-approved: exempt at once so the developer is unblocked, and an admin confirms after the fact.
        _set_state(review, "provisional", exempt=True)
        review.provisional_at = now
        review.expires_at = review.requested_expires_at
        review.expiry_warnings = _armed_warnings(review.expires_at, now)  # type: ignore[assignment]
        for k, v in _exemption_fields(review, now).items():
            setattr(vuln, k, v)
        await vuln.save()
        await audit_service.record(
            "Finding Review Provisionally Accepted",
            actor_type="user",
            actor_user_id=str(user.id),
            project_id=vuln.project_id,
            target_type="vulnerability",
            target_id=str(vuln.id),
            metadata=meta,
        )
        await notification_service.notify(
            "finding.review_decided",
            project_id=vuln.project_id,
            title=f"Your {label} request was auto-approved",
            body=f"{what}: auto-approved -- it no longer blocks CI. A portal admin may follow up.",
            link=link,
            severity="info",
            only_user_ids=[str(user.id)],
        )
        await notification_service.notify(
            "finding.review_requested",
            project_id=vuln.project_id,
            title=f"Auto-approved, needs your review: {label}",
            body=f"{user.email} marked {what} as {label}. It is exempt until you confirm or reject it.",
            link=_REVIEW_LINK,
            severity="warning",
        )
        if kind == "false_positive":
            await _check_noisy(vuln)
        await _notify_extension_requested(vuln, user)
        return vuln

    _set_state(review, "pending", exempt=False)
    vuln.updated_at = now
    await vuln.save()
    await audit_service.record(
        "Finding Review Requested",
        actor_type="user",
        actor_user_id=str(user.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata=meta,
    )
    await notification_service.notify(
        "finding.review_requested",
        project_id=vuln.project_id,
        title=f"Review requested: {label}",
        body=f"{user.email} asks to exempt {what}: {comment}",
        link=_REVIEW_LINK,
        severity="warning",
    )
    await _notify_extension_requested(vuln, user)
    return vuln


async def _notify_extension_requested(vuln: Vulnerability, user: User) -> None:
    """Tell portal admins that more time is waiting on a decision (a no-op without a pending extension).
    The body carries the rule, file and days, never the justification (notifications may be emailed)."""
    ext = vuln.review.extension if vuln.review else None
    if ext is None or ext.status != "pending":
        return
    await notification_service.notify(
        "finding.extension_requested",
        project_id=vuln.project_id,
        title="More time requested on a risk acceptance",
        body=f"{user.email} asks for {ext.requested_days} more days on {_what(vuln)}.",
        link="/admin/finding-reviews?status=extension_pending",
        severity="warning",
    )


async def _is_only_active_admin(admin: User) -> bool:
    admins = await User.find(User.role == "admin", User.is_active == True).to_list()  # noqa: E712
    return {str(a.id) for a in admins} <= {str(admin.id)}


async def decide(
    vuln: Vulnerability,
    accept: bool,
    comment: str | None,
    admin: User,
    expires_in_days: int | None = None,
    extension_decision: str | None = None,
    extension_granted_days: int | None = None,
) -> Vulnerability:
    review = vuln.review
    if review is None or review.status not in OPEN_REVIEW_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, "This review is not open.")
    # Approving your own request defeats the point of review. The one exception is a workspace with a
    # single active admin, who would otherwise be unable to approve anything; that path stays audited
    # (`self_approved`). Rejecting your own request is always fine.
    if accept and review.requested_by_user_id == str(admin.id) and not await _is_only_active_admin(admin):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot approve your own request")
    comment = (comment or "").strip()
    if not accept and not comment:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A comment is required to reject a request")

    now = datetime.now(timezone.utc)
    from_status = review.status
    was_exempt = review.exempt
    fields: dict = {
        "reviewed_by_user_id": str(admin.id),
        "reviewed_at": now,
        "review_comment": comment or None,
        "awaiting": None,
    }
    vuln_fields: dict | None = None
    pending_ext = _pending_extension(review)
    ext_audit: dict = {}
    if accept:
        fields.update(status="accepted", exempt=True)
        if review.kind == "accepted_risk":
            fields["expires_at"] = await _accepted_eta(review, now, expires_in_days)
            fields["expiry_warnings"] = _armed_warnings(fields["expires_at"], now)
            if pending_ext is not None and extension_decision:
                ws = await workspace_settings_service.get_workspace_settings()
                approve_ext = extension_decision == "approve"
                if approve_ext and pending_ext.requested_by_user_id == str(admin.id) and not await _is_only_active_admin(
                    admin
                ):
                    raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot approve your own request")
                decided = _decided_extension(pending_ext, approve_ext, extension_granted_days, comment, admin, now)
                if approve_ext:
                    new_end = fields["expires_at"] + timedelta(days=decided.granted_days)
                    if new_end > now + timedelta(days=ws.risk_acceptance_max_days):
                        raise _max_days_error(ws.risk_acceptance_max_days)
                    ext_audit = {"extension_before": fields["expires_at"].isoformat(), "extension_after": new_end.isoformat()}
                    fields["expires_at"] = new_end
                    fields["expiry_warnings"] = _armed_warnings(new_end, now)
                fields.update(_extension_review_fields(review, decided))
                ext_audit.update(
                    extension_decision=extension_decision,
                    extension_requested_days=decided.requested_days,
                    extension_granted_days=decided.granted_days,
                )
        if not was_exempt:
            vuln_fields = _exemption_fields(review, now)
    else:
        fields.update(status="rejected", exempt=False)
        fields.update(_lapse_fields(review, now))
        # A rejection of something that was exempt (provisional, or an in_review that came from one) puts the
        # finding back in the gate straight away.
        if was_exempt:
            vuln_fields = _reopen_fields(now)
    vuln = await claim(vuln, from_status, fields, vuln_fields)
    review = vuln.review

    await audit_service.record(
        "Finding Review Accepted" if accept else "Finding Review Rejected",
        actor_type="user",
        actor_user_id=str(admin.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={
            "kind": review.kind,
            "file": review.file_path,
            "comment": comment,
            "from_status": from_status,
            # Only possible for the sole active admin (see above); the trail says so.
            "self_approved": accept and review.requested_by_user_id == str(admin.id),
            **({"reopened": True} if not accept and was_exempt else {}),
            **ext_audit,
            **({"extension_lapsed": True} if not accept and pending_ext is not None else {}),
        },
    )
    label = _label(review.kind)
    verdict = "accepted -- it no longer blocks CI" if accept else "rejected -- it blocks CI"
    await notification_service.notify(
        "finding.review_decided",
        project_id=vuln.project_id,
        title=f"Your {label} request was {'accepted' if accept else 'rejected'}",
        body=f"{_what(vuln)}: {verdict}." + (f" Admin comment: {comment}" if comment else ""),
        link=f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}",
        severity="info" if accept else "warning",
        only_user_ids=[review.requested_by_user_id],
    )
    if accept and review.kind == "false_positive" and not was_exempt:
        await _check_noisy(vuln)
    return vuln


async def _accepted_eta(review: FindingReview, now: datetime, expires_in_days: int | None) -> datetime:
    """The end date an admin's acceptance of a risk lands on. The remediation due date is the ceiling: an
    admin can shorten it here; more time is a separate, decided extension."""
    shorter = now + timedelta(days=expires_in_days) if expires_in_days else None
    if review.exempt:
        base = as_utc(review.expires_at)
    else:
        base = as_utc(review.requested_expires_at)
        if base is not None and base <= now:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "The remediation due date has already passed. Ask the requester for a new request.",
            )
    if base is None:
        # A request from before due dates existed: the legacy default, held under the workspace cap.
        ws = await workspace_settings_service.get_workspace_settings()
        days = min(expires_in_days or settings.risk_acceptance_default_expiry_days, ws.risk_acceptance_max_days)
        return now + timedelta(days=days)
    if shorter is not None:
        if shorter > base:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Shortening must end the risk acceptance before its current end date. To give more time, decide "
                "an extension request.",
            )
        return shorter
    return base


async def shorten_eta(vuln: Vulnerability, expires_in_days: int, comment: str | None, admin: User) -> Vulnerability:
    review = vuln.review
    if review is None or not review.exempt or review.kind != "accepted_risk" or review.expires_at is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Only an active risk acceptance has an end date to shorten."
        )
    now = datetime.now(timezone.utc)
    new = now + timedelta(days=expires_in_days)
    before = as_utc(review.expires_at)
    if new >= before:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Shortening must end the risk acceptance before its current end date. To give more time, decide an "
            "extension request.",
        )
    vuln = await claim(
        vuln, review.status, {"expires_at": new, "expiry_warnings": _armed_warnings(new, now)}, {"updated_at": now}
    )
    review = vuln.review
    comment = (comment or "").strip()
    await audit_service.record(
        "Finding Review ETA Shortened",
        actor_type="user",
        actor_user_id=str(admin.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={
            "kind": review.kind,
            "file": review.file_path,
            "before": before.isoformat(),
            "after": new.isoformat(),
            "comment": comment,
        },
    )
    await notification_service.notify(
        "finding.review_decided",
        project_id=vuln.project_id,
        title="Your risk acceptance was shortened",
        body=f"{_what(vuln)} is risk-accepted until {new.date().isoformat()}; CI counts it again after that."
        + (f" Admin comment: {comment}" if comment else ""),
        link=f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}",
        severity="warning",
        only_user_ids=[review.requested_by_user_id],
    )
    return vuln


def _pending_extension(review: FindingReview | None) -> RiskExtension | None:
    ext = review.extension if review else None
    return ext if ext is not None and ext.status == "pending" else None


def _decided_extension(
    ext: RiskExtension, approve: bool, granted_days: int | None, comment: str | None, admin: User, now: datetime
) -> RiskExtension:
    """The extension after an admin's decision. An approval grants `granted_days` (default: all that was
    asked, never more); a rejection needs a comment."""
    comment = (comment or "").strip()
    granted: int | None = None
    if approve:
        granted = granted_days if granted_days is not None else ext.requested_days
        if granted < 1 or granted > ext.requested_days:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "You can approve fewer days than requested, never more."
            )
    elif not comment:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A comment is required to reject an extension request.")
    return ext.model_copy(
        update={
            "status": "approved" if approve else "rejected",
            "granted_days": granted,
            "decided_by_user_id": str(admin.id),
            "decided_at": now,
            "decision_comment": comment or None,
        }
    )


def _extension_review_fields(review: FindingReview, decided: RiskExtension) -> dict:
    """Review fields that record a decided extension: it stays as `extension` (the last one) and joins the history."""
    return {
        "extension": decided.model_dump(),
        "extension_history": [e.model_dump() for e in [*review.extension_history, decided]],
    }


def _lapse_fields(review: FindingReview | None, now: datetime) -> dict:
    """Review fields that lapse a pending extension when its review ends (expiry, rejection, revocation); empty
    when nothing is pending."""
    ext = _pending_extension(review)
    if ext is None:
        return {}
    return _extension_review_fields(review, ext.model_copy(update={"status": "lapsed", "decided_at": now}))


def _current_end(review: FindingReview) -> datetime | None:
    """The date the risk acceptance currently ends: its effective end while exempt, else the due date."""
    return as_utc(review.expires_at if review.exempt else review.requested_expires_at)


def extension_headroom(review: FindingReview | None, max_days: int, now: datetime) -> tuple[int | None, str | None]:
    """How many extra days a requester may still ask for, and why not when it is not possible.

    `(None, reason)` = no request for more time can be made now; `(n, None)` = up to n days; `(0, reason)` = at the
    cap. Mirrors the checks in `request_extension` and `_validate_extension_days` so the two cannot drift."""
    if review is None or review.kind != "accepted_risk" or review.status not in (*OPEN_REVIEW_STATUSES, "accepted"):
        return None, "Only an accepted risk can be given more time."
    if _pending_extension(review) is not None:
        return None, "A request for more time is already waiting."
    if sum(1 for e in review.extension_history if e.status == "approved") >= MAX_APPROVED_EXTENSIONS:
        return None, f"Extended {MAX_APPROVED_EXTENSIONS} times already."
    end = _current_end(review)
    if end is None:
        return None, "This risk acceptance has no end date."
    if end <= now:
        return None, "This risk acceptance has already ended."
    days = int((now + timedelta(days=max_days) - end).total_seconds() // 86400)
    if days <= 0:
        return 0, f"This already ends at the {max_days}-day limit."
    return days, None


async def _thread_note(vuln: Vulnerability, user: User, side: str, body: str, now: datetime) -> None:
    """One message on the review's conversation for an extension event, so the thread tells the whole story.
    Does not change whose turn it is: an extension is decided in the queue, not by a reply."""
    from app.models.review_message import ReviewMessage

    await Vulnerability.get_pymongo_collection().update_one(
        {"_id": vuln.id, "review.id": vuln.review.id},
        {"$set": {"review.last_message_at": now}, "$inc": {"review.message_count": 1}},
    )
    await ReviewMessage(
        vulnerability_id=str(vuln.id),
        project_id=vuln.project_id,
        review_id=vuln.review.id,
        author_user_id=str(user.id),
        author_side=side,  # type: ignore[arg-type]
        body=body[:4000],
        created_at=now,
    ).insert()


async def request_extension(
    vuln: Vulnerability, user: User, project_role: str, days: int, justification: str
) -> Vulnerability:
    """Ask for more time on an accepted risk, while it is exempt or still waiting for its decision. The
    requester, a project owner or a portal admin may ask; one request at a time and at most three approved.
    Nothing about the end date changes until an admin approves."""
    review = vuln.review
    if review is None or review.kind != "accepted_risk" or review.status not in (*OPEN_REVIEW_STATUSES, "accepted"):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Only an accepted-risk request can be given more time."
        )
    if not (str(user.id) == review.requested_by_user_id or project_role == "owner" or user.role == "admin"):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only the requester, a project owner or a portal admin can ask for more time."
        )
    if _pending_extension(review) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "An extension is already waiting for a decision.")
    if sum(1 for e in review.extension_history if e.status == "approved") >= MAX_APPROVED_EXTENSIONS:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This risk acceptance has been extended {MAX_APPROVED_EXTENSIONS} times. Fix the finding or let it end "
            "and open a new request.",
        )
    now = datetime.now(timezone.utc)
    end = _current_end(review)
    if end is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This risk acceptance has no end date to extend.")
    if end <= now:
        raise HTTPException(status.HTTP_409_CONFLICT, "This risk acceptance has already ended.")
    ws = await workspace_settings_service.get_workspace_settings()
    _validate_extension_days(days, end, now, ws)
    justification = validate_risk_comment(justification)
    ext = RiskExtension(
        requested_days=days, justification=justification, requested_by_user_id=str(user.id), requested_at=now
    )
    vuln = await claim(
        vuln,
        review.status,
        {"extension": ext.model_dump()},
        match={"$or": [{"review.extension": None}, {"review.extension.status": {"$ne": "pending"}}]},
    )
    await _thread_note(
        vuln, user, "requester" if str(user.id) == review.requested_by_user_id or project_role == "owner" else "admin",
        f"Requested {days} more days: {justification}", now,
    )
    await audit_service.record(
        "Risk Acceptance Extension Requested",
        actor_type="user",
        actor_user_id=str(user.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={"kind": review.kind, "file": review.file_path, "requested_days": days, "justification": justification},
    )
    await _notify_extension_requested(vuln, user)
    return vuln


async def decide_extension(
    vuln: Vulnerability, admin: User, approve: bool, granted_days: int | None, comment: str | None
) -> Vulnerability:
    """An admin's decision on a pending extension. Approving moves the end date by exactly `granted_days`
    (which may be fewer than asked, never more) and re-arms the warnings; rejecting leaves it alone."""
    review = vuln.review
    ext = _pending_extension(review)
    if ext is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "No extension is waiting for a decision.")
    if approve and ext.requested_by_user_id == str(admin.id) and not await _is_only_active_admin(admin):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot approve your own request")
    now = datetime.now(timezone.utc)
    decided = _decided_extension(ext, approve, granted_days, comment, admin, now)
    fields = _extension_review_fields(review, decided)
    before = _current_end(review)
    after = before
    if approve:
        if before is None or before <= now:
            raise HTTPException(status.HTTP_409_CONFLICT, "This risk acceptance has already ended.")
        ws = await workspace_settings_service.get_workspace_settings()
        after = before + timedelta(days=decided.granted_days)
        if after > now + timedelta(days=ws.risk_acceptance_max_days):
            raise _max_days_error(ws.risk_acceptance_max_days)
        if review.exempt:
            fields["expires_at"] = after
            fields["expiry_warnings"] = _armed_warnings(after, now)
        else:
            fields["requested_expires_at"] = after
    vuln = await claim(
        vuln,
        review.status,
        fields,
        {"updated_at": now},
        match={"review.extension.id": ext.id, "review.extension.status": "pending"},
    )
    review = vuln.review
    note = (
        f"Approved {decided.granted_days} of {ext.requested_days} more days."
        if approve
        else "Rejected the request for more time."
    ) + (f" {decided.decision_comment}" if decided.decision_comment else "")
    await _thread_note(vuln, admin, "admin", note, now)
    await audit_service.record(
        "Risk Acceptance Extension Approved" if approve else "Risk Acceptance Extension Rejected",
        actor_type="user",
        actor_user_id=str(admin.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={
            "kind": review.kind,
            "file": review.file_path,
            "requested_days": ext.requested_days,
            "granted_days": decided.granted_days,
            "before": before.isoformat() if before else None,
            "after": after.isoformat() if after else None,
            "comment": decided.decision_comment,
        },
    )
    await notification_service.notify(
        "finding.review_decided",
        project_id=vuln.project_id,
        title="Your request for more time was " + ("approved" if approve else "rejected"),
        body=(
            f"{_what(vuln)}: {decided.granted_days} more days approved; risk accepted until "
            f"{after.date().isoformat()}."
            if approve
            else f"{_what(vuln)}: not extended; the end date stays {after.date().isoformat() if after else 'unchanged'}."
        )
        + (f" Admin comment: {decided.decision_comment}" if decided.decision_comment else ""),
        link=f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}",
        severity="info" if approve else "warning",
        only_user_ids=[ext.requested_by_user_id],
    )
    return vuln


async def bulk_extend(admin: User, vulnerability_ids: list[str], days: int, comment: str) -> list[dict]:
    """Extend up to 100 exempt risk acceptances by `days` each (an admin act, audited per row). Each row is
    checked on its own -- it must be an exempt accepted risk with an end date, and the new end must stay within
    the workspace maximum -- and reports its own outcome. Requesters are told once per project."""
    ws = await workspace_settings_service.get_workspace_settings()
    now = datetime.now(timezone.utc)
    results: list[dict] = []
    told: dict[tuple[str, str], list[Vulnerability]] = {}
    for vid in dict.fromkeys(vulnerability_ids):
        vuln = await Vulnerability.get(vid) if PydanticObjectId.is_valid(vid) else None
        review = vuln.review if vuln else None
        if vuln is None or review is None:
            results.append({"id": vid, "ok": False, "detail": "Review not found", "expires_at": None})
            continue
        end = as_utc(review.expires_at)
        if not review.exempt or review.kind != "accepted_risk" or end is None:
            results.append(
                {"id": vid, "ok": False, "detail": "Only an active risk acceptance with an end date can be extended.",
                 "expires_at": end}
            )
            continue
        new_end = end + timedelta(days=days)
        if new_end > now + timedelta(days=ws.risk_acceptance_max_days):
            results.append(
                {"id": vid, "ok": False,
                 "detail": f"Risk can be accepted for at most {ws.risk_acceptance_max_days} days from today.",
                 "expires_at": end}
            )
            continue
        try:
            vuln = await claim(
                vuln,
                review.status,
                {"expires_at": new_end, "expiry_warnings": _armed_warnings(new_end, now)},
                {"updated_at": now},
                match={"review.expires_at": review.expires_at},
            )
        except HTTPException as e:
            results.append({"id": vid, "ok": False, "detail": str(e.detail), "expires_at": end})
            continue
        await audit_service.record(
            "Finding Review ETA Extended",
            actor_type="user",
            actor_user_id=str(admin.id),
            project_id=vuln.project_id,
            target_type="vulnerability",
            target_id=str(vuln.id),
            metadata={
                "kind": vuln.review.kind,
                "file": vuln.review.file_path,
                "before": end.isoformat(),
                "after": new_end.isoformat(),
                "days": days,
                "comment": comment,
                "bulk": True,
            },
        )
        results.append({"id": vid, "ok": True, "detail": None, "expires_at": new_end})
        told.setdefault((vuln.project_id, vuln.review.requested_by_user_id), []).append(vuln)
    for (project_id, user_id), rows in told.items():
        await notification_service.notify(
            "finding.review_decided",
            project_id=project_id,
            title=f"Risk acceptance extended on {len(rows)} finding{'s' if len(rows) != 1 else ''}",
            body=f"A portal admin gave {days} more days. {comment}",
            link=f"/projects/{project_id}/vulnerabilities?view=risk",
            severity="info",
            only_user_ids=[user_id],
        )
    return results


async def expire_accepted_risks() -> int:
    """Lapse every exempt risk whose `expires_at` has passed: the review becomes `expired` (its
    `reviewed_at` is kept, so an old risk acknowledgement stops counting), the finding reopens and the
    requester and the project owners are told. A not-yet-exempt risk (pending, or in review from pending)
    whose remediation due date has passed also becomes `expired`, with nothing to reopen. Returns how many lapsed.
    Idempotent: an expired row is no longer exempt or open."""
    now = datetime.now(timezone.utc)
    lapsed = 0
    rows = await Vulnerability.find({"review.exempt": True, "review.expires_at": {"$lte": now}}).to_list()
    for vuln in rows:
        review = vuln.review
        try:
            fresh = await claim(
                vuln,
                review.status,
                {"status": "expired", "exempt": False, "awaiting": None, **_lapse_fields(review, now)},
                _reopen_fields(now),
            )
        except HTTPException:
            continue  # decided or revoked a moment ago
        await _record_expiry(
            fresh,
            before_decision=False,
            ended=review.expires_at,
            notify_owners=True,
            extension_lapsed=_pending_extension(review) is not None,
        )
        lapsed += 1
    waiting = await Vulnerability.find(
        {
            "review.status": {"$in": ["pending", "in_review"]},
            "review.exempt": False,
            "review.kind": "accepted_risk",
            "review.requested_expires_at": {"$lte": now},
        }
    ).to_list()
    for vuln in waiting:
        review = vuln.review
        try:
            fresh = await claim(
                vuln, review.status, {"status": "expired", "awaiting": None, **_lapse_fields(review, now)}
            )
        except HTTPException:
            continue
        await _record_expiry(
            fresh,
            before_decision=True,
            ended=review.requested_expires_at,
            notify_owners=False,
            extension_lapsed=_pending_extension(review) is not None,
        )
        lapsed += 1
    return lapsed


async def _record_expiry(
    vuln: Vulnerability,
    *,
    before_decision: bool,
    ended: datetime | None,
    notify_owners: bool,
    extension_lapsed: bool = False,
) -> None:
    review = vuln.review
    await audit_service.record(
        "Finding Review Expired",
        actor_type="system",
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={
            "kind": review.kind,
            "file": review.file_path,
            "expired_at": as_utc(ended).isoformat() if ended else None,
            **({"before_decision": True} if before_decision else {}),
            **({"extension_lapsed": True} if extension_lapsed else {}),
        },
    )
    recipients = [review.requested_by_user_id]
    if notify_owners:
        recipients += [o for o in await _owner_ids(vuln.project_id) if o not in recipients]
    await notification_service.notify(
        "finding.review_decided",
        project_id=vuln.project_id,
        title="Your accepted risk request expired" if before_decision else "Your accepted risk expired",
        body=(
            f"{_what(vuln)}: the remediation due date passed before a decision; it still blocks CI. Request again if "
            "the risk still stands."
            if before_decision
            else f"{_what(vuln)} blocks CI again; request a new acceptance if the risk still stands."
        ),
        link=f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}",
        severity="warning",
        only_user_ids=recipients,
    )


async def warn_expiring_risks() -> int:
    """Tell the requester and project owners once at 7 days and once at 1 day before an exempt risk's end date.
    The claim is an atomic `$addToSet` on `review.expiry_warnings`: only the process whose update changed the
    array notifies, so repeated ticks (or replicas) cannot repeat a warning. Returns how many were sent."""
    now = datetime.now(timezone.utc)
    rows = await Vulnerability.find(
        {
            "review.exempt": True,
            "review.kind": "accepted_risk",
            "review.expires_at": {"$gt": now, "$lte": now + timedelta(days=7)},
        }
    ).to_list()
    sent = 0
    for vuln in rows:
        review = vuln.review
        left = as_utc(review.expires_at) - now
        window, add = ("1d", ["7d", "1d"]) if left <= timedelta(days=1) else ("7d", ["7d"])
        res = await Vulnerability.get_pymongo_collection().update_one(
            {"_id": vuln.id, "review.id": review.id, "review.expiry_warnings": {"$ne": window}},
            {"$addToSet": {"review.expiry_warnings": {"$each": add}}},
        )
        if res.modified_count != 1:
            continue
        recipients = [review.requested_by_user_id] + [
            o for o in await _owner_ids(vuln.project_id) if o != review.requested_by_user_id
        ]
        await notification_service.notify(
            "finding.risk_expiring",
            project_id=vuln.project_id,
            title=f"Risk acceptance ends in {'1 day' if window == '1d' else '7 days'}",
            body=f"CI counts {_what(vuln)} again from {as_utc(review.expires_at).date().isoformat()}. Fix it, or "
            "ask for more time on the finding page.",
            link=f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}",
            severity="warning",
            only_user_ids=recipients,
        )
        sent += 1
    return sent


async def tick() -> None:
    """Review upkeep on every poll tick: lapse expired risks, then send the end-date warnings. Each step is
    isolated so one failure cannot starve the other."""
    for step in (expire_accepted_risks, warn_expiring_risks):
        try:
            await step()
        except Exception:
            logger.warning("finding review upkeep step failed", step=step.__name__, exc_info=True)


async def revoke(vuln: Vulnerability, comment: str, admin: User) -> Vulnerability:
    review = vuln.review
    if review is None or review.status != "accepted":
        raise HTTPException(status.HTTP_409_CONFLICT, "Only an accepted exemption can be revoked")
    comment = (comment or "").strip()
    if not comment:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A comment is required to revoke an exemption")

    now = datetime.now(timezone.utc)
    pending_before = review
    vuln = await claim(
        vuln,
        "accepted",
        {
            "status": "revoked",
            "exempt": False,
            "awaiting": None,
            "reviewed_by_user_id": str(admin.id),
            "reviewed_at": now,
            "review_comment": comment,
            **_lapse_fields(pending_before, now),
        },
        _reopen_fields(now),
    )
    review = vuln.review

    await audit_service.record(
        "Finding Review Revoked",
        actor_type="user",
        actor_user_id=str(admin.id),
        project_id=vuln.project_id,
        target_type="vulnerability",
        target_id=str(vuln.id),
        metadata={
            "kind": review.kind,
            "file": review.file_path,
            "comment": comment,
            **({"extension_lapsed": True} if _pending_extension(pending_before) is not None else {}),
        },
    )
    await notification_service.notify(
        "finding.review_decided",
        project_id=vuln.project_id,
        title=f"Your {_label(review.kind)} exemption was revoked",
        body=f"{_what(vuln)} blocks CI again. Admin comment: {comment}",
        link=f"/projects/{vuln.project_id}/vulnerabilities/{vuln.id}",
        severity="warning",
        only_user_ids=[review.requested_by_user_id],
    )
    return vuln


async def accepted_exemptions(project_id: str, repo_scope_key: str) -> list[dict[str, str]]:
    """Every exempt (fingerprint, file) in one project's repo scope -- never another project's or
    another repo's. `review.exempt` is the one signal (provisional and accepted both set it). The one query
    both report ingestion and the scanner create-scan response use."""
    await expire_accepted_risks()
    rows = await Vulnerability.get_pymongo_collection().find(
        {"project_id": project_id, "repo_scope_key": repo_scope_key, "review.exempt": True},
        {"fingerprint": 1, "review.file_path": 1, "review.kind": 1},
    ).to_list(length=None)
    return [
        {"fingerprint": r["fingerprint"], "file": normalize_path(r["review"]["file_path"]), "kind": r["review"]["kind"]}
        for r in rows
    ]


async def review_people(
    rows: list[Vulnerability],
) -> tuple[dict[str, str], dict[tuple[str, str], str | None]]:
    """For display: user id -> name, and (project_id, requester id) -> the requester's current role in that
    project ("admin" for a portal admin, None when no longer a member)."""
    uids = {r.review.requested_by_user_id for r in rows if r.review}
    uids |= {r.review.reviewed_by_user_id for r in rows if r.review and r.review.reviewed_by_user_id}
    valid = [PydanticObjectId(u) for u in uids if PydanticObjectId.is_valid(u)]
    users = await User.find(In(User.id, valid)).to_list() if valid else []
    names = {str(u.id): (u.name or u.email) for u in users}
    platform_admins = {str(u.id) for u in users if u.role == "admin"}
    pids = {r.project_id for r in rows if r.review}
    members = (
        await ProjectMember.find(
            In(ProjectMember.project_id, list(pids)), In(ProjectMember.user_id, list(uids))
        ).to_list()
        if pids and uids
        else []
    )
    by_member = {(m.project_id, m.user_id): m.role for m in members}
    roles: dict[tuple[str, str], str | None] = {}
    for r in rows:
        if not r.review:
            continue
        uid = r.review.requested_by_user_id
        roles[(r.project_id, uid)] = "admin" if uid in platform_admins else by_member.get((r.project_id, uid))
    return names, roles


async def migrate_unreviewed_false_positives() -> int:
    """Startup migration: a false-positive verdict set before admin review existed was never
    reviewed, so it goes back to blocking as a pending request (comment and requester preserved).
    Dependency findings cannot be false positives any more; theirs reopen with no request. Idempotent:
    a migrated row has a review, and only review-less resolved/false_positive rows are touched."""
    coll = Vulnerability.get_pymongo_collection()
    now = datetime.now(timezone.utc)
    rows = await coll.find(
        {"status": "resolved", "resolution_reason": "false_positive", "review": None}
    ).to_list(length=None)
    for r in rows:
        location = (r.get("current_location") or {}).get("file")
        reopen = {
            "status": "open",
            "resolution_reason": None,
            "resolved_at": None,
            "resolved_by_user_id": None,
            "reopened_at": now,
            "updated_at": now,
        }
        if r.get("current_kind") != "sca" and location and r.get("resolved_by_user_id"):
            reopen["review"] = FindingReview(
                kind="false_positive",
                file_path=normalize_path(location),
                requested_by_user_id=r["resolved_by_user_id"],
                requested_at=r.get("resolved_at") or now,
                request_comment=r.get("resolution_comment") or "(marked before admin review existed)",
            ).model_dump()
        else:
            reopen["resolution_comment"] = None
        await coll.update_one({"_id": r["_id"]}, {"$set": reopen})
        await audit_service.record(
            "Finding Review Migrated",
            actor_type="system",
            project_id=r.get("project_id"),
            target_type="vulnerability",
            target_id=str(r["_id"]),
            metadata={"to": "pending review" if "review" in reopen else "open (dependency finding)"},
        )
    return len(rows)


async def migrate_risk_review_toggle() -> bool:
    """Startup migration: seed `risk_acceptance_review_required` from `finding_review_required` when the
    stored settings predate it, so an upgrade never loosens review (the old switch governed accepted risk
    on dependency findings). Reads the raw document because a Beanie load would fill in the default and
    hide that the field was never stored. Idempotent: once stored, the field is never overwritten."""
    coll = WorkspaceSettings.get_pymongo_collection()
    doc = await coll.find_one({"risk_acceptance_review_required": {"$exists": False}})
    if doc is None:
        return False
    await coll.update_one(
        {"_id": doc["_id"]},
        {"$set": {"risk_acceptance_review_required": bool(doc.get("finding_review_required", False))}},
    )
    return True


async def migrate_review_defaults_v2() -> bool:
    """Startup migration: admin review became the default (on) for both kinds. A stored workspace that
    predates that still has the old default (off) persisted, so flip each switch on -- unless the audit
    log shows an admin explicitly set that switch to False, which is a choice and is kept. Never touches
    Vulnerability rows. Idempotent via `review_defaults_v2_applied`; no stored singleton means the new
    defaults apply on creation."""
    coll = WorkspaceSettings.get_pymongo_collection()
    doc = await coll.find_one({"review_defaults_v2_applied": {"$exists": False}})
    if doc is None:
        return False
    before: dict[str, bool] = {}
    after: dict[str, bool] = {}
    for flag in ("finding_review_required", "risk_acceptance_review_required"):
        before[flag] = bool(doc.get(flag, False))
        chose_off = await AuditLog.get_pymongo_collection().find_one(
            {"action": "Workspace Settings Updated", f"metadata.{flag}": False}
        )
        after[flag] = before[flag] if chose_off else True
    await coll.update_one({"_id": doc["_id"]}, {"$set": {**after, "review_defaults_v2_applied": True}})
    await audit_service.record(
        "Workspace Settings Migrated",
        actor_type="system",
        target_type="workspace_settings",
        metadata={"before": before, "after": after},
    )
    changed = [f for f in after if after[f] != before[f]]
    if changed:
        await notification_service.notify(
            "finding.review_requested",
            title="Admin review of finding exemptions is now on by default",
            body="Review was switched on for: " + ", ".join(changed) + ". Accepted risks now expire after "
            f"{settings.risk_acceptance_default_expiry_days} days. Change it under Workspace Settings.",
            link="/admin/settings",
            severity="info",
        )
    return True


async def migrate_unreviewed_accepted_risks() -> int:
    """Startup migration: an accepted risk set before it went through review (owner/admin-only
    direct triage) was never reviewed, so it goes back to blocking as a pending request. The requester
    and comment come from the audit trail when it can be found; otherwise the row simply reopens with no
    request. Never auto-accepted. Idempotent: a migrated row is `open`, and only review-less
    accepted_risk rows are touched."""
    coll = Vulnerability.get_pymongo_collection()
    now = datetime.now(timezone.utc)
    rows = await coll.find({"status": "accepted_risk", "review": None}).to_list(length=None)
    for r in rows:
        vid = str(r["_id"])
        trail = await AuditLog.get_pymongo_collection().find_one(
            {
                "target_type": "vulnerability",
                "target_id": vid,
                "action": "Vulnerability Status Updated",
                "metadata.status.after": "accepted_risk",
            },
            sort=[("created_at", -1)],
        )
        location = (r.get("current_location") or {}).get("file")
        reopen = {
            "status": "open",
            "resolution_reason": None,
            "resolution_comment": None,
            "resolved_at": None,
            "resolved_by_user_id": None,
            "reopened_at": now,
            "updated_at": now,
        }
        requester = (trail or {}).get("actor_user_id")
        if requester and location:
            reopen["review"] = FindingReview(
                kind="accepted_risk",
                file_path=normalize_path(location),
                requested_by_user_id=requester,
                requested_at=trail.get("created_at") or now,
                request_comment=r.get("resolution_comment") or "(accepted before risk review existed)",
            ).model_dump()
        await coll.update_one({"_id": r["_id"]}, {"$set": reopen})
        await audit_service.record(
            "Finding Review Migrated",
            actor_type="system",
            project_id=r.get("project_id"),
            target_type="vulnerability",
            target_id=vid,
            metadata={"to": "pending review" if "review" in reopen else "open (requester unknown)"},
        )
    return len(rows)


async def migrate_review_modes_v3() -> bool:
    """Startup migration: the two on/off review switches became review modes. `finding_review_required` true ->
    false positives `post_review` (auto-approved, reviewed after the fact), false -> `off`;
    `risk_acceptance_review_required` true -> `pre_approval`, false -> `off`. Never touches Vulnerability rows.
    Audited, and admins are told when false positives moved to `post_review` because that loosens the gate
    for every existing workspace. Idempotent via `review_modes_v3_applied`; no stored singleton means the new
    defaults apply on creation."""
    coll = WorkspaceSettings.get_pymongo_collection()
    doc = await coll.find_one({"review_modes_v3_applied": {"$exists": False}})
    if doc is None:
        return False
    before = {
        "finding_review_required": bool(doc.get("finding_review_required", True)),
        "risk_acceptance_review_required": bool(doc.get("risk_acceptance_review_required", True)),
    }
    after = {
        "false_positive_review_mode": "post_review" if before["finding_review_required"] else "off",
        "risk_acceptance_review_mode": "pre_approval" if before["risk_acceptance_review_required"] else "off",
    }
    await coll.update_one({"_id": doc["_id"]}, {"$set": {**after, "review_modes_v3_applied": True}})
    await audit_service.record(
        "Workspace Settings Migrated",
        actor_type="system",
        target_type="workspace_settings",
        metadata={"before": before, "after": after},
    )
    if after["false_positive_review_mode"] == "post_review":
        await notification_service.notify(
            "finding.review_requested",
            title="False-positive requests are now auto-approved and reviewed after the fact",
            body="A false-positive request now stops blocking CI at once and waits in the review queue for an "
            "admin to confirm it. To require approval first, change it under Settings > General.",
            link="/settings/general",
            severity="info",
        )
    return True


async def migrate_review_fields_v3() -> int:
    """Startup migration: give every existing review its identity (`id`), `exempt` (true exactly when it was
    `accepted`) and the new counters. Pending rows stay `pending` whatever the mode: a mode never rewrites
    rows. Python loop, not an aggregation update, because mongomock's support for those is partial.
    Idempotent: only rows with no `review.exempt` are touched. Returns how many were migrated."""
    coll = Vulnerability.get_pymongo_collection()
    rows = await coll.find({"review": {"$ne": None}, "review.exempt": {"$exists": False}}, {"review.status": 1}).to_list(
        length=None
    )
    for r in rows:
        await coll.update_one(
            {"_id": r["_id"]},
            {
                "$set": {
                    "review.id": uuid4().hex,
                    "review.exempt": r["review"].get("status") == "accepted",
                    "review.message_count": 0,
                    "review.expiry_warnings": [],
                }
            },
        )
    if rows:
        await audit_service.record(
            "Finding Review Migrated",
            actor_type="system",
            target_type="vulnerability",
            metadata={"to": "review identity and exemption flag", "rows": len(rows)},
        )
    return len(rows)


async def migrate_risk_windows_v1() -> bool:
    """Startup migration: store the per-severity remediation windows on a workspace that predates them, clamped to
    its stored `risk_acceptance_max_days` (a stored maximum of 90 cannot hold a 180-day low window). Never raises
    the stored maximum; admins are told when a window had to be capped. Idempotent via `risk_windows_v1_applied`;
    no stored singleton means the new defaults apply on creation."""
    from app.models.workspace_settings import RiskAcceptanceWindows

    coll = WorkspaceSettings.get_pymongo_collection()
    doc = await coll.find_one({"risk_windows_v1_applied": {"$exists": False}})
    if doc is None:
        return False
    max_days = int(doc.get("risk_acceptance_max_days", 90))
    defaults = RiskAcceptanceWindows().model_dump()
    clamped = {k: min(v, max_days) for k, v in defaults.items()}
    update: dict = {"risk_windows_v1_applied": True}
    if "risk_acceptance_windows" not in doc:
        update["risk_acceptance_windows"] = clamped
    await coll.update_one({"_id": doc["_id"]}, {"$set": update})
    capped = [k for k in defaults if clamped[k] != defaults[k]] if "risk_acceptance_windows" not in doc else []
    await audit_service.record(
        "Workspace Settings Migrated",
        actor_type="system",
        target_type="workspace_settings",
        metadata={"risk_acceptance_windows": update.get("risk_acceptance_windows"), "risk_acceptance_max_days": max_days},
    )
    if capped:
        await notification_service.notify(
            "finding.review_requested",
            title="Remediation windows are capped by your maximum",
            body=f"The {', '.join(capped)} window(s) are capped at {max_days} days by your longest risk acceptance. "
            "Raise it under Settings > General to use the recommended windows (low 180 days).",
            link="/settings/general",
            severity="info",
        )
    return True


ETA_BACKFILL_DAYS = 14


async def migrate_risk_eta_backfill_v1() -> int:
    """Startup migration: every existing risk acceptance with no end date gets one, `ETA_BACKFILL_DAYS` days
    from deploy (not from the original acceptance, which would expire most legacy rows on deploy day). Exempt
    accepted risks get `expires_at`; an open, not-yet-exempt risk gets its `requested_expires_at`. Each update
    is conditioned on the null field, so a re-run touches nothing; the workspace marker is set last, after the
    grouped notices, so a crash before it re-runs harmlessly. Returns how many rows were given an end date."""
    ws = await workspace_settings_service.get_workspace_settings()
    if ws.risk_eta_backfill_v1_at is not None:
        return 0
    now = datetime.now(timezone.utc)
    end = now + timedelta(days=ETA_BACKFILL_DAYS)
    coll = Vulnerability.get_pymongo_collection()
    plans = (
        (
            "expires_at",
            {"review.kind": "accepted_risk", "review.exempt": True, "review.expires_at": None},
            {"review.expires_at": end, "review.expiry_warnings": [], "review.eta_backfilled_at": now},
        ),
        (
            "requested_expires_at",
            {
                "review.kind": "accepted_risk",
                "review.status": {"$in": ["pending", "in_review"]},
                "review.exempt": False,
                "review.requested_expires_at": None,
            },
            {"review.requested_expires_at": end, "review.eta_backfilled_at": now},
        ),
    )
    touched: list[tuple[str, str]] = []  # (project_id, requester id)
    for field, cond, update in plans:
        rows = await coll.find(cond, {"project_id": 1, "review.requested_by_user_id": 1}).to_list(length=None)
        for r in rows:
            res = await coll.update_one({"_id": r["_id"], **cond}, {"$set": update})
            if res.modified_count != 1:
                continue
            touched.append((r["project_id"], r["review"]["requested_by_user_id"]))
            await audit_service.record(
                "Risk ETA Backfilled",
                actor_type="system",
                project_id=r["project_id"],
                target_type="vulnerability",
                target_id=str(r["_id"]),
                metadata={"field": field, "end": end.isoformat(), "days": ETA_BACKFILL_DAYS},
            )
    if touched:
        await audit_service.record(
            "Risk ETA Backfill Completed",
            actor_type="system",
            target_type="workspace_settings",
            metadata={"rows": len(touched), "end": end.isoformat()},
        )
        by_project: dict[str, list[str]] = {}
        for pid, uid in touched:
            by_project.setdefault(pid, []).append(uid)
        for pid, requesters in by_project.items():
            project = await workspace_settings_service.load_project(pid)
            if project is None:
                continue
            recipients = {o: len(requesters) for o in await _owner_ids(pid)}
            for uid in set(requesters):
                recipients.setdefault(uid, requesters.count(uid))
            for uid, n in recipients.items():
                await notification_service.notify(
                    "finding.risk_eta_set",
                    project_id=pid,
                    title=f"End date set on {n} accepted risk{'s' if n != 1 else ''} in {project.name}",
                    body=f"These risk acceptances now end on {end.date().isoformat()} "
                    f"({ETA_BACKFILL_DAYS} days from today). After that each finding blocks CI again. "
                    "To keep one longer, open it and choose Request more time.",
                    link=f"/projects/{pid}/vulnerabilities?view=risk",
                    severity="warning",
                    only_user_ids=[uid],
                )
        await notification_service.notify(
            "finding.review_requested",
            title=f"Risk acceptances backfilled: {len(touched)} now end on {end.date().isoformat()}",
            body="Existing risk acceptances with no end date were given one. Review the list before it ends.",
            link="/admin/finding-reviews?status=ending_soon",
            severity="info",
        )
    await WorkspaceSettings.get_pymongo_collection().update_one(
        {"_id": ws.id}, {"$set": {"risk_eta_backfill_v1_at": now}}
    )
    return len(touched)
