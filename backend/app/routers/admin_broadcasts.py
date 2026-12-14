"""Admin Broadcast center: drafts, preview, approve (with confirmed counts), reject, deliveries.

Portal admins only. There is no delete route (history is evidence) and no "send now": a draft becomes a
send only through `POST .../approve`, which needs the exact recipient counts. See broadcast_service.
"""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse

from app.core.deps import require_admin
from app.core.timeutils import as_utc
from app.models.broadcast import Broadcast
from app.models.user import User
from app.schemas.broadcast import (
    ApproveRequest,
    AudienceIn,
    BroadcastCreateRequest,
    BroadcastListResponse,
    BroadcastOut,
    BroadcastPreview,
    BroadcastUpdateRequest,
    DeliveryListResponse,
    DeliveryOut,
    RejectRequest,
)
from app.models.broadcast import BroadcastAudience
from app.services import broadcast_service
from app.services.risk_acknowledgement_service import mask_email

router = APIRouter(prefix="/admin/broadcasts", tags=["broadcasts"], dependencies=[Depends(require_admin)])


def _out(b: Broadcast, names: dict[str, str]) -> BroadcastOut:
    return BroadcastOut(
        id=str(b.id),
        kind=b.kind,
        status=b.status,
        revision=b.revision,
        title=b.title,
        body=b.body,
        link=b.link,
        severity=b.severity,
        channels=list(b.channels),
        audience=AudienceIn(**b.audience.model_dump()),
        source=b.source,
        created_by_user_id=b.created_by_user_id,
        created_by_name=names.get(b.created_by_user_id or ""),
        created_at=as_utc(b.created_at),
        updated_at=as_utc(b.updated_at),
        updated_by_user_id=b.updated_by_user_id,
        approved_by_user_id=b.approved_by_user_id,
        approved_by_name=names.get(b.approved_by_user_id or ""),
        approved_at=as_utc(b.approved_at),
        confirmed_counts=b.confirmed_counts,
        rejected_by_user_id=b.rejected_by_user_id,
        rejected_by_name=names.get(b.rejected_by_user_id or ""),
        rejected_at=as_utc(b.rejected_at),
        reject_reason=b.reject_reason,
        sent_at=as_utc(b.sent_at),
        counts=b.counts,
    )


async def _render(*broadcasts: Broadcast) -> list[BroadcastOut]:
    ids = {
        i
        for b in broadcasts
        for i in (b.created_by_user_id, b.approved_by_user_id, b.rejected_by_user_id)
    }
    names = await broadcast_service.names_for(ids)
    return [_out(b, names) for b in broadcasts]


async def _one(broadcast_id: str) -> Broadcast:
    b = await broadcast_service.get(broadcast_id)
    if b is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Broadcast not found")
    return b


def _refusal(exc: broadcast_service.BroadcastError) -> JSONResponse:
    content: dict = {"detail": exc.message}
    if exc.preview is not None:
        content["preview"] = exc.preview
    return JSONResponse(status_code=exc.status_code, content=content)


@router.get("", response_model=BroadcastListResponse)
async def list_broadcasts(
    status_filter: Literal["drafts", "history"] = Query("drafts", alias="status"),
    cursor: str | None = None,
    limit: int = Query(20, ge=1, le=100),
):
    try:
        rows, next_cursor, drafts = await broadcast_service.list_page(status_filter, cursor, limit)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid cursor")
    return BroadcastListResponse(items=await _render(*rows), next_cursor=next_cursor, draft_count=drafts)


@router.post("", response_model=BroadcastOut, status_code=status.HTTP_201_CREATED)
async def create_broadcast(payload: BroadcastCreateRequest, admin: User = Depends(require_admin)):
    b = await broadcast_service.create_draft(
        admin,
        title=payload.title,
        body=payload.body,
        link=payload.link,
        severity=payload.severity,
        channels=payload.channels,
        audience=BroadcastAudience(**payload.audience.model_dump()),
    )
    return (await _render(b))[0]


@router.get("/{broadcast_id}", response_model=BroadcastOut)
async def get_broadcast(broadcast_id: str):
    return (await _render(await _one(broadcast_id)))[0]


@router.patch("/{broadcast_id}", response_model=BroadcastOut)
async def update_broadcast(broadcast_id: str, payload: BroadcastUpdateRequest, admin: User = Depends(require_admin)):
    fields = payload.model_dump(exclude_unset=True)
    fields.pop("revision", None)
    try:
        b = await broadcast_service.update(broadcast_id, admin, payload.revision, fields)
    except broadcast_service.BroadcastError as exc:
        return _refusal(exc)
    return (await _render(b))[0]


@router.get("/{broadcast_id}/preview", response_model=BroadcastPreview)
async def preview_broadcast(broadcast_id: str, admin: User = Depends(require_admin)):
    b = await _one(broadcast_id)
    preview, *_ = await broadcast_service.compute_preview(b, admin)
    return preview


@router.post("/{broadcast_id}/approve", response_model=BroadcastOut, status_code=status.HTTP_202_ACCEPTED)
async def approve_broadcast(broadcast_id: str, payload: ApproveRequest, admin: User = Depends(require_admin)):
    try:
        b = await broadcast_service.approve(
            broadcast_id, admin, payload.revision, payload.confirm_in_app_count, payload.confirm_email_count
        )
    except broadcast_service.BroadcastError as exc:
        return _refusal(exc)
    return (await _render(b))[0]


@router.post("/{broadcast_id}/reject", response_model=BroadcastOut)
async def reject_broadcast(broadcast_id: str, payload: RejectRequest, admin: User = Depends(require_admin)):
    try:
        b = await broadcast_service.reject(broadcast_id, admin, payload.reason)
    except broadcast_service.BroadcastError as exc:
        return _refusal(exc)
    return (await _render(b))[0]


@router.get("/{broadcast_id}/deliveries", response_model=DeliveryListResponse)
async def list_deliveries(
    broadcast_id: str,
    channel: Literal["in_app", "email"] | None = None,
    status_filter: str | None = Query(None, alias="status"),
    cursor: str | None = None,
    limit: int = Query(50, ge=1, le=200),
):
    await _one(broadcast_id)
    try:
        rows, next_cursor, counts = await broadcast_service.delivery_page(
            broadcast_id, channel, status_filter, cursor, limit
        )
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid cursor")
    return DeliveryListResponse(
        items=[
            DeliveryOut(
                user_name=user.name if user else None,
                user_email_masked=mask_email(user.email) if user else None,
                channel=d.channel,
                status=d.status,
                error_type=d.error_type,
                updated_at=as_utc(d.updated_at),
            )
            for d, user in rows
        ],
        next_cursor=next_cursor,
        counts=counts,
    )
