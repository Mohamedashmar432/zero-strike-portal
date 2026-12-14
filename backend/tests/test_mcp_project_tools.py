"""Admin MCP project tools (docs/ADMIN_MCP.md): get_finding_review, list_project_reviews,
get_project_audit_trail, list_project_members. Masked emails, redaction, paging, refusals, audit rows."""

import json
from datetime import datetime, timedelta, timezone

from app.models.audit_log import AuditLog
from app.models.project_member import ProjectMember
from app.models.review_message import ReviewMessage
from app.models.user_activity_day import UserActivityDay
from app.models.vulnerability import RiskExtension, Vulnerability
from app.services import audit_service
from tests.test_mcp import _call, _rpc, _run
from tests.test_mcp_admin_tools import PLANTED, seeded  # noqa: F401  (fixture)
# ruff: noqa: F811
MASKED_MEMBER = "m***@z***.dev"
SECRET_TEXT = f"rotate {PLANTED['provider_key']} and {PLANTED['secret_value']}"


def _error(client, token, tool, **arguments):
    r = _rpc(client, token, "tools/call", {"name": tool, "arguments": arguments})
    result = r.json()["result"]
    assert result.get("isError"), result
    return result["content"][0]["text"]


def _enrich(pid, member_id):
    """The seeded accepted-risk vulnerability gets a redactable comment, an extension history and a thread."""

    async def _do():
        now = datetime.now(timezone.utc)
        v = await Vulnerability.find_one({"review": {"$ne": None}})
        v.review.request_comment = SECRET_TEXT
        v.review.review_comment = SECRET_TEXT
        v.review.window_days = 30
        v.review.requested_expires_at = now + timedelta(days=30)
        v.review.extension = RiskExtension(
            requested_days=10, justification=SECRET_TEXT, requested_by_user_id=member_id, requested_at=now
        )
        await v.save()
        for i in range(25):
            await ReviewMessage(
                vulnerability_id=str(v.id), project_id=pid, review_id=v.review.id, author_user_id=member_id,
                author_side="requester", body=f"{i} {SECRET_TEXT} " + "x" * 600,
                created_at=now + timedelta(seconds=i),
            ).insert()
        v.review.message_count = 25
        v.review.last_message_at = now
        await v.save()
        await ProjectMember(
            project_id=pid, user_id=member_id, invited_email="member@zerostrike.dev", role="collaborator",
            invited_by="x", invited_at=now, accepted_at=now,
        ).insert()
        await ProjectMember(
            project_id=pid, invited_email="pending@invitee.org", role="viewer", invited_by="x", invited_at=now,
            invite_token_hash=PLANTED["api_key_hash"],
        ).insert()
        await UserActivityDay(
            user_id=member_id, day=now.strftime("%Y-%m-%d"), project_ids=[pid], first_seen_at=now, last_seen_at=now
        ).insert()
        await audit_service.record(
            "Scan Created", actor_user_id=member_id, project_id=pid, target_type="scan", target_id="s1"
        )
        return str(v.id)

    return _run(_do())


def test_get_finding_review_masks_redacts_and_limits_the_thread(seeded):
    client, token, _, pid, _, member_id = seeded
    vid = _enrich(pid, member_id)
    out = _call(client, token, "get_finding_review", vulnerability_id=vid)
    review = out["review"]
    assert out["project_id"] == pid and review["requested_by"] == MASKED_MEMBER
    assert review["window_days"] == 30 and review["extension"]["status"] == "pending"
    assert review["extension"]["requested_by"] == MASKED_MEMBER
    thread = review["thread"]
    assert thread["message_count"] == 25 and len(thread["messages"]) == 20
    assert thread["messages"][0]["author"] == MASKED_MEMBER and thread["messages"][-1]["at"] > thread["messages"][0]["at"]
    assert all(len(m["body"]) <= 560 for m in thread["messages"])
    blob = json.dumps(out)
    assert "member@zerostrike.dev" not in blob
    assert PLANTED["provider_key"] not in blob and PLANTED["secret_value"] not in blob


def test_get_finding_review_without_a_review_and_invalid_id(seeded):
    client, token, _, pid, *_ = seeded
    plain = _run(Vulnerability.find_one({"review": None}))
    assert _call(client, token, "get_finding_review", vulnerability_id=str(plain.id))["review"] is None
    assert "No such vulnerability" in _error(client, token, "get_finding_review", vulnerability_id="nope")
    assert "No such vulnerability" in _error(client, token, "get_finding_review", vulnerability_id="0" * 24)


def test_list_project_reviews_filters_pages_and_masks(seeded):
    client, token, _, pid, _, member_id = seeded
    _enrich(pid, member_id)
    out = _call(client, token, "list_project_reviews", project_id=pid)
    assert out["total"] == 1 and out["has_more"] is False
    row = out["items"][0]
    assert row["requested_by"] == MASKED_MEMBER and row["kind"] == "accepted_risk" and row["status"] == "pending"
    assert row["due_or_until"] is not None and row["extension_status"] == "pending"
    assert _call(client, token, "list_project_reviews", project_id=pid, status="accepted")["total"] == 0
    assert _call(client, token, "list_project_reviews", project_id=pid, kind="false_positive")["total"] == 0
    assert _call(client, token, "list_project_reviews", project_id=pid, limit=1000)["returned"] == 1
    assert "status must be" in _error(client, token, "list_project_reviews", project_id=pid, status="bogus")
    assert "kind must be" in _error(client, token, "list_project_reviews", project_id=pid, kind="bogus")
    assert "No such project" in _error(client, token, "list_project_reviews", project_id="0" * 24)


def test_get_project_audit_trail_masks_people_and_validates(seeded):
    client, token, _, pid, _, member_id = seeded
    _enrich(pid, member_id)
    out = _call(client, token, "get_project_audit_trail", project_id=pid)
    assert out["project_id"] == pid and "kpis" in out and out["timeline_total"] >= 1
    assert out["active_now_minutes"] == 15
    users = {u["email"] for u in out["users"]}
    assert MASKED_MEMBER in users
    assert all(e["actor_email"] is None or "***" in e["actor_email"] for e in out["timeline"])
    assert "member@zerostrike.dev" not in json.dumps(out) and "mcpadmin@zerostrike.dev" not in json.dumps(out)
    assert len(_call(client, token, "get_project_audit_trail", project_id=pid, limit=1000)["timeline"]) <= 200
    assert "days must be 1 to 366" in _error(client, token, "get_project_audit_trail", project_id=pid, days=400)
    assert "category must be" in _error(client, token, "get_project_audit_trail", project_id=pid, category="x")
    assert "ISO-8601" in _error(client, token, "get_project_audit_trail", project_id=pid, since="yesterday")
    assert "No such project" in _error(client, token, "get_project_audit_trail", project_id="0" * 24)


def test_list_project_members_masks_and_never_returns_invite_tokens(seeded):
    client, token, _, pid, _, member_id = seeded
    _enrich(pid, member_id)
    out = _call(client, token, "list_project_members", project_id=pid)
    member = next(m for m in out["members"] if m["user_id"] == member_id)
    assert member["email"] == MASKED_MEMBER and member["role"] == "collaborator" and member["accepted"] is True
    assert member["active_now"] is True and member["active_days_30"] == 1 and member["last_seen_at"]
    assert out["pending_invites"] == [{"invited_email": "p***@i***.org", "invited_at": out["pending_invites"][0]["invited_at"]}]
    blob = json.dumps(out)
    assert PLANTED["api_key_hash"] not in blob and "invite_token" not in blob and "@zerostrike.dev" not in blob
    assert "No such project" in _error(client, token, "list_project_members", project_id="nope")


def test_each_project_tool_call_writes_an_audit_row(seeded):
    client, token, _, pid, _, member_id = seeded
    vid = _enrich(pid, member_id)
    calls = {
        "get_finding_review": {"vulnerability_id": vid},
        "list_project_reviews": {"project_id": pid},
        "get_project_audit_trail": {"project_id": pid},
        "list_project_members": {"project_id": pid},
        "get_project_progress": {"project_id": pid},
    }
    for tool, args in calls.items():
        _call(client, token, tool, **args)
    audited = {a.metadata.get("tool") for a in _run(AuditLog.find_all().to_list()) if a.action == "MCP tool called"}
    assert set(calls) <= audited
