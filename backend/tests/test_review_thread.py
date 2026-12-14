"""The conversation on an exemption request (docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md section 5.2):
who may post, who may read, what each refusal says, and that the thread cannot be edited."""

import asyncio

import pytest
from fastapi import HTTPException

from app.models.user import User
from app.services import finding_review_service, review_thread_service
from tests._review_helpers import (
    REVIEWS,
    add_admin,
    audit,
    decide,
    get_thread,
    get_vuln,
    notes,
    post_message,
    request_fp,
    request_risk,
    set_review,
    vid,
    world,
)
from tests._route_access import iter_api_routes


def _user(email: str) -> User:
    return asyncio.run(User.find_one(User.email == email))


# --- who may read and who may post -------------------------------------------------------------------------


def test_only_the_requester_and_portal_admins_may_post(client):
    w = world(client, "t1")
    request_fp(client, w, "fp-a")  # requester: the owner
    r = post_message(client, w, "fp-a", "I am a bystander", who="collab")
    assert r.status_code == 403
    assert r.json()["detail"] == "Only the requester and portal admins can post in this conversation."
    assert post_message(client, w, "fp-a", "Question", who="admin").status_code == 201  # a portal admin
    assert post_message(client, w, "fp-a", "Answer", who="member").status_code == 201  # the requester
    assert get_vuln(w, "fp-a").review.message_count == 2


def test_a_viewer_reads_but_cannot_post_and_a_non_member_does_neither(client):
    w = world(client, "t2")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "Question")
    r = get_thread(client, w, "fp-a", who="viewer")
    assert r.status_code == 200 and [m["body"] for m in r.json()["messages"]] == ["Question"]
    assert r.json()["can_post"] is False and r.json()["post_as"] is None
    r = post_message(client, w, "fp-a", "Hello", who="viewer")
    assert r.status_code == 403 and "read-only" in r.json()["detail"]
    assert get_thread(client, w, "fp-a", who="outsider").status_code == 403
    assert post_message(client, w, "fp-a", "Hello", who="outsider").status_code == 403
    assert get_vuln(w, "fp-a").review.message_count == 1  # nothing from the refused posts


def test_a_collaborator_who_is_not_the_requester_reads_the_thread(client):
    w = world(client, "t3")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "Question")
    r = get_thread(client, w, "fp-a", who="collab")
    assert r.status_code == 200 and r.json()["can_post"] is False


def test_the_thread_shows_names_sides_and_order(client):
    w = world(client, "t4")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "First", who="admin")
    post_message(client, w, "fp-a", "Second", who="member")
    msgs = get_thread(client, w, "fp-a").json()["messages"]
    assert [(m["author_side"], m["body"]) for m in msgs] == [("admin", "First"), ("requester", "Second")]
    assert msgs[0]["author_email"] == "admin-t4@zs.dev" and msgs[0]["author_name"]
    assert msgs[0]["created_at"] <= msgs[1]["created_at"]


def test_no_review_and_unknown_vulnerability_are_404(client):
    w = world(client, "t5")
    r = get_thread(client, w, "fp-a")
    assert r.status_code == 404 and r.json()["detail"] == "No review on this finding"
    assert post_message(client, w, "fp-a", "x").status_code == 404
    other = world(client, "t5b")
    # A vulnerability id from another project is not found under this one.
    r = client.get(
        f"/api/v1/projects/{w['pid']}/vulnerabilities/{vid(other, 'fp-a')}/review/thread", headers=w["member"]
    )
    assert r.status_code == 404 and r.json()["detail"] == "Vulnerability not found"


# --- can_post / post_as agree with the POST --------------------------------------------------------------------


def test_can_post_and_post_as_match_what_the_post_does(client):
    w = world(client, "c1")
    request_fp(client, w, "fp-a")
    expectations = {
        "admin": (True, "admin", 201),
        "member": (True, "requester", 201),
        "collab": (False, None, 403),
        "viewer": (False, None, 403),
    }
    for who, (can, as_, code) in expectations.items():
        t = get_thread(client, w, "fp-a", who=who).json()
        assert (t["can_post"], t["post_as"]) == (can, as_), who
        assert post_message(client, w, "fp-a", f"from {who}", who=who).status_code == code, who


def test_an_admin_who_is_the_requester_posts_as_the_requester(client):
    w = world(client, "c2")
    request_fp(client, w, "fp-a", who="admin")
    t = get_thread(client, w, "fp-a", who="admin").json()
    assert (t["can_post"], t["post_as"]) == (True, "requester")
    assert post_message(client, w, "fp-a", "Context", who="admin").json()["messages"][0]["author_side"] == "requester"


def test_can_post_is_false_once_the_review_is_closed(client):
    w = world(client, "c3")
    request_fp(client, w, "fp-a")
    decide(client, w, "fp-a", "reject", comment="no")
    for who in ("admin", "member"):
        assert get_thread(client, w, "fp-a", who=who).json()["can_post"] is False


# --- state refusals ---------------------------------------------------------------------------------------------


def test_posting_on_an_accepted_exemption_is_refused_with_the_revoke_message(client):
    w = world(client, "r1")
    request_fp(client, w, "fp-a")
    decide(client, w, "fp-a")
    for who in ("admin", "member"):
        r = post_message(client, w, "fp-a", "More?", who=who)
        assert r.status_code == 409 and r.json()["detail"] == "This exemption is final. Revoke it to reopen the question."


@pytest.mark.parametrize("how", ["reject", "revoke", "expire"])
def test_posting_on_a_closed_review_is_refused(client, how):
    w = world(client, f"r2{how}", risk="off")
    if how == "reject":
        request_fp(client, w, "fp-a")
        decide(client, w, "fp-a", "reject", comment="no")
        fp = "fp-a"
    elif how == "revoke":
        request_fp(client, w, "fp-a")
        decide(client, w, "fp-a")
        client.post(f"{REVIEWS}/{vid(w, 'fp-a')}/revoke", json={"comment": "wrong"}, headers=w["admin"])
        fp = "fp-a"
    else:
        from datetime import datetime, timedelta, timezone

        request_risk(client, w, "fp-dep")
        set_review(w, "fp-dep", expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
        asyncio.run(finding_review_service.tick())
        fp = "fp-dep"
    for who in ("admin", "member"):
        r = post_message(client, w, fp, "Still there?", who=who)
        assert r.status_code == 409 and r.json()["detail"] == "This review is closed."


def test_the_201st_message_is_refused(client):
    w = world(client, "r3")
    request_fp(client, w, "fp-a")
    set_review(w, "fp-a", message_count=200)
    r = post_message(client, w, "fp-a", "One too many")
    assert r.status_code == 409 and r.json()["detail"] == "This conversation has reached its message limit."
    assert get_thread(client, w, "fp-a").json()["can_post"] is False
    set_review(w, "fp-a", message_count=199)
    assert post_message(client, w, "fp-a", "The 200th").status_code == 201


def test_message_bodies_are_one_to_four_thousand_characters(client):
    w = world(client, "r4")
    request_fp(client, w, "fp-a")
    for bad in ("", "   ", "x" * 4001):
        assert post_message(client, w, "fp-a", bad, who="member").status_code == 422
    assert post_message(client, w, "fp-a", "x" * 4000, who="member").status_code == 201
    assert get_vuln(w, "fp-a").review.message_count == 1


def test_a_decision_racing_a_post_has_one_winner_and_one_409(client):
    w = world(client, "r5")
    request_fp(client, w, "fp-a")
    stale = get_vuln(w, "fp-a")  # both writers read the provisional row
    assert decide(client, w, "fp-a").status_code == 200  # the decision lands first
    with pytest.raises(HTTPException) as e:
        asyncio.run(review_thread_service.post(stale, _user("admin-r5@zs.dev"), "A question"))
    assert e.value.status_code == 409 and "changed while you were writing" in e.value.detail
    assert get_vuln(w, "fp-a").review.message_count == 0  # no message for a review that closed under it

    w2 = world(client, "r5b")
    request_fp(client, w2, "fp-a")
    stale = get_vuln(w2, "fp-a")
    assert post_message(client, w2, "fp-a", "A question").status_code == 201  # now in_review
    with pytest.raises(HTTPException) as e:
        asyncio.run(finding_review_service.decide(stale, True, None, _user("admin-r5b@zs.dev")))
    assert e.value.status_code == 409 and "changed while you were writing" in e.value.detail
    assert get_vuln(w2, "fp-a").review.status == "in_review"  # the question won


# --- audit and notifications -----------------------------------------------------------------------------------------


def test_audit_bodies_are_truncated_to_500_characters(client):
    w = world(client, "a1")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "y" * 900)
    row = audit("Finding Review Queried", vid(w, "fp-a"))[0]
    assert len(row.metadata["body"]) == 500
    assert row.metadata["review_id"] == get_vuln(w, "fp-a").review.id and row.metadata["message_id"]


def test_notifications_carry_the_rule_and_file_never_the_message(client):
    w = world(client, "a2")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "SECRET-QUESTION-TEXT")
    item = next(
        n for n in client.get("/api/v1/notifications?limit=100", headers=w["member"]).json()["items"]
        if n["event"] == "finding.review_query"
    )
    assert "SECRET-QUESTION-TEXT" not in item["body"] and "SECRET-QUESTION-TEXT" not in item["title"]
    assert "SQL Injection" in item["body"] and "src/fp-a.py" in item["body"]
    assert item["link"] == f"/projects/{w['pid']}/vulnerabilities/{vid(w, 'fp-a')}#review-thread"
    # Only the requester is told of a question, not other members.
    assert not any(e == "finding.review_query" for e, _ in notes(client, w["collab"]))


def test_a_reply_goes_to_the_admins_in_the_thread_and_falls_back_to_all(client):
    w = world(client, "a3")
    admin2 = add_admin(client, "a3")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "Context first", who="member")  # no admin has posted yet: all admins hear it
    assert any(e == "finding.review_reply" for e, _ in notes(client, w["admin"]))
    assert any(e == "finding.review_reply" for e, _ in notes(client, admin2))

    request_fp(client, w, "fp-b")
    post_message(client, w, "fp-b", "A question", who="admin")
    post_message(client, w, "fp-b", "The answer", who="member")
    # admin posted on fp-b, admin2 did not: each got exactly the replies relevant to them.
    assert sum(1 for e, _ in notes(client, w["admin"]) if e == "finding.review_reply") == 2
    assert sum(1 for e, _ in notes(client, admin2) if e == "finding.review_reply") == 1


# --- the thread cannot be edited -----------------------------------------------------------------------------------------


def test_there_is_no_route_to_edit_or_delete_a_message():
    from app.main import app

    methods = {
        m
        for r in iter_api_routes(app.routes)
        if "/review/messages" in r.path or "/review/thread" in r.path
        for m in r.methods
    }
    assert methods == {"GET", "POST"}
