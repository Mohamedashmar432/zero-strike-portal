"""Extension requests ("Request more time") on accepted risks (docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md
section 4.3/4.5): one request at a time, decided in the admin queue, an admin may grant fewer days than asked,
and a pending extension never extends what CI ignores. Synthetic users only."""

import asyncio
from datetime import datetime, timedelta, timezone

from app.core.timeutils import as_utc
from app.models.vulnerability import RiskExtension
from app.services import finding_review_service
from tests._review_helpers import (
    REVIEWS,
    RISK_COMMENT,
    add_admin,
    audit,
    decide,
    exempt_fps,
    get_thread,
    get_vuln,
    notes,
    request_fp,
    request_risk,
    set_review,
    status_url,
    vid,
    world,
)

WHY = "The vendor fix ships in the next quarterly release, so the upgrade cannot land sooner than that."


def _now():
    return datetime.now(timezone.utc)


def _ext_url(w, fp: str) -> str:
    return f"/api/v1/projects/{w['pid']}/vulnerabilities/{vid(w, fp)}/review/extension"


def _decide_url(w, fp: str) -> str:
    return f"{REVIEWS}/{vid(w, fp)}/extension/decide"


def ask(client, w, fp: str, days: int = 20, who: str = "member", why: str = WHY):
    return client.post(_ext_url(w, fp), json={"days": days, "justification": why}, headers=w[who])


def rule(client, w, fp: str, decision: str = "approve", who: str = "admin", **body):
    return client.post(_decide_url(w, fp), json={"decision": decision, **body}, headers=w[who])


def request_with_extension(client, w, fp: str, days: int = 20, who: str = "member"):
    body = {
        "status": "accepted_risk",
        "resolution_comment": RISK_COMMENT,
        "extension_days": days,
        "extension_justification": WHY,
    }
    return client.patch(status_url(w, fp), json=body, headers=w[who])


def _days_between(a, b) -> float:
    return (as_utc(b) - as_utc(a)).total_seconds() / 86400


def _tick():
    asyncio.run(finding_review_service.tick())


# --- at request time -----------------------------------------------------------------------------------------


def test_extension_at_request_time_exempts_only_until_the_due_date_and_lapses(client):
    w = world(client, "x1", risk="post_review")
    r = request_with_extension(client, w, "fp-dep", days=20)
    assert r.status_code == 200, r.text
    review = r.json()["review"]
    assert review["status"] == "provisional" and review["exempt"] is True
    assert review["extension"]["status"] == "pending" and review["extension"]["requested_days"] == 20
    v = get_vuln(w, "fp-dep")
    assert _days_between(v.review.requested_at, v.review.expires_at) == 30  # the severity window, not 50
    assert "fp-dep" in exempt_fps(client, w)

    set_review(w, "fp-dep", expires_at=_now() - timedelta(minutes=1))  # time travel past the due date
    assert "fp-dep" not in exempt_fps(client, w)
    v = get_vuln(w, "fp-dep")
    assert v.review.status == "expired" and v.review.exempt is False
    assert v.review.extension.status == "lapsed" and [e.status for e in v.review.extension_history] == ["lapsed"]
    assert [a.metadata.get("extension_lapsed") for a in audit("Finding Review Expired", vid(w, "fp-dep"))] == [True]


def test_pending_extension_does_not_extend_the_ci_ignore_window(client):
    w = world(client, "x2", risk="post_review")
    request_with_extension(client, w, "fp-dep", days=40)
    before = get_vuln(w, "fp-dep").review.expires_at
    assert ask(client, w, "fp-a").status_code == 409  # no review on fp-a yet: nothing to extend
    _tick()
    assert as_utc(get_vuln(w, "fp-dep").review.expires_at) == as_utc(before)  # tick moves nothing either


def test_extension_asked_with_a_false_positive_is_refused(client):
    w = world(client, "x3", risk="post_review")
    body = {"status": "resolved", "resolution_reason": "false_positive", "resolution_comment": "constant query",
            "extension_days": 5, "extension_justification": WHY}
    r = client.patch(status_url(w, "fp-a"), json=body, headers=w["member"])
    assert r.status_code == 422 and "accepted-risk" in r.text
    assert get_vuln(w, "fp-a").review is None


# --- requesting more time later --------------------------------------------------------------------------------


def test_request_more_time_inserts_a_thread_message_and_audits_and_tells_admins(client):
    w = world(client, "x4", risk="post_review")
    request_risk(client, w, "fp-dep")
    before = get_vuln(w, "fp-dep").review.expires_at
    r = ask(client, w, "fp-dep", days=20)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["review"]["extension"]["status"] == "pending"
    assert any(m["body"].startswith("Requested 20 more days") and m["author_side"] == "requester"
               for m in body["messages"])
    assert as_utc(get_vuln(w, "fp-dep").review.expires_at) == as_utc(before)
    assert any(m["body"].startswith("Requested 20 more days") for m in get_thread(client, w, "fp-dep").json()["messages"])
    assert len(audit("Risk Acceptance Extension Requested", vid(w, "fp-dep"))) == 1
    assert ("finding.extension_requested", "More time requested on a risk acceptance") in notes(client, w["admin"])
    assert "finding.extension_requested" not in {e for e, _ in notes(client, w["member"])}


def test_only_one_pending_at_a_time_and_at_most_three_approved(client):
    w = world(client, "x5", risk="post_review")
    request_risk(client, w, "fp-dep")
    assert ask(client, w, "fp-dep", days=5).status_code == 201
    r = ask(client, w, "fp-dep", days=5)
    assert r.status_code == 409 and r.json()["detail"] == "An extension is already waiting for a decision."

    done = [
        RiskExtension(requested_days=1, justification=WHY, requested_by_user_id="u", requested_at=_now(),
                      status="approved", granted_days=1).model_dump()
        for _ in range(3)
    ]
    set_review(w, "fp-dep", extension=None, extension_history=done)
    r = ask(client, w, "fp-dep", days=5)
    assert r.status_code == 409 and r.json()["detail"].startswith("This risk acceptance has been extended 3 times.")


def test_extension_bounds_and_the_workspace_maximum(client):
    w = world(client, "x6", risk="post_review")  # high -> 30 days, maximum 180
    request_risk(client, w, "fp-dep")
    r = ask(client, w, "fp-dep", days=0)
    assert r.status_code == 422 and r.json()["detail"] == "Extra time must be at least 1 day."
    r = ask(client, w, "fp-dep", days=151)  # 30 + 151 > 180
    assert r.status_code == 422 and r.json()["detail"] == "Risk can be accepted for at most 180 days from today."
    short = ask(client, w, "fp-dep", days=10, why="too short")
    assert short.status_code == 422
    assert ask(client, w, "fp-dep", days=150).status_code == 201  # exactly at the maximum


def test_who_may_ask_for_more_time(client):
    w = world(client, "x7", risk="post_review")
    assert request_risk(client, w, "fp-dep", who="collab").status_code == 200  # a collaborator is the requester
    assert ask(client, w, "fp-dep", who="viewer").status_code == 403  # read-only member
    assert ask(client, w, "fp-dep", who="outsider").status_code == 403  # not a member
    assert request_risk(client, w, "fp-dep2", who="member").status_code == 200  # the owner is the requester here
    r = ask(client, w, "fp-dep2", who="collab")  # a collaborator who is neither requester nor owner nor admin
    assert r.status_code == 403
    assert r.json()["detail"] == "Only the requester, a project owner or a portal admin can ask for more time."
    assert ask(client, w, "fp-dep", who="member").status_code == 201  # the owner, for the collaborator's risk
    assert ask(client, w, "fp-dep2", who="admin").status_code == 201  # a portal admin


def test_a_false_positive_or_a_closed_review_cannot_be_given_more_time(client):
    w = world(client, "x8", risk="post_review")
    assert request_fp(client, w, "fp-a").status_code == 200
    r = ask(client, w, "fp-a")
    assert r.status_code == 409 and r.json()["detail"] == "Only an accepted-risk request can be given more time."
    request_risk(client, w, "fp-dep")
    assert decide(client, w, "fp-dep", "reject", comment="not acceptable").status_code == 200
    assert ask(client, w, "fp-dep").status_code == 409  # rejected = closed


# --- the decision --------------------------------------------------------------------------------------------


def test_approving_fewer_days_moves_the_end_by_exactly_what_was_granted(client):
    w = world(client, "x9", risk="post_review")
    request_risk(client, w, "fp-dep")
    ask(client, w, "fp-dep", days=20)
    before = get_vuln(w, "fp-dep").review.expires_at
    r = rule(client, w, "fp-dep", granted_days=10, comment="ten is enough")
    assert r.status_code == 200, r.text
    v = get_vuln(w, "fp-dep")
    assert _days_between(before, v.review.expires_at) == 10
    assert v.review.extension.status == "approved" and v.review.extension.granted_days == 10
    assert [e.status for e in v.review.extension_history] == ["approved"]
    assert v.review.status == "provisional" and v.review.exempt is True  # the review state is untouched
    a = audit("Risk Acceptance Extension Approved", vid(w, "fp-dep"))[0].metadata
    assert a["requested_days"] == 20 and a["granted_days"] == 10 and a["before"] and a["after"]
    assert any("Approved 10 of 20" in m["body"] for m in get_thread(client, w, "fp-dep").json()["messages"])
    assert ("finding.review_decided", "Your request for more time was approved") in notes(client, w["member"])


def test_approving_all_that_was_asked_is_the_default_and_more_is_refused(client):
    w = world(client, "x10", risk="post_review")
    request_risk(client, w, "fp-dep")
    ask(client, w, "fp-dep", days=20)
    r = rule(client, w, "fp-dep", granted_days=21)
    assert r.status_code == 422 and r.json()["detail"] == "You can approve fewer days than requested, never more."
    before = get_vuln(w, "fp-dep").review.expires_at
    assert rule(client, w, "fp-dep").status_code == 200
    assert _days_between(before, get_vuln(w, "fp-dep").review.expires_at) == 20


def test_approval_re_arms_the_expiry_warnings(client):
    w = world(client, "x11", risk="post_review")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", expires_at=_now() + timedelta(hours=12), expiry_warnings=["7d", "1d"])
    ask(client, w, "fp-dep", days=30)
    rule(client, w, "fp-dep")
    assert get_vuln(w, "fp-dep").review.expiry_warnings == []  # a month out again: both warnings are live


def test_a_reject_needs_a_comment_and_leaves_the_end_alone(client):
    w = world(client, "x12", risk="post_review")
    request_risk(client, w, "fp-dep")
    ask(client, w, "fp-dep", days=20)
    before = get_vuln(w, "fp-dep").review.expires_at
    r = rule(client, w, "fp-dep", "reject")
    assert r.status_code == 422 and r.json()["detail"] == "A comment is required to reject an extension request."
    assert rule(client, w, "fp-dep", "reject", comment="The fix is available now.").status_code == 200
    v = get_vuln(w, "fp-dep")
    assert as_utc(v.review.expires_at) == as_utc(before)
    assert v.review.extension.status == "rejected" and [e.status for e in v.review.extension_history] == ["rejected"]
    assert ("finding.review_decided", "Your request for more time was rejected") in notes(client, w["member"])
    assert ask(client, w, "fp-dep", days=5).status_code == 201  # and one may ask again


def test_deciding_with_nothing_pending_is_409_and_a_member_cannot_decide(client):
    w = world(client, "x13", risk="post_review")
    request_risk(client, w, "fp-dep")
    r = rule(client, w, "fp-dep")
    assert r.status_code == 409 and r.json()["detail"] == "No extension is waiting for a decision."
    ask(client, w, "fp-dep")
    assert rule(client, w, "fp-dep", who="member").status_code == 403


def test_self_approval_is_refused_unless_the_admin_is_the_only_active_admin(client):
    w = world(client, "x14", risk="post_review")
    request_risk(client, w, "fp-dep")
    assert ask(client, w, "fp-dep", who="admin").status_code == 201
    assert rule(client, w, "fp-dep", who="admin").status_code == 200  # sole admin: allowed

    other = add_admin(client, "x14")
    w["admin2"] = other
    request_risk(client, w, "fp-dep2")
    assert ask(client, w, "fp-dep2", who="admin").status_code == 201
    r = rule(client, w, "fp-dep2", who="admin")
    assert r.status_code == 403 and r.json()["detail"] == "You cannot approve your own request"
    assert rule(client, w, "fp-dep2", who="admin2").status_code == 200


def test_the_extension_decision_can_ride_on_the_review_decision(client):
    w = world(client, "x15", risk="pre_approval")
    request_with_extension(client, w, "fp-dep", days=20)
    due = get_vuln(w, "fp-dep").review.requested_expires_at
    r = decide(client, w, "fp-dep", extension_decision="approve", extension_granted_days=12)
    assert r.status_code == 200, r.text
    v = get_vuln(w, "fp-dep")
    assert v.review.status == "accepted" and v.review.exempt is True
    assert _days_between(due, v.review.expires_at) == 12
    assert v.review.extension.status == "approved" and v.review.extension.granted_days == 12
    meta = audit("Finding Review Accepted", vid(w, "fp-dep"))[0].metadata
    assert meta["extension_decision"] == "approve" and meta["extension_granted_days"] == 12


def test_accepting_without_an_extension_decision_leaves_it_pending(client):
    w = world(client, "x16", risk="pre_approval")
    request_with_extension(client, w, "fp-dep", days=20)
    due = get_vuln(w, "fp-dep").review.requested_expires_at
    assert decide(client, w, "fp-dep").status_code == 200
    v = get_vuln(w, "fp-dep")
    assert v.review.extension.status == "pending"
    assert as_utc(v.review.expires_at) == as_utc(due)  # CI exemption still ends at the due date
    assert rule(client, w, "fp-dep").status_code == 200  # decided later in the queue


def test_a_not_yet_exempt_request_extends_its_due_date_not_an_exemption(client):
    w = world(client, "x17", risk="pre_approval")
    request_with_extension(client, w, "fp-dep", days=20)
    before = get_vuln(w, "fp-dep").review.requested_expires_at
    assert rule(client, w, "fp-dep", granted_days=5).status_code == 200
    v = get_vuln(w, "fp-dep")
    assert v.review.exempt is False and v.review.expires_at is None
    assert _days_between(before, v.review.requested_expires_at) == 5
    assert "fp-dep" not in exempt_fps(client, w)


def test_rejecting_or_revoking_the_review_lapses_a_pending_extension(client):
    w = world(client, "x18", risk="post_review")
    request_risk(client, w, "fp-dep")
    ask(client, w, "fp-dep")
    assert decide(client, w, "fp-dep", "reject", comment="not acceptable").status_code == 200
    v = get_vuln(w, "fp-dep")
    assert v.review.extension.status == "lapsed" and v.review.status == "rejected"
    assert audit("Finding Review Rejected", vid(w, "fp-dep"))[0].metadata["extension_lapsed"] is True


# --- the queue -----------------------------------------------------------------------------------------------


def test_extension_pending_filter_and_the_needs_action_total(client):
    w = world(client, "x19", risk="post_review")
    request_risk(client, w, "fp-dep")
    request_risk(client, w, "fp-dep2")
    decide(client, w, "fp-dep2", "accept")  # confirmed: no longer needs action by itself
    ask(client, w, "fp-dep2")  # but an extension is waiting
    got = client.get(f"{REVIEWS}?status=extension_pending", headers=w["admin"]).json()
    assert [i["fingerprint"] for i in got["items"]] == ["fp-dep2"]
    assert got["counts"]["extension_pending"] == 1
    needs = client.get(f"{REVIEWS}?status=needs_action", headers=w["admin"]).json()
    assert {i["fingerprint"] for i in needs["items"]} == {"fp-dep", "fp-dep2"}
    assert needs["pending_count"] == 2
    assert client.get(f"{REVIEWS}?status=bogus", headers=w["admin"]).status_code == 400


def test_the_pseudo_statuses_are_not_real_statuses_for_the_admin_mcp():
    from app.routers.finding_reviews import _STATUSES

    assert "extension_pending" not in _STATUSES and "ending_soon" not in _STATUSES and "needs_action" not in _STATUSES


def test_ending_soon_groups_by_date_and_sorts_by_end(client):
    w = world(client, "x20", risk="post_review")
    for fp in ("fp-a", "fp-b", "fp-c"):
        request_risk(client, w, fp)
    soon = _now() + timedelta(days=3)
    set_review(w, "fp-a", expires_at=soon)
    set_review(w, "fp-b", expires_at=soon + timedelta(minutes=5))
    set_review(w, "fp-c", expires_at=_now() + timedelta(days=40))
    got = client.get(f"{REVIEWS}?status=ending_soon", headers=w["admin"]).json()
    assert [i["fingerprint"] for i in got["items"]] == ["fp-a", "fp-b"]
    assert sum(d["count"] for d in got["ending_by_date"]) == 2
    wide = client.get(f"{REVIEWS}?status=ending_soon&within_days=60", headers=w["admin"]).json()
    assert [i["fingerprint"] for i in wide["items"]] == ["fp-a", "fp-b", "fp-c"]
    assert client.get(f"{REVIEWS}?status=ending_soon&within_days=61", headers=w["admin"]).status_code == 422
    assert client.get(f"{REVIEWS}?status=ending_soon", headers=w["member"]).status_code == 403


# --- bulk extend ---------------------------------------------------------------------------------------------


def test_bulk_extend_reports_each_row_and_audits_each_one(client):
    w = world(client, "x21", risk="post_review")
    request_risk(client, w, "fp-a")
    request_risk(client, w, "fp-b")
    request_fp(client, w, "fp-c")  # not a risk acceptance: refused per row
    before = {fp: get_vuln(w, fp).review.expires_at for fp in ("fp-a", "fp-b")}
    ids = [vid(w, "fp-a"), vid(w, "fp-b"), vid(w, "fp-c"), "000000000000000000000000"]
    r = client.post(f"{REVIEWS}/bulk-extend", json={"vulnerability_ids": ids, "days": 7, "comment": "release freeze"},
                    headers=w["admin"])
    assert r.status_code == 200, r.text
    results = {x["id"]: x for x in r.json()["results"]}
    assert results[ids[0]]["ok"] and results[ids[1]]["ok"]
    assert not results[ids[2]]["ok"] and not results[ids[3]]["ok"]
    for fp in ("fp-a", "fp-b"):
        assert _days_between(before[fp], get_vuln(w, fp).review.expires_at) == 7
        meta = audit("Finding Review ETA Extended", vid(w, fp))
        assert len(meta) == 1 and meta[0].metadata["bulk"] is True and meta[0].metadata["days"] == 7
    assert [t for e, t in notes(client, w["member"]) if t.startswith("Risk acceptance extended on 2")]


def test_bulk_extend_limits_and_permissions(client):
    w = world(client, "x22", risk="post_review")
    request_risk(client, w, "fp-a")
    many = [vid(w, "fp-a")] * 101
    assert client.post(f"{REVIEWS}/bulk-extend", json={"vulnerability_ids": many, "days": 7, "comment": "x"},
                       headers=w["admin"]).status_code == 422
    ok = {"vulnerability_ids": [vid(w, "fp-a")], "days": 7, "comment": "x"}
    assert client.post(f"{REVIEWS}/bulk-extend", json={**ok, "comment": ""}, headers=w["admin"]).status_code == 422
    assert client.post(f"{REVIEWS}/bulk-extend", json=ok, headers=w["member"]).status_code == 403
    # Beyond the workspace maximum a row is refused with the readable message, not extended.
    set_review(w, "fp-a", expires_at=_now() + timedelta(days=175))
    r = client.post(f"{REVIEWS}/bulk-extend", json=ok, headers=w["admin"])
    row = r.json()["results"][0]
    assert not row["ok"] and row["detail"] == "Risk can be accepted for at most 180 days from today."


def test_a_viewer_is_refused_on_the_extension_route_by_default(client):
    w = world(client, "x23", risk="post_review")
    request_risk(client, w, "fp-dep")
    r = client.post(_ext_url(w, "fp-dep"), json={"days": 5, "justification": WHY}, headers=w["viewer"])
    assert r.status_code == 403 and "read-only" in r.json()["detail"]


# --- headroom (what the form may offer) ---------------------------------------------------------------------


def _detail(client, w, fp: str):
    return client.get(f"/api/v1/projects/{w['pid']}/vulnerabilities/{vid(w, fp)}", headers=w["member"]).json()


def test_extension_headroom_is_the_room_left_under_the_cap(client):
    w = world(client, "x9", risk="post_review")
    request_risk(client, w, "fp-dep")
    r = get_vuln(w, "fp-dep").review
    now = _now()
    cap = 180
    set_review(w, "fp-dep", expires_at=now + timedelta(days=20), requested_expires_at=now + timedelta(days=20))
    r = get_vuln(w, "fp-dep").review
    assert finding_review_service.extension_headroom(r, cap, now) == (160, None)
    review = _detail(client, w, "fp-dep")["review"]
    assert review["extension_max_days"] == 160 and review["extension_unavailable_reason"] is None

    set_review(w, "fp-dep", expires_at=now + timedelta(days=cap), requested_expires_at=now + timedelta(days=cap))
    days, reason = finding_review_service.extension_headroom(get_vuln(w, "fp-dep").review, cap, now)
    assert days == 0 and reason == f"This already ends at the {cap}-day limit."


def test_extension_headroom_not_applicable_when_pending_or_used_up(client):
    w = world(client, "x10", risk="post_review")
    request_risk(client, w, "fp-dep")
    assert ask(client, w, "fp-dep", days=5).status_code == 201
    review = _detail(client, w, "fp-dep")["review"]
    assert review["extension_max_days"] is None
    assert review["extension_unavailable_reason"] == "A request for more time is already waiting."

    done = [
        RiskExtension(requested_days=1, justification=WHY, requested_by_user_id="u", requested_at=_now(),
                      status="approved", granted_days=1).model_dump()
        for _ in range(3)
    ]
    set_review(w, "fp-dep", extension=None, extension_history=done)
    review = _detail(client, w, "fp-dep")["review"]
    assert review["extension_max_days"] is None
    assert review["extension_unavailable_reason"] == "Extended 3 times already."
