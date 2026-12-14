"""The review state machine (docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md section 4): review modes,
provisional / in_review, `review.exempt` as the one exemption signal, refusals, and the migrations."""

import asyncio

from app.models.audit_log import AuditLog
from app.models.vulnerability import Vulnerability
from app.models.workspace_settings import WorkspaceSettings
from app.schemas.finding_review import ExemptionOut
from app.services import finding_review_service
from tests._review_helpers import (
    REVIEWS,
    add_admin,
    audit,
    decide,
    exempt_fps,
    exemptions,
    get_thread,
    get_vuln,
    notes,
    post_message,
    request_fp,
    request_risk,
    set_modes,
    vid,
    world,
)
from tests.test_finding_review import _ingest


# --- the three modes ---------------------------------------------------------------------------------


def test_post_review_makes_a_false_positive_provisional_exempt_and_suppressed(client):
    w = world(client, "m1", fp="post_review")
    r = request_fp(client, w, "fp-a")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "resolved" and body["resolution_reason"] == "false_positive"
    review = body["review"]
    assert review["status"] == "provisional" and review["exempt"] is True
    assert review["provisional_at"] and review["reviewed_by_user_id"] is None and review["reviewed_at"] is None
    assert review["requested_by_project_role"] == "owner" and review["requested_by_name"]

    # The CI gate and the portal's counts both see it, at the file it was requested for only.
    assert exemptions(client, w) == [{"fingerprint": "fp-a", "file": "src/fp-a.py", "kind": "false_positive"}]
    seen = _ingest(w["pid"], [("fp-a", "src/fp-a.py"), ("fp-a", "src/other.py")])
    assert seen[("fp-a", "src/fp-a.py")] == "false_positive" and seen[("fp-a", "src/other.py")] is None

    assert audit("Finding Review Provisionally Accepted", vid(w, "fp-a"))

    assert ("finding.review_decided", "Your false positive request was auto-approved") in notes(client, w["member"])
    assert ("finding.review_requested", "Auto-approved, needs your review: false positive") in notes(client, w["admin"])


def test_pre_approval_keeps_it_pending_and_blocking(client):
    w = world(client, "m2", fp="pre_approval")
    review = request_fp(client, w, "fp-a").json()["review"]
    assert review["status"] == "pending" and review["exempt"] is False
    assert get_vuln(w, "fp-a").status == "open"
    assert exemptions(client, w) == []
    assert audit("Finding Review Requested", vid(w, "fp-a"))


def test_off_accepts_at_once(client):
    w = world(client, "m3", fp="off", risk="off")
    review = request_fp(client, w, "fp-a").json()["review"]
    assert review["status"] == "accepted" and review["exempt"] is True
    assert review["review_comment"] == "Auto-accepted: admin review is off"
    assert audit("Finding Review Auto-Accepted", vid(w, "fp-a"))
    assert exempt_fps(client, w) == {"fp-a"}


def test_the_scanner_exemption_shape_is_unchanged(client):
    assert set(ExemptionOut.model_fields) == {"fingerprint", "file", "kind"}
    w = world(client, "m4")
    request_fp(client, w, "fp-a")
    assert set(exemptions(client, w)[0]) == {"fingerprint", "file", "kind"}


def test_post_review_applies_to_risk_when_that_mode_is_chosen(client):
    w = world(client, "m5", risk="post_review")
    review = request_risk(client, w, "fp-dep").json()["review"]
    assert review["status"] == "provisional" and review["exempt"] is True and review["expires_at"]
    assert {"fingerprint": "fp-dep", "file": "requirements.txt", "kind": "accepted_risk"} in exemptions(client, w)


# --- questions: P/V -> in_review ------------------------------------------------------------------------


def test_a_question_on_a_provisional_review_keeps_it_exempt(client):
    w = world(client, "s1")
    request_fp(client, w, "fp-a")
    r = post_message(client, w, "fp-a", "Which input reaches this sink?")
    assert r.status_code == 201
    thread = r.json()
    assert thread["status"] == "in_review" and thread["awaiting"] == "requester" and thread["can_post"] is True
    v = get_vuln(w, "fp-a")
    assert v.review.queried_from == "provisional" and v.review.exempt is True and v.review.message_count == 1
    assert "fp-a" in exempt_fps(client, w)  # a question is not a verdict

    row = audit("Finding Review Queried", vid(w, "fp-a"))[0]
    assert row.metadata["from_status"] == "provisional" and row.metadata["to_status"] == "in_review"
    assert row.metadata["body"] == "Which input reaches this sink?"

    assert any(e == "finding.review_query" for e, _ in notes(client, w["member"]))


def test_a_question_on_a_pending_review_stays_blocking(client):
    w = world(client, "s2", fp="pre_approval")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "Why is this safe?")
    v = get_vuln(w, "fp-a")
    assert v.review.status == "in_review" and v.review.queried_from == "pending" and v.review.exempt is False
    assert exempt_fps(client, w) == set()


def test_admin_asks_again_and_the_requester_replies(client):
    w = world(client, "s3")
    request_fp(client, w, "fp-a")
    post_message(client, w, "fp-a", "First question")
    r = post_message(client, w, "fp-a", "Second question")  # row 6
    assert r.json()["status"] == "in_review" and r.json()["awaiting"] == "requester"
    assert len(audit("Finding Review Queried", vid(w, "fp-a"))) == 2

    r = post_message(client, w, "fp-a", "Here is the answer", who="member")  # row 7
    assert r.status_code == 201
    assert r.json()["awaiting"] == "admin" and r.json()["status"] == "in_review"
    assert [m["author_side"] for m in r.json()["messages"]] == ["admin", "admin", "requester"]
    assert audit("Finding Review Reply Posted", vid(w, "fp-a"))

    assert any(e == "finding.review_reply" for e, _ in notes(client, w["admin"]))


def test_a_requester_message_on_an_open_review_changes_nothing_else(client):
    w = world(client, "s4")
    request_fp(client, w, "fp-a")
    r = post_message(client, w, "fp-a", "Extra context for the reviewer", who="member")  # row 8
    assert r.status_code == 201 and r.json()["status"] == "provisional" and r.json()["awaiting"] is None
    v = get_vuln(w, "fp-a")
    assert v.review.exempt is True and v.review.message_count == 1


# --- decisions ----------------------------------------------------------------------------------------


def test_accept_from_provisional_and_in_review(client):
    w = world(client, "d1")
    request_fp(client, w, "fp-a")
    request_fp(client, w, "fp-b")
    post_message(client, w, "fp-b", "A question")
    for fp in ("fp-a", "fp-b"):
        r = decide(client, w, fp, "accept", comment="agreed")
        assert r.status_code == 200 and r.json()["review"]["status"] == "accepted"
        assert r.json()["vulnerability_status"] == "resolved"
    assert exempt_fps(client, w) == {"fp-a", "fp-b"}
    assert audit("Finding Review Accepted", vid(w, "fp-a"))[0].metadata["from_status"] == "provisional"
    assert audit("Finding Review Accepted", vid(w, "fp-b"))[0].metadata["from_status"] == "in_review"
    assert get_vuln(w, "fp-a").review.awaiting is None


def test_accept_from_pending_and_from_in_review_of_pending_applies_the_exemption(client):
    w = world(client, "d2", fp="pre_approval")
    request_fp(client, w, "fp-a")
    request_fp(client, w, "fp-b")
    post_message(client, w, "fp-b", "A question")
    for fp in ("fp-a", "fp-b"):
        assert get_vuln(w, fp).status == "open"
        assert decide(client, w, fp).status_code == 200
        assert get_vuln(w, fp).status == "resolved"
    assert exempt_fps(client, w) == {"fp-a", "fp-b"}


def test_reject_reopens_only_what_was_exempt(client):
    w = world(client, "d3")
    request_fp(client, w, "fp-a")  # provisional
    request_fp(client, w, "fp-b")
    post_message(client, w, "fp-b", "Question")  # in_review from provisional (still exempt)
    for fp in ("fp-a", "fp-b"):
        r = decide(client, w, fp, "reject", comment="it is user input")
        assert r.status_code == 200 and r.json()["review"]["status"] == "rejected"
        assert r.json()["vulnerability_status"] == "open" and r.json()["review"]["exempt"] is False
        assert audit("Finding Review Rejected", vid(w, fp))[0].metadata["reopened"] is True
    assert exempt_fps(client, w) == set()  # gone from the create-scan response at once

    # A pending (never exempt) or in_review-from-pending request has nothing to reopen.
    set_modes("pre_approval")
    request_fp(client, w, "fp-c")
    request_fp(client, w, "fp-d")
    post_message(client, w, "fp-d", "Question")
    for fp in ("fp-c", "fp-d"):
        r = decide(client, w, fp, "reject", comment="no")
        assert r.status_code == 200 and "reopened" not in audit("Finding Review Rejected", vid(w, fp))[0].metadata
    assert exempt_fps(client, w) == set()


def test_revoke_only_applies_to_accepted(client):
    w = world(client, "d4")
    request_fp(client, w, "fp-a")
    r = client.post(f"{REVIEWS}/{vid(w, 'fp-a')}/revoke", json={"comment": "x"}, headers=w["admin"])
    assert r.status_code == 409  # provisional: reject it instead
    decide(client, w, "fp-a")
    r = client.post(f"{REVIEWS}/{vid(w, 'fp-a')}/revoke", json={"comment": "wrong call"}, headers=w["admin"])
    assert r.status_code == 200 and r.json()["review"]["status"] == "revoked" and r.json()["vulnerability_status"] == "open"
    assert exempt_fps(client, w) == set()


def test_deciding_a_closed_review_is_refused(client):
    w = world(client, "d5")
    request_fp(client, w, "fp-a")
    decide(client, w, "fp-a", "reject", comment="no")
    r = decide(client, w, "fp-a")
    assert r.status_code == 409 and r.json()["detail"] == "This review is not open."


def test_the_requester_is_told_of_each_decision(client):
    w = world(client, "d6")
    request_fp(client, w, "fp-a")
    decide(client, w, "fp-a", "reject", comment="no")

    assert ("finding.review_decided", "Your false positive request was rejected") in notes(client, w["member"])


# --- self approval -------------------------------------------------------------------------------------


def test_self_approval_is_refused_from_provisional_and_in_review(client):
    w = world(client, "p1")
    add_admin(client, "p1")  # a second admin, so the sole-admin exception does not apply
    request_fp(client, w, "fp-a", who="admin")
    r = decide(client, w, "fp-a")
    assert r.status_code == 403 and "own request" in r.json()["detail"]
    # An admin who is the requester posts as the requester, so this stays provisional; rejecting is allowed.
    request_fp(client, w, "fp-b", who="admin")
    post_message(client, w, "fp-b", "Context", who="admin")
    assert get_vuln(w, "fp-b").review.status == "provisional"
    assert decide(client, w, "fp-b", "reject", comment="withdrawn").status_code == 200


def test_in_review_self_approval_is_refused_too(client):
    w = world(client, "p2")
    admin2 = add_admin(client, "p2")
    request_fp(client, w, "fp-a", who="admin")
    # The other admin asks, putting the admin's own request in review.
    assert client.post(
        f"/api/v1/projects/{w['pid']}/vulnerabilities/{vid(w, 'fp-a')}/review/messages",
        json={"body": "Why?"},
        headers=admin2,
    ).status_code == 201
    assert get_vuln(w, "fp-a").review.status == "in_review"
    assert decide(client, w, "fp-a").status_code == 403


def test_the_sole_admin_may_approve_their_own_request_and_it_is_audited(client):
    w = world(client, "p3")
    request_fp(client, w, "fp-a", who="admin")
    assert decide(client, w, "fp-a").status_code == 200
    assert audit("Finding Review Accepted", vid(w, "fp-a"))[0].metadata["self_approved"] is True


# --- re-requests ------------------------------------------------------------------------------------------


def test_a_new_request_while_one_is_open_is_a_409(client):
    w = world(client, "r1")
    request_fp(client, w, "fp-a")
    r = request_fp(client, w, "fp-a")  # provisional
    assert r.status_code == 409 and "already open" in r.json()["detail"]
    post_message(client, w, "fp-a", "Question")  # in_review
    assert request_fp(client, w, "fp-a").status_code == 409
    set_modes("pre_approval")
    request_fp(client, w, "fp-b")  # pending
    assert request_fp(client, w, "fp-b").status_code == 409


def test_a_new_request_while_accepted_is_a_409(client):
    w = world(client, "r2")
    request_fp(client, w, "fp-a")
    decide(client, w, "fp-a")
    r = request_fp(client, w, "fp-a")
    assert r.status_code == 409 and r.json()["detail"] == "This finding is already exempted."


def test_after_a_rejection_a_new_request_gets_a_new_id_and_the_old_thread_stays_readable(client):
    w = world(client, "r3")
    request_fp(client, w, "fp-a")
    first_id = get_vuln(w, "fp-a").review.id
    post_message(client, w, "fp-a", "Old question")
    decide(client, w, "fp-a", "reject", comment="no")
    r = request_fp(client, w, "fp-a")
    assert r.status_code == 200 and r.json()["review"]["id"] != first_id

    thread = get_thread(client, w, "fp-a").json()
    assert thread["messages"] == [] and thread["review_id"] != first_id
    assert [m["body"] for m in thread["earlier"][0]["messages"]] == ["Old question"]
    assert thread["earlier"][0]["review_id"] == first_id


def test_an_exempt_finding_cannot_be_moved_back_to_open(client):
    w = world(client, "r4")
    request_fp(client, w, "fp-a")  # provisional = exempt
    for target in ("open", "in_progress"):
        r = client.patch(
            f"/api/v1/projects/{w['pid']}/vulnerabilities/{vid(w, 'fp-a')}/status",
            json={"status": target},
            headers=w["member"],
        )
        assert r.status_code == 409 and "exempted" in r.json()["detail"]
    assert get_vuln(w, "fp-a").status == "resolved"


# --- admin queue ----------------------------------------------------------------------------------------------


def test_needs_action_is_the_default_queue_and_in_review_waits_on_the_requester(client):
    w = world(client, "q1")
    request_fp(client, w, "fp-a")
    request_fp(client, w, "fp-b")
    post_message(client, w, "fp-b", "A question")  # in_review, awaiting the requester: not the admin's turn
    queue = client.get(REVIEWS, headers=w["admin"]).json()
    assert [i["vulnerability_id"] for i in queue["items"]] == [vid(w, "fp-a")]
    assert queue["pending_count"] == 1
    assert queue["counts"] == {"pending": 0, "provisional": 1, "in_review": 1, "in_review_awaiting_admin": 0,
                              "extension_pending": 0}

    post_message(client, w, "fp-b", "My answer", who="member")  # now it is the admin's turn
    queue = client.get(REVIEWS, headers=w["admin"]).json()
    assert {i["vulnerability_id"] for i in queue["items"]} == {vid(w, "fp-a"), vid(w, "fp-b")}
    assert queue["pending_count"] == 2 and queue["counts"]["in_review_awaiting_admin"] == 1
    item = next(i for i in queue["items"] if i["vulnerability_id"] == vid(w, "fp-b"))
    assert item["requested_by_name"] and item["requested_by_project_role"] == "owner"

    assert {i["vulnerability_id"] for i in client.get(f"{REVIEWS}?status=in_review", headers=w["admin"]).json()["items"]} == {vid(w, "fp-b")}
    assert client.get(f"{REVIEWS}?status=bogus", headers=w["admin"]).status_code == 400
    assert client.get(REVIEWS, headers=w["member"]).status_code == 403


def test_needs_action_is_not_an_mcp_queryable_status():
    from app.routers import finding_reviews

    assert "needs_action" not in finding_reviews._STATUSES
    assert {"provisional", "in_review"} <= set(finding_reviews._STATUSES)


# --- migrations ----------------------------------------------------------------------------------------------


def _store_legacy(**flags):
    async def go():
        coll = WorkspaceSettings.get_pymongo_collection()
        await coll.delete_many({})
        await coll.insert_one({"review_defaults_v2_applied": True, **flags})

    asyncio.run(go())


def _stored():
    return asyncio.run(WorkspaceSettings.get_pymongo_collection().find_one({}))


def test_modes_migration_maps_the_switches_once_audits_and_notifies(client):
    w = world(client, "g1")
    _store_legacy(finding_review_required=True, risk_acceptance_review_required=False)
    assert asyncio.run(finding_review_service.migrate_review_modes_v3()) is True
    doc = _stored()
    assert doc["false_positive_review_mode"] == "post_review" and doc["risk_acceptance_review_mode"] == "off"
    assert doc["review_modes_v3_applied"] is True
    assert asyncio.run(finding_review_service.migrate_review_modes_v3()) is False  # idempotent

    rows = asyncio.run(AuditLog.find(AuditLog.action == "Workspace Settings Migrated").to_list())
    assert len(rows) == 1 and rows[0].actor_type == "system"
    assert rows[0].metadata["after"] == {"false_positive_review_mode": "post_review", "risk_acceptance_review_mode": "off"}

    assert ("finding.review_requested", "False-positive requests are now auto-approved and reviewed after the fact") in notes(
        client, w["admin"]
    )


def test_modes_migration_keeps_an_off_switch_off_and_stays_quiet(client):
    w = world(client, "g2")
    _store_legacy(finding_review_required=False, risk_acceptance_review_required=True)
    asyncio.run(finding_review_service.migrate_review_modes_v3())
    doc = _stored()
    assert doc["false_positive_review_mode"] == "off" and doc["risk_acceptance_review_mode"] == "pre_approval"

    assert not any(t.startswith("False-positive requests are now") for _, t in notes(client, w["admin"]))


def test_modes_migration_does_nothing_without_a_stored_singleton(client):
    asyncio.run(WorkspaceSettings.get_pymongo_collection().delete_many({}))
    assert asyncio.run(finding_review_service.migrate_review_modes_v3()) is False


def test_fields_migration_sets_exempt_from_accepted_and_is_idempotent(client):
    w = world(client, "g3", fp="pre_approval")
    request_fp(client, w, "fp-a")
    request_fp(client, w, "fp-b")
    decide(client, w, "fp-b")

    async def strip():
        coll = Vulnerability.get_pymongo_collection()
        await coll.update_many(
            {"review": {"$ne": None}},
            {"$unset": {"review.exempt": "", "review.id": "", "review.message_count": "", "review.expiry_warnings": ""}},
        )

    asyncio.run(strip())
    assert asyncio.run(finding_review_service.migrate_review_fields_v3()) == 2
    a, b = get_vuln(w, "fp-a"), get_vuln(w, "fp-b")
    assert a.review.exempt is False and a.review.status == "pending"  # pending stays pending
    assert b.review.exempt is True and b.review.status == "accepted"
    assert a.review.id and b.review.id and a.review.id != b.review.id
    assert a.review.message_count == 0 and a.review.expiry_warnings == []
    ids = (a.review.id, b.review.id)
    assert asyncio.run(finding_review_service.migrate_review_fields_v3()) == 0  # idempotent
    assert (get_vuln(w, "fp-a").review.id, get_vuln(w, "fp-b").review.id) == ids
    assert exempt_fps(client, w) == {"fp-b"}
