"""Risk acceptance end date (docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md, changed by
docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md): the remediation due date is fixed by severity at request time,
an admin can shorten it here (more time is an extension request), expiry runs on the poll tick, and the 7-day and
1-day warnings are sent once."""

import asyncio
from datetime import datetime, timedelta, timezone

from app.services import finding_review_service
from tests._review_helpers import (
    REVIEWS,
    audit,
    decide,
    exempt_fps,
    get_vuln,
    notes,
    request_fp,
    request_risk,
    set_modes,
    set_review,
    vid,
    world,
)


def _now():
    return datetime.now(timezone.utc)


def _utc(dt):
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _close(a: datetime, b: datetime, seconds: float = 5) -> bool:
    return abs((_utc(a) - _utc(b)).total_seconds()) <= seconds


def _count(client, headers, event: str) -> int:
    return sum(1 for e, _ in notes(client, headers) if e == event)


def _tick():
    asyncio.run(finding_review_service.tick())


# --- the due date is set by the server ----------------------------------------------------------------------


def test_a_risk_request_carries_no_days_and_gets_the_severity_window(client):
    w = world(client, "e1")
    r = request_risk(client, w, "fp-dep")
    assert r.status_code == 200
    assert r.json()["review"]["window_days"] == 30 and r.json()["review"]["severity_at_request"] == "high"
    assert get_vuln(w, "fp-dep").review is not None


def test_sending_days_is_refused_and_changes_nothing(client):
    w = world(client, "e2")
    r = request_risk(client, w, "fp-dep", risk_expiry_days=10)
    assert r.status_code == 422 and "set by severity" in r.text
    assert get_vuln(w, "fp-dep").review is None


def test_a_lowered_maximum_holds_the_window_under_it(client):
    w = world(client, "e3", cap=20)
    review = request_risk(client, w, "fp-dep").json()["review"]  # high = 30, held to 20
    assert _iso(review["requested_expires_at"]) - _iso(review["requested_at"]) == timedelta(days=20)


def test_the_maximum_is_an_admin_only_setting_between_1_and_365(client):
    w = world(client, "e4")
    url = "/api/v1/workspace-settings"
    assert client.get(url, headers=w["member"]).json()["risk_acceptance_max_days"] == 180
    assert client.put(url, json={"risk_acceptance_max_days": 40}, headers=w["member"]).status_code == 403
    assert client.put(url, json={"risk_acceptance_max_days": 0}, headers=w["admin"]).status_code == 422
    assert client.put(url, json={"risk_acceptance_max_days": 366}, headers=w["admin"]).status_code == 422
    assert client.put(url, json={"risk_acceptance_max_days": None}, headers=w["admin"]).status_code == 422
    # Below the stored windows (low = 180): refused until the windows are lowered with it.
    assert client.put(url, json={"risk_acceptance_max_days": 40}, headers=w["admin"]).status_code == 422
    r = client.put(
        url,
        json={"risk_acceptance_max_days": 40,
              "risk_acceptance_windows": {"critical": 10, "high": 20, "medium": 30, "low": 40}},
        headers=w["admin"],
    )
    assert r.status_code == 200 and r.json()["risk_acceptance_max_days"] == 40


def test_a_false_positive_needs_no_eta(client):
    w = world(client, "e5")
    review = request_fp(client, w, "fp-a").json()["review"]
    assert review["requested_expires_at"] is None and review["expires_at"] is None


# --- the ETA is fixed at request time -----------------------------------------------------------------------


def test_requested_expires_at_is_the_request_time_plus_the_severity_window(client):
    w = world(client, "f1")
    review = request_risk(client, w, "fp-dep").json()["review"]
    assert review["status"] == "pending" and review["exempt"] is False and review["expires_at"] is None
    assert _iso(review["requested_expires_at"]) - _iso(review["requested_at"]) == timedelta(days=30)


def test_accepting_from_pending_uses_the_requested_eta_not_now_plus_days(client):
    w = world(client, "f2")
    request_risk(client, w, "fp-dep")
    before = get_vuln(w, "fp-dep").review.requested_expires_at
    r = decide(client, w, "fp-dep")
    assert r.status_code == 200
    v = get_vuln(w, "fp-dep")
    assert v.review.status == "accepted" and v.review.exempt is True and v.status == "accepted_risk"
    assert _close(v.review.expires_at, before, 1)  # the requester's date, to the millisecond


def test_an_admin_can_shorten_at_decision_time_but_never_extend(client):
    w = world(client, "f3")
    request_risk(client, w, "fp-dep")
    r = decide(client, w, "fp-dep", expires_in_days=60)
    assert r.status_code == 422 and r.json()["detail"].startswith("Shortening must end the risk acceptance before")
    assert get_vuln(w, "fp-dep").review.status == "pending"  # the refusal changed nothing
    assert decide(client, w, "fp-dep", expires_in_days=7).status_code == 200
    assert _close(get_vuln(w, "fp-dep").review.expires_at, _now() + timedelta(days=7))


def test_the_expiry_route_shortens_an_active_exemption_and_audits_it(client):
    w = world(client, "f4", risk="off")
    request_risk(client, w, "fp-dep")
    url = f"{REVIEWS}/{vid(w, 'fp-dep')}/expiry"
    r = client.post(url, json={"expires_in_days": 40}, headers=w["admin"])
    assert r.status_code == 422 and "To give more time, decide an extension request" in r.json()["detail"]
    r = client.post(url, json={"expires_in_days": 10, "comment": "tighter"}, headers=w["admin"])
    assert r.status_code == 200 and r.json()["review"]["status"] == "accepted"
    assert _close(_iso(r.json()["review"]["expires_at"]), _now() + timedelta(days=10))
    row = audit("Finding Review ETA Shortened", vid(w, "fp-dep"))[0]
    assert row.metadata["before"] and row.metadata["after"] and row.metadata["comment"] == "tighter"
    assert ("finding.review_decided", "Your risk acceptance was shortened") in notes(client, w["member"])
    # Only an admin may, and an equal date is not shorter.
    assert client.post(url, json={"expires_in_days": 5}, headers=w["member"]).status_code == 403
    assert client.post(url, json={"expires_in_days": 10}, headers=w["admin"]).status_code == 422


def test_shortening_needs_an_active_risk_exemption(client):
    w = world(client, "f5")
    request_risk(client, w, "fp-dep")  # pending: nothing to shorten yet
    url = f"{REVIEWS}/{vid(w, 'fp-dep')}/expiry"
    r = client.post(url, json={"expires_in_days": 5}, headers=w["admin"])
    assert r.status_code == 409 and r.json()["detail"] == "Only an active risk acceptance has an end date to shorten."
    request_fp(client, w, "fp-a")  # a provisional false positive never has an ETA
    r = client.post(f"{REVIEWS}/{vid(w, 'fp-a')}/expiry", json={"expires_in_days": 5}, headers=w["admin"])
    assert r.status_code == 409


def test_a_provisional_risk_can_be_shortened_and_keeps_its_exemption(client):
    w = world(client, "f6", risk="post_review")
    request_risk(client, w, "fp-dep")
    r = client.post(f"{REVIEWS}/{vid(w, 'fp-dep')}/expiry", json={"expires_in_days": 3}, headers=w["admin"])
    assert r.status_code == 200 and r.json()["review"]["status"] == "provisional" and r.json()["review"]["exempt"] is True


# --- expiry on the tick ---------------------------------------------------------------------------------------


def test_an_expired_risk_reopens_leaves_the_gate_and_tells_requester_and_owner(client):
    w = world(client, "x1", risk="off")
    request_risk(client, w, "fp-dep", who="collab")
    assert "fp-dep" in exempt_fps(client, w)
    set_review(w, "fp-dep", expires_at=_now() - timedelta(minutes=1))
    _tick()  # the poll tick, not a create-scan
    v = get_vuln(w, "fp-dep")
    assert v.review.status == "expired" and v.review.exempt is False and v.status == "open"
    assert exempt_fps(client, w) == set()
    row = audit("Finding Review Expired", vid(w, "fp-dep"))[0]
    assert row.actor_type == "system"
    assert ("finding.review_decided", "Your accepted risk expired") in notes(client, w["collab"])  # the requester
    assert ("finding.review_decided", "Your accepted risk expired") in notes(client, w["member"])  # the owner
    assert asyncio.run(finding_review_service.expire_accepted_risks()) == 0  # idempotent


def test_the_create_scan_sweep_still_drops_an_expired_exemption(client):
    w = world(client, "x2", risk="off")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", expires_at=_now() - timedelta(minutes=1))
    assert exempt_fps(client, w) == set()
    assert get_vuln(w, "fp-dep").review.status == "expired"


def test_a_provisional_risk_expires_too(client):
    w = world(client, "x3", risk="post_review")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", expires_at=_now() - timedelta(minutes=1))
    _tick()
    assert get_vuln(w, "fp-dep").review.status == "expired" and get_vuln(w, "fp-dep").status == "open"


def test_a_pending_risk_past_its_requested_eta_expires_without_ever_being_exempt(client):
    w = world(client, "x4")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", requested_expires_at=_now() - timedelta(minutes=1))
    # An admin deciding before the tick is told why not.
    r = decide(client, w, "fp-dep")
    assert r.status_code == 409 and r.json()["detail"] == "The remediation due date has already passed. Ask the requester for a new request."
    _tick()
    v = get_vuln(w, "fp-dep")
    assert v.review.status == "expired" and v.review.exempt is False and v.status == "open"
    assert audit("Finding Review Expired", vid(w, "fp-dep"))[0].metadata["before_decision"] is True
    assert ("finding.review_decided", "Your accepted risk request expired") in notes(client, w["member"])
    assert decide(client, w, "fp-dep").status_code == 409  # no longer open
    assert request_risk(client, w, "fp-dep").status_code == 200  # a new request may follow


def test_a_legacy_accepted_risk_with_no_expiry_never_expires(client):
    w = world(client, "x5", risk="off")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", expires_at=None, requested_expires_at=None)
    _tick()
    assert get_vuln(w, "fp-dep").review.status == "accepted"


def test_a_legacy_pending_risk_gets_the_default_held_under_the_maximum(client):
    w = world(client, "x6", cap=30)
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", requested_expires_at=None)  # a request from before due dates existed
    assert decide(client, w, "fp-dep").status_code == 200
    # settings.risk_acceptance_default_expiry_days (90) is held under the workspace maximum (30).
    assert _close(get_vuln(w, "fp-dep").review.expires_at, _now() + timedelta(days=30))


# --- warnings -------------------------------------------------------------------------------------------------


def test_the_seven_day_and_one_day_warnings_each_fire_once(client):
    w = world(client, "w1", risk="off")
    request_risk(client, w, "fp-dep")
    assert get_vuln(w, "fp-dep").review.expiry_warnings == []
    set_review(w, "fp-dep", expires_at=_now() + timedelta(days=6))
    _tick()
    _tick()
    assert _count(client, w["member"], "finding.risk_expiring") == 1  # not repeated by the second tick
    assert get_vuln(w, "fp-dep").review.expiry_warnings == ["7d"]
    set_review(w, "fp-dep", expires_at=_now() + timedelta(hours=20))
    _tick()
    _tick()
    assert _count(client, w["member"], "finding.risk_expiring") == 2
    assert get_vuln(w, "fp-dep").review.expiry_warnings == ["7d", "1d"]
    titles = [t for e, t in notes(client, w["member"]) if e == "finding.risk_expiring"]
    assert sorted(titles) == ["Risk acceptance ends in 1 day", "Risk acceptance ends in 7 days"]


def test_inside_a_day_only_the_one_day_warning_is_sent(client):
    w = world(client, "w2", risk="off")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", expires_at=_now() + timedelta(hours=20))
    _tick()
    assert _count(client, w["member"], "finding.risk_expiring") == 1
    assert get_vuln(w, "fp-dep").review.expiry_warnings == ["7d", "1d"]


def test_short_grants_skip_the_warnings_that_make_no_sense(client):
    w = world(client, "w3", risk="off")
    request_risk(client, w, "fp-dep")
    set_review(w, "fp-dep", expires_at=_now() + timedelta(days=5), expiry_warnings=["7d"])  # under 7 days
    assert get_vuln(w, "fp-dep").review.expiry_warnings == ["7d"]
    _tick()
    assert _count(client, w["member"], "finding.risk_expiring") == 0
    set_review(w, "fp-dep", expires_at=_now() + timedelta(hours=20))
    _tick()
    assert _count(client, w["member"], "finding.risk_expiring") == 1

    request_risk(client, w, "fp-dep2")
    set_review(w, "fp-dep2", expires_at=_now() + timedelta(hours=20), expiry_warnings=["7d", "1d"])  # a day or less
    assert get_vuln(w, "fp-dep2").review.expiry_warnings == ["7d", "1d"]
    _tick()
    assert _count(client, w["member"], "finding.risk_expiring") == 1  # still only the first


def test_warnings_reach_the_requester_and_the_owner(client):
    w = world(client, "w4", risk="off")
    request_risk(client, w, "fp-dep", who="collab")
    set_review(w, "fp-dep", expires_at=_now() + timedelta(days=6))
    _tick()
    assert _count(client, w["collab"], "finding.risk_expiring") == 1
    assert _count(client, w["member"], "finding.risk_expiring") == 1  # the owner
    assert _count(client, w["admin"], "finding.risk_expiring") == 0
    body = next(
        n for n in client.get("/api/v1/notifications?limit=100", headers=w["collab"]).json()["items"]
        if n["event"] == "finding.risk_expiring"
    )
    assert body["link"] == f"/projects/{w['pid']}/vulnerabilities/{vid(w, 'fp-dep')}"
    assert "justification" not in body["body"] and "reachable" not in body["body"]  # rule and file only


def test_the_tick_is_wired_into_the_scan_queue_poll_loop():
    import inspect

    from app.services import scan_queue_service

    assert "finding_review_service.tick()" in inspect.getsource(scan_queue_service.poll_loop)


def test_changing_the_mode_or_maximum_never_touches_existing_rows(client):
    w = world(client, "w5", risk="pre_approval")
    request_risk(client, w, "fp-dep")
    set_modes("off", "off", cap=10)
    v = get_vuln(w, "fp-dep")
    assert v.review.status == "pending" and v.review.requested_expires_at is not None
