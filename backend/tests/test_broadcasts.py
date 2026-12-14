"""Admin broadcasts: drafts, the approval step, the at-most-once worker, auto drafts for releases.

Everything is synthetic (placeholder addresses on example.test); webhooks are stubbed by conftest and
`send_email` is replaced here, so nothing reaches the network.
"""

import asyncio
import smtplib
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import settings
from app.models.audit_log import AuditLog
from app.models.broadcast import Broadcast, BroadcastDelivery, BroadcastState
from app.models.notification import Notification
from app.models.user import User
from app.services import broadcast_service as bs
from app.services import email_service
from tests.test_auth_flow import register_and_login
from tests.test_downloads import _publish
from tests.test_users import _admin_headers

BASE = "/api/v1/admin/broadcasts"
NOTIF = "/api/v1/notifications"


def _h(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _uid(client, headers) -> str:
    return client.get("/api/v1/users/me", headers=headers).json()["id"]


def _create(client, headers, **over):
    body = {"title": "Planned maintenance", "body": "Details follow.", "channels": ["in_app"], "audience": {"type": "test"}}
    body.update(over)
    return client.post(BASE, json=body, headers=headers)


def _approve(client, headers, draft, *, in_app=None, email=0, revision=None):
    preview = client.get(f"{BASE}/{draft['id']}/preview", headers=headers).json()
    return client.post(
        f"{BASE}/{draft['id']}/approve",
        json={
            "revision": revision if revision is not None else draft["revision"],
            "confirm_in_app_count": preview["in_app"] if in_app is None else in_app,
            "confirm_email_count": email,
        },
        headers=headers,
    )


def _rows(event="portal.announcement"):
    return asyncio.run(Notification.find(Notification.event == event).to_list())


def _deliveries(bid: str, channel=None):
    async def go():
        q = BroadcastDelivery.find(BroadcastDelivery.broadcast_id == bid)
        rows = await q.to_list()
        return [r for r in rows if channel is None or r.channel == channel]

    return asyncio.run(go())


def _audit_actions() -> list[str]:
    return [a.action for a in asyncio.run(AuditLog.find_all().to_list())]


def _smtp_on(monkeypatch):
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(settings, "broadcast_email_per_minute", 10**9)


def _fake_send(monkeypatch, *, raises=None):
    sent: list[str] = []

    def fake(to, subject, text, html=None, attachments=None, timeout=None):
        if raises is not None:
            raise raises
        sent.append(to)

    monkeypatch.setattr(email_service, "send_email", fake)
    return sent


# --- drafts send nothing -----------------------------------------------------------------------


def test_draft_create_sends_nothing_and_defaults_to_the_safe_audience(client):
    admin = _admin_headers(client, email="bc-admin1@zs.dev")
    member = _h(register_and_login(client, email="bc-member1@zs.dev"))

    r = client.post(BASE, json={"title": "Hello"}, headers=admin)
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "draft" and body["kind"] == "manual" and body["revision"] == 1
    assert body["audience"]["type"] == "test" and body["channels"] == ["in_app"]
    assert asyncio.run(Notification.find(Notification.event == "portal.announcement").count()) == 0
    assert asyncio.run(Notification.find().count()) == 0
    assert client.get(NOTIF, headers=member).json()["items"] == []
    assert "Broadcast Drafted" in _audit_actions()


def test_broadcast_routes_are_admin_only(client):
    admin = _admin_headers(client, email="bc-admin2@zs.dev")
    member = _h(register_and_login(client, email="bc-member2@zs.dev"))
    draft = _create(client, admin).json()
    for method, url in (
        ("get", BASE),
        ("post", BASE),
        ("get", f"{BASE}/{draft['id']}"),
        ("patch", f"{BASE}/{draft['id']}"),
        ("get", f"{BASE}/{draft['id']}/preview"),
        ("post", f"{BASE}/{draft['id']}/approve"),
        ("post", f"{BASE}/{draft['id']}/reject"),
        ("get", f"{BASE}/{draft['id']}/deliveries"),
    ):
        body = {"title": "x"} if method != "get" else None
        assert client.request(method.upper(), url, json=body, headers=member).status_code == 403, url
    assert client.get(BASE).status_code in (401, 403)


def test_create_validation(client):
    admin = _admin_headers(client, email="bc-admin3@zs.dev")
    assert _create(client, admin, title="").status_code == 422
    assert _create(client, admin, title="x" * 121).status_code == 422
    assert _create(client, admin, body="x" * 4001).status_code == 422
    assert _create(client, admin, channels=[]).status_code == 422
    for bad in ("https://example.test", "//example.test", "relative", "/a\\b"):
        assert _create(client, admin, link=bad).status_code == 422, bad
    assert _create(client, admin, link="/projects").status_code == 201
    assert _create(client, admin, audience={"type": "projects", "project_ids": []}).status_code == 422
    r = _create(client, admin, audience={"type": "projects", "project_ids": ["0" * 24]})
    assert r.status_code == 422 and r.json()["detail"] == "Unknown project"
    r = _create(client, admin, audience={"type": "test", "test_user_ids": ["0" * 24]})
    assert r.status_code == 422 and r.json()["detail"] == "Test recipients must be active portal accounts"
    six = ["0" * 24] * 6
    assert _create(client, admin, audience={"type": "test", "test_user_ids": six}).status_code == 422
    assert client.get(f"{BASE}/not-an-id", headers=admin).status_code == 404


# --- approval ----------------------------------------------------------------------------------


def test_in_app_only_broadcast_ends_sent_and_reaches_only_the_test_audience(client):
    admin = _admin_headers(client, email="bc-admin4@zs.dev")
    member = _h(register_and_login(client, email="bc-member4@zs.dev"))
    other = _h(register_and_login(client, email="bc-other4@zs.dev"))
    member_id = _uid(client, member)
    draft = _create(client, admin, audience={"type": "test", "test_user_ids": [member_id]}).json()

    preview = client.get(f"{BASE}/{draft['id']}/preview", headers=admin).json()
    assert preview["in_app"] == 2 and preview["email"] == 0 and preview["email_configured"] is False
    assert preview["by_role"] == {"admin": 1, "user": 1, "auditor": 0} and preview["live_allowed"] is False

    r = _approve(client, admin, draft)
    assert r.status_code == 202
    out = r.json()
    assert out["status"] == "sent" and out["counts"]["in_app_delivered"] == 2
    assert out["confirmed_counts"] == {"in_app": 2, "email": 0} and out["approved_by_name"]
    assert len(_rows()) == 2
    assert len(client.get(NOTIF, headers=member).json()["items"]) == 1
    assert client.get(NOTIF, headers=other).json()["items"] == []
    assert {d.status for d in _deliveries(draft["id"])} == {"sent"}


def test_approve_with_wrong_counts_is_409_with_the_fresh_preview(client):
    admin = _admin_headers(client, email="bc-admin5@zs.dev")
    draft = _create(client, admin).json()
    r = _approve(client, admin, draft, in_app=99)
    assert r.status_code == 409
    assert r.json()["detail"] == "The audience changed. Review the new counts and confirm again."
    assert r.json()["preview"]["in_app"] == 1
    assert _rows() == []
    assert client.get(f"{BASE}/{draft['id']}", headers=admin).json()["status"] == "draft"
    r = _approve(client, admin, draft, email=3)
    assert r.status_code == 409 and r.json()["preview"]["email"] == 0


def test_two_concurrent_approvals_one_wins_and_the_send_runs_once(client):
    admin = _admin_headers(client, email="bc-admin6@zs.dev")
    draft = _create(client, admin).json()

    async def go():
        user = await User.find_one(User.email == "bc-admin6@zs.dev")
        return await asyncio.gather(
            bs.approve(draft["id"], user, 1, 1, 0), bs.approve(draft["id"], user, 1, 1, 0), return_exceptions=True
        )

    results = asyncio.run(go())
    won = [r for r in results if isinstance(r, Broadcast)]
    lost = [r for r in results if isinstance(r, bs.BroadcastError)]
    assert len(won) == 1 and len(lost) == 1 and lost[0].status_code == 409
    assert len(_rows()) == 1
    assert len(_deliveries(draft["id"])) == 1
    assert _audit_actions().count("Broadcast Approved") == 1


def test_approve_twice_over_http_second_is_409(client):
    admin = _admin_headers(client, email="bc-admin6b@zs.dev")
    draft = _create(client, admin).json()
    assert _approve(client, admin, draft).status_code == 202
    r = client.post(
        f"{BASE}/{draft['id']}/approve",
        json={"revision": 1, "confirm_in_app_count": 1, "confirm_email_count": 0},
        headers=admin,
    )
    assert r.status_code == 409 and r.json()["detail"] == "Only a draft can be approved."
    assert len(_rows()) == 1


def test_approve_on_a_stale_revision_is_409(client):
    admin = _admin_headers(client, email="bc-admin7@zs.dev")
    draft = _create(client, admin).json()
    assert client.patch(f"{BASE}/{draft['id']}", json={"revision": 1, "title": "Edited"}, headers=admin).status_code == 200
    r = _approve(client, admin, draft, revision=1)  # the draft is now revision 2
    assert r.status_code == 409 and r.json()["detail"].startswith("This draft changed")
    assert _rows() == []


def test_dev_guard_refuses_live_audiences_but_allows_test(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin8@zs.dev")
    register_and_login(client, email="bc-member8@zs.dev")
    live = _create(client, admin, audience={"type": "all"}).json()
    assert client.get(f"{BASE}/{live['id']}/preview", headers=admin).json()["live_allowed"] is False
    r = _approve(client, admin, live)
    assert r.status_code == 409 and r.json()["detail"] == "Live broadcasts are off in development. Use a test audience."
    assert _rows() == []

    admins_only = _create(client, admin, audience={"type": "admins"}).json()
    assert _approve(client, admin, admins_only).status_code == 409

    test = _create(client, admin).json()
    assert _approve(client, admin, test).status_code == 202

    # Only the explicit flag allows a live send in development.
    monkeypatch.setattr(settings, "broadcast_allow_live_in_dev", True)
    assert _approve(client, admin, live).status_code == 202
    assert len(_rows()) == 1 + 2  # the test send (1) and the live send (admin + member)


def test_edit_and_reject_work_on_a_draft_only(client):
    admin = _admin_headers(client, email="bc-admin9@zs.dev")
    draft = _create(client, admin).json()

    r = client.patch(f"{BASE}/{draft['id']}", json={"revision": 1, "title": "New title", "link": "/projects"}, headers=admin)
    assert r.status_code == 200 and r.json()["revision"] == 2 and r.json()["title"] == "New title"
    r = client.patch(f"{BASE}/{draft['id']}", json={"revision": 1, "title": "stale"}, headers=admin)
    assert r.status_code == 409 and r.json()["detail"].startswith("This draft changed")
    assert client.patch(f"{BASE}/{draft['id']}", json={"revision": 2, "title": ""}, headers=admin).status_code == 422

    r = client.post(f"{BASE}/{draft['id']}/reject", json={"reason": "Not needed"}, headers=admin)
    assert r.status_code == 200 and r.json()["status"] == "rejected" and r.json()["reject_reason"] == "Not needed"
    assert client.post(f"{BASE}/{draft['id']}/reject", json={}, headers=admin).json()["detail"] == "Only a draft can be rejected."
    r = client.patch(f"{BASE}/{draft['id']}", json={"revision": 3, "title": "x"}, headers=admin)
    assert r.status_code == 409 and r.json()["detail"] == "Only a draft can be edited."
    r = client.post(
        f"{BASE}/{draft['id']}/approve",
        json={"revision": 2, "confirm_in_app_count": 1, "confirm_email_count": 0},
        headers=admin,
    )
    assert r.status_code == 409 and r.json()["detail"] == "Only a draft can be approved."

    sent = _create(client, admin).json()
    assert _approve(client, admin, sent).status_code == 202
    assert client.post(f"{BASE}/{sent['id']}/reject", json={}, headers=admin).status_code == 409
    assert client.post(f"{BASE}/{sent['id']}/reject", json={}, headers=admin).json()["detail"] == "Only a draft can be rejected."

    drafts = client.get(BASE, params={"status": "drafts"}, headers=admin).json()
    history = client.get(BASE, params={"status": "history"}, headers=admin).json()
    assert drafts["draft_count"] == 0 and drafts["items"] == []
    assert {i["status"] for i in history["items"]} == {"rejected", "sent"}
    assert client.get(BASE, params={"status": "bogus"}, headers=admin).status_code == 422
    assert client.get(BASE, params={"cursor": "junk"}, headers=admin).status_code == 422


def test_audit_rows_for_the_whole_lifecycle(client):
    admin = _admin_headers(client, email="bc-admin10@zs.dev")
    a = _create(client, admin).json()
    client.patch(f"{BASE}/{a['id']}", json={"revision": 1, "title": "Edited"}, headers=admin)
    _approve(client, admin, {**a, "revision": 2})
    b = _create(client, admin).json()
    client.post(f"{BASE}/{b['id']}/reject", json={}, headers=admin)
    actions = _audit_actions()
    for expected in ("Broadcast Drafted", "Broadcast Updated", "Broadcast Approved", "Broadcast Sent", "Broadcast Rejected"):
        assert expected in actions, expected
    updated = next(x for x in asyncio.run(AuditLog.find(AuditLog.action == "Broadcast Updated").to_list()))
    assert updated.metadata["fields"] == ["title"]  # field names, never values
    sent = next(x for x in asyncio.run(AuditLog.find(AuditLog.action == "Broadcast Sent").to_list()))
    assert sent.actor_type == "system"


# --- email -------------------------------------------------------------------------------------


def test_email_with_no_smtp_host_is_not_configured_and_never_sent(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin11@zs.dev")
    sent = _fake_send(monkeypatch)
    draft = _create(client, admin, channels=["in_app", "email"]).json()
    preview = client.get(f"{BASE}/{draft['id']}/preview", headers=admin).json()
    assert preview["email"] == 1 and preview["email_configured"] is False

    r = _approve(client, admin, draft, email=1)
    assert r.status_code == 202 and r.json()["status"] == "sent"
    counts = r.json()["counts"]
    assert counts["email_sent"] == 0 and counts["email_not_configured"] == 1 and counts["in_app_delivered"] == 1
    assert {d.status for d in _deliveries(draft["id"], "email")} == {"not_configured"}
    asyncio.run(bs.tick())
    assert sent == []


def test_email_worker_sends_and_finishes(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin12@zs.dev")
    _smtp_on(monkeypatch)
    sent = _fake_send(monkeypatch)
    draft = _create(client, admin, channels=["in_app", "email"]).json()

    r = _approve(client, admin, draft, email=1)
    assert r.status_code == 202 and r.json()["status"] == "sending"  # email is the worker's job
    assert sent == []

    asyncio.run(bs.tick())
    assert sent == ["bc-admin12@zs.dev"]
    out = client.get(f"{BASE}/{draft['id']}", headers=admin).json()
    assert out["status"] == "sent" and out["counts"]["email_sent"] == 1 and out["sent_at"]
    asyncio.run(bs.tick())
    assert sent == ["bc-admin12@zs.dev"]  # finished: nothing re-sends


def test_failing_email_is_recorded_per_delivery_and_ends_partially_failed(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin13@zs.dev")
    _smtp_on(monkeypatch)
    _fake_send(monkeypatch, raises=smtplib.SMTPAuthenticationError(535, b"rejected"))
    draft = _create(client, admin, channels=["email"]).json()
    assert _approve(client, admin, draft, in_app=0, email=1).status_code == 202

    asyncio.run(bs.tick())
    out = client.get(f"{BASE}/{draft['id']}", headers=admin).json()
    assert out["status"] == "partially_failed" and out["counts"]["email_failed"] == 1
    items = client.get(f"{BASE}/{draft['id']}/deliveries", headers=admin).json()
    row = items["items"][0]
    assert row["status"] == "failed" and row["error_type"] == "SMTPAuthenticationError"
    assert row["user_email_masked"] == "b***@z***.dev" and "bc-admin13" not in str(items)
    assert items["counts"] == {"email": {"failed": 1}}
    # A transport failure also tells admins the portal's email is failing.
    assert any(n.event == "email.delivery_failed" for n in asyncio.run(Notification.find_all().to_list()))


def test_a_stale_claim_becomes_unknown_and_is_never_resent(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin14@zs.dev")
    _smtp_on(monkeypatch)
    sent = _fake_send(monkeypatch)
    draft = _create(client, admin, channels=["email"]).json()
    assert _approve(client, admin, draft, in_app=0, email=1).status_code == 202

    async def age_the_claim():
        row = await BroadcastDelivery.find_one(BroadcastDelivery.broadcast_id == draft["id"])
        await BroadcastDelivery.get_pymongo_collection().update_one(
            {"_id": row.id}, {"$set": {"status": "claimed", "updated_at": datetime.now(timezone.utc) - timedelta(minutes=11)}}
        )

    asyncio.run(age_the_claim())
    asyncio.run(bs.tick())
    asyncio.run(bs.tick())
    assert sent == []
    assert [d.status for d in _deliveries(draft["id"])] == ["unknown"]
    out = client.get(f"{BASE}/{draft['id']}", headers=admin).json()
    assert out["status"] == "partially_failed" and out["counts"]["email_unknown"] == 1


def test_a_fresh_claim_is_left_alone(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin14b@zs.dev")
    _smtp_on(monkeypatch)
    sent = _fake_send(monkeypatch)
    draft = _create(client, admin, channels=["email"]).json()
    assert _approve(client, admin, draft, in_app=0, email=1).status_code == 202

    async def claim_now():
        row = await BroadcastDelivery.find_one(BroadcastDelivery.broadcast_id == draft["id"])
        await BroadcastDelivery.get_pymongo_collection().update_one({"_id": row.id}, {"$set": {"status": "claimed"}})

    asyncio.run(claim_now())
    asyncio.run(bs.tick())
    assert sent == [] and [d.status for d in _deliveries(draft["id"])] == ["claimed"]
    assert client.get(f"{BASE}/{draft['id']}", headers=admin).json()["status"] == "sending"


def test_users_who_opted_out_of_email_are_recorded_as_opted_out(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin15@zs.dev")
    member = _h(register_and_login(client, email="bc-member15@zs.dev"))
    client.put(f"{NOTIF}/preferences", json={"email": []}, headers=member)
    _smtp_on(monkeypatch)
    sent = _fake_send(monkeypatch)
    draft = _create(
        client, admin, channels=["in_app", "email"],
        audience={"type": "test", "test_user_ids": [_uid(client, member)]},
    ).json()

    preview = client.get(f"{BASE}/{draft['id']}/preview", headers=admin).json()
    assert preview["in_app"] == 2 and preview["email"] == 1 and preview["opted_out_email"] == 1
    assert _approve(client, admin, draft, email=1).status_code == 202
    asyncio.run(bs.tick())
    assert sent == ["bc-admin15@zs.dev"]
    out = client.get(f"{BASE}/{draft['id']}", headers=admin).json()
    assert out["status"] == "sent" and out["counts"]["email_opted_out"] == 1 and out["counts"]["email_sent"] == 1
    # The in-app announcement still reaches the opted-out user (always_in_app).
    assert len(client.get(NOTIF, headers=member).json()["items"]) == 1


def test_email_batches_are_rate_limited(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin16@zs.dev")
    others = [f"bc-rl{i}@zs.dev" for i in range(3)]
    for e in others:
        register_and_login(client, email=e)
    ids = [_uid(client, _h(client.post("/api/v1/auth/login", json={"email": e, "password": "hunter2pass"}).json())) for e in others]
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(settings, "broadcast_email_batch_size", 2)
    monkeypatch.setattr(settings, "broadcast_email_per_minute", 1)  # a long gap between batches
    sent = _fake_send(monkeypatch)
    draft = _create(client, admin, channels=["email"], audience={"type": "test", "test_user_ids": ids}).json()
    assert _approve(client, admin, draft, in_app=0, email=4).status_code == 202

    asyncio.run(bs.tick())
    assert len(sent) == 2  # one batch, then the gap
    asyncio.run(bs.tick())
    assert len(sent) == 2
    assert client.get(f"{BASE}/{draft['id']}", headers=admin).json()["status"] == "sending"


# --- auto drafts -------------------------------------------------------------------------------


def _drafts_for(kind: str):
    return asyncio.run(Broadcast.find(Broadcast.kind == kind).to_list())


def test_portal_release_drafts_only_for_major_or_minor(client, monkeypatch):
    admin = _admin_headers(client, email="bc-admin17@zs.dev")
    member = _h(register_and_login(client, email="bc-member17@zs.dev"))

    async def reset():
        await BroadcastState.get_pymongo_collection().delete_many({})

    asyncio.run(reset())

    def release(version):
        monkeypatch.setattr(settings, "portal_version", version)
        asyncio.run(bs.check_portal_release())

    release("0.9.0")  # first boot: only recorded
    assert _drafts_for("portal_release") == []
    release("1.0.0")
    release("1.2.0")
    release("1.3.0")
    release("1.3.1")  # a patch: no draft
    release("1.3.1")  # a restart: nothing
    keys = sorted(d.dedupe_key for d in _drafts_for("portal_release"))
    assert keys == ["portal_release:1.0.0", "portal_release:1.2.0", "portal_release:1.3.0"]
    draft = _drafts_for("portal_release")[0]
    assert draft.status == "draft" and draft.audience.type == "all" and draft.channels == ["in_app"]
    assert draft.created_by_user_id is None and draft.source["previous_version"]

    # Nothing reached anyone; only admins were told a draft is waiting.
    assert _rows() == []
    admin_items = client.get(NOTIF, headers=admin).json()["items"]
    assert [i["event"] for i in admin_items] == ["broadcast.draft_created"] * 3
    assert admin_items[0]["link"] == "/notifications?tab=broadcasts"
    assert client.get(NOTIF, headers=member).json()["items"] == []
    state = asyncio.run(BroadcastState.find_one())
    assert state.last_portal_version == "1.3.1"


def test_unparseable_version_drafts_and_a_downgrade_does_not():
    assert bs.is_major_or_minor_increase("1.3.0", "1.2.9") is True
    assert bs.is_major_or_minor_increase("v2.0.0", "1.9.9") is True
    assert bs.is_major_or_minor_increase("1.3.1", "1.3.0") is False
    assert bs.is_major_or_minor_increase("1.2.0", "1.3.0") is False
    assert bs.is_major_or_minor_increase("nightly", "1.3.0") is True
    assert bs.is_major_or_minor_increase("1.3.0", "nightly") is True


def test_scanner_release_drafts_once_per_minor_across_platforms(client, monkeypatch):
    monkeypatch.setattr(settings, "scanner_binary_retention_count", 10)
    admin = _admin_headers(client, email="bc-admin18@zs.dev")
    member = _h(register_and_login(client, email="bc-member18@zs.dev"))
    assert _publish(client, admin, "v1.2.0", "linux", "amd64", b"a").status_code == 200

    def keys():
        return sorted(d.dedupe_key for d in _drafts_for("scanner_release"))

    assert _publish(client, admin, "v1.3.0", "linux", "amd64", b"b").status_code == 200
    assert _publish(client, admin, "v1.3.0", "darwin", "arm64", b"c").status_code == 200  # same version again
    assert _publish(client, admin, "v1.3.0", "linux", "amd64", b"b").status_code == 200  # identical re-upload
    assert keys() == ["scanner_release:v1.2.0", "scanner_release:v1.3.0"]

    assert _publish(client, admin, "v1.3.1", "linux", "amd64", b"d").status_code == 200  # patch
    assert keys() == ["scanner_release:v1.2.0", "scanner_release:v1.3.0"]

    # A refused upload (different bytes) is not announced either.
    assert _publish(client, admin, "v1.3.1", "linux", "amd64", b"other").status_code == 409
    assert len(keys()) == 2

    def publish(version, announce):
        return client.post(
            "/api/v1/admin/downloads/zerostrike",
            params={"announce": announce},
            data={"version": version, "os": "linux", "arch": "amd64"},
            files={"file": ("zerostrike", version.encode(), "application/octet-stream")},
            headers=admin,
        )

    assert publish("v1.3.2", "always").status_code == 200  # a patch, but asked for
    assert publish("v2.0.0", "never").status_code == 200  # a major, but declined
    assert keys() == ["scanner_release:v1.2.0", "scanner_release:v1.3.0", "scanner_release:v1.3.2"]
    assert publish("v2.1.0", "bogus").status_code == 422

    d = next(x for x in _drafts_for("scanner_release") if x.dedupe_key == "scanner_release:v1.3.0")
    assert d.status == "draft" and d.audience.type == "all" and "`latest`" in d.body and "v1.3.0" in d.title
    # No user was notified; admins were.
    assert _rows("scanner.version_published") == []
    assert client.get(NOTIF, headers=member).json()["items"] == []
    assert all(i["event"] == "broadcast.draft_created" for i in client.get(NOTIF, headers=admin).json()["items"])


def test_rule_pack_publish_drafts_and_never_notifies_users(client):
    admin = _admin_headers(client, email="bc-admin19@zs.dev")
    member = _h(register_and_login(client, email="bc-member19@zs.dev"))
    base = "/api/v1/admin/scan-engine"
    client.post(f"{base}/rules/ZS-PY-001/retire", json={"reason": "noisy"}, headers=admin)
    r = client.post(f"{base}/versions", json={"changelog": "retire ZS-PY-001 " + "x" * 480}, headers=admin)
    assert r.status_code == 201

    drafts = _drafts_for("rule_pack")
    assert len(drafts) == 1 and drafts[0].dedupe_key == "rule_pack:1" and drafts[0].status == "draft"
    assert drafts[0].title == "Scan Engine rule pack v1 is active" and len(drafts[0].body) == 400
    assert _rows("scan_engine.rule_pack_published") == []
    assert client.get(NOTIF, headers=member).json()["items"] == []

    assert client.post(f"{base}/versions/1/rollback", json={}, headers=admin).status_code == 201
    assert sorted(d.dedupe_key for d in _drafts_for("rule_pack")) == ["rule_pack:1", "rule_pack:2"]


def test_a_duplicate_dedupe_key_is_a_no_op(client):
    _admin_headers(client, email="bc-admin20@zs.dev")

    async def go():
        first = await bs.create_auto_draft("rule_pack", dedupe_key="rule_pack:9", title="t", body="b", source={})
        second = await bs.create_auto_draft("rule_pack", dedupe_key="rule_pack:9", title="t", body="b", source={})
        return first, second

    first, second = asyncio.run(go())
    assert first is not None and second is None
    assert len(_drafts_for("rule_pack")) == 1


def test_an_auto_draft_is_approved_like_any_other_and_dev_guards_it(client):
    admin = _admin_headers(client, email="bc-admin21@zs.dev")
    asyncio.run(bs.on_rule_pack(5, "a changelog"))
    draft = client.get(BASE, params={"status": "drafts"}, headers=admin).json()["items"][0]
    assert draft["kind"] == "rule_pack" and draft["audience"]["type"] == "all"
    assert _approve(client, admin, draft).status_code == 409  # dev: live audiences are off
    # Narrow it to a test audience and it goes (rule pack in-app needs the preference, which defaults on).
    r = client.patch(f"{BASE}/{draft['id']}", json={"revision": draft["revision"], "audience": {"type": "test"}}, headers=admin)
    assert r.status_code == 200
    assert _approve(client, admin, r.json()).status_code == 202
    assert [n.event for n in _rows("scan_engine.rule_pack_published")] == ["scan_engine.rule_pack_published"]


def test_projects_audience_resolves_to_members_only(client):
    admin = _admin_headers(client, email="bc-admin22@zs.dev")
    register_and_login(client, email="bc-member22@zs.dev")
    register_and_login(client, email="bc-outsider22@zs.dev")
    project = client.post("/api/v1/projects", json={"name": "Placeholder Project"}, headers=admin).json()
    client.post(
        f"/api/v1/projects/{project['id']}/members",
        json={"email": "bc-member22@zs.dev", "role": "collaborator"},
        headers=admin,
    )
    draft = _create(client, admin, audience={"type": "projects", "project_ids": [project["id"]]}).json()
    preview = client.get(f"{BASE}/{draft['id']}/preview", headers=admin).json()
    assert preview["in_app"] == 2 and preview["rule"] == "Active, approved members of 1 project"
    admins = _create(client, admin, audience={"type": "admins"}).json()
    assert client.get(f"{BASE}/{admins['id']}/preview", headers=admin).json()["in_app"] == 1
    everyone = _create(client, admin, audience={"type": "all"}).json()
    assert client.get(f"{BASE}/{everyone['id']}/preview", headers=admin).json()["in_app"] == 3


def test_inactive_and_unapproved_accounts_are_never_in_an_audience(client):
    admin = _admin_headers(client, email="bc-admin23@zs.dev")
    register_and_login(client, email="bc-off23@zs.dev")
    register_and_login(client, email="bc-pending23@zs.dev")

    async def go():
        a = await User.find_one(User.email == "bc-off23@zs.dev")
        a.is_active = False
        await a.save()
        b = await User.find_one(User.email == "bc-pending23@zs.dev")
        b.approval_status = "pending"
        await b.save()

    asyncio.run(go())
    everyone = _create(client, admin, audience={"type": "all"}).json()
    assert client.get(f"{BASE}/{everyone['id']}/preview", headers=admin).json()["in_app"] == 1


def test_deliveries_are_paged_and_never_show_a_full_address(client):
    admin = _admin_headers(client, email="bc-admin24@zs.dev")
    ids = []
    for i in range(3):
        e = f"bc-page{i}@zs.dev"
        register_and_login(client, email=e)
        ids.append(_uid(client, _h(client.post("/api/v1/auth/login", json={"email": e, "password": "hunter2pass"}).json())))
    draft = _create(client, admin, audience={"type": "test", "test_user_ids": ids}).json()
    assert _approve(client, admin, draft).status_code == 202

    seen = []
    cursor = None
    while True:
        params = {"limit": 3, **({"cursor": cursor} if cursor else {})}
        page = client.get(f"{BASE}/{draft['id']}/deliveries", params=params, headers=admin).json()
        seen += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(seen) == 4 and page["counts"] == {"in_app": {"sent": 4}}
    assert "@zs.dev" not in str(seen) and all(i["user_email_masked"].endswith("***.dev") for i in seen)
    only = client.get(f"{BASE}/{draft['id']}/deliveries", params={"status": "failed"}, headers=admin).json()
    assert only["items"] == [] and only["counts"] == {"in_app": {"sent": 4}}
    assert client.get(f"{BASE}/{draft['id']}/deliveries", params={"cursor": "zz"}, headers=admin).status_code == 422


def test_the_deprecated_announcement_route_only_makes_a_test_draft(client):
    admin = _admin_headers(client, email="bc-admin25@zs.dev")
    member = _h(register_and_login(client, email="bc-member25@zs.dev"))
    r = client.post(f"{NOTIF}/announcements", json={"title": "Old client", "body": "Hi"}, headers=admin)
    assert r.status_code == 201
    body = r.json()
    assert body["delivered"] == 0 and body["status"] == "draft"
    draft = asyncio.run(Broadcast.get(body["broadcast_id"]))
    assert draft.audience.type == "test" and draft.kind == "manual" and draft.status == "draft"
    assert _rows() == [] and client.get(NOTIF, headers=member).json()["items"] == []
    assert client.get("/openapi.json").json()["paths"]["/api/v1/notifications/announcements"]["post"]["deprecated"] is True


def test_the_portal_version_reaches_the_app_and_settings_exist():
    assert settings.portal_version and settings.broadcast_email_batch_size >= 1
    assert settings.broadcast_email_per_minute >= 1 and settings.broadcast_allow_live_in_dev is False


@pytest.mark.parametrize("kind", ["manual", "portal_release", "scanner_release", "rule_pack"])
def test_every_kind_maps_to_a_real_all_audience_event(kind):
    from app.core.notification_events import BY_KEY

    event = BY_KEY[bs.EVENT_KEY[kind]]
    assert event.audience == "all" and event.emailable
