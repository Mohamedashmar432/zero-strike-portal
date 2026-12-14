"""Notification center backend: categories, paging, unread counts, announcements, release events.

Everything is synthetic; webhooks are stubbed by conftest, so nothing here reaches the network.
"""

import asyncio
from datetime import datetime, timedelta, timezone

from app.core.notification_events import (
    ALWAYS_IN_APP,
    BY_KEY,
    CATEGORIES,
    EVENT_KEYS,
    EVENTS,
    category_of,
    keys_in_category,
)
from app.models.audit_log import AuditLog
from app.models.notification import Notification
from app.services import notification_service
from tests.test_auth_flow import register_and_login
from tests.test_downloads import _admin_headers as _dl_admin_headers
from tests.test_downloads import _publish
from tests.test_users import _admin_headers

URL = "/api/v1/notifications"


def _h(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _uid(client, headers) -> str:
    return client.get("/api/v1/users/me", headers=headers).json()["id"]


def _seed(user_id: str, event: str, *, n: int = 1, project_id=None, at=None, read=False):
    async def go():
        base = at or datetime.now(timezone.utc)
        for i in range(n):
            await Notification(
                user_id=user_id,
                event=event,
                title=f"{event} {i}",
                project_id=project_id,
                created_at=base - timedelta(seconds=i),
                read_at=datetime.now(timezone.utc) if read else None,
            ).insert()

    asyncio.run(go())


# --- catalog -----------------------------------------------------------------


def test_every_event_has_a_valid_category_and_the_sets_match_the_plan():
    assert all(e.category in CATEGORIES for e in EVENTS)
    scanner = set(keys_in_category("scanner"))
    portal = set(keys_in_category("portal"))
    assert scanner == {
        "scanner.unhealthy", "scanner.binary_missing", "scanner.download_failed", "scan_engine.rule_noisy",
        "scanner.version_published", "scan_engine.rule_pack_published", "scan.portal_failure",
    }
    assert portal == {
        "user.signup_requested", "email.delivery_failed", "advisories.feed_unreachable", "portal.error",
        "portal.announcement", "broadcast.draft_created",
    }
    project = set(keys_in_category("project"))
    assert project | scanner | portal == EVENT_KEYS and len(project) + len(scanner) + len(portal) == len(EVENTS)
    assert {
        "finding.review_query", "finding.review_reply", "finding.risk_expiring",
        "finding.extension_requested", "finding.risk_eta_set",
    } <= project
    assert category_of("retired.event.key") == "portal"


def test_new_event_flags_follow_the_plan():
    assert ALWAYS_IN_APP == {
        "finding.review_query", "finding.risk_expiring", "portal.announcement", "scanner.version_published",
        "finding.risk_eta_set",
    }
    assert BY_KEY["finding.review_query"].emailable and BY_KEY["finding.review_query"].default_email
    assert BY_KEY["finding.risk_expiring"].emailable and BY_KEY["finding.risk_expiring"].default_email
    assert BY_KEY["finding.review_reply"].audience == "admin" and not BY_KEY["finding.review_reply"].emailable
    # Everyone-events are emailable since the broadcast center (per-user email opt-out), but are delivered
    # only by an approved broadcast.
    for key in ("portal.announcement", "scanner.version_published", "scan_engine.rule_pack_published"):
        assert BY_KEY[key].audience == "all" and BY_KEY[key].emailable


def test_preferences_expose_category_and_always_on(client):
    h = _h(register_and_login(client, email="nc-prefs@zs.dev"))
    events = {e["key"]: e for e in client.get(f"{URL}/preferences", headers=h).json()["events"]}
    assert events["scan.completed"]["category"] == "project" and events["scan.completed"]["always_in_app"] is False
    assert events["portal.announcement"]["always_in_app"] is True
    assert events["scanner.version_published"]["category"] == "scanner"
    assert "finding.review_reply" not in events  # admin audience, hidden from a member


# --- listing, paging, counts -------------------------------------------------


def test_unknown_category_and_bad_cursor_are_422(client):
    h = _h(register_and_login(client, email="nc-422@zs.dev"))
    assert client.get(URL, params={"category": "elsewhere"}, headers=h).status_code == 422
    assert client.get(URL, params={"cursor": "garbage"}, headers=h).status_code == 422
    assert client.get(URL, params={"cursor": "2026-01-01T00:00:00|nothex"}, headers=h).status_code == 422
    assert client.post(f"{URL}/read", json={"category": "elsewhere"}, headers=h).status_code == 422


def test_cursor_paging_returns_disjoint_pages_and_ends_with_null(client):
    h = _h(register_and_login(client, email="nc-page@zs.dev"))
    uid = _uid(client, h)
    # Same timestamp for a block of rows: the (created_at, _id) order must still page stably.
    now = datetime.now(timezone.utc)
    _seed(uid, "scan.completed", n=3, at=now)
    _seed(uid, "scan.completed", n=4, at=now - timedelta(minutes=5))

    seen: list[str] = []
    cursor = None
    pages = 0
    while True:
        params = {"limit": 3, **({"cursor": cursor} if cursor else {})}
        body = client.get(URL, params=params, headers=h).json()
        ids = [i["id"] for i in body["items"]]
        assert not set(ids) & set(seen)
        seen += ids
        pages += 1
        cursor = body["next_cursor"]
        if cursor is None:
            break
        assert len(ids) == 3
    assert len(seen) == 7 and pages == 3
    assert body["unread_count"] == 7


def test_page_exactly_filling_the_limit_has_no_next_cursor(client):
    h = _h(register_and_login(client, email="nc-exact@zs.dev"))
    _seed(_uid(client, h), "scan.completed", n=2)
    body = client.get(URL, params={"limit": 2}, headers=h).json()
    assert len(body["items"]) == 2 and body["next_cursor"] is None


def test_category_filter_and_unread_by_category_count_legacy_rows_by_event(client):
    h = _h(register_and_login(client, email="nc-cats@zs.dev"))
    uid = _uid(client, h)
    _seed(uid, "scan.completed", n=2)
    _seed(uid, "portal.announcement", n=1)
    _seed(uid, "scanner.version_published", n=3)
    _seed(uid, "legacy.retired.key", n=1)  # not in the catalog: lands in portal
    _seed(uid, "scan.failed", n=1, read=True)

    counts = client.get(f"{URL}/unread-count", headers=h).json()
    assert counts == {"unread_count": 7, "unread_by_category": {"project": 2, "portal": 2, "scanner": 3}}

    portal = client.get(URL, params={"category": "portal"}, headers=h).json()
    assert {i["event"] for i in portal["items"]} == {"portal.announcement", "legacy.retired.key"}
    assert all(i["category"] == "portal" for i in portal["items"])
    project = client.get(URL, params={"category": "project", "unread_only": True}, headers=h).json()
    assert len(project["items"]) == 2  # the read scan.failed row is excluded
    assert client.get(URL, headers=h).json()["unread_by_category"]["scanner"] == 3


def test_mark_read_by_category_leaves_other_categories_unread(client):
    h = _h(register_and_login(client, email="nc-markcat@zs.dev"))
    uid = _uid(client, h)
    _seed(uid, "scan.completed", n=2)
    _seed(uid, "portal.announcement", n=1)
    _seed(uid, "scanner.version_published", n=1)
    legacy = _seed(uid, "legacy.retired.key", n=1)
    assert legacy is None

    body = client.post(f"{URL}/read", json={"category": "project"}, headers=h).json()
    assert body["unread_by_category"] == {"project": 0, "portal": 2, "scanner": 1}
    assert body["unread_count"] == 3

    body = client.post(f"{URL}/read", json={"category": "portal"}, headers=h).json()
    assert body["unread_by_category"] == {"project": 0, "portal": 0, "scanner": 1}  # legacy row is portal too
    assert set(body) == {"unread_count", "unread_by_category"}  # no list any more

    assert client.post(f"{URL}/read", json={}, headers=h).json()["unread_count"] == 0


def test_project_name_is_present_for_live_projects_and_null_for_deleted_ones(client):
    h = _h(register_and_login(client, email="nc-proj@zs.dev"))
    uid = _uid(client, h)
    project = client.post("/api/v1/projects", json={"name": "Placeholder Project"}, headers=h).json()
    _seed(uid, "scan.completed", project_id=project["id"], at=datetime.now(timezone.utc))
    _seed(uid, "scan.failed", project_id="0" * 24, at=datetime.now(timezone.utc) - timedelta(minutes=1))

    items = client.get(URL, headers=h).json()["items"]
    by_event = {i["event"]: i for i in items}
    assert by_event["scan.completed"]["project_name"] == "Placeholder Project"
    assert by_event["scan.failed"]["project_id"] == "0" * 24
    assert by_event["scan.failed"]["project_name"] is None


# --- delivery ----------------------------------------------------------------


def _send_to(client, admin, member_ids, **body):
    """The only way an announcement reaches anyone now: a draft, then an approval with the exact counts.
    A 'test' audience (the acting admin plus these accounts) is what development allows."""
    payload = {"title": "Maintenance window", "channels": ["in_app"],
               "audience": {"type": "test", "test_user_ids": member_ids}, **body}
    draft = client.post("/api/v1/admin/broadcasts", json=payload, headers=admin).json()
    preview = client.get(f"/api/v1/admin/broadcasts/{draft['id']}/preview", headers=admin).json()
    return client.post(
        f"/api/v1/admin/broadcasts/{draft['id']}/approve",
        json={"revision": draft["revision"], "confirm_in_app_count": preview["in_app"], "confirm_email_count": 0},
        headers=admin,
    )


def test_always_in_app_event_reaches_a_user_whose_stored_preferences_lack_it(client):
    admin = _admin_headers(client, email="nc-ann-admin@zs.dev")
    member = _h(register_and_login(client, email="nc-ann-member@zs.dev"))
    client.put(f"{URL}/preferences", json={"in_app": ["scan.completed"]}, headers=member)

    r = _send_to(client, admin, [_uid(client, member)])
    assert r.status_code == 202

    items = client.get(URL, headers=member).json()["items"]
    assert [i["event"] for i in items] == ["portal.announcement"]


def test_a_user_who_muted_everything_still_gets_always_on_but_not_ordinary_events(client):
    admin = _admin_headers(client, email="nc-mute-admin@zs.dev")
    member = _h(register_and_login(client, email="nc-mute-member@zs.dev"))
    client.put(f"{URL}/preferences", json={"in_app": []}, headers=member)
    project = client.post("/api/v1/projects", json={"name": "Mute"}, headers=admin).json()
    client.post(
        f"/api/v1/projects/{project['id']}/members",
        json={"email": "nc-mute-member@zs.dev", "role": "collaborator"},
        headers=admin,
    )
    uid = _uid(client, member)

    async def run():
        await notification_service.notify("scan.completed", project_id=project["id"], title="ordinary")
        await notification_service.notify(
            "finding.review_query", project_id=project["id"], title="question", only_user_ids=[uid]
        )

    asyncio.run(run())
    assert [i["event"] for i in client.get(URL, headers=member).json()["items"]] == ["finding.review_query"]


# --- announcements -----------------------------------------------------------------------------
# Intentional change (broadcast center): an announcement is a draft until an admin approves it with the
# exact recipient counts. The old direct route now only creates a draft; delivery lives in test_broadcasts.


def test_announcement_route_creates_a_draft_and_delivers_nothing(client):
    admin = _admin_headers(client, email="nc-a1@zs.dev")
    register_and_login(client, email="nc-a2@zs.dev")

    r = client.post(
        f"{URL}/announcements",
        json={"title": "New docs", "body": "Read them.", "link": "/projects", "severity": "warning"},
        headers=admin,
    )
    assert r.status_code == 201
    body = r.json()
    assert body["delivered"] == 0 and body["status"] == "draft" and body["broadcast_id"]
    assert asyncio.run(Notification.find(Notification.event == "portal.announcement").count()) == 0
    actions = [a.action for a in asyncio.run(AuditLog.find_all().to_list())]
    assert "Broadcast Drafted" in actions and "Portal Announcement Published" not in actions

    # Approved with a test audience it is delivered, carrying the draft's severity and link.
    sent = _send_to(client, admin, [], title="New docs", body="Read them.", link="/projects", severity="warning")
    assert sent.status_code == 202
    row = asyncio.run(Notification.find_one(Notification.event == "portal.announcement"))
    assert row.severity == "warning" and row.link == "/projects"


def test_announcement_is_admin_only(client):
    member = _h(register_and_login(client, email="nc-notadmin@zs.dev"))
    r = client.post(f"{URL}/announcements", json={"title": "Hi"}, headers=member)
    assert r.status_code == 403
    assert asyncio.run(Notification.find(Notification.event == "portal.announcement").count()) == 0


def test_announcement_links_must_stay_inside_the_portal(client):
    admin = _admin_headers(client, email="nc-link@zs.dev")
    for bad in ("https://example.test", "//example.test", "javascript:alert(1)", "/a\\b", "relative/path"):
        r = client.post(f"{URL}/announcements", json={"title": "x", "link": bad}, headers=admin)
        assert r.status_code == 422, bad
    assert client.post(f"{URL}/announcements", json={"title": "x", "link": "/projects"}, headers=admin).status_code == 201
    assert client.post(f"{URL}/announcements", json={"title": ""}, headers=admin).status_code == 422
    assert client.post(f"{URL}/announcements", json={"title": "x" * 121}, headers=admin).status_code == 422


def test_all_audience_does_not_call_send_global(client, monkeypatch):
    admin = _admin_headers(client, email="nc-global@zs.dev")
    calls = []

    async def spy(*a, **k):
        calls.append(a)

    monkeypatch.setattr("app.services.alert_service.send_global", spy)
    assert client.post(f"{URL}/announcements", json={"title": "x"}, headers=admin).status_code == 201
    assert _send_to(client, admin, []).status_code == 202
    assert calls == []

    asyncio.run(notification_service.notify("scanner.unhealthy", title="admin event"))
    assert len(calls) == 1  # the admin audience still does


# --- scanner version / rule pack ---------------------------------------------


def _scanner_rows():
    return asyncio.run(Notification.find(Notification.event == "scanner.version_published").to_list())


def _drafts(kind):
    from app.models.broadcast import Broadcast

    return asyncio.run(Broadcast.find(Broadcast.kind == kind).to_list())


def test_new_scanner_version_drafts_once_per_version_and_notifies_nobody(client):
    headers = _dl_admin_headers(client, email="nc-dl@zs.dev")
    member = _h(register_and_login(client, email="nc-dl-member@zs.dev"))
    assert _publish(client, headers, "v9.1.0", "linux", "amd64", b"bytes-a").status_code == 200
    drafts = _drafts("scanner_release")
    assert len(drafts) == 1 and "v9.1.0" in drafts[0].title and drafts[0].link is None
    assert "`latest`" in drafts[0].body and drafts[0].status == "draft"

    # Another os/arch of the same version, and an identical re-upload: nothing more.
    assert _publish(client, headers, "v9.1.0", "darwin", "arm64", b"bytes-b").status_code == 200
    assert _publish(client, headers, "v9.1.0", "linux", "amd64", b"bytes-a").status_code == 200
    assert len(_drafts("scanner_release")) == 1

    assert _publish(client, headers, "v9.2.0", "linux", "amd64", b"bytes-c").status_code == 200
    assert len(_drafts("scanner_release")) == 2
    # A refused (different bytes) upload is not drafted either.
    assert _publish(client, headers, "v9.2.0", "linux", "amd64", b"other").status_code == 409
    assert len(_drafts("scanner_release")) == 2
    # Nobody was notified: it waits for an admin to approve it.
    assert _scanner_rows() == []
    assert client.get(URL, headers=member).json()["items"] == []


def test_rule_pack_publish_and_rollback_draft_and_notify_nobody(client):
    admin = _admin_headers(client, email="nc-pack@zs.dev")
    member = _h(register_and_login(client, email="nc-pack-member@zs.dev"))
    base = "/api/v1/admin/scan-engine"
    client.post(f"{base}/rules/ZS-PY-001/retire", json={"reason": "noisy"}, headers=admin)
    r = client.post(f"{base}/versions", json={"changelog": "retire ZS-PY-001 " + "x" * 300}, headers=admin)
    assert r.status_code == 201

    assert client.get(URL, params={"category": "scanner"}, headers=member).json()["items"] == []
    drafts = _drafts("rule_pack")
    assert len(drafts) == 1 and "v1" in drafts[0].title and len(drafts[0].body) == 300 + len("retire ZS-PY-001 ")

    assert client.post(f"{base}/versions/1/rollback", json={}, headers=admin).status_code == 201
    assert len(_drafts("rule_pack")) == 2
    assert client.get(URL, params={"category": "scanner"}, headers=member).json()["items"] == []
