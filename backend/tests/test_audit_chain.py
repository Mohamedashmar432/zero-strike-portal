"""Hash-chained audit log: chain building, tamper/deletion detection, legacy rows, concurrency,
and the admin-only verify endpoint."""

import asyncio

from app.models.audit_log import AuditLog
from app.services import audit_service
from tests.test_auth_flow import register_and_login
from tests.test_users import _admin_headers

VERIFY = "/api/v1/audit-logs/verify"


def _record_n(n: int) -> None:
    async def run():
        for i in range(n):
            await audit_service.record("Scan Created", project_id="p1", metadata={"i": i})

    asyncio.run(run())


def _verify(limit: int = 10_000) -> dict:
    return asyncio.run(audit_service.verify_chain(limit))


def _rows() -> list[AuditLog]:
    return asyncio.run(AuditLog.find({"seq": {"$ne": None}}).sort("seq").to_list())


def test_chain_builds_and_verifies_across_records(client):
    _record_n(6)
    rows = _rows()
    assert [r.seq for r in rows] == [1, 2, 3, 4, 5, 6]
    assert rows[0].prev_hash is None
    assert all(rows[i].prev_hash == rows[i - 1].hash for i in range(1, 6))
    result = _verify()
    assert result["ok"] is True and result["checked"] == 6
    assert (result["first_seq"], result["last_seq"], result["first_break"]) == (1, 6, None)
    assert result["legacy_unhashed_rows"] == 0


def test_editing_a_rows_metadata_is_detected_at_that_seq(client):
    _record_n(5)

    async def tamper():
        row = await AuditLog.find_one(AuditLog.seq == 3)
        await AuditLog.get_pymongo_collection().update_one(
            {"_id": row.id}, {"$set": {"metadata": {"i": 999}}}
        )

    asyncio.run(tamper())
    result = _verify()
    assert result["ok"] is False
    assert result["first_break"] == {"seq": 3, "reason": "hash_mismatch"}
    assert result["checked"] == 2


def test_deleting_a_middle_row_is_detected(client):
    _record_n(5)

    async def delete():
        row = await AuditLog.find_one(AuditLog.seq == 3)
        await AuditLog.get_pymongo_collection().delete_one({"_id": row.id})

    asyncio.run(delete())
    result = _verify()
    assert result["ok"] is False
    assert result["first_break"] == {"seq": 3, "reason": "missing_row"}


def test_legacy_unhashed_rows_are_skipped_and_counted(client):
    async def seed():
        for _ in range(3):
            await AuditLog(actor_type="user", action="Old Event").insert()  # pre-chain: seq None
        for i in range(2):
            await audit_service.record("New Event", metadata={"i": i})

    asyncio.run(seed())
    result = _verify()
    assert result["ok"] is True
    assert result["checked"] == 2 and result["legacy_unhashed_rows"] == 3 and result["first_seq"] == 1


def test_concurrent_records_get_unique_contiguous_seq_and_a_valid_chain(client):
    async def burst():
        await asyncio.gather(*(audit_service.record("Scan Created", metadata={"i": i}) for i in range(20)))

    asyncio.run(burst())
    rows = _rows()
    assert [r.seq for r in rows] == list(range(1, 21))
    assert not any((r.metadata or {}).get("chain_gap") for r in rows)
    result = _verify()
    assert result["ok"] is True and result["checked"] == 20


def test_a_missing_predecessor_records_a_chain_gap_instead_of_failing(client, monkeypatch):
    monkeypatch.setattr(audit_service, "_PREV_WAIT_SECONDS", 0.05)

    async def scenario():
        await audit_service.record("First")
        await audit_service._next_seq()  # a writer took seq 2 and never inserted
        await audit_service.record("Third")  # must not raise

    asyncio.run(scenario())
    last = _rows()[-1]
    assert last.seq == 3 and last.prev_hash is None and last.metadata["chain_gap"] is True
    assert _verify()["first_break"]["seq"] == 2


def test_verify_endpoint_is_admin_only_and_ok_on_a_healthy_chain(client):
    admin = _admin_headers(client, email="audit-verify@zs.dev")
    member = register_and_login(client, email="audit-verify-member@zs.dev")
    r = client.get(VERIFY, headers={"Authorization": f"Bearer {member['access_token']}"})
    assert r.status_code == 403
    # The admin's own login/registration already wrote hashed rows; add a few more.
    _record_n(3)
    r = client.get(VERIFY, headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["first_break"] is None and body["checked"] >= 3
