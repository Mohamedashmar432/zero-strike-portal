"""Optional Mongo-backed locks, rate limits and dedupe (distributed_locks_enabled, ticket #34)."""

import asyncio
import functools
import time
from datetime import datetime, timedelta, timezone

import pytest

from app.core import job_queue, mongo_lock
from app.core.config import settings
from app.core.dedupe import TTLDedupe
from app.core.rate_limit import RateLimiter
from app.db.mongo import get_database


def aio(fn):
    """The suite's tests are sync (TestClient boots the app + mongomock); run the body on a loop."""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        asyncio.run(fn(*args, **kwargs))

    return wrapper


@pytest.fixture()
def distributed(client, monkeypatch):
    """`client` boots the app (and the mongomock DB); then switch the Mongo mode on."""
    monkeypatch.setattr(settings, "distributed_locks_enabled", True)
    return client


@aio
async def test_exactly_one_acquirer_holds_the_lock(distributed):
    results = await asyncio.gather(*(mongo_lock.try_acquire("q", f"owner-{i}") for i in range(5)))
    assert results.count(True) == 1


@aio
async def test_same_owner_can_reacquire_and_lease_expiry_frees_it(distributed):
    assert await mongo_lock.try_acquire("q", "a", ttl=60)
    assert not await mongo_lock.try_acquire("q", "b", ttl=60)
    await get_database()["locks"].update_one(
        {"_id": "q"}, {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)}}
    )
    assert await mongo_lock.try_acquire("q", "b", ttl=60)
    assert not await mongo_lock.try_acquire("q", "a", ttl=60)


@aio
async def test_release_and_renew_are_owner_checked(distributed):
    assert await mongo_lock.try_acquire("q", "a")
    assert not await mongo_lock.release("q", "b")
    assert not await mongo_lock.renew("q", "b")
    assert await mongo_lock.renew("q", "a")
    assert await mongo_lock.release("q", "a")
    assert await mongo_lock.try_acquire("q", "b")


@aio
async def test_drain_lock_serialises_when_enabled(distributed):
    inside = 0
    peak = 0

    async def drain():
        nonlocal inside, peak
        async with job_queue.drain_lock("cloud_scan"):
            inside += 1
            peak = max(peak, inside)
            await asyncio.sleep(0.02)
            inside -= 1

    await asyncio.gather(*(drain() for _ in range(4)))
    assert peak == 1
    assert await get_database()["locks"].find_one({"_id": "drain:cloud_scan"}) is None  # released


@aio
async def test_drain_lock_blocked_by_another_replicas_lease(distributed):
    assert await mongo_lock.try_acquire("drain:x", "other-replica", ttl=60)
    entered = False

    async def drain():
        nonlocal entered
        async with job_queue.drain_lock("x"):
            entered = True

    task = asyncio.create_task(drain())
    await asyncio.sleep(0.5)
    assert not entered
    await mongo_lock.release("drain:x", "other-replica")
    await asyncio.wait_for(task, 3)
    assert entered


@aio
async def test_rate_limit_budget_is_shared_across_replicas(distributed):
    now = (time.time() // 60) * 60 + 0.5
    a = RateLimiter(wall_clock=lambda: now)
    b = RateLimiter(wall_clock=lambda: now)
    assert await a.acheck("k", 3, 60)
    assert await b.acheck("k", 3, 60)
    assert await a.acheck("k", 3, 60)
    assert not await b.acheck("k", 3, 60)  # 4th hit anywhere is refused
    assert await b.acheck("other", 3, 60)


@aio
async def test_rate_limit_peek_and_record_and_window_slide(distributed):
    t = [(time.time() // 60) * 60]
    a = RateLimiter(wall_clock=lambda: t[0])
    b = RateLimiter(wall_clock=lambda: t[0])
    assert await a.apeek("k", 2, 60)
    await a.arecord("k", 60)
    await b.arecord("k", 60)
    assert not await a.apeek("k", 2, 60)
    assert not await a.apeek("k", 2, 60)  # peeking never counts
    t[0] += 130  # two windows later nothing overlaps
    assert await a.apeek("k", 2, 60)


@aio
async def test_rate_limit_disabled_is_in_memory(client, monkeypatch):
    monkeypatch.setattr(settings, "distributed_locks_enabled", False)
    a = RateLimiter()
    assert await a.acheck("k", 1, 60)
    assert not await a.acheck("k", 1, 60)
    assert await get_database()["rate_limits"].count_documents({}) == 0


@aio
async def test_dedupe_second_replica_is_suppressed(distributed):
    a, b = TTLDedupe(), TTLDedupe()
    assert await a.afirst("evt:1", 60)
    assert not await b.afirst("evt:1", 60)
    assert await b.afirst("evt:2", 60)


@aio
async def test_dedupe_reopens_after_expiry_and_honours_group_cap(distributed):
    a, b = TTLDedupe(), TTLDedupe()
    assert await a.afirst("evt", 60)
    await get_database()["dedupe_keys"].update_one(
        {"_id": "evt"}, {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)}}
    )
    assert await b.afirst("evt", 60)
    got = [await (a if i % 2 else b).afirst(f"g:{i}", 3600, group="g", group_cap=2) for i in range(4)]
    assert got == [True, True, False, False]


@aio
async def test_dedupe_disabled_is_in_memory(client, monkeypatch):
    monkeypatch.setattr(settings, "distributed_locks_enabled", False)
    a = TTLDedupe()
    assert await a.afirst("k", 60)
    assert not await a.afirst("k", 60)
    assert await get_database()["dedupe_keys"].count_documents({}) == 0


@aio
async def test_ttl_indexes_exist(client):
    for name in ("locks", "rate_limits", "dedupe_keys"):
        info = await get_database()[name].index_information()
        assert any(v.get("expireAfterSeconds") == 0 for v in info.values()), name
