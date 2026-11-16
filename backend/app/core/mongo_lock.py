"""Small Mongo lease lock for running more than one backend replica.

One document per lock in `locks`: {_id: name, owner, expires_at}. Acquire is a single atomic
`find_one_and_update` whose filter only matches a free (expired) lock or one this owner already
holds; with `upsert=True` a held lock makes the implied insert collide on `_id` (DuplicateKeyError),
which is the "someone else has it" answer. The lease is renewed while held and released on exit; a
process that dies simply stops renewing and the lease expires, so nothing is left locked.

Enabled by `settings.distributed_locks_enabled` (see `job_queue.drain_lock`). No TTL index is needed
for correctness (expiry is checked in the filter); the one in `db.mongo` only tidies old rows.
"""

import asyncio
import contextlib
import uuid
from datetime import datetime, timedelta, timezone

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

LOCKS = "locks"
DEFAULT_TTL_SECONDS = 60.0


def _col():
    from app.db.mongo import get_database  # lazy: app.db.mongo imports every model

    return get_database()[LOCKS]


async def try_acquire(name: str, owner: str, ttl: float = DEFAULT_TTL_SECONDS) -> bool:
    now = datetime.now(timezone.utc)
    try:
        doc = await _col().find_one_and_update(
            {"_id": name, "$or": [{"expires_at": {"$lte": now}}, {"owner": owner}]},
            {"$set": {"owner": owner, "expires_at": now + timedelta(seconds=ttl)}},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
    except DuplicateKeyError:
        return False
    return doc is not None and doc.get("owner") == owner


async def renew(name: str, owner: str, ttl: float = DEFAULT_TTL_SECONDS) -> bool:
    """Extends the lease; False when it was lost (expired and taken by someone else)."""
    now = datetime.now(timezone.utc)
    res = await _col().update_one(
        {"_id": name, "owner": owner}, {"$set": {"expires_at": now + timedelta(seconds=ttl)}}
    )
    return res.matched_count == 1


async def release(name: str, owner: str) -> bool:
    """Owner-checked: never deletes a lock someone else has since taken."""
    res = await _col().delete_one({"_id": name, "owner": owner})
    return res.deleted_count == 1


@contextlib.asynccontextmanager
async def mongo_lock(name: str, *, ttl: float = DEFAULT_TTL_SECONDS, poll: float = 0.2):
    """Waits until the lock is free, holds it (renewing every ttl/3), releases on exit."""
    owner = uuid.uuid4().hex
    while not await try_acquire(name, owner, ttl):
        await asyncio.sleep(poll)

    async def _keep_alive() -> None:
        while True:
            await asyncio.sleep(ttl / 3)
            with contextlib.suppress(Exception):  # a missed renewal only shortens the lease
                await renew(name, owner, ttl)

    task = asyncio.create_task(_keep_alive())
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
        with contextlib.suppress(Exception):  # the lease expires on its own if this fails
            await release(name, owner)
