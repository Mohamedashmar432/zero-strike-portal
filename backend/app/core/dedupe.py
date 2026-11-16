"""In-memory "alert at most once per window" gate.

Per-process dict by default: exact on one replica, but several replicas would each alert once per
window and a restart forgets everything. With `settings.distributed_locks_enabled`, `afirst` claims
the key in Mongo (`dedupe_keys`, `_id` = key) instead, so the whole fleet alerts once; `first` stays
the in-process variant. A group cap is a counter on a per-window document.
"""

import time
from datetime import datetime, timedelta, timezone

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.core.config import settings

_MAX_KEYS = 5000


class TTLDedupe:
    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._group: dict[str, list[float]] = {}

    def first(self, key: str, ttl: float, *, group: str | None = None, group_cap: int | None = None) -> bool:
        """True the first time `key` is seen within `ttl` seconds (and records it). With `group`
        and `group_cap`, also refuses once `group_cap` keys have passed in that group within `ttl`:
        a public endpoint must not be able to mint unlimited distinct keys."""
        now = time.monotonic()
        if len(self._seen) > _MAX_KEYS:
            self._seen = {k: t for k, t in self._seen.items() if now - t < ttl}
        last = self._seen.get(key)
        if last is not None and now - last < ttl:
            return False
        if group is not None and group_cap is not None:
            recent = [t for t in self._group.get(group, []) if now - t < ttl]
            if len(recent) >= group_cap:
                self._group[group] = recent
                return False
            recent.append(now)
            self._group[group] = recent
        self._seen[key] = now
        return True

    async def afirst(
        self, key: str, ttl: float, *, group: str | None = None, group_cap: int | None = None
    ) -> bool:
        """`first`, fleet-wide when `distributed_locks_enabled`. The claim is an atomic upsert that
        only matches an expired row, so a live key collides on `_id` (DuplicateKeyError) and loses.
        Fails open (True) if Mongo errors: a duplicate alert beats a swallowed one."""
        if not settings.distributed_locks_enabled:
            return self.first(key, ttl, group=group, group_cap=group_cap)
        from app.db.mongo import get_database  # lazy: app.db.mongo imports every model

        col = get_database()["dedupe_keys"]
        now = datetime.now(timezone.utc)
        try:
            try:
                await col.find_one_and_update(
                    {"_id": key, "expires_at": {"$lte": now}},
                    {"$set": {"expires_at": now + timedelta(seconds=ttl)}},
                    upsert=True,
                )
            except DuplicateKeyError:
                return False
            if group is not None and group_cap is not None:
                bucket = int(time.time() // ttl)
                row = await col.find_one_and_update(
                    {"_id": f"group:{group}:{bucket}"},
                    {"$inc": {"n": 1}, "$setOnInsert": {"expires_at": now + timedelta(seconds=ttl * 2)}},
                    upsert=True,
                    return_document=ReturnDocument.AFTER,
                )
                if int(row["n"]) > group_cap:
                    await col.delete_one({"_id": key})  # not alerted, so a later attempt may claim it
                    return False
        except Exception:
            return True
        return True

    def clear(self) -> None:
        self._seen.clear()
        self._group.clear()


# One shared gate for every alert kind; keys are prefixed with the event.
alerts = TTLDedupe()
