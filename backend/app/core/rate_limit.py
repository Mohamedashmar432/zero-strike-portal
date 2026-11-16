"""In-memory sliding-window rate limiter.

In-memory and per-process by default (exact on one replica). With
`settings.distributed_locks_enabled` the async twins (`acheck`/`apeek`/`arecord`, `aenforce`,
`apeek_ok`, `arecord_failure`) count in Mongo (`rate_limits`) so N replicas share one budget;
request handlers use those, the sync methods stay for in-process callers and tests.

Mongo mode approximates the sliding window with two fixed buckets (current + previous, the
previous weighted by how much of it still overlaps the window); every hit is one atomic $inc.
"""

import time
from collections.abc import Callable
from datetime import datetime, timezone

from fastapi import HTTPException, Request, status
from pymongo import ReturnDocument

from app.core.config import settings


class RateLimiter:
    """Tracks hit timestamps per key and allows up to `max_attempts` within a sliding window."""

    def __init__(
        self, clock: Callable[[], float] = time.monotonic, wall_clock: Callable[[], float] = time.time
    ):
        self._clock = clock
        self._wall: Callable[[], float] = wall_clock
        self._hits: dict[str, list[float]] = {}

    def check(self, key: str, max_attempts: int, window_seconds: int) -> bool:
        """Records a hit for `key` and returns whether it was allowed under the limit.

        Every call — allowed or not — counts as a hit, so repeatedly calling past the
        limit doesn't reset or extend the window.
        """
        now = self._clock()
        bucket = [t for t in self._hits.get(key, []) if now - t < window_seconds]
        allowed = len(bucket) < max_attempts
        bucket.append(now)
        self._hits[key] = bucket
        return allowed

    def peek(self, key: str, max_attempts: int, window_seconds: int) -> bool:
        """Like `check`, but never records a hit -- for a caller that only wants to know
        whether the bucket is currently full (e.g. decide whether a failed attempt gets to
        raise 429) without counting the lookup itself as an attempt."""
        now = self._clock()
        bucket = [t for t in self._hits.get(key, []) if now - t < window_seconds]
        return len(bucket) < max_attempts

    def record(self, key: str, window_seconds: int) -> None:
        """Records a hit for `key` without checking the limit."""
        now = self._clock()
        bucket = [t for t in self._hits.get(key, []) if now - t < window_seconds]
        bucket.append(now)
        self._hits[key] = bucket


    # -- Mongo-backed twins (used when settings.distributed_locks_enabled) ------------------------

    @staticmethod
    def _col():
        from app.db.mongo import get_database  # lazy: app.db.mongo imports every model

        return get_database()["rate_limits"]

    async def _estimate(self, key: str, window: int, now: float, *, hit: bool) -> int:
        """Hits in the sliding window before this one; records this one when `hit`."""
        bucket = int(now // window)
        col = self._col()
        if hit:
            cur = await col.find_one_and_update(
                {"_id": f"{key}|{window}|{bucket}"},
                {
                    "$inc": {"n": 1},
                    "$setOnInsert": {"expires_at": datetime.fromtimestamp((bucket + 2) * window, timezone.utc)},
                },
                upsert=True,
                return_document=ReturnDocument.AFTER,
            )
            cur_before = int(cur["n"]) - 1
        else:
            row = await col.find_one({"_id": f"{key}|{window}|{bucket}"})
            cur_before = int(row["n"]) if row else 0
        prev_row = await col.find_one({"_id": f"{key}|{window}|{bucket - 1}"})
        prev = int(prev_row["n"]) if prev_row else 0
        overlap = 1.0 - (now % window) / window
        return cur_before + int(prev * overlap)

    async def acheck(self, key: str, max_attempts: int, window_seconds: int) -> bool:
        if not settings.distributed_locks_enabled:
            return self.check(key, max_attempts, window_seconds)
        return await self._estimate(key, window_seconds, self._wall(), hit=True) < max_attempts

    async def apeek(self, key: str, max_attempts: int, window_seconds: int) -> bool:
        if not settings.distributed_locks_enabled:
            return self.peek(key, max_attempts, window_seconds)
        return await self._estimate(key, window_seconds, self._wall(), hit=False) < max_attempts

    async def arecord(self, key: str, window_seconds: int) -> None:
        if not settings.distributed_locks_enabled:
            return self.record(key, window_seconds)
        await self._estimate(key, window_seconds, self._wall(), hit=True)


limiter = RateLimiter()


def client_ip(request: Request) -> str:
    """The caller's IP, trusting only the proxies we operate.

    Each trusted proxy appends the address it saw to X-Forwarded-For, so the entry
    `trusted_proxy_hops` from the RIGHT is the one our outermost proxy observed. Entries to
    its left are client-supplied and must never be trusted. With 0 hops (or a header too
    short to satisfy the configured hops) the socket peer is used.
    """
    peer = request.client.host if request.client else "unknown"
    hops = settings.trusted_proxy_hops
    if hops <= 0:
        return peer
    entries = [e.strip() for e in request.headers.get("x-forwarded-for", "").split(",") if e.strip()]
    if len(entries) < hops:
        return peer
    return entries[-hops]


def enforce(key: str, max_attempts: int, window_seconds: int) -> None:
    """Raises HTTP 429 if `key` has exceeded `max_attempts` within `window_seconds`."""
    if not limiter.check(key, max_attempts, window_seconds):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, try again later")


def peek_ok(key: str, max_attempts: int, window_seconds: int) -> bool:
    """Whether `key` is currently under its limit, without recording a hit."""
    return limiter.peek(key, max_attempts, window_seconds)


def record_failure(key: str, window_seconds: int) -> None:
    """Records a hit for `key` without checking the limit."""
    limiter.record(key, window_seconds)


async def aenforce(key: str, max_attempts: int, window_seconds: int) -> None:
    """`enforce`, shared across replicas when `distributed_locks_enabled`."""
    if not await limiter.acheck(key, max_attempts, window_seconds):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, try again later")


async def apeek_ok(key: str, max_attempts: int, window_seconds: int) -> bool:
    return await limiter.apeek(key, max_attempts, window_seconds)


async def arecord_failure(key: str, window_seconds: int) -> None:
    await limiter.arecord(key, window_seconds)
