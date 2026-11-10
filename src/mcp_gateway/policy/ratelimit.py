"""Sliding-window rate limiter (per tool, or per tool and session)."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

Clock = Callable[[], float]
_PRUNE_EVERY = 1000


class RateLimiter:
    """Counts calls per key in a sliding window. Thread-safe.

    State is kept across policy reloads (the limiter outlives any one engine),
    so editing policies.yaml does not reset anyone's budget.
    """

    def __init__(self, clock: Clock = time.monotonic) -> None:
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._windows: dict[str, float] = {}
        self._lock = threading.Lock()
        self._ops = 0

    def try_acquire(
        self, key: str, max_calls: int, per_seconds: float, *, record: bool = True
    ) -> bool:
        """Record a call for ``key`` and return True, or return False if over the limit.

        ``record=False`` skips the limit: it always returns True and uses up no
        budget. It is for a call that was already counted once (the second
        round of an approved call), not a dry-run check.
        """
        now = self._clock()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            self._windows[key] = per_seconds
            while hits and now - hits[0] >= per_seconds:
                hits.popleft()
            self._ops += 1
            if self._ops % _PRUNE_EVERY == 0:
                self._prune(now, keep=key)
            if record and len(hits) >= max_calls:
                return False
            if record:
                hits.append(now)
            return True

    def _prune(self, now: float, keep: str) -> None:
        stale = [
            k
            for k, h in self._hits.items()
            if k != keep and (not h or now - h[-1] >= self._windows[k])
        ]
        for key in stale:
            del self._hits[key]
            del self._windows[key]
