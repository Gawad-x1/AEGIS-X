"""Sliding-window per-principal API rate limiter (AX-902)."""

from __future__ import annotations

from collections import deque
from threading import Lock
import time


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by subject/device."""

    def __init__(self, *, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        if max_requests <= 0 or window_seconds <= 0:
            raise ValueError("Rate limit parameters must be positive.")
        self._max_requests = max_requests
        self._window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = Lock()

    def allow(self, key: str, *, now_monotonic: float | None = None) -> bool:
        now = time.monotonic() if now_monotonic is None else now_monotonic
        cutoff = now - self._window
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
