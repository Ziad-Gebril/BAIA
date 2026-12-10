"""Process-local resource guards for the public lead intake endpoint."""

from collections import OrderedDict
from dataclasses import dataclass
import math
import threading
import time
from typing import Callable, TypeVar


T = TypeVar("T")


@dataclass
class _Bucket:
    tokens: float
    updated_at: float


class IntakeRateLimiter:
    """Bounded token bucket keyed by a verified client address."""

    def __init__(
        self,
        *,
        refill_per_second: float = 10 / 60,
        capacity: int = 5,
        idle_expiry_seconds: float = 900,
        max_entries: int = 10_000,
    ) -> None:
        if refill_per_second <= 0 or capacity <= 0 or idle_expiry_seconds <= 0 or max_entries <= 0:
            raise ValueError("Intake rate-limiter settings must be positive")
        self.refill_per_second = refill_per_second
        self.capacity = capacity
        self.idle_expiry_seconds = idle_expiry_seconds
        self.max_entries = max_entries
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._lock = threading.Lock()

    def clear(self) -> None:
        """Clear process state; useful for deterministic test setup."""
        with self._lock:
            self._buckets.clear()

    def consume(self, client_key: str, *, now: float | None = None) -> float | None:
        """Consume one token; return retry delay when no token is available."""
        current = time.monotonic() if now is None else now
        with self._lock:
            self._expire_old(current)
            bucket = self._buckets.get(client_key)
            if bucket is None:
                if len(self._buckets) >= self.max_entries:
                    self._buckets.popitem(last=False)
                bucket = _Bucket(tokens=float(self.capacity), updated_at=current)
                self._buckets[client_key] = bucket
            else:
                elapsed = max(0.0, current - bucket.updated_at)
                bucket.tokens = min(
                    float(self.capacity),
                    bucket.tokens + elapsed * self.refill_per_second,
                )
                bucket.updated_at = current
                self._buckets.move_to_end(client_key)

            if bucket.tokens >= 1:
                bucket.tokens -= 1
                return None
            return (1 - bucket.tokens) / self.refill_per_second

    def _expire_old(self, now: float) -> None:
        # Entries are ordered by last access, so idle entries can be removed
        # from the front without scanning the whole map on every request.
        while self._buckets:
            key, bucket = next(iter(self._buckets.items()))
            if now - bucket.updated_at <= self.idle_expiry_seconds:
                break
            self._buckets.pop(key)


class ClassificationCapacityExceeded(Exception):
    """Raised when every process-local classification slot is in use."""


class ClassificationGate:
    """Non-blocking, thread-safe cap around the provider classification call."""

    def __init__(self, capacity: int = 3) -> None:
        if capacity <= 0:
            raise ValueError("Classification capacity must be positive")
        self.capacity = capacity
        self._semaphore = threading.BoundedSemaphore(capacity)

    def run(self, operation: Callable[..., T], *args: object, **kwargs: object) -> T:
        if not self._semaphore.acquire(blocking=False):
            raise ClassificationCapacityExceeded
        try:
            return operation(*args, **kwargs)
        finally:
            self._semaphore.release()


def retry_after_seconds(delay: float) -> int:
    return max(1, math.ceil(delay))
