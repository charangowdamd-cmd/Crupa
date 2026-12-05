"""Small, bounded request guards for a single-user local deployment."""

from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    """Track request timestamps per client with bounded key storage."""

    def __init__(self, limit: int, window_seconds: int = 60, max_clients: int = 10_000) -> None:
        if limit < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("rate limit, window, and client cap must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, client: str, now: float | None = None) -> bool:
        """Return whether this request fits the client's current rate window."""
        current = time.monotonic() if now is None else now
        if client not in self._requests and len(self._requests) >= self.max_clients:
            oldest = min(self._requests, key=lambda key: self._requests[key][0])
            del self._requests[oldest]
        bucket = self._requests[client]
        while bucket and current - bucket[0] >= self.window_seconds:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return False
        bucket.append(current)
        return True


def bearer_token_matches(header: str | None, expected: str) -> bool:
    """Compare an Authorization bearer token without timing-sensitive equality."""
    if not header:
        return False
    scheme, separator, supplied = header.partition(" ")
    return bool(
        separator
        and scheme.casefold() == "bearer"
        and supplied
        and hmac.compare_digest(supplied.encode(), expected.encode())
    )
