"""Bounded, causal reservation observations for one ASGI worker."""

from collections import Counter, deque

WINDOW_MS = 60_000


class ReservationHistory:
    def __init__(self, capacity: int, started_ms: int):
        if capacity <= 0:
            raise ValueError("reservation history capacity must be positive")
        self.capacity = capacity
        self.events = deque()
        self.totals = Counter()
        self.same_time = Counter()
        self.last_ms = started_ms
        self.unavailable_until_ms = started_ms + WINDOW_MS

    def _remove_oldest(self):
        stamp, source, tokens = self.events.popleft()
        self.totals[source] -= tokens
        if not self.totals[source]:
            del self.totals[source]
        if stamp == self.last_ms:
            self.same_time[source] -= tokens
            if not self.same_time[source]:
                del self.same_time[source]
        return stamp

    def observe(self, source: str, stamp_ms: int, tokens: int) -> int | None:
        """Read prior tokens, then record this request for later timestamps."""
        if stamp_ms < self.last_ms:
            self.events.clear()
            self.totals.clear()
            self.unavailable_until_ms = max(self.unavailable_until_ms, self.last_ms + WINDOW_MS)
        if stamp_ms != self.last_ms:
            self.same_time.clear()
        self.last_ms = stamp_ms
        while self.events and self.events[0][0] <= stamp_ms - WINDOW_MS:
            self._remove_oldest()

        prior = self.totals[source] - self.same_time[source]
        if tokens:
            if len(self.events) == self.capacity:
                evicted_ms = self._remove_oldest()
                self.unavailable_until_ms = max(self.unavailable_until_ms, evicted_ms + WINDOW_MS)
            self.events.append((stamp_ms, source, tokens))
            self.totals[source] += tokens
            self.same_time[source] += tokens
        return prior if stamp_ms >= self.unavailable_until_ms else None
