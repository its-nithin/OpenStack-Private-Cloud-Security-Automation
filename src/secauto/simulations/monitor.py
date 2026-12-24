"""Records, from the attacker's side, when an attack worked and when it stopped working."""

from __future__ import annotations

import threading


class Monitor:
    def __init__(self, beat: float | None = None):
        """`beat` is how often a steady stream should show signs of life."""
        self._beat = beat
        self._lock = threading.Lock()
        self._last_success: float | None = None
        self._first_failure: float | None = None
        self.successes = 0

    def success(self, at: float) -> None:
        with self._lock:
            self._last_success = at
            self._first_failure = None
            self.successes += 1

    def failure(self, at: float) -> None:
        """An attempt that began at this time did not work."""
        with self._lock:
            if self._last_success is not None and self._first_failure is None:
                self._first_failure = at

    def blocked_at(self, now: float) -> float | None:
        with self._lock:
            if self._first_failure is not None:
                return self._first_failure
            if self._beat and self._last_success and now - self._last_success > 5 * self._beat:
                return self._last_success + self._beat
            return None
