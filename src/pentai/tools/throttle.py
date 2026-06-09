"""Adaptive request throttle (§12).

Aggressive fuzzing against a live system can cause an outage, not just a
finding — throttling is an operating control, not a nicety. Every outbound
probe calls :meth:`Throttle.wait`, which enforces a minimum interval between
requests (``1/rps``) plus random jitter so probe timing is not a metronome.

``clock``/``sleep``/``rand`` are injectable for deterministic tests.
"""

from __future__ import annotations

import random
import threading
import time
from typing import Callable


class Throttle:
    """Thread-safe minimum-interval rate limiter with jitter."""

    def __init__(
        self,
        rps: float,
        jitter: float = 0.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        rand: Callable[[], float] = random.random,
    ):
        self._interval = 1.0 / rps if rps > 0 else 0.0
        self._jitter = max(0.0, jitter)
        self._clock = clock
        self._sleep = sleep
        self._rand = rand
        self._lock = threading.Lock()
        self._next_at = 0.0

    def wait(self) -> None:
        """Block until the next request slot. Safe under parallel specialists."""
        if self._interval <= 0:
            return
        with self._lock:
            now = self._clock()
            delay = max(0.0, self._next_at - now)
            spacing = self._interval * (1.0 + self._jitter * self._rand())
            self._next_at = max(now, self._next_at) + spacing
        if delay > 0:
            self._sleep(delay)
