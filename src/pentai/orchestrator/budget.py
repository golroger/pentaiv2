"""Global termination budget (§12).

A cyclic pentest (§11) must not loop forever. The budget caps turns and
wall-clock time; the orchestrator checks :meth:`Budget.exceeded` before every
dispatch and stops cleanly (then hands off to the reporter) when a limit is
hit. Cost accounting hooks in here later — the structure is ready for it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from pentai.config import Settings


@dataclass
class Budget:
    max_turns: int
    max_wall_seconds: int
    max_cost_usd: float = 0.0
    clock: Callable[[], float] = time.monotonic
    turns: int = 0
    cost_usd: float = 0.0
    _start: float = field(default=0.0)

    def __post_init__(self):
        self._start = self.clock()

    @classmethod
    def from_settings(cls, settings: Settings, *, clock: Callable[[], float] = time.monotonic) -> "Budget":
        return cls(
            max_turns=settings.budget_max_turns,
            max_wall_seconds=settings.budget_max_wall_seconds,
            max_cost_usd=settings.budget_max_cost_usd,
            clock=clock,
        )

    def tick(self) -> None:
        self.turns += 1

    def elapsed(self) -> float:
        return self.clock() - self._start

    def reason(self) -> str:
        if self.turns >= self.max_turns:
            return f"turn budget reached ({self.turns}/{self.max_turns})"
        if self.elapsed() >= self.max_wall_seconds:
            return f"wall-clock budget reached ({self.elapsed():.0f}s/{self.max_wall_seconds}s)"
        if self.max_cost_usd and self.cost_usd >= self.max_cost_usd:
            return f"cost budget reached (${self.cost_usd:.2f}/${self.max_cost_usd:.2f})"
        return ""

    def exceeded(self) -> bool:
        return bool(self.reason())
