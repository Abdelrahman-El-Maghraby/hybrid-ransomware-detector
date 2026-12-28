"""Shared per-package limits for static JVM inspection."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Limits:
    entries: int = 16384
    classes: int = 4096
    bytes: int = 32 << 20
    memory: int = 128 << 20
    seconds: float = 12.0
    edges: int = 2_000_000
    steps: int = 1_000_000


class Stopped(Exception):
    """A fixed limit ended inspection. Only constant reason labels are exposed."""


class Budget:
    """Bound both retained data and the largest temporary record.

    Charges allow space for Python objects as well as their contents. This
    is a conservative work-space estimate, separate from the scanner's
    process memory limit. The input ZIP directory belongs to the parent.
    """

    def __init__(self, limits: Limits, clock: Callable[[], float]) -> None:
        self.limits = limits
        self.clock = clock
        self.end = clock() + limits.seconds
        self.retained = 0
        self.scratch = 0
        self.edges = limits.edges
        self.steps = limits.steps

    def step(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise Stopped("value step limit")
        if self.steps % 128 == 0:
            self.check()

    def edge(self) -> None:
        self.edges -= 1
        if self.edges < 0:
            raise Stopped("call edge limit")
        if self.edges % 256 == 0:
            self.check()

    def check(self) -> None:
        if self.clock() >= self.end:
            raise Stopped("time limit")
        if self.retained + self.scratch > self.limits.memory:
            raise Stopped("memory limit")

    def temporary(self, size: int) -> None:
        self.scratch += size
        self.check()

    def keep(self, size: int) -> None:
        self.retained += size
        self.check()
