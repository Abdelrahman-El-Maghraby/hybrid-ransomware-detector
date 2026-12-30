"""Shared per-package limits for static JVM inspection."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Limits:
    entries: int = 32768
    classes: int = 4096
    bytes: int = 32 << 20
    memory: int = 160 << 20
    seconds: float = 12.0
    edges: int = 2_000_000
    steps: int = 1_500_000
    look: int = 256 << 20        # to find out which classes come first


class Stopped(Exception):
    """A fixed limit ended inspection. Only constant reason labels are exposed."""


class Enough(Exception):
    """One method used up its share, the others go on."""


class Budget:
    """Bound both retained data and the largest temporary record.

    Charges allow space for Python objects as well as their contents. This
    is a conservative work-space estimate, separate from the scanner's
    process memory limit. The input ZIP directory belongs to the parent.
    """

    def __init__(self, limits: Limits, clock: Callable[[], float]) -> None:
        self.limits = limits
        self.clock = clock
        self.start = clock()
        self.end, self.memory = self.start + limits.seconds, limits.memory
        self.retained = 0
        self.scratch = 0
        self.edges = limits.edges
        self.steps = limits.steps
        self.floor = 0               # where the share of one method ends
        self.late = False            # the time ended it, which on a faster computer it might not

    def share(self, part: float) -> None:
        """What reading may use of the time and the memory. With the rest it is judged what was read."""
        self.end = self.start + part * self.limits.seconds
        self.memory = int(part * self.limits.memory)

    def step(self) -> None:
        self.steps -= 1
        if self.steps < self.floor:
            if self.steps < 0:
                raise Stopped("value step limit")
            raise Enough
        if self.steps % 128 == 0:
            self.check()

    def edge(self, count: int = 1) -> None:
        self.edges -= count
        if self.edges < 0:
            raise Stopped("call edge limit")
        if count > 1 or self.edges % 256 == 0:
            self.check()

    def check(self) -> None:
        if self.clock() >= self.end:
            self.late = True
            raise Stopped("time limit")
        if self.retained + self.scratch > self.memory:
            raise Stopped("memory limit")

    def copied(self, values: int, each: int) -> None:
        """A branch that keeps all values costs time as well as memory."""
        self.steps -= values // 8
        self.temporary(512 + each * values)

    def temporary(self, size: int) -> None:
        self.scratch += size
        if self.floor and self.scratch > self.memory // 4:
            raise Enough
        self.check()

    def keep(self, size: int) -> None:
        self.retained += size
        self.check()
