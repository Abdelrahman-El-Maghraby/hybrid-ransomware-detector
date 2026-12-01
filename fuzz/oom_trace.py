"""Name the code that grows memory before libFuzzer's -rss_limit_mb ends the run (B4).

On an out-of-memory stop libFuzzer writes oom-<hash> and exits without a Python
stack, so the 2026-10-29 campaigns could not say which parser allocated the
memory. A daemon thread samples this process's resident memory; each time it
rises past the threshold it prints the selected target and the Python stack of
every thread to stderr (the campaign's run.log). It only observes: limits,
inputs and results are unchanged.

Threshold: AEGIS_FUZZ_TRACE_MB (default 3072, below the CI limit of 4096 MB);
0 turns it off. Linux only (/proc/self/statm); elsewhere nothing starts.
Limit: the thread needs the GIL, so one long native call that allocates in a
single step can reach the limit before a sample is taken.
"""

from __future__ import annotations

import faulthandler
import os
import sys
import threading
import time
from typing import Callable, Optional, TextIO

DEFAULT_MB = 3072
MAX_DUMPS = 20
_PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096


def rss_mb() -> Optional[float]:
    """Resident memory of this process in MiB, or None without /proc."""
    try:
        with open("/proc/self/statm", "rb") as fh:
            return int(fh.read().split()[1]) * _PAGE / (1024 * 1024)
    except (OSError, ValueError, IndexError):
        return None


class Tracer:
    def __init__(self, threshold_mb: float, label: Callable[[], str],
                 read_rss: Callable[[], Optional[float]] = rss_mb,
                 out: Optional[TextIO] = None, max_dumps: int = MAX_DUMPS):
        self.threshold_mb = threshold_mb
        self.label = label
        self.read_rss = read_rss
        self.out = out
        self.max_dumps = max_dumps
        self.dumps = 0
        self._above = False

    def sample(self) -> bool:
        """Dump once per upward crossing of the threshold; True when it dumped."""
        rss = self.read_rss()
        if rss is None or rss < self.threshold_mb:
            self._above = False
            return False
        if self._above or self.dumps >= self.max_dumps:
            return False
        self._above = True
        out = self.out or sys.stderr
        out.write(f"OOM-TRACE rss_mb={rss:.0f} threshold_mb={self.threshold_mb:.0f} "
                  f"target={self.label()}\n")
        out.flush()
        faulthandler.dump_traceback(out, all_threads=True)
        out.flush()
        self.dumps += 1                    # after the write: a reader of dumps sees the text
        return True

    def _run(self, interval: float) -> None:
        while True:
            self.sample()
            time.sleep(interval)

    def start(self, interval: float = 0.1) -> threading.Thread:
        thread = threading.Thread(target=self._run, args=(interval,), name="oom-trace", daemon=True)
        thread.start()
        return thread


def start(label: Callable[[], str], interval: float = 0.1) -> Optional[Tracer]:
    """Start tracing from the environment threshold; None when off or unsupported."""
    try:
        threshold = float(os.environ.get("AEGIS_FUZZ_TRACE_MB", DEFAULT_MB))
    except ValueError:
        threshold = DEFAULT_MB
    if threshold <= 0 or rss_mb() is None:
        return None
    tracer = Tracer(threshold, label)
    tracer.start(interval)
    return tracer
