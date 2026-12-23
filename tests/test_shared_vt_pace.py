"""E4: the VirusTotal pace is shared by every worker of one install, so a new
worker does not start with a fresh quota (free key: 4 requests a minute)."""

import subprocess
import sys
from pathlib import Path

import RansomwareScanner as RS
from core.http import RateLimiter, SharedRateLimiter
from tests.test_scanner_integration import _config

REPO = Path(__file__).resolve().parents[1]


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def _limiter(path, clock, per_minute=4):
    return SharedRateLimiter(per_minute, str(path), clock=clock, sleep=clock.sleep)


def test_a_second_worker_waits_for_the_first_workers_slot(tmp_path):
    clock = Clock()
    pace = tmp_path / "virustotal.pace"
    first, second = _limiter(pace, clock), _limiter(pace, clock)     # two processes
    assert first.wait() == 0
    assert second.delay() == 15.0
    assert second.wait() == 15.0                         # before: 0, a fresh quota
    assert first.wait() == 15.0                          # and the first sees the second's


def test_many_waiters_queue_one_interval_apart(tmp_path):
    clock = Clock()
    pace = tmp_path / "virustotal.pace"
    limiters = [_limiter(pace, Clock(clock.now)) for _ in range(5)]
    assert [x._shared(True) for x in limiters] == [0, 15, 30, 45, 60]


def test_a_damaged_or_far_future_file_is_not_trusted(tmp_path):
    clock = Clock()
    pace = tmp_path / "virustotal.pace"
    pace.write_text("not a time")
    assert _limiter(pace, clock).wait() == 0
    pace.write_text(repr(clock.now + 10 * 3600))          # a clock change or a planted value
    assert _limiter(pace, clock).wait() == 0


def test_without_the_file_the_process_is_paced_on_its_own(tmp_path):
    clock = Clock()
    limiter = _limiter(tmp_path / "missing" / "virustotal.pace", clock)
    assert limiter.wait() == 0 and limiter.wait() == 15.0


def test_two_real_processes_share_the_pace(tmp_path):
    pace = tmp_path / "virustotal.pace"
    code = ("import sys; from core.http import SharedRateLimiter as S; "
            "print(getattr(S(1, sys.argv[1]), sys.argv[2])())")   # one call a minute
    # The second one only asks how long it would wait. With a pace of 3 s, a machine that
    # needed longer to start it had no wait left to see.
    first, second = (float(subprocess.run([sys.executable, "-c", code, str(pace), ask], capture_output=True,
                                          text=True, check=True, cwd=REPO).stdout) for ask in ("wait", "delay"))
    assert first == 0 and 0 < second <= 60                # before: 0 in every new process


def test_the_scanner_shares_the_pace_next_to_its_cache(tmp_path):
    s = RS.RansomwareScanner(_config(tmp_path))
    assert isinstance(s.vt_limiter, SharedRateLimiter)
    assert s.vt_limiter.path == str(tmp_path / "virustotal.pace")
    no_cache = RS.RansomwareScanner(_config(tmp_path, cache_db_path=""))
    assert type(no_cache.vt_limiter) is RateLimiter
