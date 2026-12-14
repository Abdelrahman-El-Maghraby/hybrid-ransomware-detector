"""A1 (part 5.7): core/http.py paths the other tests leave out.

The limiter's read-only delay(), the shared pace when its file cannot be locked,
the Windows file lock (through a stand-in msvcrt, so it runs everywhere) and the
allowlist session's refusal of a URL it cannot parse. No request leaves the
process: the refused request is never sent."""

import sys
import types

import pytest
import requests

from core import http


class Clock:
    def __init__(self, now=1000.0):
        self.now = now
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, d):
        self.slept.append(d)
        self.now += d


def test_delay_reports_the_wait_without_taking_the_slot():
    c = Clock()
    rl = http.RateLimiter(4, clock=c, sleep=c.sleep)
    assert rl.delay() == 0.0
    rl.wait()
    assert rl.delay() == 15.0 and rl.delay() == 15.0    # asking twice changes nothing
    c.now += 10
    assert rl.delay() == 5.0
    assert http.RateLimiter(0).delay() == 0.0


def test_shared_delay_reads_the_file_without_reserving(tmp_path):
    c = Clock()
    pace = tmp_path / "vt.pace"
    first = http.SharedRateLimiter(4, str(pace), clock=c, sleep=c.sleep)
    second = http.SharedRateLimiter(4, str(pace), clock=c, sleep=c.sleep)
    assert first.wait() == 0
    assert second.delay() == 15.0 and second.delay() == 15.0
    assert http.SharedRateLimiter(0, str(pace)).delay() == 0.0


def test_a_pace_file_that_cannot_be_locked_paces_this_process_alone(tmp_path, monkeypatch):
    def refuse(_fh):
        raise OSError("lock refused")
    monkeypatch.setattr(http, "_lock_file", refuse)
    c = Clock()
    rl = http.SharedRateLimiter(4, str(tmp_path / "vt.pace"), clock=c, sleep=c.sleep)
    assert rl.delay() == 0.0
    assert rl.wait() == 0.0 and rl.wait() == 15.0       # the in-process pace
    assert c.slept == [15.0]


def test_windows_lock_uses_msvcrt_on_the_first_byte(tmp_path, monkeypatch):
    calls = []
    fake = types.SimpleNamespace(LK_LOCK=1, LK_UNLCK=0,
                                 locking=lambda fd, mode, n: calls.append((mode, n)))
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(http, "sys", types.SimpleNamespace(platform="win32"))
    with open(tmp_path / "f", "w+b") as fh:
        fh.write(b"12345")
        http._lock_file(fh)
        assert fh.tell() == 0
        http._unlock_file(fh)
    assert calls == [(1, 1), (0, 1)]


def test_an_unlock_error_is_ignored(tmp_path, monkeypatch):
    def fail(fd, mode, n):
        raise OSError("not locked")
    monkeypatch.setitem(sys.modules, "msvcrt",
                        types.SimpleNamespace(LK_LOCK=1, LK_UNLCK=0, locking=fail))
    monkeypatch.setattr(http, "sys", types.SimpleNamespace(platform="win32"))
    with open(tmp_path / "f", "w+b") as fh:
        http._unlock_file(fh)                           # no exception


@pytest.mark.parametrize("url", ["ftp://allowed.example/file", "https://user@allowed.example/"])
def test_the_allowlist_session_refuses_a_url_it_cannot_place(url):
    session = http.AllowlistSession(["https://allowed.example"])
    request = requests.Request("GET", url).prepare()
    with pytest.raises(http.EgressDenied, match="unknown is not in the allowlist"):
        session.send(request)
