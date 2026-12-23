"""Edge paths of the runtime event sources (core/runtime_sources.py) that the
live fanotify and watchdog tests cannot reach without root or a given kernel:
a C library without fanotify, a refused fanotify_init or fanotify_mark, read
errors, bad records, and the choice of source on each platform. The fanotify
system calls are replaced by fakes; nothing here needs root."""

from __future__ import annotations

import errno
import logging
import os
import threading
from typing import Any, Callable, List, Optional

import pytest

from core import runtime_sources as S


def _record(mask: int, fd: int, pid: int) -> bytes:
    return S._METADATA.pack(S._METADATA.size, S.FANOTIFY_METADATA_VERSION, 0,
                            S._METADATA.size, mask, fd, pid)


class Fn:
    """A C function stand-in: takes argtypes and restype like a ctypes export."""

    def __init__(self, impl: Callable[..., int]):
        self.impl = impl
        self.calls: List[tuple] = []
        self.argtypes: Any = None
        self.restype: Any = None

    def __call__(self, *args: Any) -> int:
        self.calls.append(args)
        return self.impl(*args)


class FakeLibc:
    def __init__(self, init: Callable[..., int], mark: Callable[..., int]):
        self.fanotify_init = Fn(init)
        self.fanotify_mark = Fn(mark)


def _linux(monkeypatch, libc: Any) -> None:
    monkeypatch.setattr(S.sys, "platform", "linux")
    monkeypatch.setattr(S.ctypes, "CDLL", lambda *a, **k: libc)


@pytest.fixture
def pipe_fd():
    r, w = os.pipe()
    os.close(w)
    yield r
    try:
        os.close(r)
    except OSError:
        pass


def _is_open(fd: int) -> bool:
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ helpers
def test_real_roots_skips_a_root_that_cannot_be_resolved(monkeypatch, tmp_path):
    good = str(tmp_path)

    def realpath(p):
        if p == "bad":
            raise OSError(errno.ELOOP, "loop")
        return p

    monkeypatch.setattr(S.os.path, "realpath", realpath)
    assert S._real_roots(["bad", good]) == [os.path.normcase(good)]


def test_comm_of_a_gone_process_is_empty():
    assert S._comm(2 ** 31 - 2) == ""


def test_parse_fanotify_stops_at_a_bad_version_or_a_short_length():
    good = _record(S.FAN_CLOSE_WRITE, 5, 10)
    bad_version = S._METADATA.pack(S._METADATA.size, 2, 0, S._METADATA.size, 8, 6, 11)
    too_short = S._METADATA.pack(4, S.FANOTIFY_METADATA_VERSION, 0, 4, 8, 7, 12)
    assert S.parse_fanotify(good + bad_version + good) == [(S.FAN_CLOSE_WRITE, 5, 10)]
    assert S.parse_fanotify(too_short + good) == []
    assert S.parse_fanotify(good[:-1]) == []


# ------------------------------------------------------------------ available()
@pytest.mark.parametrize("libc", [None, object()])
def test_fanotify_missing_from_the_c_library(monkeypatch, tmp_path, libc):
    monkeypatch.setattr(S.sys, "platform", "linux")

    def cdll(*_a, **_k):
        if libc is None:
            raise OSError("no libc")
        return libc

    monkeypatch.setattr(S.ctypes, "CDLL", cdll)
    src = S.FanotifySource([str(tmp_path)])
    assert src.available() is False
    assert src.error.startswith("fanotify not in this C library")


def test_fanotify_init_refused_names_the_reason(monkeypatch, tmp_path):
    libc = FakeLibc(lambda *a: -1, lambda *a: 0)
    _linux(monkeypatch, libc)
    monkeypatch.setattr(S.ctypes, "get_errno", lambda: errno.EPERM)
    src = S.FanotifySource([str(tmp_path)])
    assert src.available() is False
    assert src.error == f"fanotify_init: {os.strerror(errno.EPERM)} (needs root)"
    assert libc.fanotify_mark.calls == []
    flags, _ = libc.fanotify_init.calls[0]
    assert flags == S.FAN_CLASS_NOTIF | S.FAN_CLOEXEC | S.FAN_NONBLOCK


def test_fanotify_mark_falls_back_to_the_mount_scope(monkeypatch, tmp_path, pipe_fd):
    def mark(fd, flags, mask, dirfd, path):
        return -1 if flags & S.FAN_MARK_FILESYSTEM else 0

    libc = FakeLibc(lambda *a: pipe_fd, mark)
    _linux(monkeypatch, libc)
    src = S.FanotifySource([str(tmp_path)])
    assert src.available() is True
    assert src.available() is True                  # cached: no second init
    assert len(libc.fanotify_init.calls) == 1
    scopes = [c[1] for c in libc.fanotify_mark.calls]
    assert scopes == [S.FAN_MARK_ADD | S.FAN_MARK_FILESYSTEM,
                      S.FAN_MARK_ADD | S.FAN_MARK_MOUNT]
    fd, _, mask, dirfd, path = libc.fanotify_mark.calls[1]
    assert (fd, mask, dirfd) == (pipe_fd, S.FAN_CLOSE_WRITE, S.AT_FDCWD)
    assert path == os.path.normcase(os.path.realpath(str(tmp_path))).encode()
    src.close()
    assert not _is_open(pipe_fd)
    assert src._fd == -1


def test_fanotify_mark_refused_closes_the_descriptor(monkeypatch, tmp_path, pipe_fd):
    libc = FakeLibc(lambda *a: pipe_fd, lambda *a: -1)
    _linux(monkeypatch, libc)
    monkeypatch.setattr(S.ctypes, "get_errno", lambda: errno.ENOENT)
    src = S.FanotifySource([str(tmp_path)])
    assert src.available() is False
    assert src.error.startswith("fanotify_mark ")
    assert src.error.endswith(os.strerror(errno.ENOENT))
    assert not _is_open(pipe_fd)
    assert src._fd == -1


def test_close_tolerates_a_descriptor_already_gone(pipe_fd, tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    os.close(pipe_fd)
    src._fd = pipe_fd
    src.close()
    assert src._fd == -1


# ------------------------------------------------------------------ events()
def test_events_without_fanotify_yields_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(S.sys, "platform", "darwin")
    assert list(S.FanotifySource([str(tmp_path)]).events(threading.Event())) == []


def _ready_source(tmp_path, fd: int) -> S.FanotifySource:
    src = S.FanotifySource([str(tmp_path)])
    src._fd = fd
    return src


def test_events_survives_a_busy_read_then_yields_small_batches(monkeypatch, tmp_path,
                                                               pipe_fd):
    src = _ready_source(tmp_path, pipe_fd)
    selects = iter([([], [], []), ([pipe_fd], [], []), ([pipe_fd], [], []), ValueError()])

    def fake_select(*_a):
        nxt = next(selects)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    # Five records with no file descriptor: one overflow marker and four events
    # the kernel could not open. They are counted, never decoded.
    buf = _record(S.FAN_Q_OVERFLOW, -1, 0) + b"".join(
        _record(S.FAN_CLOSE_WRITE, -1, 100 + i) for i in range(4))
    reads = iter([BlockingIOError(), buf])

    def fake_read(_fd, _n):
        nxt = next(reads)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(S.select, "select", fake_select)
    monkeypatch.setattr(S.os, "read", fake_read)
    batches = list(src.events(threading.Event()))
    assert batches == [[], []]                       # 5 records, YIELD_EVERY 4
    assert src.overflows == 1


def test_events_ends_when_the_descriptor_fails(monkeypatch, tmp_path, pipe_fd):
    src = _ready_source(tmp_path, pipe_fd)
    monkeypatch.setattr(S.select, "select", lambda *a: ([pipe_fd], [], []))

    def broken(_fd, _n):
        raise OSError(errno.EBADF, "bad fd")

    monkeypatch.setattr(S.os, "read", broken)
    assert list(src.events(threading.Event())) == []


def test_events_ends_when_select_fails(monkeypatch, tmp_path, pipe_fd):
    src = _ready_source(tmp_path, pipe_fd)

    def broken(*_a):
        raise OSError(errno.EBADF, "bad fd")

    monkeypatch.setattr(S.select, "select", broken)
    assert list(src.events(threading.Event())) == []


# ------------------------------------------------------------------ _decode_records()
def _open_fds(n: int) -> List[int]:
    fds = []
    for _ in range(n):
        r, w = os.pipe()
        os.close(w)
        fds.append(r)
    return fds


def _no_pread(_fd, _n, _offset):
    # what a pipe gives on Linux; Windows has no os.pread, and fanotify is Linux only
    raise OSError(errno.ESPIPE, "illegal seek")


def test_decode_reports_a_write_under_the_roots_even_when_unreadable(monkeypatch, tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    monkeypatch.setattr(S.os, "pread", _no_pread, raising=False)
    target = os.path.join(src.roots[0], "a.docx")
    (fd,) = _open_fds(1)
    monkeypatch.setattr(S.os, "readlink", lambda p: target)
    monkeypatch.setattr(S, "_comm", lambda pid: "writer")
    events = src._decode_records([(S.FAN_CLOSE_WRITE, fd, 4321)], own=1)
    # A pipe cannot be read at an offset: the head is empty, so not encrypted.
    assert [(e.pid, e.path, e.kind, e.encrypted, e.process) for e in events] == [
        (4321, target, "write", False, "writer")]
    assert not _is_open(fd)


def test_decode_skips_own_writes_unreadable_links_and_other_folders(monkeypatch, tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    own_fd, gone_fd, other_fd = _open_fds(3)
    links = {gone_fd: OSError(errno.ENOENT, "gone"), other_fd: "/elsewhere/a.txt"}

    def readlink(p):
        out = links[int(p.rsplit("/", 1)[1])]
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(S.os, "readlink", readlink)
    events = src._decode_records([(S.FAN_CLOSE_WRITE, own_fd, 7),
                                  (S.FAN_CLOSE_WRITE, gone_fd, 8),
                                  (S.FAN_CLOSE_WRITE, other_fd, 9)], own=7)
    assert events == []
    # Every descriptor the kernel handed over is closed, kept or not.
    assert not any(_is_open(fd) for fd in (own_fd, gone_fd, other_fd))


def test_decode_caps_a_batch_and_still_closes_the_rest(monkeypatch, tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    fds = _open_fds(3)
    monkeypatch.setattr(S.os, "pread", _no_pread, raising=False)
    monkeypatch.setattr(S, "MAX_BATCH", 1)
    monkeypatch.setattr(S.os, "readlink", lambda p: os.path.join(src.roots[0], "x"))
    events = src._decode_records([(S.FAN_CLOSE_WRITE, fd, 50) for fd in fds], own=1)
    assert len(events) == 1
    assert not any(_is_open(fd) for fd in fds)


def test_decode_of_a_raw_buffer(monkeypatch, tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    assert src._decode(_record(S.FAN_Q_OVERFLOW, -1, 0), own=1) == []
    assert src.overflows == 1


# ------------------------------------------------------------------ WatchdogSource
def test_watchdog_without_roots_yields_nothing():
    src = S.WatchdogSource(["/no/such/folder/at/all"])
    assert src.roots == []
    assert list(src.events(threading.Event())) == []


def test_watchdog_attribute_of_no_paths_is_empty(tmp_path):
    src = S.WatchdogSource([str(tmp_path)], holders=lambda d, f: [])
    assert src.attribute([]) == []
    assert src.unattributed == 0


@pytest.mark.skipif(not S.WATCHDOG_AVAILABLE, reason="watchdog not installed")
def test_watchdog_keeps_running_when_attribution_fails(monkeypatch, tmp_path, caplog):
    stop = threading.Event()

    def attribute(_paths):
        stop.set()
        raise RuntimeError("it broke")

    src = S.WatchdogSource([str(tmp_path)], interval=0.05)
    monkeypatch.setattr(src, "_start", lambda: None)
    monkeypatch.setattr(src, "attribute", attribute)
    src.note(str(tmp_path / "a.txt"))
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner.runtime"):
        assert list(src.events(stop)) == []
    assert "could not attribute file events" in caplog.text
    assert src._take() == []                         # the batch was consumed


# ------------------------------------------------------------------ best_source()
class FakeSource:
    made: List[FakeSource] = []

    def __init__(self, roots, ok: bool, kind: str, **kw: Any):
        self.roots, self.ok, self.kind, self.kw = roots, ok, kind, kw
        self.error = f"{kind} said no"
        FakeSource.made.append(self)

    def available(self) -> bool:
        return self.ok


def _sources(monkeypatch, platform: str, etw: bool = False, fan: bool = False,
             es: bool = False, fse: bool = False, wd: Optional[bool] = False) -> None:
    import core.runtime_es as es_mod
    import core.runtime_etw as etw_mod
    import core.runtime_macos as mac_mod

    FakeSource.made = []
    monkeypatch.setattr(S.sys, "platform", platform)
    monkeypatch.setattr(etw_mod, "EtwSource", lambda r: FakeSource(r, etw, "etw"))
    monkeypatch.setattr(S, "FanotifySource", lambda r: FakeSource(r, fan, "fanotify"))
    monkeypatch.setattr(es_mod, "EsSource",
                        lambda r, helper="": FakeSource(r, es, "es", helper=helper))
    monkeypatch.setattr(mac_mod, "FsEventsSource", lambda r: FakeSource(r, fse, "fsevents"))
    monkeypatch.setattr(S, "WatchdogSource", lambda r: FakeSource(r, bool(wd), "watchdog"))


def _kind(src) -> Optional[str]:
    return None if src is None else src.kind


def test_best_source_uses_etw_on_windows(monkeypatch):
    _sources(monkeypatch, "win32", etw=True)
    assert _kind(S.best_source(["C:\\data"])) == "etw"


def test_best_source_falls_back_from_etw_on_windows(monkeypatch, caplog):
    _sources(monkeypatch, "win32", wd=True)
    with caplog.at_level(logging.INFO, logger="RansomwareScanner.runtime"):
        assert _kind(S.best_source(["C:\\data"])) == "watchdog"
    assert "ETW unavailable (etw said no)" in caplog.text
    assert [s.kind for s in FakeSource.made] == ["etw", "fanotify", "watchdog"]


@pytest.mark.parametrize("wanted, platform, msg", [
    ("etw", "linux", "ETW unavailable (etw said no)"),
    ("fanotify", "linux", "fanotify unavailable (fanotify said no)"),
    ("endpointsecurity", "linux", "Endpoint Security unavailable (es said no)"),
    ("fsevents", "linux", "FSEvents with libproc unavailable here"),
])
def test_best_source_asked_for_one_that_is_unavailable(monkeypatch, caplog, wanted,
                                                       platform, msg):
    _sources(monkeypatch, platform, wd=True)
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner.runtime"):
        assert S.best_source(["/data"], wanted=wanted) is None
    assert msg in caplog.text
    # Asking for one source never falls back to another.
    assert "watchdog" not in [s.kind for s in FakeSource.made]


def test_best_source_on_macos_prefers_endpoint_security(monkeypatch):
    _sources(monkeypatch, "darwin", es=True, fse=True)
    src = S.best_source(["/Users/a"], es_helper="/opt/helper")
    assert _kind(src) == "es"
    assert src.kw == {"helper": "/opt/helper"}


def test_best_source_on_macos_then_fsevents(monkeypatch, caplog):
    _sources(monkeypatch, "darwin", fse=True)
    with caplog.at_level(logging.INFO, logger="RansomwareScanner.runtime"):
        assert _kind(S.best_source(["/Users/a"])) == "fsevents"
    assert "Endpoint Security unavailable (es said no)" in caplog.text


def test_best_source_none_when_nothing_works(monkeypatch):
    _sources(monkeypatch, "linux", wd=False)
    assert S.best_source(["/data"]) is None
    assert S.best_source(["/data"], wanted="no-such-source") is None
    assert S.best_source(["/data"], wanted="") is None     # "" means auto


def test_best_source_uses_fanotify_on_linux(monkeypatch):
    _sources(monkeypatch, "linux", fan=True, wd=True)
    assert _kind(S.best_source(["/data"])) == "fanotify"
    assert [s.kind for s in FakeSource.made] == ["fanotify"]
