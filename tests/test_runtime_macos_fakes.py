"""The macOS sampler source (core/runtime_macos.py) with a fake libproc.

tests/test_runtime_macos.py checks the structure layout against the real
kernel on macOS. These tests run on every platform: a fake libproc fills the
same buffers the real calls fill, so the buffer parsing, the source's sampling
thread and its holder lookup are checked on the Linux coverage job too. No
process is inspected or touched."""

import ctypes
import logging
import os
import threading
import time

import pytest

from core import runtime_macos as M
from core import runtime_sources as S


class Call:
    """A plain function as a C export (one that accepts argtypes and restype)."""

    def __init__(self, fn):
        self.fn = fn

    def __call__(self, *args):
        return self.fn(*args)


def _put(buf, offset, data):
    ctypes.memmove(ctypes.addressof(buf) + offset, data, len(data))


class FakeLibproc:
    """Answers like libproc for a few made-up processes."""

    def __init__(self):
        self.pid_list = [0, 1, 50]
        self.writes = {50: 12345}
        self.fds = {50: [(3, M.PROX_FDTYPE_VNODE), (4, M.PROX_FDTYPE_VNODE), (5, 2),
                         (6, M.PROX_FDTYPE_VNODE), (7, M.PROX_FDTYPE_VNODE)]}
        self.fd_info = {(50, 3): (M.FWRITE | 0x1, "/Users/a/Documents/w.docx"),
                        (50, 4): (0x1, "/Users/a/Documents/r.txt"),
                        (50, 7): (0x1, "")}                       # no path: skipped
        self.cwds = {50: "/Users/a/Documents"}
        self.exes = {50: "/usr/local/bin/tool"}
        self.names = {50: "tool"}
        for name in ("proc_listpids", "proc_pid_rusage", "proc_pidinfo", "proc_pidfdinfo",
                     "proc_pidpath", "proc_name"):
            setattr(self, name, Call(getattr(self, "_" + name)))

    def _proc_listpids(self, kind, info, buf, size):
        assert kind == M.PROC_ALL_PIDS
        if buf is not None:
            for i, pid in enumerate(self.pid_list):
                buf[i] = pid
        return 4 * len(self.pid_list)

    def _proc_pid_rusage(self, pid, flavor, buf):
        assert flavor == M.RUSAGE_INFO_V4 and len(buf) == M.RUSAGE_V4_SIZE
        if pid not in self.writes:
            return -1
        _put(buf, M.LOGICAL_WRITES_OFFSET, self.writes[pid].to_bytes(8, "little"))
        return 0

    def _proc_pidinfo(self, pid, flavor, arg, buf, size):
        if flavor == M.PROC_PIDLISTFDS:
            fds = self.fds.get(pid, [])
            if buf is None:
                return M.FDINFO_SIZE * len(fds)
            for i, (fd, kind) in enumerate(fds):
                _put(buf, i * M.FDINFO_SIZE, fd.to_bytes(4, "little", signed=True)
                     + kind.to_bytes(4, "little"))
            return M.FDINFO_SIZE * len(fds)
        assert flavor == M.PROC_PIDVNODEPATHINFO and size == M.VNODEPATHINFO_SIZE
        if pid not in self.cwds:
            return 0
        _put(buf, M.VNODE_INFO_SIZE, os.fsencode(self.cwds[pid]) + b"\0")
        return M.VNODEPATHINFO_SIZE

    def _proc_pidfdinfo(self, pid, fd, flavor, info, size):
        assert flavor == M.PROC_PIDFDVNODEPATHINFO and size == M.FDINFO_WITH_PATH_SIZE
        if (pid, fd) not in self.fd_info:
            return 0
        flags, path = self.fd_info[(pid, fd)]
        ctypes.memset(info, 0, size)
        _put(info, 0, flags.to_bytes(4, "little"))
        _put(info, 24 + M.VNODE_INFO_SIZE, os.fsencode(path) + b"\0")
        return M.FDINFO_WITH_PATH_SIZE

    def _proc_pidpath(self, pid, buf, size):
        exe = os.fsencode(self.exes.get(pid, ""))
        _put(buf, 0, exe)
        return len(exe)

    def _proc_name(self, pid, buf, size):
        name = os.fsencode(self.names.get(pid, ""))
        _put(buf, 0, name)
        return len(name)


@pytest.fixture
def lib():
    return FakeLibproc()


def test_pids_skip_the_kernel_placeholder(lib):
    assert M.Libproc(lib).pids() == [1, 50]
    lib.pid_list = []
    assert M.Libproc(lib).pids() == []


def test_writes_read_the_logical_write_counter(lib):
    proc = M.Libproc(lib)
    assert proc.writes(50) == 12345
    assert proc.writes(51) is None                         # gone or not ours


def test_files_list_open_vnodes_with_their_write_flag(lib):
    proc = M.Libproc(lib)
    assert proc.files(50) == [("/Users/a/Documents/w.docx", True),
                              ("/Users/a/Documents/r.txt", False)]
    assert proc.files(51) == []                            # nothing open


def test_cwd_and_name(lib):
    proc = M.Libproc(lib)
    assert proc.cwd(50) == "/Users/a/Documents" and proc.cwd(51) == ""
    assert proc.name(50) == ("tool", "/usr/local/bin/tool")
    lib.names = {}
    assert proc.name(50) == ("tool", "/usr/local/bin/tool")    # from the program path
    assert proc.name(51) == ("", "")


def test_c_string_without_a_terminator():
    assert M._c_string(b"abc") == "abc" and M._c_string(b"ab\0cd") == "ab"


def test_libproc_or_none(monkeypatch):
    monkeypatch.setattr(M.sys, "platform", "linux")
    assert M.libproc_or_none() is None
    monkeypatch.setattr(M.sys, "platform", "darwin")
    monkeypatch.setattr(M.ctypes, "CDLL", lambda name: (_ for _ in ()).throw(OSError(name)))
    assert M.libproc_or_none() is None                     # no libproc here
    monkeypatch.setattr(M.ctypes, "CDLL", lambda name: FakeLibproc())
    assert isinstance(M.libproc_or_none(), M.Libproc)


# ------------------------------------------------------------------ the sampler
class FakeProc:
    def __init__(self):
        self.writes_, self.files_, self.cwd_ = {}, {}, {}
        self.named = []

    def pids(self):
        return list(self.writes_)

    def writes(self, pid):
        return self.writes_.get(pid)

    def files(self, pid):
        return list(self.files_.get(pid, []))

    def cwd(self, pid):
        return self.cwd_.get(pid, "")

    def name(self, pid):
        self.named.append(pid)
        return f"proc{pid}", f"/usr/bin/proc{pid}"


def test_an_open_folder_and_the_working_folder_place_a_writer(tmp_path):
    sub = tmp_path / "sub"
    sub.mkdir()
    proc = FakeProc()
    clock = [100.0]
    s = M.WriterSampler(proc, [str(tmp_path)], lambda: clock[0])
    proc.writes_[60] = 0
    s.sample()
    proc.writes_[60] = 10
    proc.files_[60] = [(str(sub), False), (str(tmp_path / "read.txt"), False)]
    proc.cwd_[60] = str(tmp_path)
    clock[0] += 0.1
    s.sample()
    folders = set(s.procs[60].folders)
    assert folders == {M._norm(str(sub)), M._norm(str(tmp_path))}
    assert s.writers([str(sub / "new.docx")]) == {60: [str(sub / "new.docx")]}
    proc.cwd_[60] = "/elsewhere"
    proc.files_[60] = []
    clock[0] += M.MEMORY_SECONDS + 1                       # sightings fade
    s.sample(look=False)
    assert s.procs[60].folders == {}


def test_identity_looks_the_name_up_once(tmp_path):
    proc = FakeProc()
    s = M.WriterSampler(proc, [str(tmp_path)])
    assert s.identity(70) == ("", "")                      # never seen
    proc.writes_[70] = 0
    s.sample()
    assert s.identity(70) == ("proc70", "/usr/bin/proc70")
    assert s.identity(70) == ("proc70", "/usr/bin/proc70")
    assert proc.named == [70]


# ------------------------------------------------------------------ the source
@pytest.fixture
def no_observer(monkeypatch):
    started = []
    monkeypatch.setattr(S.WatchdogSource, "_start", lambda self: started.append(self))
    return started


@pytest.mark.skipif(not S.WATCHDOG_AVAILABLE, reason="watchdog is not installed")
def test_the_source_samples_fast_while_files_change(tmp_path, no_observer, caplog):
    src = M.FsEventsSource([str(tmp_path)], proc=FakeProc())
    assert src.available()
    looks = []
    first = threading.Event()

    def sample(look=True):
        looks.append(look)
        if len(looks) == 2:
            first.set()
            raise RuntimeError("process list changed mid-read")

    src.sampler.sample = sample
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner.runtime"):
        src._start()
        assert looks[0] is False and no_observer == [src]     # a baseline first
        assert first.wait(5)                                    # the thread is sampling
        src.note(str(tmp_path / "x.docx"))
        deadline = time.monotonic() + 5
        while True not in looks and time.monotonic() < deadline:
            time.sleep(0.01)
        src.close()
    assert True in looks                                       # a hot sample looks closer
    assert src._thread is None
    assert "libproc sample failed" in caplog.text
    assert src._take() == [str(tmp_path / "x.docx")]


def test_samples_are_not_tied_to_the_changes(tmp_path):
    """The change of a file is reported when it was closed. A sample right after each change always
    came between two files: 300 looks at an encryptor, and never a file open."""
    src = M.FsEventsSource([str(tmp_path)], proc=FakeProc())
    now = time.monotonic()
    src.note(str(tmp_path / "a"))
    assert src._wake.is_set()                                  # leaves the slow pace at once
    src._wake.clear()
    src.note(str(tmp_path / "b"))
    assert not src._wake.is_set()                              # and then keeps its own
    rests = {src._rest(now) for _ in range(50)}
    assert len(rests) > 25 and 0.4 * M.HOT_INTERVAL < min(rests) < max(rests) < 1.6 * M.HOT_INTERVAL
    src._hot_until = now + 1                                   # several files wait for their writer
    assert max(src._rest(now) for _ in range(50)) < 1.6 * M.FAST_INTERVAL
    src.sampler.last_cost = 0.1                                # a slow sample: a quarter of the time
    assert src._rest(now) >= 0.5 * 0.3
    src._hot_until = src._sample_until = 0.0
    assert src._rest(now) >= 0.5 * M.IDLE_INTERVAL


def test_the_source_needs_libproc(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "libproc_or_none", lambda: None)
    src = M.FsEventsSource([str(tmp_path)])
    assert src.sampler is None and not src.available()
    assert src._lookup([str(tmp_path)], [str(tmp_path / "a")]) == []
    src.close()                                                # nothing started


def test_every_waiting_change_is_compared_with_the_samples(tmp_path):
    """The samples show the writer with two files. A third, which no sample saw, is the newest
    change; all three are its work."""
    proc = FakeProc()
    src = M.FsEventsSource([str(tmp_path)], proc=proc)
    paths = [str(tmp_path / f"{i}.docx") for i in range(3)]
    proc.writes_[80] = 0
    src.sampler.sample()
    for i, path in enumerate(paths):
        with open(path, "wb") as fh:
            fh.write(os.urandom(8192))
        proc.writes_[80] = 8192 * (i + 1)
        proc.files_[80] = [(path, True)] if i < 2 else []
        src.sampler.sample()
    assert [(h.pid, h.name, h.exe, h.files) for h in src._lookup([], [])] == []   # nothing waits
    assert [(e.pid, e.process, e.path) for e in src.attribute(paths)] == [
        (80, "proc80", path) for path in paths]
    src._holders = lambda dirs, files: ["replaced"]
    assert src._lookup([], []) == ["replaced"]
