"""engine/workers.py internals: the per-OS memory limits (RLIMIT_AS, Windows Job
Object, macOS watchdog) and the worker loop, tested in-process with fakes where
the real call would limit the test run itself, and for real where it is safe."""

import ctypes
import json
import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from engine import workers as W
from tests.helpers import make_pdf
from tests.test_scanner_integration import _config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ------------------------------------------------------------- _limit_memory
def test_no_limit_and_platform_choice(monkeypatch):
    assert W._limit_memory(0) == ""
    assert W._limit_memory(512, platform="darwin") == "watchdog"
    monkeypatch.setattr(W, "_windows_job_limit", lambda mb: mb == 512)
    assert W._limit_memory(512, platform="win32") == "job"
    assert W._limit_memory(64, platform="win32") == ""


@pytest.mark.skipif(sys.platform == "win32", reason="the resource module is POSIX")
def test_rlimit_is_set_without_limiting_the_test_run(monkeypatch):
    import resource
    calls = []
    monkeypatch.setattr(resource, "setrlimit", lambda what, lim: calls.append((what, lim)))
    assert W._limit_memory(256, platform="linux") == "rlimit"
    assert calls == [(resource.RLIMIT_AS, (256 << 20, 256 << 20))]

    def refuse(*a):
        raise ValueError("not allowed")
    monkeypatch.setattr(resource, "setrlimit", refuse)
    assert W._limit_memory(256, platform="linux") == ""


# ------------------------------------------------------------ Windows Job Object
class FakeKernel32:
    def __init__(self, fail=""):
        self.fail, self.calls, self.limits = fail, [], None

    def CreateJobObjectW(self, attrs, name):
        self.calls.append("create")
        return None if self.fail == "create" else 0x44

    def SetInformationJobObject(self, job, cls, info, size):
        self.calls.append(("set", job, cls, size))
        self.limits = ctypes.cast(info, ctypes.POINTER(W.JobLimits)).contents
        return 0 if self.fail == "set" else 1

    def GetCurrentProcess(self):
        return -1

    def AssignProcessToJobObject(self, job, proc):
        self.calls.append(("assign", job, proc))
        return 0 if self.fail == "assign" else 1


def test_job_object_is_configured_and_kept(monkeypatch):
    monkeypatch.setattr(W, "_JOB_HANDLE", None)
    k = FakeKernel32()
    assert W._windows_job_limit(300, kernel32=k)
    flags = k.limits.BasicLimitInformation.LimitFlags
    assert flags & W.JOB_OBJECT_LIMIT_PROCESS_MEMORY and flags & W.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    assert flags & W.JOB_OBJECT_LIMIT_JOB_MEMORY                  # PR-M1: worker + helpers in total
    assert k.limits.ProcessMemoryLimit == k.limits.JobMemoryLimit == 300 << 20
    assert k.calls[1] == ("set", 0x44, 9, ctypes.sizeof(W.JobLimits))
    assert k.calls[2] == ("assign", 0x44, -1) and W._JOB_HANDLE == 0x44


@pytest.mark.parametrize("fail", ["create", "set", "assign"])
def test_job_object_failures_are_not_fatal(monkeypatch, fail):
    monkeypatch.setattr(W, "_JOB_HANDLE", None)
    assert not W._windows_job_limit(300, kernel32=FakeKernel32(fail))
    assert W._JOB_HANDLE is None


def test_job_object_off_windows():
    if sys.platform != "win32":
        assert not W._windows_job_limit(300)          # no WinDLL: refused, not raised
        with pytest.raises(OSError):
            W._kernel32()


def test_the_worker_module_does_not_load_every_detector():
    """CR-32 follow-up: `from detectors import own_temp` ran detectors/__init__.py,
    which imports every detector: the process held about 200 MB instead of about
    30 MB before a worker started, and the Windows job-object test ran out of its
    400 MB under the cap."""
    code = (f"import sys; sys.path.insert(0, {ROOT!r})\n"
            "import engine.workers\n"
            "print(sorted(m for m in sys.modules if m.split('.')[0] == 'detectors'))\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip() == "[]", (out.stdout, out.stderr)


@pytest.mark.skipif(sys.platform != "win32", reason="real Job Object")
def test_job_object_really_caps_memory():
    code = (f"import sys; sys.path.insert(0, {ROOT!r})\n"
            "from engine.workers import _windows_job_limit\n"
            "assert _windows_job_limit(400)\n"
            "try:\n    bytearray(2 * 1024 ** 3)\nexcept MemoryError:\n    print('capped')\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip() == "capped", out.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="real Job Object")
def test_job_object_caps_the_worker_and_its_helpers_together():
    """PR-M1: a helper joins the job, and its memory counts toward the worker's
    limit. Each process alone stays under 400 MB; together they would not."""
    child = "try:\n    bytearray(250 * 1024 ** 2)\n    print('allowed')\nexcept MemoryError:\n    print('capped')\n"
    code = (f"import subprocess, sys; sys.path.insert(0, {ROOT!r})\n"
            "from engine.workers import _windows_job_limit\n"
            "assert _windows_job_limit(400)\n"
            "held = bytearray(250 * 1024 ** 2)\n"
            f"print(subprocess.run([sys.executable, '-c', {child!r}], capture_output=True,"
            " text=True, timeout=60).stdout.strip())\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip() == "capped", (out.stdout, out.stderr)


# -------------------------------------------------------------- macOS watchdog
class FakeLibproc:
    def __init__(self, rss=None):
        def proc_pidinfo(pid, flavor, arg, buf, size):     # a plain function takes restype
            assert flavor == W.PROC_PIDTASKINFO and size == ctypes.sizeof(W._TaskInfo)
            if rss is None:
                return 0
            buf._obj.pti_resident_size = rss
            return size
        self.proc_pidinfo = proc_pidinfo


def test_macos_reader_with_a_fake_libproc():
    assert W.macos_rss_reader(FakeLibproc(123 << 20))(42) == 123 << 20
    assert W.macos_rss_reader(FakeLibproc(None))(42) is None
    assert W.macos_rss_reader(SimpleNamespace()) is None          # no proc_pidinfo
    assert ctypes.sizeof(W._TaskInfo) == 96                       # sys/proc_info.h


def test_macos_reader_counts_compressed_memory():
    """Resident size misses what macOS compressed; the physical footprint does not."""
    fake = FakeLibproc(100 << 20)

    def proc_pid_rusage(pid, flavor, buf):
        assert flavor == W.RUSAGE_INFO_V0
        buf._obj.ri_phys_footprint = 3 << 30                     # 3 GB, mostly compressed
        return 0
    fake.proc_pid_rusage = proc_pid_rusage
    assert W.macos_rss_reader(fake)(42) == 3 << 30
    fake.proc_pid_rusage = lambda pid, flavor, buf: -1           # call failed: resident size
    assert W.macos_rss_reader(fake)(42) == 100 << 20
    assert ctypes.sizeof(W._RusageInfoV0) == 96                  # sys/resource.h


@pytest.mark.skipif(sys.platform != "darwin", reason="real libproc")
def test_macos_reader_reads_this_process():
    read = W.macos_rss_reader()
    assert read is not None and read(os.getpid()) > 10 << 20


def test_watchdog_on_macos_and_linux_not_windows(monkeypatch):
    """PR-M1 option C: Linux now has a parent-side watchdog too (RLIMIT_AS is per
    process); Windows keeps the Job Object only."""
    assert W.memory_watchdog(0, platform="darwin") is None
    assert W.memory_watchdog(0, platform="linux") is None
    assert W.memory_watchdog(512, platform="win32") is None
    assert W.memory_watchdog(512, platform="linux") is W.linux_rss_reader
    monkeypatch.setattr(W, "macos_rss_reader", lambda: "reader")
    assert W.memory_watchdog(512, platform="darwin") == "reader"


def test_group_watchdog_only_on_linux():
    assert W.group_watchdog(512, platform="darwin") is None
    assert W.group_watchdog(512, platform="win32") is None
    assert W.group_watchdog(0, platform="linux") is None
    if os.path.isdir("/proc"):
        assert W.group_watchdog(512, platform="linux") is W.linux_group_rss


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc")
def test_linux_reader():
    assert W.linux_rss_reader(os.getpid()) > 1 << 20
    assert W.linux_rss_reader(2 ** 22 + 7) is None


def _stat(pid, comm, pgrp, rss_pages):
    # pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt
    # cmajflt utime stime cutime cstime priority nice threads itreal starttime vsize rss ...
    rest = ["S", "1", str(pgrp)] + ["0"] * 18 + [str(rss_pages)] + ["0"] * 8
    return f"{pid} ({comm}) " + " ".join(rest) + "\n"


def test_group_rss_sums_each_group_from_a_fake_proc(tmp_path):
    """PR-M1 option C: one pass over /proc gives resident bytes per process group.
    A name with spaces or ")" is read after the last ")"; unreadable, garbled and
    vanished entries count 0; non-numeric entries are skipped. Runs on every OS
    (Windows has no os.sysconf, so the page size is given)."""
    page = 4096
    entries = {"100": _stat(100, "python3", 100, 1000),        # a worker leading group 100
               "101": _stat(101, "7z) x (evil", 100, 500),    # its helper, odd name
               "102": _stat(102, "pdftoppm", 100, 0),         # rss 0 adds nothing
               "200": _stat(200, "other", 200, 7),
               "300": "300 (short) S 1\n",                    # too few fields
               "self": _stat(1, "x", 999, 1)}                 # not a pid
    for name, text in entries.items():
        (tmp_path / name).mkdir()
        (tmp_path / name / "stat").write_text(text)
    (tmp_path / "400").mkdir()                                # vanished: no stat file
    totals = W.linux_group_rss(str(tmp_path), page=page)
    assert totals == {100: 1500 * page, 200: 7 * page}
    assert W.linux_group_rss(str(tmp_path / "missing"), page=page) == {}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc")
def test_group_rss_counts_a_real_child_in_this_group():
    """The real /proc: this process's group holds at least itself and a child that
    stays in the group (a helper inherits its parent's group)."""
    child = subprocess.Popen([sys.executable, "-c", "import time; b = b'x' * (64 << 20); "
                              "print('up', flush=True); time.sleep(30)"],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "up"
        mine = W.linux_rss_reader(os.getpid())
        total = W.linux_group_rss().get(os.getpgid(0), 0)
        assert total >= mine + (60 << 20)
    finally:
        child.kill()
        child.wait()


def test_watchdog_stops_an_over_limit_worker(tmp_path, monkeypatch):
    """The parent-side kill path, on any OS: a reader reports the worker that
    holds slow.pdf as far over the limit; it is stopped and replaced."""
    import RansomwareScanner as RS

    def reader(pid):
        p = tmp_path / "scan" / "slow.pdf.pid"
        return 10 ** 12 if p.exists() and p.read_text() == str(pid) else 1
    monkeypatch.setattr(W, "memory_watchdog", lambda mb: reader)
    cfg = _config(tmp_path, _scanner_factory="tests.worker_fakes:make", scan_timeout_seconds=60,
                  scan_workers=1, worker_memory_mb=1024)     # the reader's 1 byte is under it
    for n in ("slow.pdf", "ok.pdf"):
        (tmp_path / "scan" / n).write_bytes(make_pdf(n))
    t = time.monotonic()
    res = {r["file_name"]: r for r in RS.RansomwareScanner(cfg).scan_all_directories()}
    assert time.monotonic() - t < 50
    reason = res["slow.pdf"]["scan_results"]["scan_failed"]["reason"]
    assert reason.startswith("MemoryError: the worker used") and res["slow.pdf"]["verdict"] == "Medium"
    assert res["ok.pdf"]["verdict"] == "Clean"


def test_over_memory_is_throttled():
    scan = object.__new__(W._IsolatedScan)
    scan.rss, scan.memory_mb = (lambda pid: 5 << 30), 1024
    w = SimpleNamespace(path="x", proc=SimpleNamespace(pid=7), watched=0.0)
    assert scan._over_memory(w) == 5 << 30
    assert scan._over_memory(w) == 0                     # checked again only after 0.25 s
    w.path = None
    assert scan._over_memory(w) == 0
    scan.rss = None
    assert scan._over_memory(SimpleNamespace(path="x", proc=SimpleNamespace(pid=7),
                                             watched=0.0)) == 0


class FakeHelpers:
    def __init__(self, pids):
        self.pids = pids

    def live_pids(self):
        return list(self.pids)


def _watched(memory, helpers=None):
    scan = object.__new__(W._IsolatedScan)
    scan.rss, scan.memory_mb = (lambda pid: memory.get(pid)), 2048
    w = SimpleNamespace(path="x", proc=SimpleNamespace(pid=7), watched=0.0, descendants=helpers)
    return scan, w


def test_over_memory_counts_tracked_helpers():
    """PR-M1 (macOS): worker 1.5 GB + helper 1 GB is over a 2 GB limit; either alone is not."""
    scan, w = _watched({7: 1536 << 20, 8: 1024 << 20}, FakeHelpers([8]))
    assert scan._over_memory(w) == 2560 << 20
    scan, w = _watched({7: 1536 << 20}, FakeHelpers([]))
    assert scan._over_memory(w) == 0


def test_a_vanished_helper_counts_zero():
    scan, w = _watched({7: 1536 << 20}, FakeHelpers([8]))       # pid 8 has exited: reader gives None
    assert scan._over_memory(w) == 0


def test_without_a_tracker_only_the_worker_counts():
    scan, w = _watched({7: 3 << 30, 8: 1 << 30}, None)
    assert scan._over_memory(w) == 3 << 30


def _grouped(worker, groups, pgid=7):
    """A Linux-style scan: no descendant tracker, a per-group reader."""
    scan = object.__new__(W._IsolatedScan)
    scan.rss, scan.memory_mb = (lambda pid: worker), 2048
    calls = []

    def read():
        calls.append(1)
        return dict(groups)
    scan.groups, scan._group_totals, scan._groups_read = read, {}, 0.0
    w = SimpleNamespace(path="x", proc=SimpleNamespace(pid=7), watched=0.0, descendants=None,
                        pgid=pgid, group_over=0)
    return scan, w, calls


def _again(scan, w):
    w.watched -= scan.WATCH_SECONDS            # the next read is due
    scan._groups_read -= scan.WATCH_SECONDS
    return scan._over_memory(w)


def test_linux_group_over_the_limit_twice_in_a_row_stops_the_worker():
    """PR-M1 option C: worker 1.5 GB + helpers 1 GB (2.5 GB in its group) over a
    2 GB limit; stopped on the second read in a row, not the first."""
    scan, w, _ = _grouped(1536 << 20, {7: 2560 << 20})
    assert scan._over_memory(w) == 0
    assert _again(scan, w) == 2560 << 20


def test_linux_one_high_read_is_not_enough():
    """A helper just forked shares the worker's pages for a moment: a single read
    over the limit, followed by one under it, stops nothing."""
    scan, w, _ = _grouped(1536 << 20, {7: 3072 << 20})
    assert scan._over_memory(w) == 0
    scan.groups = lambda: {7: 1600 << 20}
    assert _again(scan, w) == 0 and w.group_over == 0
    scan.groups = lambda: {7: 3072 << 20}
    assert _again(scan, w) == 0                 # the count started again


def test_linux_worker_alone_over_the_limit_is_stopped_at_once():
    scan, w, calls = _grouped(3 << 30, {7: 3 << 30})
    assert scan._over_memory(w) == 3 << 30 and calls == []


def test_linux_group_is_not_read_without_a_known_group():
    """Before the worker reports ready its group is unknown: the worker alone counts."""
    scan, w, calls = _grouped(1536 << 20, {7: 3 << 30}, pgid=None)
    assert scan._over_memory(w) == 0 and _again(scan, w) == 0 and calls == []


def test_linux_one_pass_over_proc_serves_every_worker_in_a_tick():
    scan, w, calls = _grouped(1 << 20, {7: 1 << 20, 9: 1 << 20})
    other = SimpleNamespace(path="y", proc=SimpleNamespace(pid=9), watched=0.0,
                            descendants=None, pgid=9, group_over=0)
    assert scan._over_memory(w) == 0 and scan._over_memory(other) == 0
    assert len(calls) == 1
    _again(scan, w)
    assert len(calls) == 2


def test_a_macos_tracker_is_used_instead_of_the_group():
    scan, w, calls = _grouped(1536 << 20, {7: 3 << 30})
    w.descendants = FakeHelpers([])
    assert scan._over_memory(w) == 0 and _again(scan, w) == 0 and calls == []


# ------------------------------------------------------------- the worker loop
class FakeConn:
    def __init__(self, incoming):
        self.incoming, self.sent = list(incoming), []

    def recv(self):
        if not self.incoming:
            raise EOFError
        return self.incoming.pop(0)

    def send_bytes(self, data):                         # M18: the worker sends JSON bytes
        self.sent.append(tuple(json.loads(data)))


class ScriptedScanner:
    def __init__(self, cfg):
        self.cfg = cfg

    def scan_file(self, path):
        if path == "mem":
            raise MemoryError
        if path == "deep":
            raise RecursionError
        if path == "bad":
            raise KeyError("x")
        return {"file_path": path}


def make_scripted(cfg):
    return ScriptedScanner(cfg)


@pytest.fixture
def in_this_process(monkeypatch):
    """_worker_main sets the level of the program's logger and moves to a process group of its
    own, as in a process of its own. The test process stays in its group: when it left and then
    ended while a test beside it held a suspended program, the system ended the whole group."""
    logger = W.logging.getLogger("RansomwareScanner")
    level, moved = logger.level, []
    monkeypatch.setattr(W.os, "setpgid", lambda *pids: moved.append(pids), raising=False)
    yield moved
    logger.setLevel(level)


def test_worker_loop_reports_each_outcome(in_this_process):
    conn = FakeConn(["a.pdf", "mem", "deep", "bad", None])
    W._worker_main({"_scanner_factory": "tests.test_worker_limits:make_scripted"}, 0, conn)
    kinds = [m[0] for m in conn.sent]
    assert kinds == ["ready", "ok", "error", "error", "error"]
    assert conn.sent[1][1] == {"file_path": "a.pdf"}
    assert "MemoryError" in conn.sent[2][1] and "RecursionError" in conn.sent[3][1]
    assert conn.sent[4][1] == "KeyError: 'x'"
    assert W._SCANNER.cfg["isolate_scans"] is False and W._SCANNER.cfg["scan_workers"] == 1
    assert in_this_process == ([(0, 0)] if W.os.name == "posix" else [])


def test_worker_loop_ends_when_the_parent_goes_away(in_this_process):
    conn = FakeConn(["a.pdf"])                           # then EOFError
    W._worker_main({"_scanner_factory": "tests.test_worker_limits:make_scripted"}, 0, conn)
    assert [m[0] for m in conn.sent] == ["ready", "ok"]


def test_main_module_is_hidden_and_restored():
    main = sys.modules["__main__"]
    had_file = "__file__" in main.__dict__
    before = (main.__dict__.get("__file__"), main.__dict__.get("__spec__"))
    with W._main_not_reimported():
        assert "__file__" not in main.__dict__ and main.__dict__.get("__spec__") is None
    assert (main.__dict__.get("__file__"), main.__dict__.get("__spec__")) == before
    assert ("__file__" in main.__dict__) == had_file


# ------------------------------------------------- pool plumbing, without processes
class BrokenPipe:
    def poll(self, t):
        raise OSError("closed")

    def recv(self):
        raise EOFError

    def send(self, x):
        raise BrokenPipeError


def _bare_scan(scanner=None):
    scan = object.__new__(W._IsolatedScan)
    scan.scanner, scan.pending, scan.done, scan.total = scanner, [], 0, 0
    scan.results = []
    scan.on_result = lambda i, p, r: scan.results.append((p, r))
    scan.cancel_event = None
    return scan


def test_receive_and_dispatch_survive_a_broken_pipe():
    scan = _bare_scan()
    assert scan._receive(SimpleNamespace(parent=BrokenPipe())) == ("dead", None)

    class PollsThenFails(BrokenPipe):
        def poll(self, t):
            return True
    assert scan._receive(SimpleNamespace(parent=PollsThenFails())) == ("dead", None)
    scan.pending = ["f.pdf"]
    w = SimpleNamespace(parent=BrokenPipe(), path=None, started=0.0)
    scan._dispatch(w)                                    # no exception
    assert w.path == "f.pdf" and scan.pending == []


def test_shutdown_kills_a_worker_that_does_not_stop():
    killed = []

    class Proc:
        def join(self, t):
            pass

        def is_alive(self):
            return True
    w = SimpleNamespace(parent=BrokenPipe(), proc=Proc(), kill=lambda: killed.append(1),
                        remove_temp=lambda: None)
    scan = _bare_scan()
    scan.pool = [w]
    scan._shutdown()
    assert killed == [1]


def test_files_left_when_workers_cannot_start_are_not_parsed(tmp_path):
    """Fail closed (D-E): what is left gets isolation_unavailable results; the
    scanner's own scan_file is never called."""
    import RansomwareScanner as RS
    scanner = RS.RansomwareScanner(_config(tmp_path))
    paths = []
    for n in ("a.pdf", "b.pdf"):
        p = tmp_path / "scan" / n
        p.write_bytes(make_pdf(n))
        paths.append(str(p))

    def parsed(path, *a, **k):
        raise AssertionError("parsed in the main process")
    scanner.scan_file = parsed
    scan = _bare_scan(scanner)
    scan.pending, scan.failed_starts, scan.not_scanned = list(paths), 3, 0
    scan._not_scanned()
    assert [p for p, _ in scan.results] == paths and scan.not_scanned == 2 and not scan.pending
    for _, r in scan.results:
        assert W.isolation_unavailable(r) and r["provenance"]["isolation"] == "unavailable"
        assert r["sha256_hash"] and r["verdict"] == "Clean" and r["scan_status"] == "failed"


def test_failure_result_without_hashes(tmp_path):
    import RansomwareScanner as RS
    scanner = RS.RansomwareScanner(_config(tmp_path))
    scanner.calculate_hashes = lambda p: (_ for _ in ()).throw(OSError("gone"))
    r = W.failure_result(scanner, str(tmp_path / "missing.pdf"), "the worker process died")
    assert r["file_size"] == 0 and r["sha256_hash"] == "" and r["verdict"] == "Medium"


def test_kill_tolerates_a_dead_process(tmp_path):
    class Dead:
        def kill(self):
            raise ProcessLookupError

        def join(self, t):
            pass
    w = object.__new__(W._Worker)
    w.proc, w.parent = Dead(), BrokenPipe()
    w.parent.close = lambda: (_ for _ in ()).throw(OSError())
    w.temp_dir = str(tmp_path / "worker")
    (tmp_path / "worker" / "member").mkdir(parents=True)
    w.kill()                                             # no exception
    assert not (tmp_path / "worker").exists()            # and its temp folder is gone


def test_cancel_before_start_returns_quickly(tmp_path):
    import RansomwareScanner as RS
    cfg = _config(tmp_path, scan_workers=1)
    for i in range(3):
        (tmp_path / "scan" / f"d{i}.pdf").write_bytes(make_pdf(str(i)))
    stop = threading.Event()
    stop.set()
    assert RS.RansomwareScanner(cfg).scan_all_directories(cancel_event=stop) == []


@pytest.mark.skipif(sys.platform == "darwin", reason="libproc exists on macOS")
def test_macos_reader_elsewhere_is_none():
    assert W.macos_rss_reader() is None


def test_folders_of_a_dead_scanner_are_swept(tmp_path):
    """A7-1: a scanner that crashed leaves its workers' temp folders; the next one
    removes them, and never a folder of a scanner that is still running."""
    import subprocess
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    stale = tmp_path / f"{W.WORKER_TEMP_PREFIX}{dead.pid}_abc"
    (stale / "member").mkdir(parents=True)
    mine = tmp_path / f"{W.WORKER_TEMP_PREFIX}{os.getpid()}_def"
    mine.mkdir()
    other = tmp_path / f"{W.WORKER_TEMP_PREFIX}notapid_x"
    other.mkdir()
    unrelated = tmp_path / "hrd_unpack_keep"
    unrelated.mkdir()
    assert W.sweep_stale_worker_dirs(str(tmp_path)) == 1
    assert not stale.exists() and mine.exists() and other.exists() and unrelated.exists()
    assert W._pid_alive(os.getpid()) and not W._pid_alive(dead.pid)
    assert W.sweep_stale_worker_dirs(str(tmp_path / "missing")) == 0


# ------------------------------------------------- PR-17: event-driven dispatch
def _wait_scan(pool, pending=()):
    scan = _bare_scan()
    scan.pool, scan.pending, scan.broken = pool, list(pending), False
    return scan


def test_wait_wakes_on_a_message_without_waiting_out_the_tick(monkeypatch):
    import multiprocessing as mp
    monkeypatch.setattr(W._IsolatedScan, "POLL_SECONDS", 5.0)
    a, b = mp.Pipe()
    quiet_a, _quiet_b = mp.Pipe()
    busy = SimpleNamespace(parent=a, retired=False, ready=True, path="x.pdf")
    other = SimpleNamespace(parent=quiet_a, retired=False, ready=True, path="y.pdf")
    scan = _wait_scan([other, busy])
    b.send(("ok", {}))
    t = time.monotonic()
    scan._wait()
    assert time.monotonic() - t < 1.0          # before 4.8: up to 50 ms per worker, in turn


def test_wait_sleeps_one_tick_when_nothing_happens(monkeypatch):
    import multiprocessing as mp
    monkeypatch.setattr(W._IsolatedScan, "POLL_SECONDS", 0.2)
    a, _b = mp.Pipe()
    scan = _wait_scan([SimpleNamespace(parent=a, retired=False, ready=True, path="x.pdf")])
    t = time.monotonic()
    scan._wait()
    assert 0.15 <= time.monotonic() - t < 2.0   # then the time and memory limits are checked


def test_wait_does_not_wait_when_an_idle_worker_can_take_a_file(monkeypatch):
    monkeypatch.setattr(W._IsolatedScan, "POLL_SECONDS", 5.0)
    idle = SimpleNamespace(parent=BrokenPipe(), retired=False, ready=True, path=None)
    scan = _wait_scan([idle], pending=["next.pdf"])
    t = time.monotonic()
    scan._wait()
    assert time.monotonic() - t < 1.0
    scan.broken = True                          # failing closed: nothing is handed out
    assert not scan._dispatchable()


def test_wait_survives_a_closed_pipe(monkeypatch):
    import multiprocessing as mp
    monkeypatch.setattr(W._IsolatedScan, "POLL_SECONDS", 0.05)
    a, _b = mp.Pipe()
    a.close()
    scan = _wait_scan([SimpleNamespace(parent=a, retired=False, ready=True, path="x.pdf")])
    scan._wait()                                # no exception: _step sees the dead worker
