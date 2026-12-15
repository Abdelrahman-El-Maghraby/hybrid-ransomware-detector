"""Runtime protection with the Windows ETW source (core/runtime_etw.py).

The first part runs everywhere: structure sizes, device-path translation and
the Create / Write / Cleanup bookkeeping. The second part opens a real ETW
session and needs Windows and administrator rights. GitHub's Windows runners
are administrators, and CI sets AEGIS_REQUIRE_ETW=1 there, so a skip becomes a
failure. The simulator only overwrites files it was given in a fresh temporary
folder, and the guard may stop only the simulator's pid."""

import ctypes
import os
import subprocess
import sys
import threading
import time

import pytest

from core import runtime_etw as E

REQUIRED = os.environ.get("AEGIS_REQUIRE_ETW") == "1"


# ------------------------------------------------------------------ everywhere
@pytest.mark.skipif(ctypes.sizeof(ctypes.c_void_p) != 8, reason="64-bit layout")
def test_structures_have_the_windows_x64_sizes():
    sizes = {E.WNODE_HEADER: 48, E.EVENT_TRACE_PROPERTIES: 120, E.EVENT_HEADER: 80,
             E.EVENT_RECORD: 112, E.EVENT_TRACE: 88, E.TIME_ZONE_INFORMATION: 172,
             E.TRACE_LOGFILE_HEADER: 280, E.EVENT_TRACE_LOGFILEW: 448,
             E.PROPERTY_DATA_DESCRIPTOR: 16}
    assert {k.__name__: ctypes.sizeof(k) for k in sizes} == {k.__name__: v
                                                             for k, v in sizes.items()}


def test_kernel_paths_become_drive_paths():
    devices = E.device_map(lambda d: {"C:": "\\Device\\HarddiskVolume3",
                                      "D:": "\\Device\\HarddiskVolume12"}.get(d, ""))
    assert devices == {"\\device\\harddiskvolume3": "C:", "\\device\\harddiskvolume12": "D:"}
    assert E.dos_path("\\Device\\HarddiskVolume3\\Users\\a.docx", devices) == "C:\\Users\\a.docx"
    assert E.dos_path("\\Device\\HarddiskVolume12\\x", devices) == "D:\\x"
    assert E.dos_path("\\Device\\HarddiskVolume1\\x", devices) == ""   # no prefix overlap
    assert E.dos_path("\\Device\\Mup\\server\\share\\x", devices) == ""


def _writes(tmp_path, settle=0.5):
    root = str(tmp_path)
    devices = {"\\device\\vol": os.path.splitdrive(root)[0] or ""}
    # build an NT-style name that maps back to the test folder
    nt = "\\Device\\Vol" + os.path.splitdrive(root)[1]
    return E.FileWrites([root], devices, settle=settle, own_pid=1), nt, root


@pytest.mark.skipif(os.name != "nt", reason="drive-letter paths")
def test_a_write_counts_when_its_handle_closes(tmp_path):
    w, nt, root = _writes(tmp_path)
    w.feed(E.EV_CREATE, 500, 0xA0, nt + "\\a.docx", 0.0)
    w.feed(E.EV_WRITE, 500, 0xA0, "", 0.1)
    assert w.ready(0.2) == []                          # still open, not settled
    w.feed(E.EV_CLEANUP, 500, 0xA0, "", 0.2)
    assert w.ready(0.2) == [(500, os.path.join(root, "a.docx"))]
    assert w.ready(5.0) == []                          # reported once


@pytest.mark.skipif(os.name != "nt", reason="drive-letter paths")
def test_bookkeeping_rules(tmp_path):
    w, nt, root = _writes(tmp_path)
    w.feed(E.EV_CREATE, 500, 0xB0, "\\Device\\Other\\b.docx", 0.0)    # outside the roots
    w.feed(E.EV_WRITE, 500, 0xB0, "", 0.1)
    w.feed(E.EV_CREATE, 500, 0xC0, nt + "\\c.docx", 0.0)
    w.feed(E.EV_WRITE, 4, 0xC0, "", 0.1)                # System: the lazy writer
    w.feed(E.EV_WRITE, 1, 0xC0, "", 0.1)                # this process
    assert w.ready(10.0) == []
    w.feed(E.EV_CREATE, 600, 0xD0, nt + "\\d.docx", 0.0)
    w.feed(E.EV_WRITE, 600, 0xD0, "", 1.0)              # no Cleanup: counts once settled
    assert w.ready(1.2) == []
    assert w.ready(1.6) == [(600, os.path.join(root, "d.docx"))]
    w.feed(E.EV_CREATE, 700, 0xD0, "\\Device\\Other\\e", 2.0)          # FileObject reused
    w.feed(E.EV_WRITE, 700, 0xD0, "", 2.1)
    assert w.ready(9.0) == []


def _plain(tmp_path, monkeypatch, mtimes):
    """FileWrites on any OS: names are already DOS paths, file times are given."""
    monkeypatch.setattr(E, "dos_path", lambda name, devices: name)
    root = str(tmp_path)
    return E.FileWrites([root], {}, settle=0.5, own_pid=1, mtime=mtimes.get), root


def test_a_set_end_of_file_or_rename_counts_as_a_write(tmp_path, monkeypatch):
    w, root = _plain(tmp_path, monkeypatch, {})
    a, b = os.path.join(root, "a.docx"), os.path.join(root, "b.docx")
    w.feed(E.EV_CREATE, 500, 0xA0, a, 0.0, 100.0)
    w.feed(E.EV_SET_INFORMATION, 500, 0xA0, "", 0.1, 100.1)
    w.feed(E.EV_CREATE, 500, 0xB0, b, 0.0, 100.0)
    w.feed(E.EV_RENAME, 500, 0xB0, "", 0.1, 100.1)
    w.feed(E.EV_CLEANUP, 500, 0xA0, "", 0.2, 100.2)
    w.feed(E.EV_CLEANUP, 500, 0xB0, "", 0.2, 100.2)
    assert sorted(w.ready(0.2)) == [(500, a), (500, b)]


def test_a_root_is_matched_by_its_real_path_and_reported_as_given(tmp_path, monkeypatch):
    """The kernel names the long, final path. A root given in 8.3 form or
    through a link still matches, and events keep the root's own spelling."""
    monkeypatch.setattr(E, "dos_path", lambda name, devices: name)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    w = E.FileWrites([str(link)], {}, own_pid=1)
    w.feed(E.EV_CREATE, 500, 0xA0, str(real / "a.docx"), 0.0)
    w.feed(E.EV_WRITE, 500, 0xA0, "", 0.1)
    w.feed(E.EV_CLEANUP, 500, 0xA0, "", 0.2)
    assert w.ready(0.2) == [(500, str(link / "a.docx"))]


def test_a_cached_write_with_no_write_event_is_found_by_the_file_time(tmp_path, monkeypatch):
    """Fast I/O writes log no Write event. A file whose modified time falls
    while a process had it open was written by it; a reader of a file that
    changed before it opened it is not named."""
    root = str(tmp_path)
    w_path, r_path = os.path.join(root, "w.docx"), os.path.join(root, "r.docx")
    w, _ = _plain(tmp_path, monkeypatch, {w_path: 100.18, r_path: 99.0})
    w.feed(E.EV_CREATE, 500, 0xA0, w_path, 0.0, 100.10)
    w.feed(E.EV_CLEANUP, 500, 0xA0, "", 0.1, 100.20)
    w.feed(E.EV_CREATE, 600, 0xB0, r_path, 0.0, 100.10)     # a reader
    w.feed(E.EV_CLEANUP, 600, 0xB0, "", 0.1, 100.20)
    w.feed(E.EV_CREATE, 1, 0xC0, w_path, 0.0, 100.10)       # this process: never
    w.feed(E.EV_CLEANUP, 1, 0xC0, "", 0.1, 100.20)
    assert w.ready(0.2) == [(500, w_path)]
    assert w.ready(5.0) == []                                # once


def test_etw_is_not_offered_off_windows(tmp_path):
    if sys.platform == "win32":
        pytest.skip("Windows")
    src = E.EtwSource([str(tmp_path)])
    assert not src.available() and src.error == "ETW is Windows only"
    from core.runtime_sources import best_source
    assert best_source([str(tmp_path)], "etw") is None


# ------------------------------------------------------------------ Windows, administrator
def _usable() -> str:
    if sys.platform != "win32":
        return "ETW is Windows only"
    if not E.is_admin():
        return "ETW needs administrator rights"
    return ""


WHY = _usable()
windows_admin = pytest.mark.skipif(bool(WHY) and not REQUIRED, reason=WHY or "-")


@windows_admin
def test_etw_is_available_where_required():
    assert not WHY, WHY


@windows_admin
def test_etw_reports_the_writer_and_content(tmp_path):
    src = E.EtwSource([str(tmp_path)])
    assert src.available(), src.error
    stop = threading.Event()
    got: list = []
    seen: list = []

    def read():
        for batch in src.events(stop):
            got.extend(e for e in batch if e.path.endswith("x.bin"))
            if got:
                seen.append(time.monotonic())
                stop.set()
    t = threading.Thread(target=read, daemon=True)
    t.start()
    try:
        time.sleep(2.0)                                # session up
        target = str(tmp_path / "x.bin")
        child = subprocess.run([sys.executable, "-c",
                                f"open({target!r}, 'wb').write(__import__('os').urandom(65536))"],
                               timeout=60)
        assert child.returncode == 0
        done = time.monotonic()
        t.join(timeout=15)
    finally:
        stop.set()
        src.close()
    assert got, f"no event (error: {src.error!r}, lost: {src.lost})"
    print(f"ETW: write reported {seen[0] - done:.2f} s after the writer exited")
    e = got[0]
    assert os.path.normcase(e.path) == os.path.normcase(target)
    assert e.encrypted is True and e.pid > 0 and e.pid != os.getpid()


@windows_admin
def test_etw_guard_stops_a_fast_encryptor():
    """No file held open: the watchdog source cannot name this writer on
    Windows, ETW can. 10 ms a file keeps the run longer than ETW's delivery
    delay; a real encryptor spends longer than that on each real file."""
    from tests.test_runtime_guard import run_guarded
    sources = []

    def make(roots):
        sources.append(E.EtwSource(roots))
        return sources[-1]
    verdicts, stopped, left, n, sim = run_guarded(make, n=400,
                                                  sim_args=("--delay", "0.01"), timeout=60)
    src = sources[0]
    assert verdicts, ("the simulator was never attributed; raw events by id "
                      f"{sorted(src.seen.items())}, lost {src.lost}")
    assert verdicts[0].pid == sim.pid
    assert stopped and stopped[0] == sim.pid
    print(f"ETW: {n - left} of {n} files overwritten before the stop")
    assert left > 0


@windows_admin
def test_etw_files_encrypted_before_the_stop_are_recovered():
    from tests.test_recovery import recover_after_attack
    encrypted, restored = recover_after_attack(E.EtwSource, n=300,
                                               sim_args=("--delay", "0.01"))
    print(f"ETW + recovery: {len(encrypted)} encrypted, {len(restored)} restored")
    assert len(restored) == len(encrypted)


@windows_admin
def test_a_leftover_session_is_replaced(tmp_path):
    first = E.EtwSession()
    assert first.start([(E.KERNEL_FILE, E.FILE_KEYWORDS)]), first.error
    try:
        second = E.EtwSession()                        # same name: the old one is stopped
        assert second.start([(E.KERNEL_FILE, E.FILE_KEYWORDS)]), second.error
        second.stop()
    finally:
        first.stop()


@windows_admin
def test_etw_stops_a_process_that_would_delete_shadow_copies(tmp_path):
    """A harmless Python process whose command line reads like
    `vssadmin delete shadows /all /quiet` (it only sleeps; nothing is deleted)
    is seen starting and stopped."""
    from core.containment import ancestors, contain_pids, process_table
    from core.runtime_guard import INHIBIT_REASON, BehaviourTracker, RuntimeGuard
    keep = ancestors(os.getpid(), process_table())
    child = None
    stopped = []

    def stopper(v):
        res = contain_pids([v.pid], keep=keep)
        stopped.extend(res.pids)
        return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                "pids": res.pids}

    guard = RuntimeGuard(E.EtwSource([str(tmp_path)]), BehaviourTracker(), stopper,
                         may_stop=lambda pid: child is not None and pid == child.pid)
    assert guard.start()
    try:
        time.sleep(2.0)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)",
                                  "vssadmin", "delete", "shadows", "/all", "/quiet"])
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not stopped:
            time.sleep(0.05)
        assert guard.verdicts and guard.verdicts[0].pid == child.pid
        assert guard.verdicts[0].reason == INHIBIT_REASON
        assert stopped and stopped[0] == child.pid
    finally:
        guard.stop()
        if child is not None:
            child.kill()
            child.wait(timeout=30)
