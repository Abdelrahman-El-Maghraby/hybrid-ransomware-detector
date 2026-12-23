"""
macOS fallback source: FSEvents plus libproc sampling (core/runtime_macos.py).

The sampler's logic runs everywhere against a fake libproc. The real tests run
on the macOS CI runners: libproc structure sizes against the running kernel,
then the harmless encryption simulator (tools/encryption_simulator.py) in a
temporary folder, stopped by the guard; and ordinary writes that must not trip.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from core import runtime_macos as M
from core.open_files import MIN_WRITTEN
from core.runtime_guard import BehaviourTracker, RuntimeGuard

mac = pytest.mark.skipif(sys.platform != "darwin", reason="real libproc and FSEvents: macOS")


class FakeProc:
    def __init__(self):
        self.writes_: Dict[int, int] = {}
        self.files_: Dict[int, List[Tuple[str, bool]]] = {}
        self.cwd_: Dict[int, str] = {}

    def pids(self):
        return list(self.writes_)

    def writes(self, pid):
        return self.writes_.get(pid)

    def files(self, pid):
        return list(self.files_.get(pid, []))

    def cwd(self, pid):
        return self.cwd_.get(pid, "")

    def name(self, pid):
        return f"proc{pid}", f"/usr/bin/proc{pid}"


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def sampler(tmp_path, proc=None, clock=None):
    return M.WriterSampler(proc or FakeProc(), [str(tmp_path)], clock or Clock())


def test_the_writer_is_named_once_it_let_go_of_the_file(tmp_path):
    """An editor has its document open for writing as long as it is on the screen; if somebody
    else encrypts it meanwhile, the editor is not the writer (CR-50)."""
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    f = str(tmp_path / "a.docx")
    proc.writes_[50] = 1000
    s.sample()                                    # baseline
    proc.writes_[50] = 9000
    proc.files_[50] = [(f, True)]
    clock.t += 0.05
    s.sample()
    assert s.writers([f]) == {}                   # still open
    proc.files_[50] = []
    clock.t += 0.05
    s.sample()
    assert s.writers([f]) == {50: [f]}
    assert s.identity(50) == ("proc50", "/usr/bin/proc50")


def test_a_program_that_works_elsewhere_with_a_document_open_here_is_not_the_writer(tmp_path):
    """Word writes its own settings all the time, so its counter grows (CR-50: it was named in 12
    of 12 real runs, and the encryptor beside it went on)."""
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    proc.writes_[50] = 0
    proc.files_[50] = [(str(tmp_path / "letter.docx"), True)]
    for _ in range(4):
        s.sample()
        proc.writes_[50] += 100_000
        clock.t += 0.05
    others = [str(tmp_path / f"{i}.txt") for i in range(3)]
    assert s.writers([*others, str(tmp_path / "letter.docx")]) == {}
    proc.files_[50] = []                          # it closes the letter: still only that one
    s.sample()
    assert s.writers(others) == {}


def test_a_renamed_file_is_still_the_one_that_was_open(tmp_path):
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    before, after = tmp_path / "a.docx", tmp_path / "a.docx.locked"
    before.write_bytes(b"x")
    proc.writes_[50] = 0
    s.sample()
    proc.writes_[50] = 9000
    proc.files_[50] = [(str(before), True)]
    clock.t += 0.05
    s.sample()
    before.rename(after)
    proc.files_[50] = []
    clock.t += 0.05
    s.sample()
    assert s.writers([str(after)]) == {50: [str(after)]}


def test_the_only_one_in_a_folder_must_have_written_enough(tmp_path):
    """A program that goes through the folder and writes little (a log line) is not the one that
    rewrote five files there."""
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    files = [tmp_path / f"{i}.docx" for i in range(5)]
    for f in files:
        f.write_bytes(os.urandom(20_000))
    paths = [str(f) for f in files]
    proc.writes_[50] = 0
    s.sample()
    proc.writes_[50] = 5 * MIN_WRITTEN - 1
    proc.files_[50] = [(str(tmp_path), False)]    # reads the folder
    clock.t += 0.05
    s.sample()
    assert s.writers(paths) == {}
    proc.writes_[50] += 1
    clock.t += 0.05
    s.sample()
    assert s.writers(paths) == {50: paths}


def test_writer_already_gone_from_the_file_is_found_by_its_folder(tmp_path):
    """The file was closed before the sample, but the process kept the folder
    open (a directory walk) or works in it, and it was writing at the time."""
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    proc.writes_.update({50: 0, 60: 0})
    s.sample()
    proc.writes_[50] = 4096
    proc.files_[50] = [(str(tmp_path), False)]          # folder handle
    proc.files_[60] = [(str(tmp_path / "x.log"), False)]  # reads there, writes nothing
    clock.t += 0.05
    s.sample()
    f = str(tmp_path / "b.pdf")
    assert s.writers([f]) == {50: [f]}

    proc.writes_[50] += 4096
    proc.files_[50] = []
    proc.cwd_[50] = str(tmp_path)                         # working folder only
    clock.t += 0.05
    s.sample()
    assert s.writers([f]) == {50: [f]}


def test_two_writers_in_one_folder_name_nobody(tmp_path):
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    proc.writes_.update({50: 0, 51: 0})
    s.sample()
    proc.writes_.update({50: 10, 51: 10})
    proc.files_[50] = [(str(tmp_path), False)]
    proc.files_[51] = [(str(tmp_path), False)]
    clock.t += 0.05
    s.sample()
    assert s.writers([str(tmp_path / "c.txt")]) == {}


def test_a_process_that_writes_nothing_is_not_looked_at(tmp_path):
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    f = str(tmp_path / "d.txt")
    proc.writes_[50] = 7
    proc.files_[50] = [(f, True)]
    s.sample()
    clock.t += 0.05
    s.sample()                                    # counter did not grow
    assert s.files == {} and s.writers([f]) == {}


def test_first_sight_is_a_baseline_and_sightings_expire(tmp_path):
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    f = str(tmp_path / "e.txt")
    proc.writes_[50] = 10 ** 9                    # a new process with a big counter
    proc.files_[50] = [(f, True)]
    s.sample()
    assert s.writers([f]) == {}
    proc.writes_[50] += 1
    clock.t += 0.05
    s.sample()
    proc.files_[50] = []
    clock.t += 0.05
    s.sample()
    assert s.writers([f]) == {50: [f]}
    clock.t += M.LOOK_SECONDS + 0.1               # whoever changed it now is somebody else
    assert s.writers([f]) == {}
    s.sample()                                    # no growth since: forgotten
    assert s.files == {}


def test_files_outside_the_folders_and_this_process_are_ignored(tmp_path):
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    own = os.getpid()
    proc.writes_.update({own: 0, 50: 0})
    s.sample()
    proc.writes_.update({own: 99, 50: 99})
    proc.files_[own] = [(str(tmp_path / "f.txt"), True)]
    proc.files_[50] = [("/elsewhere/g.txt", True)]
    clock.t += 0.05
    s.sample()
    assert s.files == {} and own not in s.procs


def test_gone_processes_are_dropped(tmp_path):
    proc, clock = FakeProc(), Clock()
    s = sampler(tmp_path, proc, clock)
    proc.writes_[50] = 0
    s.sample()
    del proc.writes_[50]
    s.sample()
    assert 50 not in s.procs


def test_source_hands_holders_to_the_shared_attribution(tmp_path):
    proc, clock = FakeProc(), Clock()
    src = M.FsEventsSource([str(tmp_path)], proc=proc)
    src.sampler.clock = clock
    proc.writes_[50] = 0
    src.sampler.sample()
    files = [tmp_path / name for name in ("h.docx", "i.docx", "j.docx")]
    for f in files:
        f.write_bytes(os.urandom(8192))
        proc.writes_[50] += 8192
        proc.files_[50] = [(str(f), True)] if f != files[2] else []       # nobody saw the third
        clock.t += 0.05
        src.sampler.sample()
    paths = [str(f) for f in files]
    assert src.attribute(paths[:1]) == []         # one file shows nothing yet
    events = src.attribute(paths[1:])
    assert [(e.pid, e.path, e.encrypted, e.process) for e in events] == [
        (50, path, True, "proc50") for path in paths]


def test_unavailable_without_libproc(tmp_path):
    if sys.platform == "darwin":
        pytest.skip("libproc exists on macOS")
    assert M.libproc_or_none() is None
    assert not M.FsEventsSource([str(tmp_path)]).available()
    from core import runtime_sources as S
    assert S.best_source([str(tmp_path)], "fsevents") is None


# ------------------------------------------------------------------ real macOS
@mac
def test_libproc_layout_matches_this_kernel(tmp_path):
    lib = M.Libproc()
    me = os.getpid()
    assert me in lib.pids()
    before = lib.writes(me)
    assert before is not None
    w = tmp_path / "w.bin"
    r = tmp_path / "r.txt"
    r.write_text("read me")
    with open(w, "wb") as out, open(r, "rb"):
        out.write(os.urandom(1024 * 1024))
        out.flush()
        seen = {os.path.realpath(p): writing for p, writing in lib.files(me)}
    assert seen.get(os.path.realpath(w)) is True, seen
    assert seen.get(os.path.realpath(r)) is False, seen
    after = lib.writes(me)
    assert after is not None and after - before >= 1024 * 1024, (before, after)
    assert lib.cwd(me) == os.path.realpath(os.getcwd())
    name, exe = lib.name(me)
    assert "python" in name.lower() and os.path.isfile(exe)


SIM = Path(__file__).resolve().parents[1] / "tools" / "encryption_simulator.py"


def _victims(folder: Path, n: int) -> None:
    for i in range(n):
        (folder / f"doc_{i:04d}.txt").write_text(f"quarterly report {i}\n" * 400)
    (folder / ".aegis-simulator-ok").write_text("test files only")


def _run_guard(folder: Path, argv: List[str], source_cls=None, seconds: float = 60.0):
    """Start the guard on `folder`, run `argv`, return (stopped pids, child, guard)."""
    from core.containment import ancestors, contain_pids, process_table
    keep = ancestors(os.getpid(), process_table())
    stopped: list = []
    child = None

    def stopper(v):
        res = contain_pids([v.pid], keep=keep)
        stopped.extend(res.pids)
        return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                "pids": res.pids}

    src = (source_cls or M.FsEventsSource)([str(folder)])
    guard = RuntimeGuard(src, BehaviourTracker(), stopper,
                         may_stop=lambda pid: child is not None and pid == child.pid)
    assert guard.start(), f"{src.name} source did not start"
    time.sleep(1.5)                                # FSEvents stream and first baseline
    try:
        child = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and not stopped and child.poll() is None:
            time.sleep(0.02)
        time.sleep(0.5)
        return stopped, child, guard
    finally:
        guard.stop()
        if child is not None and child.poll() is None:
            child.kill()
        if child is not None:
            child.wait(timeout=30)


def _plain_left(folder: Path) -> int:
    return sum(1 for p in folder.glob("doc_*.txt") if p.read_bytes().startswith(b"quarterly"))


@mac
@pytest.mark.parametrize("args", [
    ["--hold", "0.04", "--delay", "0.01"],        # holds each file while writing it
    ["--hold", "0", "--delay", "0.01", "--walk"],  # fast, keeps the folder open
], ids=["holds-files", "fast-walk"])
def test_simulator_is_stopped(args):
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        _victims(folder, 200)
        stopped, child, guard = _run_guard(folder, [sys.executable, str(SIM), d, *args])
        info = (f"stopped={stopped}, verdicts={guard.verdicts}, "
                f"unattributed={guard.source.unattributed}, "
                f"samples={guard.source.sampler.samples}, "
                f"last sample {guard.source.sampler.last_cost * 1000:.1f} ms")
        assert stopped[:1] == [child.pid], info
        assert _plain_left(folder) > 0, "stopped only after every file was encrypted: " + info
        print(info)


BENIGN = r"""
import os, sys, time
d = sys.argv[1]
for i in range(150):
    with open(os.path.join(d, f"notes_{i:04d}.txt"), "w") as fh:
        fh.write(("meeting notes line %d\n" % i) * 300)
    os.replace(os.path.join(d, f"notes_{i:04d}.txt"), os.path.join(d, f"notes_{i:04d}.md"))
    time.sleep(0.005)
for i in range(0, 150, 3):
    p = os.path.join(d, f"notes_{i:04d}.md")
    with open(p, "a") as fh:
        fh.write("appended\n")
"""


@mac
def test_ordinary_writes_trip_nothing(tmp_path):
    folder = Path(tempfile.mkdtemp())
    try:
        (folder / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0" + os.urandom(65536))
        stopped, child, guard = _run_guard(folder, [sys.executable, "-c", BENIGN, str(folder)])
        assert child.returncode == 0
        assert stopped == [] and guard.verdicts == []
    finally:
        import shutil
        shutil.rmtree(folder, ignore_errors=True)
