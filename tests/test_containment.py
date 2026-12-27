"""core/containment.py and the containment response actions. The real tests
start a harmless child process that keeps a file open in a temporary "canary"
folder, and check that exactly that process is found and stopped."""

import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import containment as C
from core import response
from core.containment import Holder, contain, descendants, protection_reason
from core.response import (
    ControlledFolderAccessAction,
    LockFoldersAction,
    StopWritersAction,
    canary_dirs,
    configured_actions,
    respond,
)
from tests.e2e_support import needs_no_env_file

ROOT = Path(__file__).resolve().parent.parent
POSIX = os.name == "posix"


class Recorder:
    def __init__(self, rc=0, stdout=""):
        self.calls, self.rc, self.stdout = [], rc, stdout

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, self.rc, self.stdout, "denied" if self.rc else "")


# ------------------------------------------------------------- process tree
TABLE = {1: (0, "init"), 50: (1, "bash"), 60: (50, "python"),        # 60 = this tool
         100: (1, "evil"), 101: (100, "evil-child"), 102: (101, "grandchild"), 200: (1, "other")}


def test_tree_helpers():
    assert descendants(100, TABLE) == [100, 101, 102]          # parents first
    assert descendants(999, TABLE) == [999]
    assert C.ancestors(60, TABLE) == {60, 50, 1}
    loop = {5: (6, "a"), 6: (5, "b")}
    assert C.ancestors(5, loop) == {5, 6}
    # a parent that has exited is not kept: its ID can be given to a new process
    assert C.ancestors(60, {60: (50, "python"), 1: (0, "init")}) == {60}
    assert C.ancestors(60, {}) == {60}
    assert C.ancestors(0, TABLE) == set()


def test_started_after_me_compares_numeric_start_times(monkeypatch):
    monkeypatch.setattr(C.os, "getpid", lambda: 60)
    starts = {60: "1000", 50: "900", 70: "1100", 80: None}
    monkeypatch.setattr(C, "process_start", lambda pid, system="", runner=None: starts[pid])
    assert C.started_after_me(70) is True
    assert not C.started_after_me(50)                       # a real parent: older
    assert not C.started_after_me(80)                       # unknown: never assumed
    starts.update({60: "Mon Dec 14 10:00:00 2026", 70: "Mon Dec 14 11:00:00 2026"})
    assert not C.started_after_me(70)                       # ps text (macOS): not compared


def test_contain_pids_stops_a_process_that_reused_a_parents_id(monkeypatch):
    """`keep` computed earlier (runtime guard) still holds parent 50; that parent
    exited and a newer process got ID 50. It is stopped, not spared."""
    monkeypatch.setattr(C.os, "getpid", lambda: 60)
    monkeypatch.setattr(C, "process_table", lambda s="": {60: (1, "python"), 50: (1, "evil")})
    starts = {60: "1000", 50: "1500"}
    monkeypatch.setattr(C, "process_start", lambda pid, system="", runner=None: starts.get(pid))
    monkeypatch.setattr(C, "_describe",
                        lambda pid, system, table, runner: Holder(pid, "evil", started=starts[pid]))
    sent = []
    monkeypatch.setattr(C, "signal_processes", lambda pids, t, s: sent.append(list(pids)) or [])
    res = C.contain_pids([50], system="Windows", keep={60, 50, 1})
    assert sent[0] == [50] and res.stopped
    starts[50] = "900"                                      # the real, older parent
    sent.clear()
    res = C.contain_pids([50], system="Windows", keep={60, 50, 1})
    assert not sent and "started it" in res.skipped[0]


def test_descendants_skips_older_processes_with_a_reused_parent_id():
    """Windows keeps a dead parent's ID in its children. When that ID is reused,
    the older processes are not children of the new process."""
    table = {100: (1, "evil"), 101: (100, "evil-child"), 102: (101, "grandchild"),
             300: (100, "old-orphan"), 301: (300, "its-child")}
    starts = {100: "1000", 101: "1100", 102: "1200", 300: "500", 301: "600"}
    assert descendants(100, table, starts.get) == [100, 101, 102]
    assert descendants(100, table) == [100, 101, 300, 102, 301]   # no start times
    starts[300] = None                                             # unknown: kept
    assert 300 in descendants(100, table, starts.get)
    starts[300] = "Mon Dec 14 10:00:00 2026"                       # not comparable: kept
    assert 300 in descendants(100, table, starts.get)


def test_contain_pids_on_windows_spares_processes_with_a_stale_parent_id(monkeypatch):
    """The VSS guard test stopped four unrelated processes on a Windows runner:
    their parent had exited and its ID was given to the stopped process."""
    monkeypatch.setattr(C.os, "getpid", lambda: 60)
    table = {60: (1, "python"), 50: (1, "evil"), 51: (50, "evil-child"),
             70: (50, "unrelated")}
    monkeypatch.setattr(C, "process_table", lambda s="": table)
    starts = {60: "100", 50: "1000", 51: "1100", 70: "400"}
    monkeypatch.setattr(C, "process_start", lambda pid, system="", runner=None: starts.get(pid))
    monkeypatch.setattr(C, "_describe",
                        lambda pid, system, table, runner: Holder(pid, "evil", started=starts[pid]))
    sent = []
    monkeypatch.setattr(C, "signal_processes", lambda pids, t, s: sent.append(list(pids)) or [])
    res = C.contain_pids([50], system="Windows", keep={60, 1})
    assert res.pids == [50, 51] and sent == [[50], [51]]
    sent.clear()                                            # Linux: orphans are re-parented
    res = C.contain_pids([50], system="Darwin", keep={60, 1})
    assert res.pids == [50, 51, 70]


def test_protection_rules():
    keep = {60, 50, 1}
    assert protection_reason(Holder(50, "bash"), keep).startswith("this scanner")
    assert protection_reason(Holder(4, "System"), set()) == "system process"
    assert "antivirus" in protection_reason(Holder(900, "MsMpEng.exe"), set())
    assert "antivirus" in protection_reason(
        Holder(900, "x", exe=r"C:\Windows\System32\SearchIndexer.exe"), set(), system="Windows")
    assert protection_reason(Holder(900, "Finder"), set())
    assert protection_reason(Holder(900, "mysync"), set(), extra_names=["MySync"])
    assert protection_reason(Holder(900, "x", critical=True), set()) == "critical to Windows"
    assert protection_reason(Holder(900, "x", uid=1001), set(), uid=1000) == "belongs to another user"
    assert protection_reason(Holder(900, "x", exe="/usr/sbin/cupsd", uid=0), set(),
                             uid=0) == "system binary"
    assert protection_reason(Holder(900, "x", exe="/tmp/x", uid=0), set(), uid=0) == ""
    assert protection_reason(Holder(900, "evil.exe", uid=1000), set(), uid=1000) == ""


# ------------------------------------------------------------- finding holders
def _fake_proc(tmp_path, pid, name, targets, flags="0100002", uid_dir=None):
    base = tmp_path / "proc" / str(pid)
    (base / "fd").mkdir(parents=True)
    (base / "fdinfo").mkdir()
    (base / "comm").write_text(name + "\n")
    (base / "stat").write_text(f"{pid} ({name} x) S 1 {pid} {pid} 0")
    for i, t in enumerate(targets):
        os.symlink(t, base / "fd" / str(i))
        (base / "fdinfo" / str(i)).write_text(f"pos:\t0\nflags:\t{flags}\nmnt_id:\t1\n")
    return base


@pytest.mark.skipif(not POSIX, reason="symlinks")
def test_linux_proc_parsing(tmp_path):
    canary = tmp_path / "Documents"
    canary.mkdir()
    _fake_proc(tmp_path, 300, "writer", [str(canary / "a.docx"), "/etc/hosts", "pipe:[1]"])
    _fake_proc(tmp_path, 301, "reader", [str(canary / "b.docx")], flags="0100000")
    _fake_proc(tmp_path, 302, "elsewhere", [str(tmp_path / "Documents2" / "c")])
    (tmp_path / "proc" / "self").mkdir()
    holders = C._linux_holders([str(canary)], proc=str(tmp_path / "proc"))
    assert [(h.pid, h.name, h.files) for h in holders] == [(300, "writer", [str(canary / "a.docx")])]
    table = C._linux_table(str(tmp_path / "proc"))
    assert table[300] == (1, "writer x")


def test_lsof_output_parsing():
    text = "\n".join(["p77", "cevil", "f3", "aw", "n/home/u/Docs/a.docx", "f4", "ar",
                      "n/home/u/Docs/b.docx", "p78", "cmds", "f5", "ar", "n/home/u/Docs/c",
                      "p79", "cother", "f1", "au", "n/home/u/Elsewhere/d", "junk"])
    holders = C._parse_lsof(text, [os.path.normcase("/home/u/Docs")])
    assert [(h.pid, h.name, h.files) for h in holders] == [(77, "evil", ["/home/u/Docs/a.docx"])]


@pytest.mark.skipif(not POSIX, reason="lsof is a macOS / Linux tool")
def test_lsof_command(monkeypatch):
    monkeypatch.setattr(C, "trusted_which", lambda n: "/usr/sbin/lsof")
    rec = Recorder(stdout="p9\ncx\nf1\nau\nn/d/f\n")
    holders = C.find_holders(["/d"], system="Darwin", runner=rec)
    assert rec.calls[0][:5] == ["/usr/sbin/lsof", "-nP", "-w", "-F", "pcan"]
    assert "+d" in rec.calls[0] and [h.pid for h in holders] == [9]


def test_ps_table():
    rec = Recorder(stdout="  1     0 /sbin/launchd\n 42     1 /Applications/X.app/Contents/MacOS/X\n"
                          "bad line\n")
    assert C._ps_table(rec) == {1: (0, "launchd"), 42: (1, "X")}


def test_find_holders_never_raises(monkeypatch):
    assert C.find_holders([]) == []

    def boom(*a):
        raise RuntimeError("x")
    monkeypatch.setattr(C, "_linux_holders", boom)
    assert C.find_holders(["/x"], system="Linux") == []
    monkeypatch.setattr(C, "_linux_table", boom)
    assert C.process_table("Linux") == {}


def test_candidate_files_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "MAX_FILES_PER_DIR", 3)
    for i in range(6):
        (tmp_path / f"f{i}").write_text("x")
    (tmp_path / "sub").mkdir()
    given, following, others = C._candidate_files([str(tmp_path), str(tmp_path / "missing")],
                                                  [str(tmp_path / "f5")])
    # three entries are read, in the order of the system: "f5" and "sub" may be two of them
    assert given == [str(tmp_path / "f5")] and 1 <= len(following + others) <= 3
    assert str(tmp_path / "sub") not in following + others


def test_a_look_goes_on_after_the_last_changed_file(tmp_path, monkeypatch):
    """An encryptor goes through a folder in the order of the names, and a look is short: the file
    it has open now is one of the next ones, not one of the first (CR-49)."""
    roots = [str(tmp_path / "1"), str(tmp_path / "2")]
    for root in roots:
        os.mkdir(root)
        for name in ("a", "B", "c", "D", "e"):
            Path(root, name).write_text("x")

    def asked(*files, folders=1):
        """(the given files, those next in line, the others), such as "1a 1B"."""
        return tuple(" ".join(os.path.relpath(p, tmp_path).replace(os.sep, "") for p in part)
                     for part in C._candidate_files(
                         [os.path.normcase(root) for root in roots[:folders]],
                         [os.path.join(tmp_path, f[0], f[1:]) for f in files]))

    monkeypatch.setattr(C, "FOLLOWING_FILES", 2)
    assert asked("1a", "1B") == ("1a 1B", "1c 1D", "1e")
    assert asked("1e", "1c") == ("1e 1c", "1D", "1a 1B")         # then from the top
    assert asked("1b2") == ("", "1c 1D", "1e 1a 1B")             # gone, or renamed since
    assert asked() == ("", "", "1a 1B 1c 1D 1e")                 # nothing changed here
    assert asked("1c", folders=2) == ("1c", "1D", "1e 1a 1B 2a 2B 2c 2D 2e")
    assert asked("1a", "2c", folders=2) == ("1a 2c", "1B 2D", "1c 1D 1e 2e 2a 2B")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX links")
def test_a_folder_reached_through_a_link_is_looked_at_too(tmp_path, monkeypatch):
    """/proc and lsof name files by their real path. A protected folder that is a link, as /tmp is
    on a Mac, matched nothing, and nobody was ever found there (CR-50)."""
    real, link = tmp_path / "real", tmp_path / "link"
    real.mkdir()
    link.symlink_to(real)
    asked = []
    monkeypatch.setattr(C, "_linux_holders", lambda roots: asked.append(roots) or [])
    monkeypatch.setattr(C, "_lsof_holders", lambda roots, runner: asked.append(roots) or [])
    for system in ("Linux", "Darwin"):
        assert C.find_holders([str(link)], system=system) == []
    assert asked == [[os.path.realpath(real)]] * 2


# ------------------------------------------------------------- contain()
def test_contain_stops_the_tree_and_spares_protected(monkeypatch):
    monkeypatch.setattr(C, "find_holders", lambda *a: [Holder(100, "evil"), Holder(200, "MsMpEng.exe"),
                                                       Holder(60, "python"), Holder(300, "gone")])
    monkeypatch.setattr(C, "process_table", lambda s: {**TABLE, 300: (1, "gone")})
    monkeypatch.setattr(C.os, "getpid", lambda: 60)
    sent = []

    def fake_signal(pids, terminate, system):
        sent.append((list(pids), terminate))
        return [f"pid {p}: denied" for p in pids] if pids == [300] else []
    monkeypatch.setattr(C, "signal_processes", fake_signal)
    res = contain(["/docs"], terminate=False, system="Linux")
    assert sent == [([100, 101, 102], False), ([300], False)]
    assert res.stopped == ["evil (pid 100) + 2 child process(es)"] and res.pids == [100, 101, 102]
    assert any("MsMpEng" in s for s in res.skipped) and any("python" in s for s in res.skipped)
    assert res.failed == ["gone (pid 300): pid 300: denied"] and not res.ok
    assert "suspended evil" in res.summary("suspended")
    assert C.ContainmentResult().summary("x").startswith("no process")


@pytest.mark.skipif(not POSIX, reason="POSIX signals")
def test_signal_processes(monkeypatch):
    calls = []

    def kill(pid, sig):
        calls.append((pid, sig))
        if pid == 2:
            raise ProcessLookupError
        if pid == 3:
            raise PermissionError("not permitted")
    monkeypatch.setattr(C.os, "kill", kill)
    assert C.signal_processes([1, 2, 3], terminate=False, system="Linux") == ["pid 3: not permitted"]
    assert calls[0] == (1, C.signal.SIGSTOP)
    C.signal_processes([1], terminate=True, system="Linux")
    assert calls[-1] == (1, C.signal.SIGKILL)
    assert C.resume(1, system="Linux") == "" and calls[-1] == (1, C.signal.SIGCONT)
    assert "not permitted" in C.resume(3, system="Linux")


def test_windows_helpers_off_windows():
    if sys.platform != "win32":
        assert C.signal_processes([12345], terminate=False, system="Windows")[0].startswith("pid 12345")
        assert C.resume(12345, system="Windows")
        assert C.process_table("Windows") == {}
        assert C.find_holders(["C:/x"], system="Windows") == []


# ------------------------------------------------------------- real processes
HOLD = ("import sys, time\nf = open(sys.argv[1], sys.argv[2])\nprint('ready', flush=True)\n"
        "time.sleep(120)\n")


def _child(path, mode="w"):
    p = subprocess.Popen([sys.executable, "-c", HOLD, str(path), mode], stdout=subprocess.PIPE,
                         text=True)
    assert p.stdout.readline().strip() == "ready"
    return p


def _state(pid):
    if sys.platform.startswith("linux"):
        raw = Path(f"/proc/{pid}/stat").read_text()
        return raw[raw.rfind(")") + 2]
    return subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True,
                          text=True).stdout.strip()[:1]


@pytest.mark.skipif(not (sys.platform.startswith("linux") or sys.platform == "darwin"),
                    reason="/proc or lsof")
def test_real_writer_is_suspended_and_reader_left_alone(tmp_path):
    docs = tmp_path / "Documents"
    docs.mkdir()
    (docs / "read.txt").write_text("x")
    writer, reader = _child(docs / "x.docx", "w"), _child(docs / "read.txt", "r")
    try:
        res = contain([str(docs)], system="")
        assert writer.pid in res.pids and reader.pid not in res.pids, res
        deadline = time.time() + 5
        while _state(writer.pid) != "T" and time.time() < deadline:
            time.sleep(0.1)
        assert _state(writer.pid) == "T"
        assert _state(reader.pid) != "T"
        assert C.resume(writer.pid) == ""
    finally:
        for p in (writer, reader):
            p.kill()
            p.wait()
            p.stdout.close()


@pytest.mark.skipif(sys.platform != "win32", reason="core/open_files.py")
def test_real_windows_holder_is_found_and_terminated(tmp_path):
    docs = tmp_path / "Documents"
    docs.mkdir()
    writer = _child(docs / "x.docx", "w")
    try:
        (holder,) = [h for h in C.find_holders([str(docs)]) if h.pid == writer.pid]
        (path,) = holder.files
        assert os.path.normcase(path) == os.path.normcase(docs / "x.docx")
        assert holder.seen[path].pid == writer.pid and holder.seen[path].same
        # the program file, which the protected list names; not a title such as "Python"
        assert holder.name.lower().startswith("python") and holder.name.lower().endswith(".exe")
        assert os.path.isfile(holder.exe) and not holder.critical
        assert holder.started == C.process_start(writer.pid)
        res = contain([str(docs)])
        assert writer.pid in res.pids, res
        assert C.resume(writer.pid) == ""
        res = contain([str(docs)], terminate=True)
        writer.wait(timeout=20)
    finally:
        writer.kill()
        writer.wait()
        writer.stdout.close()


WRITE = ("import sys, time\nf = open(sys.argv[1], 'a')\nprint('ready', flush=True)\n"
         "while True:\n    f.write('x')\n    f.flush()\n    time.sleep(0.05)\n")


@pytest.mark.skipif(not (POSIX or sys.platform == "win32"), reason="no holder lookup")
def test_a_suspended_writer_really_stops_writing_and_resumes(tmp_path):
    """The real effect, not only the pid list: while suspended the file stops
    growing; after resume it grows again (SIGSTOP / NtSuspendProcess)."""
    docs = tmp_path / "Documents"
    docs.mkdir()
    target = docs / "x.docx"
    writer = subprocess.Popen([sys.executable, "-c", WRITE, str(target)],
                              stdout=subprocess.PIPE, text=True)

    def grows(seconds):
        before = target.stat().st_size
        time.sleep(seconds)
        return target.stat().st_size > before

    try:
        assert writer.stdout.readline().strip() == "ready"
        assert grows(0.5)
        res = contain([str(docs)])
        assert writer.pid in res.pids, res
        time.sleep(0.3)                       # a write already under way may land
        assert not grows(1.5)
        assert C.resume(writer.pid) == ""
        assert grows(1.0)
    finally:
        writer.kill()
        writer.wait()
        writer.stdout.close()


# ------------------------------------------------------------- folder lock
@pytest.mark.skipif(sys.platform != "win32", reason="icacls")
def test_real_windows_lock_denies_writes_until_unlocked(tmp_path):
    docs = tmp_path / "Docs"
    docs.mkdir()
    existing = docs / "a.txt"
    existing.write_text("x")
    state = tmp_path / "state.json"
    try:
        locked, problems = C.lock_folders([str(docs)], state)
        assert locked == [str(docs)] and not problems, problems
        with pytest.raises(PermissionError):
            (docs / "new.txt").write_text("y")
        with pytest.raises(PermissionError):
            with open(existing, "a") as f:
                f.write("y")
    finally:
        restored, problems = C.unlock_folders(state)
    assert restored == 1 and not problems, problems
    (docs / "new.txt").write_text("y")
    with open(existing, "a") as f:
        f.write("y")
    assert existing.read_text() == "xy" and not state.exists()


@pytest.mark.skipif(not POSIX, reason="POSIX modes")
def test_lock_and_unlock_posix(tmp_path):
    docs = tmp_path / "Docs"
    (docs / "sub").mkdir(parents=True)
    f = docs / "sub" / "a.txt"
    f.write_text("x")
    f.chmod(0o640)
    state = tmp_path / "state.json"
    locked, problems = C.lock_folders([str(docs), str(tmp_path / "nope")], state, system="Linux")
    assert locked == [str(docs)] and "not a folder" in problems[0]
    assert stat.S_IMODE(f.stat().st_mode) == 0o440
    assert not stat.S_IMODE(docs.stat().st_mode) & 0o222
    if os.geteuid() != 0:                                  # root ignores permission bits
        with pytest.raises(PermissionError):
            f.write_text("encrypted")
    C.lock_folders([str(docs)], state, system="Linux")     # twice: originals are kept
    restored, problems = C.unlock_folders(state, system="Linux")
    assert not problems and restored >= 3 and not state.exists()
    assert stat.S_IMODE(f.stat().st_mode) == 0o640
    f.write_text("fine again")


def test_lock_and_unlock_windows_commands(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "trusted_which", lambda n: "C:/Windows/System32/icacls.exe")
    rec = Recorder()
    state = tmp_path / "state.json"
    locked, problems = C.lock_folders([str(tmp_path)], state, system="Windows", runner=rec)
    assert locked and not problems
    assert rec.calls[0][2:4] == ["/deny", "*S-1-1-0:(OI)(CI)(W,D,DC)"]
    restored, problems = C.unlock_folders(state, system="Windows", runner=rec)
    assert restored == 1 and rec.calls[-1][2:4] == ["/remove:d", "*S-1-1-0"]

    failing = Recorder(rc=5)
    locked, problems = C.lock_folders([str(tmp_path)], state, system="Windows", runner=failing)
    assert not locked and problems
    monkeypatch.setattr(C, "trusted_which", lambda n: None)
    locked, problems = C.lock_folders([str(tmp_path)], state, system="Windows", runner=rec)
    assert "icacls not found" in problems[0]


def test_state_file_problems(tmp_path):
    assert C._load_state(tmp_path / "missing.json") == {}
    (tmp_path / "bad.json").write_text("[1]")
    assert C._load_state(tmp_path / "bad.json") == {}
    C._save_state(tmp_path / "f" / "s.json", {"a": 1})
    assert C._load_state(tmp_path / "f" / "s.json") == {"a": 1}
    blocker = tmp_path / "file"
    blocker.write_text("x")
    C._save_state(blocker / "s.json", {})                  # logged, not raised


# ------------------------------------------------------------- response actions
ALERT = {"summary": "1 canary changed", "touched": ["/home/u/Docs/x.docx.lock"],
         "findings": [{"path": "/home/u/Docs/!000_a.docx", "status": "modified"}]}


def test_actions_run_containment_first():
    names = configured_actions({"canary_response": "script, network_off, lock_folders, "
                                                   "stop_writers, stop_writers"})
    assert names == ["stop_writers", "lock_folders", "network_off", "script"]


def test_canary_dirs():
    assert canary_dirs(ALERT) == [os.path.abspath("/home/u/Docs")]
    assert canary_dirs({}) == []


def test_stop_writers_action(monkeypatch):
    seen = {}

    def fake(dirs, files, terminate, extra_protected, system, runner, *, confirmed):
        seen.update(dirs=dirs, files=files, terminate=terminate, extra=extra_protected,
                    confirmed=confirmed)
        r = C.ContainmentResult(stopped=["evil (pid 9)"], pids=[9])
        return r
    monkeypatch.setattr(C, "contain", fake)
    alert = dict(ALERT)
    res = StopWritersAction({"canary_contain_exclude": "SyncApp"}, system="Linux").run(alert)
    assert res.ok and "suspended evil (pid 9)" in res.detail and "--resume-pid 9" in res.detail
    assert seen["terminate"] is False and seen["extra"] == ["SyncApp"]
    assert seen["confirmed"] == {}  # file-system events alone never authorise a stop
    assert "/home/u/Docs/x.docx.lock" in seen["files"] and alert["contained_pids"] == [9]
    res = StopWritersAction({"canary_contain_mode": "terminate"}, system="Linux").run(dict(ALERT))
    assert "killed" in res.detail and "--resume-pid" not in res.detail


def test_lock_folders_action(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(C, "lock_folders", lambda dirs, state, system, runner: (
        calls.append((dirs, state)) or (list(dirs), [])))
    cfg = {"canary_lock_dirs": f"{tmp_path};{tmp_path / 'b'}",
           "containment_state_file": str(tmp_path / "s.json")}
    res = LockFoldersAction(cfg).run(ALERT)
    assert res.ok and calls[0][0] == [str(tmp_path), str(tmp_path / "b")]
    assert "--unlock-folders" in res.detail
    res = LockFoldersAction({}).run(ALERT)                   # default: the canary folders
    assert calls[1][0] == canary_dirs(ALERT)
    monkeypatch.setattr(C, "lock_folders", lambda *a, **k: ([], ["x: denied"]))
    res = LockFoldersAction({}).run(ALERT)
    assert not res.ok and "denied" in res.detail


def test_controlled_folder_access_action(monkeypatch):
    assert not ControlledFolderAccessAction({}, system="Linux").run(ALERT).ok
    monkeypatch.setattr(response, "trusted_which", lambda n: None)
    assert "powershell" in ControlledFolderAccessAction({}, system="Windows").run(ALERT).detail
    monkeypatch.setattr(response, "trusted_which", lambda n: "C:/ps.exe")
    rec = Recorder()
    cfg = {"canary_lock_dirs": "C:/Users/u/Doc's"}
    res = ControlledFolderAccessAction(cfg, runner=rec, system="Windows").run(ALERT)
    assert res.ok and "EnableControlledFolderAccess Enabled" in rec.calls[0][-1]
    assert "'C:/Users/u/Doc''s'" in rec.calls[0][-1]
    res = ControlledFolderAccessAction(cfg, runner=Recorder(rc=1), system="Windows").run(ALERT)
    assert not res.ok and "admin" in res.detail


def test_respond_runs_the_new_actions(monkeypatch):
    monkeypatch.setattr(C, "contain", lambda *a, **k: C.ContainmentResult())
    [res] = respond({"canary_response": "stop_writers"}, dict(ALERT), system="Linux")
    assert res.ok and "no process" in res.detail


# ------------------------------------------------------------- CLI
@needs_no_env_file
def test_cli_resume_and_unlock(tmp_path):
    env = dict(os.environ, HOME=str(tmp_path), USERPROFILE=str(tmp_path),
               PYTHONIOENCODING="utf-8")
    run = dict(capture_output=True, encoding="utf-8", errors="replace", timeout=120,
               cwd=tmp_path, env=env)
    out = subprocess.run([sys.executable, str(ROOT / "RansomwareScanner.py"), "--unlock-folders"],
                         **run)
    assert out.returncode == 0 and "restored on 0" in out.stdout, out.stderr[-1500:]
    out = subprocess.run([sys.executable, str(ROOT / "RansomwareScanner.py"), "--resume-pid",
                          "999999"], **run)
    assert out.returncode == 1 and "pid 999999" in out.stdout


# ------------------------------------------------------------- watcher and scanner
def test_watcher_remembers_touched_paths():
    from core.canary_watch import CanaryWatcher

    class Mgr:
        def paths(self):
            return []
    w = CanaryWatcher(Mgr(), lambda: None, debounce=60)
    w.poke("/d/a.docx")
    w.poke("/d/b.docx.lock")
    w.poke()
    assert w.take_touched() == ["/d/a.docx", "/d/b.docx.lock"] and w.take_touched() == []
    w.stop()


def test_scanner_passes_touched_paths_to_the_response(tmp_path, monkeypatch):
    import RansomwareScanner as RS
    from tests.test_scanner_integration import _config
    seen = {}
    monkeypatch.setattr(response, "respond", lambda cfg, alert, **k: (
        seen.update(alert) or [response.ActionResult("stop_writers", True, "suspended evil")]))
    scanner = RS.RansomwareScanner(_config(tmp_path))
    entry = scanner.deploy_canaries([str(tmp_path / "scan")])[0]
    Path(entry["path"]).write_bytes(b"encrypted")
    report = scanner.check_canaries(notify=False, touched=[entry["path"] + ".lock"])
    assert report.triggered and seen["touched"] == [entry["path"] + ".lock"]
    identity = os.stat(entry["path"])
    assert seen["_verified_decoys"] == {entry["path"]: (identity.st_dev, identity.st_ino)}
    assert set(report.as_dict()["findings"][0]) == {"path", "status", "evidence"}
    alert = next(Path(scanner.report_dir).glob("canary_alert_*.txt")).read_text()
    assert "rapid containment" in alert and "[done] stop_writers: suspended evil" in alert


def test_only_processes_the_tripwire_suspended_can_be_resumed(tmp_path, monkeypatch, caplog):
    """A8-1: suspended pids are recorded with their program; resume refuses others,
    a pid now used by another program, and logs who resumed what."""
    import logging
    state = tmp_path / "containment.json"
    table = {9: (1, "evil"), 10: (9, "evil-child"), 11: (1, "bash")}
    monkeypatch.setattr(C, "process_table", lambda system="": table)
    resumed = []
    monkeypatch.setattr(C, "resume", lambda pid, system="": resumed.append(pid) or "")
    C.record_suspended(state, [9, 10], "Linux")
    table[10] = (1, "unrelated")                       # pid 10 ended and was reused
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner"):
        done, problems = C.resume_recorded(state, [9, 10, 11], who="analyst")
    assert done == [9] and resumed == [9]
    assert any("pid 10: now belongs to 'unrelated'" in p for p in problems)
    assert any("pid 11: not suspended by the tripwire" in p for p in problems)
    assert "RESUMED pid 9 (evil) suspended by the tripwire, by analyst" in caplog.text
    del table[10]                                      # gone: forgotten, not resumed
    done, problems = C.resume_recorded(state, None, who="analyst")
    assert done == [] and problems == ["pid 10: no longer running"]
    assert C.resume_recorded(state, None)[0] == [] and C._load_state(state)["suspended"] == {}


def test_stop_writers_records_what_it_suspended(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "contain", lambda *a, **k: C.ContainmentResult(stopped=["evil (pid 9)"],
                                                                          pids=[9]))
    monkeypatch.setattr(C, "process_table", lambda system="": {9: (1, "evil")})
    state = tmp_path / "containment.json"
    StopWritersAction({"containment_state_file": str(state)}, system="Linux").run(dict(ALERT))
    assert C._load_state(state)["suspended"] == {"9": "evil"}
    StopWritersAction({"containment_state_file": str(state), "canary_contain_mode": "terminate"},
                      system="Linux").run(dict(ALERT))
    assert C._load_state(state)["suspended"] == {"9": "evil"}     # killed ones are not added


# ------------------------------------------------------------- L-A5
def _docs(tmp_path):
    docs = tmp_path / "Docs"
    docs.mkdir()
    for i in range(5):
        (docs / f"f{i}.txt").write_text("x")
    return docs


def _writable(path):
    return bool(stat.S_IMODE(path.stat().st_mode) & 0o200)


@pytest.mark.skipif(not POSIX, reason="POSIX modes")
def test_nothing_is_locked_when_the_record_cannot_be_saved(tmp_path):
    """L-A5 (check 9): the record was saved after the permission change and a
    failed save was only logged, so --unlock-folders restored nothing."""
    docs = _docs(tmp_path)
    blocker = tmp_path / "file"
    blocker.write_text("x")
    locked, problems = C.lock_folders([str(docs)], blocker / "state.json", system="Linux")
    assert locked == [] and any("cannot be saved" in p for p in problems)
    assert all(_writable(p) for p in [docs, *docs.iterdir()])


@pytest.mark.skipif(not POSIX, reason="POSIX modes")
def test_a_crash_during_the_lock_can_still_be_undone(tmp_path, monkeypatch):
    docs = _docs(tmp_path)
    state = tmp_path / "state.json"
    real_chmod, calls = os.chmod, []

    def crash_after_two(path, mode):
        if len(calls) == 2:
            raise KeyboardInterrupt                      # killed in the middle
        calls.append(path)
        real_chmod(path, mode)

    monkeypatch.setattr(C.os, "chmod", crash_after_two)
    with pytest.raises(KeyboardInterrupt):
        C.lock_folders([str(docs)], state, system="Linux")
    monkeypatch.setattr(C.os, "chmod", real_chmod)
    restored, problems = C.unlock_folders(state, system="Linux")
    assert not problems and restored >= 2
    assert all(_writable(p) for p in [docs, *docs.iterdir()])


@pytest.mark.skipif(not POSIX, reason="POSIX modes")
def test_a_walk_cut_by_the_entry_cap_is_reported(tmp_path, monkeypatch):
    docs = _docs(tmp_path)
    monkeypatch.setattr(C, "MAX_LOCK_ENTRIES", 3)
    locked, problems = C.lock_folders([str(docs)], tmp_path / "state.json", system="Linux")
    assert locked == [str(docs)] and any("entries" in p and "writable" in p for p in problems)
    C.unlock_folders(tmp_path / "state.json", system="Linux")


# CR-36: a pid reused between finding a holder and stopping it
def test_a_holder_whose_pid_was_reused_is_skipped_not_stopped(monkeypatch):
    monkeypatch.setattr(C, "find_holders", lambda *a: [Holder(100, "evil", started="t1"),
                                                       Holder(300, "other", started="t3")])
    monkeypatch.setattr(C, "process_table", lambda s: {**TABLE, 300: (1, "other")})
    monkeypatch.setattr(C.os, "getpid", lambda: 60)
    now = {100: "t1", 300: "t3-new"}              # 300 ended; a new process has its pid
    monkeypatch.setattr(C, "process_start", lambda pid, system="", runner=None: now.get(pid))
    sent = []
    monkeypatch.setattr(C, "signal_processes", lambda pids, t, s: sent.append(list(pids)) or [])
    res = contain(["/docs"], terminate=True, system="Linux")
    assert sent == [[100, 101, 102]]
    assert res.pids == [100, 101, 102]
    assert res.skipped == ["other (pid 300): its pid now belongs to another process "
                           "(start time changed); not stopped"]


def test_holders_carry_their_start_time(tmp_path, monkeypatch):
    proc = tmp_path / "proc" / "300"
    proc.mkdir(parents=True)
    fields = ["S", "1"] + ["0"] * 17 + ["987654"] + ["0"] * 10   # field 22 is starttime
    (proc / "stat").write_text("300 (a (b) c) " + " ".join(fields) + "\n")
    assert C.process_start(300, "Linux", proc=str(tmp_path / "proc")) == "987654"
    assert C.process_start(301, "Linux", proc=str(tmp_path / "proc")) is None
    rec = Recorder(stdout="Tue Dec  8 21:14:03 2026\n")
    assert C.process_start(9, "Darwin", runner=rec) == "Tue Dec  8 21:14:03 2026"
    assert rec.calls[-1][-4:] == ["-o", "lstart=", "-p", "9"]
    assert C.process_start(9, "Darwin", runner=Recorder(stdout="")) is None
    monkeypatch.setattr(C, "_lsof_holders", lambda roots, runner: [Holder(9, "x")])
    monkeypatch.setattr(C, "process_start", lambda pid, system="", runner=None: "when")
    assert C.find_holders(["/d"], system="Darwin")[0].started == "when"


# ------------------------------------------- protected names are checked by location
@pytest.mark.parametrize("system,exe", [
    ("Windows", r"C:\Users\bob\AppData\Local\Temp\svchost.exe"),
    ("Windows", r"C:\Windows\Temp\explorer.exe"),
    ("Windows", r"C:\Windows\System32\..\..\Users\bob\svchost.exe"),
    ("Windows", r"\\?\D:\tools\MsMpEng.exe"),
    ("Linux", "/tmp/systemd"),
    ("Linux", "/home/bob/.cache/tracker-miner-fs-3"),
    ("Linux", "/usr/../tmp/init"),
    ("Darwin", "/Users/bob/Downloads/Finder"),
])
def test_a_borrowed_protected_name_is_not_protected(system, exe):
    """ATT&CK T1036.005: ransomware named like a system process outside the
    system folders is stopped like any other writer."""
    name = exe.replace("\\", "/").rsplit("/", 1)[-1]
    assert protection_reason(Holder(900, name, exe=exe, uid=1000), set(),
                             uid=1000, system=system) == ""


@pytest.mark.parametrize("exe", [
    r"C:\Windows\System32\Tasks\svchost.exe",
    r"C:\Windows\System32\spool\drivers\color\lsass.exe",
    r"C:\Windows\SysWOW64\Tasks\RuntimeBroker.exe",
    r"\\?\C:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\csrss.exe",
])
def test_a_protected_name_in_a_system32_subfolder_is_not_protected(exe, monkeypatch):
    """Some folders under System32 and SysWOW64 are writable by ordinary users
    (Tasks, spool\\drivers\\color, ...). The programs behind the protected names
    sit directly in those two folders, so a copy one level down is a disguise."""
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    name = exe.rsplit("\\", 1)[-1]
    assert protection_reason(Holder(900, name, exe=exe, uid=1000), set(),
                             uid=1000, system="Windows") == ""


@pytest.mark.parametrize("system,exe", [
    ("Windows", r"C:\Windows\System32\svchost.exe"),
    ("Windows", r"C:\WINDOWS\explorer.exe"),
    ("Windows", r"\\?\C:\Windows\SysWOW64\RuntimeBroker.exe"),
    ("Windows", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe"),
    ("Linux", "/usr/lib/systemd/systemd"),
    ("Linux", "/lib/systemd/systemd (deleted)"),
    ("Linux", "/usr/libexec/tracker-miner-fs-3"),
    ("Darwin", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
    ("Darwin", "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect"),
])
def test_the_real_system_programs_stay_protected(system, exe, monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("ProgramFiles", r"C:\Program Files")
    monkeypatch.setenv("ProgramData", r"C:\ProgramData")
    name = exe.replace("\\", "/").rsplit("/", 1)[-1].replace(" (deleted)", "")
    assert "protected" in protection_reason(Holder(900, name, exe=exe, uid=1000), set(),
                                            uid=1000, system=system)


def test_an_unknown_path_keeps_the_name_protected():
    """Stopping a real system process is worse than missing a disguised one."""
    for exe in ("", "svchost.exe"):
        assert protection_reason(Holder(900, "svchost.exe", exe=exe), set(),
                                 system="Windows")


def test_the_path_is_looked_up_when_the_list_gave_only_names(monkeypatch):
    seen = []

    def runner(cmd, **kw):
        seen.append(cmd)
        return SimpleNamespace(stdout="/Users/bob/Downloads/Finder\n", returncode=0)
    h = Holder(900, "Finder")
    assert protection_reason(h, set(), system="Darwin", runner=runner) == ""
    assert h.exe == "/Users/bob/Downloads/Finder" and seen and "comm=" in seen[0]
    monkeypatch.setattr(C, "_windows_image", lambda pid: r"C:\Windows\System32\lsass.exe")
    assert protection_reason(Holder(901, "lsass.exe"), set(), system="Windows", runner=runner)
    monkeypatch.setattr(C, "_windows_image", lambda pid: r"C:\Users\Public\lsass.exe")
    assert protection_reason(Holder(902, "lsass.exe"), set(), system="Windows", runner=runner) == ""


def test_names_the_user_added_protect_wherever_the_program_lives():
    assert protection_reason(Holder(900, "mysync", exe="/opt/mysync/mysync"), set(),
                             extra_names=["MySync"], system="Linux")


def test_contain_stops_a_writer_that_borrows_a_system_name(monkeypatch):
    monkeypatch.setattr(C, "find_holders", lambda *a: [
        Holder(100, "svchost.exe", exe="/tmp/x/svchost.exe"),
        Holder(200, "systemd", exe="/usr/lib/systemd/systemd")])
    monkeypatch.setattr(C, "process_table", lambda s: {100: (1, "svchost.exe"),
                                                         200: (1, "systemd"), 60: (1, "py")})
    monkeypatch.setattr(C.os, "getpid", lambda: 60)
    sent = []
    monkeypatch.setattr(C, "signal_processes", lambda pids, t, s: sent.append(list(pids)) or [])
    res = contain(["/docs"], system="Linux")
    assert sent == [[100]] and any("systemd" in s for s in res.skipped)


@pytest.mark.skipif(sys.platform != "darwin" and not (
    sys.platform.startswith("linux") and hasattr(os, "pidfd_open") and C._pidfd_send is not None),
    reason="identity-bound signals")
def test_stop_writers_with_own_writer_and_neighbour(tmp_path, monkeypatch):
    target, other = tmp_path / "changed", tmp_path / "draft"
    writer, editor = _child(target), _child(other)
    own = {writer.pid, editor.pid}
    lookup = C.find_holders
    monkeypatch.setattr(C, "find_holders", lambda *a: [h for h in lookup(*a) if h.pid in own])
    try:
        info = target.stat()
        alert = {"touched": [str(other)], "findings": [{"path": str(target), "status": "modified"}],
                 "_verified_decoys": {str(target): (info.st_dev, info.st_ino)}}
        result = StopWritersAction({}).run(alert)
        assert alert["contained_pids"] == [writer.pid], result.detail
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and _state(writer.pid) != "T":
            time.sleep(0.05)
        assert _state(writer.pid) == "T" and _state(editor.pid) != "T"
        assert C.resume(writer.pid) == ""
    finally:
        for child in (writer, editor):
            child.kill()
            child.wait(timeout=10)
            child.stdout.close()
