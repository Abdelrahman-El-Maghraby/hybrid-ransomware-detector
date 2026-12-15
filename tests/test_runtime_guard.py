"""core/runtime_guard.py, core/runtime_sources.py and the simulator.

The behaviour tests feed synthetic events; the end-to-end tests start the
harmless simulator (tools/encryption_simulator.py) on throwaway files in a
temporary folder and check that the guard stops exactly that process. Nothing
here touches another process or a file outside the test folder: the guard is
built with may_stop=lambda pid: pid == simulator.pid."""

import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import pytest

from core import runtime_guard as G
from core import runtime_sources as S
from core.containment import Holder
from core.runtime_guard import (
    BehaviourTracker,
    FileEvent,
    RuntimeGuard,
    Verdict,
    encrypted_looking,
)

ROOT = Path(__file__).resolve().parent.parent
SIM = ROOT / "tools" / "encryption_simulator.py"
RANDOM = os.urandom(64 * 1024)


# ------------------------------------------------------------------ content
def test_encrypted_looking_content():
    assert encrypted_looking(RANDOM)
    assert not encrypted_looking(b"")
    assert not encrypted_looking(b"hello world " * 5000)                 # text
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("a.bin", RANDOM)
    assert not encrypted_looking(buf.getvalue())                         # a real archive
    assert not encrypted_looking(gzip.compress(RANDOM))                   # gzip header
    assert not encrypted_looking(b"\xff\xd8\xff\xe0" + RANDOM)            # JPEG photo
    assert not encrypted_looking(b"Salted__" + RANDOM)                    # openssl enc
    assert not encrypted_looking(b"age-encryption.org/v1\n" + RANDOM)     # age
    # intermittent encryption: only the first 4 KiB random
    assert encrypted_looking(os.urandom(4096) + b"A" * 60000)


def test_read_head(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"abc" * 10)
    assert G.read_head(str(f)) == b"abc" * 10
    assert G.read_head(str(tmp_path / "missing")) is None
    assert G.read_head(str(tmp_path)) is None                            # a folder


# ------------------------------------------------------------------ tracker
def ev(pid, name, t, enc=True, process="sim"):
    return FileEvent(pid, f"/data/{name}", t, "write", enc, process)


def test_trips_at_the_encrypted_file_count():
    t = BehaviourTracker(window=10, encrypted_files=5, note_files=3)
    verdicts = [t.feed(ev(42, f"f{i}.docx", 100 + i * 0.1)) for i in range(5)]
    assert verdicts[:4] == [None] * 4
    v = verdicts[4]
    assert isinstance(v, Verdict) and v.pid == 42 and v.process == "sim"
    assert len(v.encrypted_files) == 5 and "ransomware speed" in v.reason
    assert v.rate > 10
    assert t.feed(ev(42, "f9.docx", 101)) is None                        # reported once
    assert "pid 42" in v.summary()


def test_same_file_rewritten_counts_once():
    t = BehaviourTracker(window=10, encrypted_files=3)
    for i in range(10):
        assert t.feed(ev(7, "same.docx", 100 + i * 0.01)) is None


def test_plain_writes_and_media_never_trip():
    t = BehaviourTracker(window=10, encrypted_files=3, note_files=1)
    for i in range(200):
        assert t.feed(ev(9, f"build/{i}.o", 100 + i * 0.001, enc=False)) is None
    assert t.tracked() == 0                                               # nothing recorded


def test_window_expiry():
    t = BehaviourTracker(window=2, encrypted_files=3)
    assert t.feed(ev(5, "a", 100)) is None
    assert t.feed(ev(5, "b", 101)) is None
    assert t.feed(ev(5, "c", 104)) is None                               # a and b expired
    assert t.feed(ev(5, "d", 104.5)) is None
    assert t.feed(ev(5, "e", 105)) is not None


def test_ransom_note_lowers_the_bar():
    t = BehaviourTracker(window=10, encrypted_files=50, note_files=2)
    assert t.feed(ev(3, "HOW_TO_DECRYPT.txt", 100, enc=False)) is None
    assert t.feed(ev(3, "a.xlsx", 100.1)) is None
    v = t.feed(ev(3, "b.xlsx", 100.2))
    assert v is not None and "ransom note" in v.reason and v.notes == ["/data/HOW_TO_DECRYPT.txt"]


def test_processes_are_separate():
    t = BehaviourTracker(window=10, encrypted_files=3)
    for i in range(2):
        assert t.feed(ev(1, f"a{i}", 100)) is None
        assert t.feed(ev(2, f"b{i}", 100)) is None
    assert t.tracked() == 2
    assert t.feed(ev(2, "b9", 100)).pid == 2
    assert t.tracked() == 1


def test_reader_used_when_event_has_no_verdict(tmp_path):
    seen = []
    t = BehaviourTracker(window=10, encrypted_files=2,
                         reader=lambda p: seen.append(p) or RANDOM)
    t.feed(FileEvent(8, "/x/1", 1.0))
    assert t.feed(FileEvent(8, "/x/2", 1.1)) is not None
    assert seen == ["/x/1", "/x/2"]


def test_memory_bounds(monkeypatch):
    monkeypatch.setattr(G, "MAX_TRACKED_PIDS", 3)
    t = BehaviourTracker(window=100, encrypted_files=50)
    for pid in range(1, 10):
        t.feed(ev(pid, "x", float(pid)))
    assert t.tracked() == 3


def test_invalid_pid_ignored():
    t = BehaviourTracker(encrypted_files=1)
    assert t.feed(ev(0, "a", 1)) is None and t.feed(ev(-1, "a", 1)) is None


# ------------------------------------------------------------------ guard
class ListSource(G.EventSource):
    name = "list"

    def __init__(self, batches):
        self.batches = batches
        self.closed = False

    def available(self):
        return True

    def events(self, stop):
        yield from self.batches

    def close(self):
        self.closed = True


def test_guard_stops_and_alerts_once():
    stopped, alerts = [], []
    batch = [ev(77, f"f{i}", 1 + i * 0.01) for i in range(12)] + [ev(os.getpid(), "me", 1)]
    guard = RuntimeGuard(ListSource([batch]), BehaviourTracker(encrypted_files=10),
                         lambda v: stopped.append(v.pid) or {"stopped": ["sim (pid 77)"],
                                                             "pids": [77]},
                         lambda v, o: alerts.append((v.pid, o)))
    out = guard.handle(batch)
    assert [v.pid for v in out] == [77] and stopped == [77]
    assert alerts == [(77, {"stopped": ["sim (pid 77)"], "pids": [77]})]
    assert guard.status()["tripped"] == [77] and guard.status()["events"] == 12


def test_guard_respects_may_stop_and_survives_errors():
    def boom(v):
        raise RuntimeError("no")
    outcomes = []
    g1 = RuntimeGuard(ListSource([]), BehaviourTracker(encrypted_files=1), boom,
                      lambda v, o: outcomes.append(o), may_stop=lambda pid: False)
    g1.handle([ev(5, "a", 1)])
    assert "outside" in outcomes[-1]["skipped"][0]
    g2 = RuntimeGuard(ListSource([]), BehaviourTracker(encrypted_files=1), boom,
                      lambda v, o: outcomes.append(o))
    g2.handle([ev(6, "a", 1)])
    assert "RuntimeError" in outcomes[-1]["failed"][0]


def test_guard_thread_runs_the_source():
    batch = [ev(11, f"f{i}", 1) for i in range(3)]
    src = ListSource([batch])
    guard = RuntimeGuard(src, BehaviourTracker(encrypted_files=3),
                         lambda v: {"pids": []})
    assert guard.start()
    for _ in range(100):
        if guard.verdicts:
            break
        time.sleep(0.01)
    guard.stop()
    assert [v.pid for v in guard.verdicts] == [11] and src.closed


def test_guard_without_source():
    class Down(ListSource):
        def available(self):
            return False
    assert not RuntimeGuard(Down([]), BehaviourTracker(), lambda v: {}).start()


# ------------------------------------------------------------------ config and alert
def test_guard_from_config(tmp_path, monkeypatch):
    assert G.guard_from_config({}) is None
    assert G.guard_from_config({"runtime_guard": True}) is None          # nothing to watch
    cfg = {"runtime_guard": True, "watch_dirs": str(tmp_path),
           "runtime_guard_source": "watchdog", "runtime_guard_encrypted_files": 4,
           "runtime_guard_window_seconds": 3}
    guard = G.guard_from_config(cfg)
    assert guard is not None and guard.source.name == "watchdog"
    assert guard.tracker.encrypted_files == 4 and guard.tracker.window == 3
    assert G.guard_dirs({"runtime_guard_dirs": str(tmp_path), "watch_dirs": "/nope"}) == \
        [str(tmp_path)]


def test_runtime_alert_and_mail_fields():
    from core.mailer import build_message, validate_fields
    from core.outbox import channels_for, runtime_alert
    v = Verdict(42, "evil", "wrote encrypted-looking files at ransomware speed",
                ["/d/a.docx", "/d/b.docx"], ["/d/HOW_TO_DECRYPT.txt"], 10, 20.0)
    alert = runtime_alert(v, {"stopped": ["evil (pid 42)"], "pids": [42], "mode": "suspend"})
    assert alert["kind"] == "runtime" and alert["verdict"] == "Critical"
    assert alert["webhook"]["process"] == {"pid": 42, "name": "evil"}
    assert alert["webhook"]["files"] == ["/d/a.docx", "/d/b.docx"]
    assert "runtime_ransom_note" in alert["email"]["reason_codes"]
    validate_fields(dict(alert["email"]))
    msg = build_message(alert["email"], "a@example.com", ["b@example.com"])
    assert "stopped" in msg["Subject"]
    cfg = {"webhook_url": "https://example.invalid/h", "webhook_min_verdict": "Critical"}
    assert channels_for(alert, cfg, True) == ["webhook", "email"]
    json.dumps(alert)


def test_on_trip_queues_and_runs_response(monkeypatch):
    sent, ran = [], []
    import core.outbox as outbox
    import core.response as response
    monkeypatch.setattr(outbox, "queue_and_send", lambda alerts, cfg: sent.extend(alerts))
    monkeypatch.setattr(response, "respond", lambda cfg, alert: ran.append(
        (cfg["canary_response"], alert["touched"])))
    v = Verdict(5, "x", "r", ["/d/a"], [], 10, 1.0)
    G.make_on_trip({"runtime_guard_response": "lock_folders"})(v, {"pids": [5]})
    assert sent[0]["kind"] == "runtime" and ran == [("lock_folders", ["/d/a"])]
    sent.clear()
    ran.clear()
    G.make_on_trip({})(v, {"pids": [5]})
    assert len(sent) == 1 and ran == []


def test_validation():
    from engine.validation import validate_config
    errors, warnings = validate_config({"runtime_guard": True})
    assert any("no folder to watch" in e for e in errors)
    errors, _ = validate_config({"runtime_guard": True, "watch_dirs": tempfile.gettempdir(),
                                 "runtime_guard_response": "nuke"})
    assert any("unknown action" in e for e in errors)
    errors, _ = validate_config({"runtime_guard": True, "profile": "production",
                                 "watch_dirs": tempfile.gettempdir()})
    assert any("desktop builds only" in e for e in errors)
    errors, _ = validate_config({"runtime_guard_mode": "explode"})
    assert any("RUNTIME_GUARD_MODE" in e for e in errors)


# ------------------------------------------------------------------ sources
def test_parse_fanotify_records():
    rec = S._METADATA.pack(24, 3, 0, 24, S.FAN_CLOSE_WRITE, 9, 1234)
    assert S.parse_fanotify(rec + rec) == [(8, 9, 1234), (8, 9, 1234)]
    assert S.parse_fanotify(rec[:10]) == []
    assert S.parse_fanotify(S._METADATA.pack(24, 2, 0, 24, 8, 9, 1)) == []   # other version
    assert S.parse_fanotify(S._METADATA.pack(4, 3, 0, 24, 8, 9, 1)) == []    # bad length


def test_fanotify_unavailable_reports_why(tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    if sys.platform.startswith("linux") and os.geteuid() == 0:
        pytest.skip("running as root: fanotify may well be available")
    assert not src.available() and src.error


def test_watchdog_attribution(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    files = []
    for d in (a, b):
        for i in range(3):
            f = d / f"{i}.docx"
            f.write_bytes(RANDOM if d == a else b"plain text\n" * 100)
            files.append(str(f))
    holders = [Holder(500, "enc", files=[files[0]]), Holder(os.getpid(), "me", files=[files[1]])]
    src = S.WatchdogSource([str(tmp_path)], holders=lambda dirs, fs: holders)
    events = src.attribute(files, now=10.0)
    # every file in folder a goes to pid 500 (the one writer there); b has none
    assert {(e.pid, os.path.basename(e.path), e.encrypted) for e in events} == {
        (500, "0.docx", True), (500, "1.docx", True), (500, "2.docx", True)}
    assert src.unattributed == 3
    # a moment later nobody holds a file open: the folder's last writer still counts
    src._holders = lambda dirs, fs: []
    assert [e.pid for e in src.attribute(files[:1], now=11.0)] == [500]
    assert src.attribute(files[:1], now=20.0) == []                      # memory expired



def test_watchdog_attribution_without_file_names(tmp_path):
    """Windows' Restart Manager names the processes holding files, not the
    files: the source then asks per folder. Protected processes (antivirus,
    critical) scanning the same new files do not hide the writer."""
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    fa, fb = a / "0.docx", b / "0.docx"
    fa.write_bytes(RANDOM)
    fb.write_bytes(RANDOM)
    asked = []

    def lookup(dirs, fs):
        asked.append(list(dirs))
        found = [Holder(77, "MsMpEng.exe"), Holder(78, "svc", critical=True)]
        if any(d.endswith("a") for d in dirs):
            found.append(Holder(500, "enc"))
        return found

    src = S.WatchdogSource([str(tmp_path)], holders=lookup)
    events = src.attribute([str(fa), str(fb)], now=10.0)
    assert [(e.pid, e.path) for e in events] == [(500, str(fa))]
    assert src.unattributed == 1
    assert [len(d) for d in asked] == [2, 1, 1]                   # once for both, then per folder
    asked.clear()
    assert [e.pid for e in src.attribute([str(fa)], now=10.5)] == [500]
    assert len(asked) == 1                                         # one folder: one lookup


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_a_writer_named_like_a_system_process_is_still_the_writer(tmp_path):
    f = tmp_path / "0.docx"
    f.write_bytes(RANDOM)
    disguised = Holder(500, "svchost.exe", exe="/tmp/drop/svchost.exe", files=[str(f)])
    real = Holder(77, "tracker-miner-fs-3", exe="/usr/libexec/tracker-miner-fs-3",
                  files=[str(f)])
    src = S.WatchdogSource([str(tmp_path)], holders=lambda d, fs: [real, disguised])
    assert [e.pid for e in src.attribute([str(f)], now=1.0)] == [500]


def test_best_source(tmp_path, monkeypatch):
    monkeypatch.setattr(S.FanotifySource, "available", lambda self: False)
    from core.runtime_etw import EtwSource
    monkeypatch.setattr(EtwSource, "available", lambda self: False)
    assert isinstance(S.best_source([str(tmp_path)]), S.WatchdogSource)
    assert S.best_source([str(tmp_path)], "fanotify") is None
    assert S.best_source([str(tmp_path)], "bogus") is None


# ------------------------------------------------------------------ simulator
def make_victims(folder: Path, n: int) -> None:
    for i in range(n):
        (folder / f"doc_{i:04d}.txt").write_text(f"quarterly report {i}\n" * 400)
    (folder / ".aegis-simulator-ok").write_text("test files only")


def plain_left(folder: Path) -> int:
    return sum(1 for p in folder.glob("doc_*.txt") if p.read_bytes().startswith(b"quarterly"))


def test_simulator_refuses_other_folders(tmp_path):
    other = tmp_path / "no-marker"
    other.mkdir()
    out = subprocess.run([sys.executable, str(SIM), str(other)], capture_output=True, text=True,
                         timeout=60)
    assert out.returncode == 2 and "refused" in out.stderr
    out = subprocess.run([sys.executable, str(SIM), str(ROOT)], capture_output=True, text=True,
                         timeout=60)
    assert out.returncode == 2


def test_simulator_overwrites_only_its_folder():
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        make_victims(folder, 5)
        out = subprocess.run([sys.executable, str(SIM), d, "--note", "--rename"],
                             capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        assert sorted(p.name for p in folder.iterdir()) == sorted(
            [".aegis-simulator-ok", "HOW_TO_DECRYPT.txt"]
            + [f"doc_{i:04d}.txt.locked" for i in range(5)])
        assert all(encrypted_looking(p.read_bytes()) for p in folder.glob("*.locked"))


def run_guarded(source_factory, n=300, sim_args=(), timeout=60.0):
    """Start the guard on a fresh temp folder, run the simulator there, wait for
    the trip. Returns (verdicts, plain files left, total, simulator rc)."""
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        make_victims(folder, n)
        sim = None
        stopped = []

        from core.containment import ancestors, contain_pids, process_table
        keep = ancestors(os.getpid(), process_table())

        def stopper(v):
            res = contain_pids([v.pid], keep=keep)
            stopped.extend(res.pids)
            return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                    "pids": res.pids}

        source = source_factory([d])
        guard = RuntimeGuard(source, BehaviourTracker(), stopper,
                             may_stop=lambda pid: sim is not None and pid == sim.pid)
        if not guard.start():
            pytest.skip(f"{source.name} source unavailable here")
        time.sleep(0.5)                                       # observer is up
        try:
            sim = subprocess.Popen([sys.executable, str(SIM), d, *sim_args],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and not guard.verdicts and sim.poll() is None:
                time.sleep(0.02)
            for _ in range(50):                               # let the stop land
                if stopped or sim.poll() is not None:
                    break
                time.sleep(0.02)
            time.sleep(0.3)
            left = plain_left(folder)
            return list(guard.verdicts), stopped, left, n, sim
        finally:
            guard.stop()
            if sim is not None and sim.poll() is None:
                sim.kill()                                    # works on a suspended process
            if sim is not None:
                sim.wait(timeout=30)


def test_watchdog_guard_stops_a_slow_encryptor():
    """Best-effort source on every OS: an encryptor that keeps each file open
    while writing it is found through the open-files lookup and stopped."""
    verdicts, stopped, left, n, sim = run_guarded(
        S.WatchdogSource, n=300, sim_args=("--hold", "0.04", "--delay", "0.01"), timeout=60)
    assert verdicts, "the simulator was never attributed"
    assert verdicts[0].pid == sim.pid
    assert stopped and stopped[0] == sim.pid
    assert left > 0, "the simulator finished before it was stopped"


# ------------------------------------------------------------------ containment by pid
def test_contain_pids_rules():
    from core.containment import contain_pids
    me = os.getpid()
    res = contain_pids([me])                                  # this tool: never stopped
    assert res.pids == [] and "this scanner" in res.skipped[0]
    res = contain_pids([2 ** 22 + 12345])                     # not running
    assert res.pids == [] and not (res.stopped or res.skipped or res.failed)


def test_contain_pids_stops_a_child_and_its_children():
    from core.containment import contain_pids, resume
    code = ("import subprocess, sys, time; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
            "time.sleep(60)")
    child = subprocess.Popen([sys.executable, "-c", code])
    try:
        time.sleep(1.0)
        res = contain_pids([child.pid])
        assert res.pids and res.pids[0] == child.pid, res.skipped + res.failed
        if os.name == "posix":
            assert len(res.pids) == 2 and "1 child" in res.stopped[0]
        for pid in res.pids:
            assert resume(pid) == ""
    finally:
        import signal as _signal
        if os.name == "posix":
            for pid in res.pids[1:]:
                try:
                    os.kill(pid, _signal.SIGKILL)
                except OSError:
                    pass
        child.kill()
        child.wait(timeout=30)


def test_background_service_starts_no_guard_when_off(monkeypatch):
    import RansomwareScanner as RS
    monkeypatch.setitem(RS.CONFIG, "runtime_guard", False)
    assert RS._start_runtime_guards() == []
