"""core/runtime_es.py and the deploy/macos-es Endpoint Security helper.

Everywhere: EsSource reads a fake producer (a small Python script that prints
the helper's JSON lines), so the parsing, filtering, error and shutdown paths
run on every CI runner. The fake producer is the only process started; nothing
is stopped or watched outside the test folder.

macOS only: the helper, its system extension bundle and the host app are
built with deploy/macos-es/build.sh (ad-hoc signed, no entitlements). The
helper then runs for real and must say "not_entitled" on its first line and
exit 3, because no Apple entitlement exists here. Its JSON writer and folder
filter are checked through the es_events_test program built from the same C.
What only an entitled, notarized build can show (events from the kernel) is
not tested; docs/MACOS_ENDPOINT_SECURITY.md says how to get there.
"""

import json
import os
import plistlib
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path

import pytest

from core import runtime_es as E
from core import runtime_sources as S
from core.runtime_guard import BehaviourTracker, RuntimeGuard

ROOT = Path(__file__).resolve().parent.parent
ES_DIR = ROOT / "deploy" / "macos-es"
RANDOM = os.urandom(64 * 1024)


def producer(tmp_path, lines, linger=0.0, first=None):
    """A command that prints `first` (default ready) and `lines`, then waits."""
    script = tmp_path / "fake_es.py"
    head = first if first is not None else json.dumps({"type": "ready", "version": 1})
    script.write_text(textwrap.dedent(f"""
        import sys, time
        out = sys.stdout
        out.write({head!r} + "\\n"); out.flush()
        for line in {list(lines)!r}:
            out.write(line + "\\n"); out.flush()
        time.sleep({linger!r})
    """), encoding="utf-8")
    return [sys.executable, str(script)]


def line(kind, pid, path, process="evil", extra=None):
    msg = {"type": kind, "pid": pid, "process": process, "path": path}
    if extra is not None:
        msg["extra"] = extra
    return json.dumps(msg)


def drain(src, seconds=10.0):
    stop = threading.Event()
    out = []
    timer = threading.Timer(seconds, stop.set)
    timer.start()
    try:
        for batch in src.events(stop):
            out.extend(batch)
    finally:
        timer.cancel()
    return out


# ------------------------------------------------------------------ parsing
def test_events_are_parsed_and_filtered(tmp_path):
    root = os.path.realpath(tmp_path)
    inside, outside = os.path.join(root, "a.docx"), "/etc/passwd"
    lines = [
        line("write", 501, inside),
        line("write", 502, outside),                                 # outside the folder
        line("write", 503, root + "_old/x"),                         # sibling prefix
        line("rename", 504, os.path.join(root, "a.docx.locked"), extra=inside),
        line("exec", 505, "/usr/bin/tmutil", "tmutil", "tmutil deletelocalsnapshots /"),
        line("exec", 506, "/usr/bin/tmutil", "tmutil", "tmutil status"),
        line("exec", 507, "/usr/sbin/diskutil", "diskutil",
             "diskutil apfs deleteSnapshot disk3s5 -name x"),
        line("write", os.getpid(), inside),                           # our own writes
        "not json",
        json.dumps({"type": "write", "pid": True, "path": inside}),   # bool is not a pid
        json.dumps({"type": "write", "pid": -4, "path": inside}),
        json.dumps({"type": "write", "pid": 9, "path": 7}),
        json.dumps(["write", 9, inside]),
        line("mystery", 9, inside),
    ]
    src = E.EsSource([str(tmp_path)], command=producer(tmp_path, lines))
    assert src.available(), src.error
    got = drain(src)
    src.close()
    assert [(e.pid, e.kind, e.path) for e in got] == [
        (501, "write", inside),
        (504, "write", os.path.join(root, "a.docx.locked")),
        (505, "inhibit", "tmutil deletelocalsnapshots /"),
        (507, "inhibit", "diskutil apfs deleteSnapshot disk3s5 -name x"),
    ]
    assert got[0].process == "evil"
    assert src.skipped == len(lines) - 4


@pytest.mark.parametrize("code,detail", [
    ("not_entitled", "this build lacks the entitlement"),
    ("not_privileged", "Endpoint Security clients must run as root"),
    ("not_permitted", ""),
])
def test_a_helper_error_is_reported(tmp_path, code, detail):
    first = json.dumps({"type": "error", "code": code, "detail": detail})
    src = E.EsSource([str(tmp_path)], command=producer(tmp_path, [], first=first))
    assert not src.available()
    assert src.error.startswith(code) and detail in src.error
    assert src._proc is None                                       # reaped
    assert list(src.events(threading.Event())) == []


def test_unexpected_or_missing_first_line(tmp_path, monkeypatch):
    src = E.EsSource([str(tmp_path)], command=producer(tmp_path, [], first="hello"))
    assert not src.available() and "unexpected" in src.error
    monkeypatch.setattr(E, "READY_TIMEOUT", 0.5)
    silent = [sys.executable, "-c", "import time; time.sleep(30)"]
    src = E.EsSource([str(tmp_path)], command=silent)
    t0 = time.monotonic()
    assert not src.available() and "did not answer" in src.error
    assert time.monotonic() - t0 < 10
    gone = [sys.executable, "-c", "pass"]
    src = E.EsSource([str(tmp_path)], command=gone)
    assert not src.available() and "stopped" in src.error


def test_close_stops_a_running_helper(tmp_path):
    src = E.EsSource([str(tmp_path)], command=producer(tmp_path, [], linger=60))
    assert src.available()
    proc = src._proc
    stop = threading.Event()
    it = src.events(stop)
    threading.Timer(0.3, stop.set).start()
    assert list(it) == []
    src.close()
    assert proc.poll() is not None


def test_not_available_off_macos_without_a_helper(tmp_path, monkeypatch):
    monkeypatch.setattr(E.sys, "platform", "linux")
    src = E.EsSource([str(tmp_path)])
    assert not src.available() and "macOS only" in src.error
    monkeypatch.setattr(E.sys, "platform", "darwin")
    src = E.EsSource([str(tmp_path)], socket_path=str(tmp_path / "absent.sock"))
    assert not src.available() and "no Endpoint Security helper" in src.error
    assert E.EsSource([], command=["x"]).available() is False


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32",
                    reason="Unix sockets")
def test_system_extension_socket(tmp_path, monkeypatch):
    """The installed system extension serves the same lines on a socket."""
    monkeypatch.setattr(E.sys, "platform", "darwin")
    short = tempfile.mkdtemp(prefix="aes", dir="/tmp")    # macOS socket paths are short
    path = os.path.join(short, "es.sock")
    root = os.path.realpath(tmp_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.sendall((json.dumps({"type": "ready", "version": 1}) + "\n"
                          + line("write", 321, os.path.join(root, "b.xlsx")) + "\n").encode())
            time.sleep(0.5)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        src = E.EsSource([str(tmp_path)], socket_path=path)
        assert src.available(), src.error
        got = drain(src)
        src.close()
        assert [(e.pid, e.path) for e in got] == [(321, os.path.join(root, "b.xlsx"))]
    finally:
        server.close()
        shutil.rmtree(short, ignore_errors=True)


def test_recovery_inhibition_patterns():
    yes = ["tmutil delete /Volumes/Backup/x", "TMUTIL deletelocalsnapshots /",
           "tmutil thinlocalsnapshots / 999999999999 4", "tmutil disable",
           "diskutil apfs deleteSnapshot disk1s1 -uuid 1"]
    no = ["tmutil status", "tmutil listlocalsnapshots /", "tmutil enable",
          "diskutil list", "diskutil apfs listSnapshots disk1s1"]
    assert all(E.inhibits_macos_recovery(c) for c in yes)
    assert not any(E.inhibits_macos_recovery(c) for c in no)


def test_best_source_endpointsecurity(tmp_path, monkeypatch):
    monkeypatch.setattr(E, "SOCKET_PATH", str(tmp_path / "absent.sock"))
    assert S.best_source([str(tmp_path)], "endpointsecurity") is None
    if sys.platform != "darwin":
        # auto never tries Endpoint Security off macOS
        assert not isinstance(S.best_source([str(tmp_path)]), E.EsSource)


def test_guard_trips_on_endpoint_security_events(tmp_path):
    """The guard stops the writer the helper names (here a pid that is not
    stopped for real: the stopper only records it)."""
    root = os.path.realpath(tmp_path)
    paths = []
    for i in range(12):
        p = os.path.join(root, f"doc{i}.locked")
        with open(p, "wb") as fh:
            fh.write(RANDOM)
        paths.append(p)
    lines = [line("write", 4242, p) for p in paths]
    src = E.EsSource([str(tmp_path)], command=producer(tmp_path, lines, linger=1))
    stopped = []
    guard = RuntimeGuard(src, BehaviourTracker(encrypted_files=10),
                         lambda v: stopped.append(v.pid) or {"pids": [v.pid]},
                         may_stop=lambda pid: pid == 4242)
    assert guard.start()
    for _ in range(200):
        if guard.verdicts:
            break
        time.sleep(0.05)
    guard.stop()
    assert stopped == [4242]


# ------------------------------------------------------------------ macOS build
def _toolchain():
    return (sys.platform == "darwin" and shutil.which("clang") and shutil.which("swiftc")
            and shutil.which("codesign"))


@pytest.fixture(scope="module")
def built():
    if not _toolchain():
        pytest.skip("needs macOS with the Xcode command line tools")
    out = Path(tempfile.mkdtemp(prefix="aegis-es-"))
    run = subprocess.run(["bash", str(ES_DIR / "build.sh"), str(out)],
                         capture_output=True, text=True, timeout=600)
    assert run.returncode == 0, run.stdout + run.stderr
    yield out
    shutil.rmtree(out, ignore_errors=True)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS")
def test_json_writer_and_filter_in_c(built):
    run = subprocess.run([str(built / "es_events_test")], capture_output=True, text=True,
                         timeout=30)
    assert run.returncode == 0, run.stderr
    msgs = [json.loads(x) for x in run.stdout.splitlines()]
    assert msgs[0]["process"] == 'evil"name'
    assert msgs[0]["path"] == '/Users/me/Documents/q"u\\o\nte\x01�é.txt'
    assert msgs[1]["extra"] == "tmutil deletelocalsnapshots /"
    assert msgs[2] == {"type": "error", "code": "not_entitled", "detail": "no entitlement"}


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS")
def test_helper_reports_not_entitled(built, tmp_path):
    """Without Apple's entitlement the helper refuses cleanly. macOS checks for
    root before the entitlement, so a non-root CI runner sees not_privileged
    (exit 5) and root sees not_entitled (exit 3)."""
    helper = built / "aegis-es-helper"
    run = subprocess.run([str(helper), "--", str(tmp_path)], capture_output=True, text=True,
                         timeout=30)
    first = json.loads(run.stdout.splitlines()[0])
    expected = ("not_entitled", 3) if os.geteuid() == 0 else ("not_privileged", 5)
    assert first["type"] == "error" and first["code"] == expected[0], run.stdout
    assert run.returncode == expected[1]
    usage = subprocess.run([str(helper), "relative/path"], capture_output=True, text=True,
                           timeout=30)
    assert usage.returncode == 2 and json.loads(usage.stdout)["code"] == "usage"
    src = E.EsSource([str(tmp_path)], helper=str(helper),
                     socket_path=str(tmp_path / "absent.sock"))
    assert not src.available() and src.error.startswith(expected[0])


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS")
def test_bundles_are_laid_out_and_signed(built):
    app = built / "Aegis Sentinel ES.app"
    ext = app / "Contents/Library/SystemExtensions/com.aegissentinel.es.systemextension"
    with open(ext / "Contents/Info.plist", "rb") as fh:
        info = plistlib.load(fh)
    assert info["CFBundlePackageType"] == "SYSX"
    assert info["CFBundleIdentifier"] == "com.aegissentinel.es"
    assert (ext / "Contents/MacOS" / info["CFBundleExecutable"]).is_file()
    with open(app / "Contents/Info.plist", "rb") as fh:
        host = plistlib.load(fh)
    assert (app / "Contents/MacOS" / host["CFBundleExecutable"]).is_file()
    check = subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)],
                           capture_output=True, text=True, timeout=60)
    assert check.returncode == 0, check.stderr
    usage = subprocess.run([str(app / "Contents/MacOS/aegis-sentinel-es")],
                           capture_output=True, text=True, timeout=30)
    assert usage.returncode == 2 and "usage" in usage.stdout
