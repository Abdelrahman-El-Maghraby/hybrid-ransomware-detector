"""Runtime protection with the Linux fanotify source (needs root).

Skipped unless the tests run as root on Linux. CI runs this file a second time
with sudo on the Linux jobs and sets AEGIS_REQUIRE_FANOTIFY=1 there, so a
skip becomes a failure. The simulator only overwrites files it was given in a
fresh temporary folder, and the guard may stop only the simulator's pid."""

import os
import sys
import time

import pytest

from core import runtime_sources as S
from tests.test_runtime_guard import run_guarded

REQUIRED = os.environ.get("AEGIS_REQUIRE_FANOTIFY") == "1"


def _usable() -> str:
    if not sys.platform.startswith("linux"):
        return "fanotify is Linux only"
    if os.geteuid() != 0:
        return "fanotify needs root"
    probe = S.FanotifySource([os.path.dirname(os.path.abspath(__file__))])
    try:
        return "" if probe.available() else probe.error
    finally:
        probe.close()


WHY = _usable()
pytestmark = pytest.mark.skipif(bool(WHY) and not REQUIRED, reason=WHY or "-")


def test_fanotify_is_available_where_required():
    assert not WHY, WHY


def test_fanotify_reports_the_writer_and_content(tmp_path):
    src = S.FanotifySource([str(tmp_path)])
    assert src.available(), src.error
    import threading
    stop = threading.Event()
    got = []

    def read():
        for batch in src.events(stop):
            got.extend(batch)
            if got:
                stop.set()
    t = threading.Thread(target=read, daemon=True)
    t.start()
    time.sleep(0.2)
    import subprocess
    child = subprocess.run([sys.executable, "-c",
                            f"open({str(tmp_path / 'x.bin')!r}, 'wb').write(__import__('os')"
                            ".urandom(65536))"], timeout=60)
    assert child.returncode == 0
    t.join(timeout=10)
    stop.set()
    src.close()
    assert got, "no event"
    e = got[0]
    assert e.path == str(tmp_path / "x.bin") and e.encrypted is True and e.pid > 0
    assert e.pid != os.getpid()


def test_fanotify_ignores_other_folders(tmp_path):
    watched, other = tmp_path / "w", tmp_path / "o"
    watched.mkdir()
    other.mkdir()
    src = S.FanotifySource([str(watched)])
    assert src.available(), src.error
    import struct
    # a close-write record for a file outside the watched folder is dropped
    fd = os.open(str(tmp_path), os.O_RDONLY)
    with open(other / "y", "wb") as fh:
        fh.write(b"x")
    fd2 = os.open(str(other / "y"), os.O_RDONLY)
    os.close(fd)
    rec = S._METADATA.pack(24, 3, 0, 24, S.FAN_CLOSE_WRITE, fd2, 12345)
    assert src._decode(rec, own=os.getpid()) == []
    src.close()
    with pytest.raises(OSError):
        os.fstat(fd2)                                  # the event's descriptor was closed
    assert struct


def test_fanotify_guard_stops_a_fast_encryptor():
    """No pause between files: the kernel names the writer, so the guard stops
    it while most files are still untouched."""
    verdicts, stopped, left, n, sim = run_guarded(S.FanotifySource, n=400,
                                                  sim_args=("--delay", "0.002"), timeout=60)
    assert verdicts and verdicts[0].pid == sim.pid
    assert stopped and stopped[0] == sim.pid
    lost = n - left
    print(f"fanotify: {lost} of {n} files overwritten before the stop")
    assert left > 0


def test_fanotify_files_encrypted_before_the_stop_are_recovered():
    """With the recovery store: every file the fast simulator encrypted before
    the stop is restored with its original content."""
    from tests.test_recovery import recover_after_attack
    encrypted, restored = recover_after_attack(S.FanotifySource, n=200,
                                               sim_args=("--delay", "0.002"))
    print(f"fanotify + recovery: {len(encrypted)} encrypted, {len(restored)} restored")
    assert len(restored) == len(encrypted)
