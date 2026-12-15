"""Remote encryption through a real Samba server (Linux, root).

The test starts its own `smbd` on a free port with its own smb.conf in a new
temporary folder, and a "remote encryptor" simulator: `smbclient` uploading
random bytes as *.locked files through that server, a few per second. The
runtime guard watches the share with fanotify, sees the smbd child serving that
client write encrypted-looking files, and cuts the client off: that child is
killed (the main smbd keeps running) and 127.0.0.1 is blocked on the test's
port only. The block is then removed with the same code --unblock-remote uses.

Nothing else is touched: the guard may stop only children of the smbd this test
started, the iptables rule names the test's port, and teardown stops the test's
smbd and removes any rule it left. Skipped unless root, fanotify, smbd,
smbclient, smbstatus and iptables are all there; CI installs Samba and sets
AEGIS_REQUIRE_SAMBA=1 so a skip is a failure there.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from core import remote_sessions as R

REQUIRED = os.environ.get("AEGIS_REQUIRE_SAMBA") == "1"
TOOLS = ("smbd", "smbclient", "smbstatus", "iptables")


def _why() -> str:
    if not sys.platform.startswith("linux"):
        return "Samba remote test is Linux only"
    if os.geteuid() != 0:
        return "needs root (fanotify, iptables)"
    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        return "missing " + ", ".join(missing)
    from core.runtime_sources import FanotifySource
    probe = FanotifySource([os.getcwd()])
    try:
        return "" if probe.available() else probe.error
    finally:
        probe.close()


WHY = _why()
pytestmark = pytest.mark.skipif(bool(WHY) and not REQUIRED, reason=WHY or "-")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _reachable(port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


CONF = """[global]
  smb ports = {port}
  bind interfaces only = yes
  interfaces = lo
  lock directory = {d}/lock
  state directory = {d}/state
  private dir = {d}/priv
  pid directory = {d}/run
  ncalrpc dir = {d}/ncalrpc
  binddns dir = {d}/bind
  cache directory = {d}/cache
  log file = {d}/log/log.%m
  map to guest = Bad User
  server role = standalone server
  disable netbios = yes
  load printers = no
  printing = bsd
  printcap name = /dev/null
  disable spoolss = yes
[share]
  path = {d}/share
  read only = no
  guest ok = yes
  force user = root
"""


@pytest.fixture()
def samba(tmp_path: Path):
    d = tmp_path / "smb"
    for sub in ("share", "lock", "state", "priv", "run", "ncalrpc", "bind", "cache", "log"):
        (d / sub).mkdir(parents=True)
    port = _free_port()
    conf = d / "smb.conf"
    conf.write_text(CONF.format(port=port, d=d))
    log = open(d / "smbd.out", "wb")
    # Its own session (smbd signals its whole process group when it stops), made
    # here because smbd cannot make one when started as a session leader.
    proc = subprocess.Popen(["smbd", "--foreground", "--no-process-group", "-s", str(conf),
                             "--debug-stdout"],
                            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.time() + 20
    while not _reachable(port, 0.5) and time.time() < deadline:
        time.sleep(0.2)
    assert _reachable(port), (d / "smbd.out").read_text(errors="replace")[-2000:]
    info: Dict[str, Any] = {"dir": d, "conf": str(conf), "port": port, "proc": proc,
                            "state": tmp_path / "containment_state.json"}
    try:
        yield info
    finally:
        R.unblock_recorded(info["state"])
        rule = R.iptables_rule("127.0.0.1", [port])
        while subprocess.run(["iptables", "-D", "INPUT", *rule], capture_output=True).returncode == 0:
            pass
        proc.terminate()                  # our own smbd; it stops its children
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


class Encryptor:
    """The remote client: smbclient uploading random .locked files, one at a time."""

    def __init__(self, port: int, conf: str, src: Path, count: int = 80, gap: float = 0.15):
        self.proc = subprocess.Popen(
            ["smbclient", "//127.0.0.1/share", "-p", str(port), "-N", "-s", conf],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            text=True)
        src.mkdir(exist_ok=True)
        self.files = []
        for i in range(count):
            f = src / f"r{i}.bin"
            f.write_bytes(os.urandom(64 * 1024))
            self.files.append(f)
        self.gap = gap
        self.thread = threading.Thread(target=self._feed, daemon=True)
        self.thread.start()

    def _feed(self) -> None:
        assert self.proc.stdin is not None
        try:
            for i, f in enumerate(self.files):
                self.proc.stdin.write(f"put {f} report{i}.docx.locked\n")
                self.proc.stdin.flush()
                time.sleep(self.gap)
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)


def test_samba_is_usable_where_required():
    assert not WHY, WHY


def test_remote_encryptor_session_is_cut_off_and_blocked(samba):
    from core.runtime_guard import BehaviourTracker, RuntimeGuard, make_stopper
    from core.runtime_sources import FanotifySource

    share = samba["dir"] / "share"
    master = samba["proc"].pid
    cfg = {"remote_guard_ports": str(samba["port"]), "samba_conf": samba["conf"],
           "containment_state_file": str(samba["state"])}
    trips: List[Any] = []

    def ours(pid: int) -> bool:          # only children of the smbd this test started
        return R.samba_child(pid) and R._ppid(pid) == master

    src = FanotifySource([str(share)])
    assert src.available(), src.error
    guard = RuntimeGuard(src, BehaviourTracker(window=30, encrypted_files=5),
                         make_stopper(cfg), on_trip=lambda v, o: trips.append((v, o)),
                         may_stop=ours)
    assert guard.start()
    enc = Encryptor(samba["port"], samba["conf"], samba["dir"] / "src")
    try:
        deadline = time.time() + 60
        while not trips and time.time() < deadline:
            time.sleep(0.1)
        assert trips, "the guard did not trip"
        verdict, outcome = trips[0]
        writer = verdict.pid
        assert outcome["mode"] == "remote_cut_off", outcome
        (remote,) = outcome["remote"]
        assert remote["client"] == "127.0.0.1" and remote["server_pid"] == writer
        assert not outcome["failed"], outcome
        assert any("blocked 127.0.0.1" in s for s in outcome["stopped"]), outcome

        # The serving child is gone, the main smbd is not.
        time.sleep(1.0)
        assert not os.path.exists(f"/proc/{writer}") or not R.samba_child(writer)
        assert samba["proc"].poll() is None

        # The encryptor makes no more progress and cannot reconnect.
        written = len(list(share.glob("*.locked")))
        time.sleep(2.0)
        assert len(list(share.glob("*.locked"))) == written
        assert written < len(enc.files)
        assert not _reachable(samba["port"], 3.0)
        rule = R.iptables_rule("127.0.0.1", [samba["port"]])
        assert subprocess.run(["iptables", "-C", "INPUT", *rule]).returncode == 0
    finally:
        enc.stop()
        guard.stop()

    done, problems = R.unblock_recorded(samba["state"])
    assert done == ["127.0.0.1"] and not problems
    assert _reachable(samba["port"], 3.0)
