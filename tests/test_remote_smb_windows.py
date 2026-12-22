"""Remote encryption through a real Windows SMB share (administrator, opt-in).

Runs only with AEGIS_SMB_TEST=1 on Windows (CI sets it on its throwaway
runners). The test shares a new temporary folder as a new share with a random
name, writes random bytes into it through \\\\localhost\\<share> (the "remote"
client is this test's own SMB session over loopback), and runs the SMB session
guard with real PowerShell (Get-SmbOpenFile). Expected: the guard trips on that
session, Close-SmbSession ends it and a firewall rule for the client address is
added; the test then removes the rule with the --unblock-remote code and
removes the share.

A second test has a document open through the share while files in the folder are
encrypted on this machine itself: that session must be left alone (CR-50).

Limits of this test: Windows does not filter loopback traffic, so it checks
that the rule exists, not that it blocks; and it is our own session that is
ended, which the SMB client may silently reopen.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, List

import pytest

from core import remote_sessions as R

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("AEGIS_SMB_TEST") != "1",
    reason="Windows SMB test: set AEGIS_SMB_TEST=1 on a throwaway Windows machine")


def _ps(script: str) -> subprocess.CompletedProcess:
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=60)


@pytest.fixture()
def share(tmp_path: Path):
    folder = tmp_path / "share"
    folder.mkdir()
    name = "aegis" + uuid.uuid4().hex[:10]
    res = _ps(f"New-SmbShare -Name '{name}' -Path '{folder}' -FullAccess Everyone | Out-Null")
    assert res.returncode == 0, res.stderr
    try:
        yield name, folder, tmp_path / "containment_state.json"
    finally:
        R.unblock_recorded(tmp_path / "containment_state.json")
        _ps(f"Remove-SmbShare -Name '{name}' -Force")


def _slow_write(path: str, size: int = 64 * 1024, chunks: int = 8, gap: float = 0.15) -> None:
    """Keep the file open long enough for Get-SmbOpenFile to see it."""
    with open(path, "wb") as f:
        for _ in range(chunks):
            f.write(os.urandom(size // chunks))
            f.flush()
            time.sleep(gap)


def test_smb_session_writing_encrypted_files_is_ended_and_blocked(share):
    from core.runtime_guard import BehaviourTracker, RuntimeGuard, make_stopper

    name, folder, state = share
    cfg = {"containment_state_file": str(state), "remote_guard_ports": "445"}
    trips: List[Any] = []
    src = R.SmbSessionSource([str(folder)], poll_seconds=0.3)
    assert src.available()
    guard = RuntimeGuard(src, BehaviourTracker(window=60, encrypted_files=4),
                         make_stopper(cfg), on_trip=lambda v, o: trips.append((v, o)),
                         may_stop=R.is_remote_actor)
    assert guard.start()
    try:
        time.sleep(2.0)                                # PowerShell loop warming up
        unc = rf"\\localhost\{name}"
        deadline = time.time() + 90
        i = 0
        while not trips and time.time() < deadline:
            try:
                _slow_write(os.path.join(unc, f"report{i}.docx.locked"))
            except OSError:
                pass                                   # the session was just ended
            i += 1
        assert trips, f"no trip after {i} writes ({src.polls} polls, " \
                      f"{src.unattributed} unattributed)"
        verdict, outcome = trips[0]
        assert R.is_remote_actor(verdict.pid)
        assert outcome["mode"] == "remote_cut_off", outcome
        assert not outcome["failed"], outcome
        (remote,) = outcome["remote"]
        client = remote["client"]
        assert client in ("::1", "127.0.0.1") or client.startswith("fe80"), remote
        assert any(s.startswith("ended SMB session") for s in outcome["stopped"]), outcome
        # The runner can only reach its own share over loopback, which Windows
        # Firewall does not filter: the block is skipped with that reason.
        assert any("loopback" in s for s in outcome["skipped"]), outcome
    finally:
        guard.stop()


def test_a_colleague_with_a_document_open_is_left_alone(share):
    """CR-50. The encryptor runs on the server itself. A colleague works on one document in the
    share and reads another: whoever had a file open there used to be cut off."""
    from core.open_files import state as file_state
    from core.runtime_guard import BehaviourTracker, RuntimeGuard

    name, folder, _state = share
    docs = [folder / f"report{i}.docx" for i in range(14)]
    for path in docs:
        path.write_bytes(b"minutes of the meeting\n" * 200)
    mine, other = (file_state(str(path)).file for path in docs[:2])
    trips: List[Any] = []
    src = R.SmbSessionSource([str(folder)], poll_seconds=0.3)
    guard = RuntimeGuard(src, BehaviourTracker(window=60, encrypted_files=4),
                         lambda v: trips.append(v) or {}, may_stop=R.is_remote_actor)
    assert guard.start()
    try:
        unc = rf"\\localhost\{name}"
        with open(os.path.join(unc, "report0.docx"), "r+b") as letter, \
                open(os.path.join(unc, "report1.docx"), "rb") as read_only:
            assert letter.read(7) == read_only.read(7) == b"minutes"
            deadline = time.time() + 60
            while mine not in src._opened and time.time() < deadline:
                time.sleep(0.1)
            assert mine in src._opened, "Windows never listed the document"
            assert other not in src._opened                # it is only read
            for path in docs[2:]:
                path.write_bytes(os.urandom(64 * 1024))
                time.sleep(0.1)
            time.sleep(2)
            assert mine in src._opened and other not in src._opened
    finally:
        guard.stop()
    assert trips == [] and src.unattributed == 12


def test_firewall_rule_for_a_remote_client_is_added_and_removed(tmp_path):
    """The block a non-loopback client gets, with an address from the
    documentation range (192.0.2.0/24) that no real client uses."""
    client = "192.0.2.77"
    cfg = {"remote_guard_ports": "445,139"}
    record, problem = R.block_client(client, cfg)
    assert record is not None, problem
    rule = record["rule"]
    try:
        shown = _ps(f"Get-NetFirewallRule -DisplayName '{rule}' | "
                    "Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress")
        assert shown.returncode == 0 and client in shown.stdout, shown.stdout
        state = tmp_path / "state.json"
        R.record_blocks(state, [record])
        done, problems = R.unblock_recorded(state)
        assert done == [client] and not problems, problems
        assert _ps(f"Get-NetFirewallRule -DisplayName '{rule}'").returncode != 0
    finally:
        _ps(f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue")
