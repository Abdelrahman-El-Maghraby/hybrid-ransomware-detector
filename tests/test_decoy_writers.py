"""CR-80. The decoy response may signal only a verified writer of a changed decoy.

All process inspection and signals in this file are simulated, except in the last test,
which starts and stops its own two processes.
"""

import contextlib
import os
import platform
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core import containment as c
from core.response import StopWritersAction
from engine import helper_processes as helpers


@pytest.fixture
def scene(tmp_path, monkeypatch):
    target = tmp_path / "target"
    other = tmp_path / "draft"
    for path in (target, other):
        path.write_text("ordinary text", encoding="utf-8")
    target, other = str(target), str(other)
    uid = os.getuid() if hasattr(os, "getuid") else 1000
    holders = [c.Holder(51, "writer", files=[target], uid=uid, started="10"),
               c.Holder(52, "editor", files=[other], uid=uid, started="11")]
    table = {os.getpid(): (1, "guard"), 51: (1, "writer"), 52: (1, "editor"),
             53: (51, "unrelated child")}
    monkeypatch.setattr(c, "signal", SimpleNamespace(SIGSTOP=19, SIGKILL=9))
    seen = []
    monkeypatch.setattr(c, "find_holders", lambda *args: holders)
    monkeypatch.setattr(c, "process_table", lambda *args: table)
    monkeypatch.setattr(c, "process_start", lambda pid, *a: {51: "10", 52: "11"}.get(pid))
    monkeypatch.setattr(c, "_ps_uid", lambda *args: uid)
    monkeypatch.setattr(c, "process_exe", lambda *args: "/opt/ordinary")
    monkeypatch.setattr(c, "signal_processes", lambda pids, *a: seen.extend(pids) or [])
    opened, closed = [], []
    def pin(pid):
        opened.append(pid)
        return 100 + pid
    def send(fd, sig):
        assert fd >= 100 and fd - 100 in opened
        seen.append(fd - 100)
    # Do not patch os.close or os.kill globally.
    monkeypatch.setattr(c, "_pidfd_open", pin, raising=False)
    monkeypatch.setattr(c, "_pidfd_send", send, raising=False)
    monkeypatch.setattr(c, "_pidfd_close", closed.append, raising=False)
    mac = Mock()
    mac.read.side_effect = lambda pid: (pid + 100, 1, 1, 2, 1)
    mac.signal.side_effect = lambda pid, unique, sig, **kw: seen.append(pid) or True
    monkeypatch.setattr(helpers, "MacProcesses", lambda: mac)
    info = os.stat(target)
    alert = {"findings": [{"path": target, "status": "modified"}], "touched": [other],
             "_verified_decoys": {target: (info.st_dev, info.st_ino)}}
    return SimpleNamespace(alert=alert, target=target, other=other, seen=seen,
                           holders=holders, opened=opened, closed=closed, mac=mac, table=table)


def act(scene, system="Linux", **config):
    return StopWritersAction(config, system=system).run(scene.alert)


@pytest.mark.parametrize("system", ["Linux", "Darwin"])
@pytest.mark.parametrize("status", ["modified", "encrypted"])
def test_exact_decoy_and_no_bystanders(scene, system, status):
    scene.alert["findings"][0]["status"] = status
    result = act(scene, system)
    assert scene.seen == [51] and scene.alert["contained_pids"] == [51]
    assert "suspended writer" in result.detail
    if system == "Linux":
        assert scene.opened == [51] and scene.closed == [151]
    else:
        assert scene.mac.signal.call_args.args[:2] == (51, 151)
        assert scene.mac.signal.call_args.kwargs == {"version": 2}


@pytest.mark.parametrize("status", ["registry", "ransom_note", "renamed", "deleted", "unknown", ""])
def test_unconfirmed_paths_do_not_authorize_a_stop(scene, status):
    scene.alert["findings"][0]["status"] = status
    act(scene, canary_contain_mode="terminate")
    assert not scene.seen and not scene.opened


def test_windows_file_open_is_not_proof_of_writing(scene):
    result = act(scene, "Windows")
    assert scene.seen == [] and "alert only" in result.detail


@pytest.mark.parametrize("state", ["absent", "changed", "no table", "excluded", "missing",
                                   "linked", "unknown owner"])
def test_ambiguous_evidence_authorizes_nothing(scene, state):
    if state == "absent":
        scene.holders[0].started = None
    if state == "changed":
        scene.holders[0].started = "1"
    if state == "no table":
        scene.table.clear()
    if state == "missing":
        os.remove(scene.target)
    if state == "linked":
        os.remove(scene.target)
        try:
            os.symlink(scene.other, scene.target)
        except OSError:
            pytest.skip("host cannot create a link")
    if state == "unknown owner":
        scene.holders[0].uid = None
    act(scene, canary_contain_exclude="writer" if state == "excluded" else "")
    assert scene.seen == []


def test_every_writer_of_a_changed_decoy_is_stopped(scene):
    """Only handles open for writing count, so a second holder is a second suspect. A program that
    forked, or opened the decoy twice, had only to do that to be left running. (CR-120)"""
    scene.holders[1].files.append(scene.target)
    result = act(scene)
    assert sorted(scene.seen) == [51, 52] and result.ok


def test_each_of_two_writers_is_checked_by_itself(scene):
    scene.holders[1].files.append(scene.target)
    act(scene, canary_contain_exclude="editor")
    assert scene.seen == [51]


def test_no_numeric_signal_if_process_handle_fails(scene, monkeypatch):
    monkeypatch.setattr(c, "_pidfd_open", Mock(side_effect=PermissionError()), raising=False)
    result = act(scene)
    assert not scene.seen and not result.ok


def test_recheck_after_pinning_before_stop(scene, monkeypatch):
    def pin(pid):
        scene.holders[0].files.clear()
        return 151
    monkeypatch.setattr(c, "_pidfd_open", pin, raising=False)
    act(scene)
    assert not scene.seen and scene.closed == [151]


def test_declined_mac_identity_is_not_retried_by_number(scene):
    scene.mac.signal.side_effect = None
    scene.mac.signal.return_value = False
    result = act(scene, "Darwin")
    assert not scene.seen and not result.ok


@pytest.mark.parametrize("change", ["unverified", "replacement", "hardlink", "no signal API"])
def test_no_stop_on_stale_or_incomplete_evidence(scene, tmp_path, change, monkeypatch):
    if change == "unverified":
        del scene.alert["_verified_decoys"]
    elif change == "replacement":
        os.replace(scene.other, scene.target)
    elif change == "hardlink":
        os.link(scene.target, tmp_path / "another")
    else:
        monkeypatch.setattr(c, "_pidfd_send", None, raising=False)
    act(scene)
    assert not scene.seen


def test_handle_closes_when_stop_fails_and_no_pid_is_recorded(scene, monkeypatch):
    monkeypatch.setattr(c, "_pidfd_send", Mock(side_effect=PermissionError()), raising=False)
    result = act(scene)
    assert not result.ok and scene.closed == [151] and not scene.seen
    assert scene.alert["contained_pids"] == []


def test_decoy_identity_stays_inside_the_guard(scene, monkeypatch):
    from core import response
    monkeypatch.setattr(response, "_script_problem", lambda _: "")
    run = Mock(return_value=SimpleNamespace(returncode=0))
    response.ScriptAction({"canary_response_script": "/example"}, runner=run).run(scene.alert)
    assert "_verified_decoys" not in run.call_args.kwargs["input"]


def test_a_new_holder_has_no_inherited_write_mode():
    text = "p51\ncwriter\naw\nn/d/first\np52\ncreader\nn/d/second\n"
    assert [h.pid for h in c._parse_lsof(text, [os.path.normcase("/d")])] == [51]


def test_identity_changes_during_second_lookup(scene, monkeypatch):
    calls = []
    def holders(*args):
        calls.append(1)
        if len(calls) == 2:
            os.replace(scene.other, scene.target)
        return scene.holders
    monkeypatch.setattr(c, "find_holders", holders)
    act(scene)
    assert not scene.seen and scene.closed == [151]


@pytest.mark.parametrize("system", ["Linux", "Darwin"])
@pytest.mark.parametrize("still_holds_first", [False, True])
def test_recheck_requires_the_same_changed_decoy(scene, monkeypatch, system, still_holds_first):
    info = os.stat(scene.other)
    scene.alert["_verified_decoys"][scene.other] = (info.st_dev, info.st_ino)
    scene.alert["findings"].append({"path": scene.other, "status": "modified"})
    holder = scene.holders[0]
    after = [scene.other, scene.target] if still_holds_first else [scene.other]
    polls = iter(([scene.target], after))

    def lookup(*args):
        holder.files = next(polls)
        return [holder]

    monkeypatch.setattr(c, "find_holders", lookup)
    act(scene, system)
    assert scene.seen == ([51] if still_holds_first else [])


def test_one_identity_provider_error_does_not_block_the_other_writer(scene):
    info = os.stat(scene.other)
    scene.alert["_verified_decoys"][scene.other] = (info.st_dev, info.st_ino)
    scene.alert["findings"].append({"path": scene.other, "status": "modified"})

    def check_identity(pid):
        if pid == 51:
            raise RuntimeError("private diagnostic")
        return (pid + 100, 1, 1, 2, 1)

    scene.mac.read.side_effect = check_identity
    result = act(scene, "Darwin")
    assert scene.seen == [52] and "private diagnostic" not in result.detail


@pytest.mark.skipif(sys.platform == "win32", reason="no fork on Windows, and alert only there")
def test_a_real_writer_that_forked_is_stopped_twice(tmp_path):
    decoy = tmp_path / "decoy.csv"
    decoy.write_bytes(b"changed")
    code = ("import os, sys, time\nf = open(sys.argv[1], 'r+b')\nchild = os.fork()\n"
            "print(os.getpid(), flush=True)\ntime.sleep(60)\n")
    parent = subprocess.Popen([sys.executable, "-c", code, str(decoy)], stdout=subprocess.PIPE, text=True)
    pids = []
    try:
        pids = [int(parent.stdout.readline()) for _ in range(2)]
        info = decoy.stat()
        result = c.contain([str(tmp_path)], [str(decoy)], confirmed={str(decoy): (info.st_dev, info.st_ino)})
        if result.failed and platform.system() == "Linux" and not hasattr(os, "pidfd_open"):
            pytest.skip("no process handles here")
        assert sorted(result.pids) == sorted(pids), (result.skipped, result.failed)
    finally:
        for pid in {parent.pid, *pids}:
            with contextlib.suppress(OSError):
                os.kill(pid, 9)
        parent.wait()
        parent.stdout.close()
