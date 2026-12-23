"""Remote encryption over SMB: session lookup, cut-off and the Windows session source.

These run everywhere with fake command runners and fake open-file lists; the
real servers are in tests/test_remote_samba.py (Linux, root) and
tests/test_remote_smb_windows.py (Windows, administrator)."""

from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace
from typing import Any, List

import pytest

from core import mailer, outbox
from core import remote_sessions as R
from core.runtime_guard import BehaviourTracker, RuntimeGuard, Verdict, make_stopper

SMBSTATUS = json.dumps({
    "sessions": {
        "3806072762": {"session_id": "3806072762",
                       "server_id": {"pid": "19549", "task_id": "0"},
                       "username": "alice", "remote_machine": "10.0.0.5",
                       "hostname": "ipv4:10.0.0.5:44570"},
        "11": {"session_id": "11", "server_id": {"pid": "20000"}, "username": "bob",
               "remote_machine": "fe80::1", "hostname": "ipv6:[fe80::1]:50000"},
    },
    "tcons": {}, "open_files": {}})


class FakeRun:
    def __init__(self, rc: int = 0, stdout: str = ""):
        self.calls: List[List[str]] = []
        self.rc, self.stdout = rc, stdout

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        return SimpleNamespace(returncode=self.rc, stdout=self.stdout, stderr="nope")


def test_parse_smbstatus_maps_the_smbd_child_to_its_client():
    (s,) = R.parse_smbstatus_json(SMBSTATUS, pid=19549)
    assert (s.client, s.user, s.session_id, s.server_pid) == ("10.0.0.5", "alice",
                                                              "3806072762", 19549)
    (v6,) = R.parse_smbstatus_json(SMBSTATUS, pid=20000)
    assert v6.client == "fe80::1"
    assert len(R.parse_smbstatus_json(SMBSTATUS)) == 2
    assert R.parse_smbstatus_json("not json") == []
    assert R.parse_smbstatus_json(json.dumps({"sessions": []})) == []


def test_samba_sessions_passes_the_config_file():
    run = FakeRun(stdout=SMBSTATUS)
    found = R.samba_sessions(19549, "/etc/x/smb.conf", runner=run)
    assert run.calls == [["smbstatus", "--json", "-s", "/etc/x/smb.conf"]]
    assert found and found[0].client == "10.0.0.5"
    assert R.samba_sessions(19549, runner=FakeRun(rc=1)) == []


def test_parse_windows_open_files_one_or_many():
    one = json.dumps({"SessionId": 77, "ClientComputerName": "[::1]",
                      "ClientUserName": "PC\\runner", "Path": "C:\\share\\a.docx"})
    rows = R.parse_smb_open_files(one)
    assert rows[0]["SessionId"] == 77
    assert len(R.parse_smb_open_files("[" + one + "," + one + "]")) == 2
    assert R.parse_smb_open_files("") == [] and R.parse_smb_open_files("[]") == []
    assert R.client_address("[::1]") == "::1"


READ, WRITE = 0x120089, 0x12019F           # access masks as Get-SmbOpenFile shows them


def rows(*opened):
    """(session, path, access mask) for each file that Windows calls open."""
    return [{"SessionId": sid, "ClientComputerName": f"10.0.0.{sid}", "ClientUserName": "x",
             "Path": str(path), "Permissions": access} for sid, path, access in opened]


def share_with(tmp_path, n):
    paths = [tmp_path / f"doc{i}.docx" for i in range(n)]
    for path in paths:
        path.write_bytes(b"minutes of the meeting\n" * 200)
    return paths, R.SmbSessionSource([str(tmp_path)], poll=list, actors=R.SessionActors())


def encrypt(paths, ending=""):
    out = []
    for path in paths:
        path.write_bytes(os.urandom(8192))
        out.append(str(path.rename(f"{path}{ending}")))
    return out


@pytest.mark.parametrize("ending", ["", ".locked"])
def test_the_session_that_had_two_encrypted_files_open_is_the_writer(tmp_path, ending):
    """The poll finds some of the files only; all that waited are that session's work."""
    paths, src = share_with(tmp_path, 9)
    src.seen(rows((5, paths[1], WRITE)), now=10.0)
    assert src.attribute(encrypt(paths[:4], ending), now=10.2) == []      # one file: no proof yet
    src.seen(rows((5, paths[5], WRITE), (6, paths[8], WRITE)), now=10.6)  # 6 has a document open
    events = src.attribute(encrypt(paths[4:7], ending), now=10.8)
    assert [os.path.basename(e.path) for e in events] == [p.name + ending for p in paths[:7]]
    assert {(e.pid, e.process, e.encrypted) for e in events} == {
        (R.REMOTE_ACTOR_BASE + 1, "SMB 10.0.0.5 x", True)}
    assert src.unattributed == 0


def test_a_file_renamed_before_windows_was_asked_is_known_by_its_old_name(tmp_path):
    paths, src = share_with(tmp_path, 3)
    renamed = encrypt(paths, ".id-1234.locked")
    src.seen(rows(*((5, p, WRITE) for p in paths)), now=10.0)             # those names are gone
    assert len(src.attribute(renamed, now=10.1)) == 3


def test_a_colleague_is_not_cut_off_for_somebody_elses_work(tmp_path):
    """CR-50: whoever had anything open in the folder was the writer. A document that is open and
    files that were only read show nothing; the encryptor may run on the server itself."""
    paths, src = share_with(tmp_path, 40)
    for i in range(8):
        batch = paths[4 * i:4 * i + 4]
        src.seen(rows((5, paths[39], WRITE), *((5, p, READ) for p in batch)), now=10 + 0.2 * i)
        assert src.attribute(encrypt(batch), now=10.1 + 0.2 * i) == []
    assert src.unattributed == 32


def test_after_one_session_was_cut_off_the_next_writer_is_somebody_else(tmp_path):
    paths, src = share_with(tmp_path, 24)
    cut = []
    guard = RuntimeGuard(src, BehaviourTracker(encrypted_files=3), lambda v: (
        cut.append(v.process) or {"stopped": [v.process], "pids": []}), may_stop=R.is_remote_actor)
    for i in range(6):
        batch, session = paths[4 * i:4 * i + 4], 5 if i < 3 else 6
        src.seen(rows(*((session, p, WRITE) for p in batch[:2])), now=10 + 0.2 * i)
        guard.handle(src.attribute(encrypt(batch), now=10.1 + 0.2 * i))
    assert cut == ["SMB 10.0.0.5 x", "SMB 10.0.0.6 x"]


def test_an_open_file_is_forgotten_after_three_seconds(tmp_path):
    paths, src = share_with(tmp_path, 3)
    src.seen(rows(*((5, p, WRITE) for p in paths)), now=10.0)
    src.seen([], now=13.5)
    assert src.attribute(encrypt(paths), now=13.6) == []


def test_session_actors_are_stable_and_above_real_pids():
    actors = R.SessionActors()
    s = R.RemoteSession("smb", "10.0.0.5", "alice", "9")
    a = actors.actor(s)
    assert a == actors.actor(R.RemoteSession("smb", "10.0.0.5", "alice", "9"))
    assert R.is_remote_actor(a) and not R.is_remote_actor(4) and not R.is_remote_actor(4_000_000)
    assert actors.session(a).user == "alice"
    assert actors.actor(R.RemoteSession("smb", "10.0.0.6", "", "9")) != a


def test_linux_cut_off_blocks_the_client_and_records_it(tmp_path, monkeypatch):
    run = FakeRun()
    killed = []
    monkeypatch.setattr(R, "samba_child", lambda pid: pid == 19549)
    monkeypatch.setattr(R.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    state = tmp_path / "state.json"
    cfg = {"remote_guard_ports": "4450", "containment_state_file": str(state)}
    s = R.RemoteSession("smb", "10.0.0.5", "alice", "38", 19549, files=["/srv/a.locked"])
    out = R.cut_off([s], cfg, system="Linux", runner=run)
    assert killed == [(19549, 9)]
    assert run.calls == [["iptables", "-I", "INPUT", "-s", "10.0.0.5", "-p", "tcp", "-m",
                          "multiport", "--dports", "4450", "-m", "comment", "--comment",
                          "aegis-remote", "-j", "DROP"]]
    assert out["mode"] == "remote_cut_off" and not out["failed"]
    assert out["remote"][0]["client"] == "10.0.0.5"
    assert json.loads(state.read_text())["remote_blocks"][0]["client"] == "10.0.0.5"
    done, problems = R.unblock_recorded(state, runner=run)
    assert done == ["10.0.0.5"] and not problems
    assert run.calls[-1][:3] == ["iptables", "-D", "INPUT"]
    assert json.loads(state.read_text())["remote_blocks"] == []


def test_never_an_smbd_main_daemon_or_unrelated_pid(monkeypatch):
    monkeypatch.setattr(R, "samba_child", lambda pid: False)
    s = R.RemoteSession("smb", "", "", "", 1234)
    assert "not an smbd child" in R.end_session(s, system="Linux")


def test_never_block_list_bad_addresses_and_ipv6(tmp_path):
    run = FakeRun()
    cfg = {"remote_guard_never_block": "10.0.0.1, 10.0.0.2"}
    rec, why = R.block_client("10.0.0.1", cfg, "Linux", run)
    assert rec is None and "NEVER_BLOCK" in why and not run.calls
    rec, why = R.block_client("10.0.0.5; rm -rf /", cfg, "Linux", run)
    assert rec is None and "not an IP" in why
    rec, _ = R.block_client("fe80::1", {}, "Linux", run)
    assert rec and run.calls[-1][0] == "ip6tables" and "445,139" in run.calls[-1]
    out = R.cut_off([R.RemoteSession("smb", "10.0.0.5", server_pid=1)],
                    {"remote_guard_block": False}, system="Linux", runner=run)
    assert not any("blocked" in x for x in out["stopped"])


def test_windows_cut_off_closes_the_session_and_adds_a_firewall_rule(tmp_path):
    run = FakeRun()
    s = R.RemoteSession("smb", "10.0.0.9", "PC\\runner", "77")
    out = R.cut_off([s], {"containment_state_file": str(tmp_path / "s.json")},
                    system="Windows", runner=run)
    scripts = [c[-1] for c in run.calls]
    assert scripts[0] == "Close-SmbSession -SessionId 77 -Force"
    assert "New-NetFirewallRule" in scripts[1] and "-RemoteAddress '10.0.0.9'" in scripts[1]
    assert "-LocalPort 445,139" in scripts[1]
    assert not out["failed"]
    assert "bad session id" in R.end_session(R.RemoteSession("smb", "x", session_id="7;x"),
                                             system="Windows", runner=run)
    done, _ = R.unblock_recorded(tmp_path / "s.json", runner=run)
    assert done == ["10.0.0.9"] and "Remove-NetFirewallRule" in run.calls[-1][-1]
    # loopback: Windows Firewall does not filter it, so only the session is ended
    out = R.cut_off([R.RemoteSession("smb", "::1", "PC\\runner", "78")], {},
                    system="Windows", runner=run)
    assert not any("New-NetFirewallRule" in c[-1] for c in run.calls[-1:])
    assert any("loopback" in x for x in out["skipped"]), out


def test_runtime_alert_names_the_remote_client_and_stays_valid():
    v = Verdict(R.REMOTE_ACTOR_BASE + 1, "SMB 10.0.0.5 alice", "wrote encrypted-looking files",
                ["/srv/a.locked"] * 3, [], 10.0, 3.0)
    alert = outbox.runtime_alert(v, {"stopped": ["ended SMB session 9"], "mode": "remote_cut_off",
                                     "remote": [{"protocol": "smb", "client": "10.0.0.5",
                                                 "user": "alice", "session_id": "9"}]})
    assert alert["webhook"]["remote"][0]["client"] == "10.0.0.5"
    assert "runtime_remote_session" in alert["email"]["reason_codes"]
    mailer.validate_fields(alert["email"])          # raises when a field is invalid
    plain = outbox.runtime_alert(v, {"stopped": []})
    assert "remote" not in plain["webhook"]


def test_stopper_routes_a_session_actor_to_the_cut_off(tmp_path, monkeypatch):
    seen: List[Any] = []
    monkeypatch.setattr("core.remote_sessions.cut_off",
                        lambda sessions, cfg, system="": seen.append(sessions) or {
                            "stopped": ["ended"], "skipped": [], "failed": [], "pids": [],
                            "mode": "remote_cut_off", "remote": []})
    actor = R.ACTORS.actor(R.RemoteSession("smb", "10.0.0.7", "eve", "123"))
    stop = make_stopper({"containment_state_file": str(tmp_path / "s.json")})
    out = stop(Verdict(actor, "SMB", "r", ["f1"], [], 10.0, 1.0))
    assert out["mode"] == "remote_cut_off"
    assert seen[0][0].client == "10.0.0.7" and seen[0][0].files == ["f1"]
    # an ordinary process still gets the process containment
    plain = stop(Verdict(999_999_999, "x", "r", ["f"], [], 10.0, 1.0))
    assert plain.get("mode") == "suspend"


def test_smb_session_source_trips_on_one_remote_session(tmp_path):
    """Watchdog sees the writes; the injected open-file list names one session."""
    share = tmp_path / "share"
    share.mkdir()
    written: List[str] = []

    def poll():                                    # Windows closes a remote file late
        return [{"SessionId": 42, "ClientComputerName": "10.1.2.3", "ClientUserName": "mallory",
                 "Path": path, "Permissions": WRITE} for path in written[-3:]]

    actors = R.SessionActors()
    src = R.SmbSessionSource([str(share)], poll_seconds=0.1, poll=poll, actors=actors)
    assert src.available()
    cut: List[Any] = []
    guard = RuntimeGuard(src, BehaviourTracker(window=30, encrypted_files=5),
                         stopper=lambda v: cut.append(v) or {"stopped": [], "pids": []})
    assert guard.start()
    try:
        time.sleep(0.5)
        for i in range(8):
            (share / f"doc{i}.docx.locked").write_bytes(os.urandom(65536))
            written.append(str(share / f"doc{i}.docx.locked"))
            time.sleep(0.05)
        deadline = time.time() + 15
        while not cut and time.time() < deadline:
            time.sleep(0.1)
    finally:
        guard.stop()
    assert cut, f"no trip (polls {src.polls}, unattributed {src.unattributed})"
    assert R.is_remote_actor(cut[0].pid)
    assert actors.session(cut[0].pid).client == "10.1.2.3"
    assert "mallory" in cut[0].process


def test_smb_session_source_is_windows_only_without_an_injected_poll(tmp_path):
    src = R.SmbSessionSource([str(tmp_path)])
    assert src.available() is (os.name == "nt")


def test_remote_guard_only_on_windows(tmp_path):
    from core.runtime_guard import remote_guard_from_config
    cfg = {"runtime_guard": True, "runtime_guard_dirs": str(tmp_path)}
    g = remote_guard_from_config(cfg)
    assert (g is not None) is (os.name == "nt")
    assert remote_guard_from_config(dict(cfg, remote_guard=False)) is None


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="Linux /proc")
def test_samba_child_needs_an_smbd_parent():
    assert R.samba_child(os.getpid()) is False
    assert R.samba_child(1) is False


def test_cli_unblock_remote_is_a_utility_mode():
    import RansomwareScanner as RS
    args = RS._build_parser().parse_args(["--unblock-remote"])
    assert args.unblock_remote and RS._is_utility_mode(args)
