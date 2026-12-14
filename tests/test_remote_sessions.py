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


def test_open_file_memory_attributes_by_file_then_by_lone_session_in_folder(tmp_path):
    m = R.OpenFileMemory(memory=3.0)
    a, b = str(tmp_path / "d" / "a.docx"), str(tmp_path / "d" / "b.docx")
    m.update([{"SessionId": 5, "ClientComputerName": "10.0.0.9", "ClientUserName": "x",
               "Path": a}], now=100.0)
    assert m.holder(a).session_id == "5"
    assert m.holder(b).client == "10.0.0.9"          # the only session in that folder
    m.update([{"SessionId": 6, "ClientComputerName": "10.0.0.8", "Path": b}], now=101.0)
    assert m.holder(str(tmp_path / "d" / "c.docx")) is None   # two sessions: no guess
    m.update([], now=200.0)                            # forgotten after the memory time
    assert m.holder(a) is None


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
    rows = [{"SessionId": 42, "ClientComputerName": "10.1.2.3", "ClientUserName": "mallory",
             "Path": str(share / "seed.docx")}]
    actors = R.SessionActors()
    src = R.SmbSessionSource([str(share)], poll_seconds=0.1, poll=lambda: rows, actors=actors)
    assert src.available()
    cut: List[Any] = []
    guard = RuntimeGuard(src, BehaviourTracker(window=30, encrypted_files=5),
                         stopper=lambda v: cut.append(v) or {"stopped": [], "pids": []})
    assert guard.start()
    try:
        time.sleep(0.5)
        for i in range(8):
            (share / f"doc{i}.docx.locked").write_bytes(os.urandom(65536))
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
