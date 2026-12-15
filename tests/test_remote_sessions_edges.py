"""Error paths of the remote session layer (core/remote_sessions.py): malformed
smbstatus and Get-SmbOpenFile output, failing or missing commands, refused
firewall rules, bad state records, and the Windows session source's poll
loop. Every command goes through a fake runner; no firewall rule, session or
process is touched."""

from __future__ import annotations

import json
import logging
import subprocess
import threading
from types import SimpleNamespace
from typing import Any, List, Optional, cast

import pytest

from core import remote_sessions as R


class Run:
    """A command runner that answers each call in turn (a result or an error)."""

    def __init__(self, *answers: Any):
        self.answers = list(answers)
        self.calls: List[List[str]] = []

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        nxt = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt


def done(rc: int = 0, out: str = "", err: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


# ------------------------------------------------------------------ /proc helpers
def test_ppid_of_unreadable_or_odd_stat_is_zero(monkeypatch, tmp_path):
    assert R._ppid(2 ** 31 - 2) == 0
    stat = tmp_path / "stat"
    stat.write_text("123 (x) S notanumber")
    real_open = open
    monkeypatch.setattr("builtins.open",
                        lambda p, *a, **k: real_open(stat, *a, **k) if "/proc/" in str(p)
                        else real_open(p, *a, **k))
    assert R._ppid(123) == 0


# ------------------------------------------------------------------ Samba
def test_smbstatus_skips_odd_entries_and_bad_pids():
    text = json.dumps({"sessions": {
        "1": "not a session",
        "2": {"session_id": "2", "server_id": {"pid": "abc"}, "remote_machine": "10.0.0.9"},
        "3": {"server_id": None, "remote_machine": "host3", "hostname": "ipv4::1"},
    }})
    out = R.parse_smbstatus_json(text)
    assert [(s.session_id, s.server_pid, s.client) for s in out] == [
        ("2", 0, "10.0.0.9"), ("3", 0, "host3")]          # "ipv4::1" has no address
    assert R.parse_smbstatus_json(json.dumps([1, 2])) == []


@pytest.mark.parametrize("err", [FileNotFoundError("smbstatus"),
                                 subprocess.TimeoutExpired("smbstatus", 15)])
def test_smbstatus_that_cannot_run_gives_no_sessions(err, caplog):
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner.remote"):
        assert R.samba_sessions(5, runner=Run(err)) == []
    assert "smbstatus failed" in caplog.text


# ------------------------------------------------------------------ Windows lookups
def test_open_file_rows_from_bad_json_or_without_paths():
    assert R.parse_smb_open_files("{not json") == []
    assert R.parse_smb_open_files("  ") == []
    assert R.parse_smb_open_files(json.dumps([{"Path": ""}, 3, {"Path": "C:\\s\\a"}])) == [
        {"Path": "C:\\s\\a"}]


def test_windows_open_files_runs_powershell_and_survives_failure(caplog):
    run = Run(done(0, json.dumps({"Path": "C:\\s\\a", "SessionId": 7})))
    assert R.windows_open_files(runner=run) == [{"Path": "C:\\s\\a", "SessionId": 7}]
    assert run.calls[0][:4] == ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
    assert "Get-SmbOpenFile" in run.calls[0][4]
    assert R.windows_open_files(runner=Run(done(1, "[{\"Path\": \"x\"}]"))) == []
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner.remote"):
        assert R.windows_open_files(runner=Run(OSError("no powershell"))) == []
    assert "Get-SmbOpenFile failed: no powershell" in caplog.text


def test_client_address_strips_brackets():
    assert R.client_address(" [fe80::2] ") == "fe80::2"


def test_ports_ignore_bad_entries_and_fall_back():
    assert R.ports({"remote_guard_ports": "445, x, 0, 70000, 139"}) == [445, 139]
    assert R.ports({"remote_guard_ports": "nope"}) == [445, 139]
    assert R.ports({}) == [445, 139]


# ------------------------------------------------------------------ block_client
def test_linux_block_refused_by_iptables():
    rec, err = R.block_client("10.0.0.5", {}, system="Linux",
                              runner=Run(done(1, err="  Permission denied  ")))
    assert rec is None and err == "iptables failed: Permission denied"


def test_windows_block_refused_names_the_first_error_line():
    run = Run(done(1, err="\n\nNew-NetFirewallRule : Access is denied.\nAt line:1\n"))
    rec, err = R.block_client("10.0.0.5", {"remote_guard_ports": "445"}, system="Windows",
                              runner=run)
    assert rec is None
    assert err == "New-NetFirewallRule failed: New-NetFirewallRule : Access is denied."
    script = run.calls[0][4]
    assert "-LocalPort 445 -RemoteAddress '10.0.0.5'" in script
    assert f"-Group '{R.WINDOWS_RULE_GROUP}'" in script


def test_windows_never_blocks_loopback():
    run = Run(done(0))
    rec, err = R.block_client("127.0.0.1", {}, system="Windows", runner=run)
    assert rec is None and "loopback" in err
    assert run.calls == []


def test_block_when_the_tool_is_missing_or_the_system_unknown():
    rec, err = R.block_client("10.0.0.5", {}, system="Linux",
                              runner=Run(FileNotFoundError(2, "No such file", "iptables")))
    assert rec is None and err.startswith("FileNotFoundError: ")
    run = Run(done(0))
    rec, err = R.block_client("10.0.0.5", {}, system="Darwin", runner=run)
    assert (rec, err) == (None, "blocking is not supported on Darwin")
    assert run.calls == []


# ------------------------------------------------------------------ unblock
@pytest.mark.parametrize("record", [
    {"system": "Linux", "client": "not-an-ip"},
    {"system": "Windows", "rule": "Some other rule"},
    {"system": "Windows", "rule": R.WINDOWS_RULE_GROUP + " x'; Remove-Item C:\\ -Recurse; '"},
    {"system": "Plan9"},
])
def test_unblock_refuses_records_it_did_not_write(record):
    run = Run(done(0))
    assert R.unblock(record, runner=run).startswith("bad record ")
    assert run.calls == []


def test_unblock_windows_rule_and_its_failure():
    rec = {"system": "Windows", "rule": f"{R.WINDOWS_RULE_GROUP} 10.0.0.5"}
    ok = Run(done(0))
    assert R.unblock(rec, runner=ok) == ""
    assert ok.calls[0][4] == f"Remove-NetFirewallRule -DisplayName '{R.WINDOWS_RULE_GROUP} 10.0.0.5'"
    assert R.unblock(rec, runner=Run(done(1, err=" No rule \n"))) == "No rule"
    assert R.unblock(rec, runner=Run(subprocess.TimeoutExpired("powershell", 15))) \
        .startswith("TimeoutExpired: ")


def test_unblock_ipv6_uses_ip6tables():
    run = Run(done(0))
    rec = {"system": "Linux", "tool": "ip6tables", "client": "fe80::1", "ports": [445]}
    assert R.unblock(rec, runner=run) == ""
    assert run.calls[0][:3] == ["ip6tables", "-D", "INPUT"]


def test_unblock_recorded_keeps_what_failed(tmp_path):
    state = tmp_path / "state.json"
    good = {"system": "Linux", "tool": "iptables", "client": "10.0.0.5", "ports": [445]}
    bad = {"system": "Linux", "tool": "iptables", "client": "10.0.0.6", "ports": [445]}
    state.write_text(json.dumps({"remote_blocks": [good, "junk", bad], "other": 1}))
    run = Run(done(0), done(1, err="no such rule"))
    done_list, problems = R.unblock_recorded(state, runner=run)
    assert done_list == ["10.0.0.5"]
    assert problems == ["10.0.0.6: iptables: no such rule"]
    after = json.loads(state.read_text())
    assert after["remote_blocks"] == [bad] and after["other"] == 1


def test_state_file_that_is_not_an_object_is_treated_as_empty(tmp_path):
    state = tmp_path / "state.json"
    state.write_text("[1, 2]")
    assert R._load(state) == {}
    assert R._load(tmp_path / "missing.json") == {}


# ------------------------------------------------------------------ end_session
def test_end_session_on_windows_checks_the_session_id():
    run = Run(done(0))
    s = R.RemoteSession("smb", "10.0.0.5", session_id="12; Stop-Computer")
    assert R.end_session(s, system="Windows", runner=run).startswith("bad session id")
    assert run.calls == []
    s.session_id = "12"
    assert R.end_session(s, system="Windows", runner=run) == ""
    assert run.calls[0][4] == "Close-SmbSession -SessionId 12 -Force"
    assert R.end_session(s, system="Windows", runner=Run(done(1, err="gone\n"))) == "gone"
    assert R.end_session(s, system="Windows", runner=Run(OSError("no powershell"))) \
        == "OSError: no powershell"


def test_end_session_on_linux_kills_only_an_smbd_child(monkeypatch):
    killed: List[tuple] = []
    monkeypatch.setattr(R, "samba_child", lambda pid: pid == 321)
    monkeypatch.setattr(R.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    assert R.end_session(R.RemoteSession("smb", "c", server_pid=321), system="Linux") == ""
    assert killed == [(321, 9)]
    assert "not an smbd child" in R.end_session(R.RemoteSession("smb", "c", server_pid=5),
                                                system="Linux")

    def denied(pid, sig):
        raise PermissionError("not allowed")

    monkeypatch.setattr(R.os, "kill", denied)
    assert R.end_session(R.RemoteSession("smb", "c", server_pid=321), system="Linux") \
        == "PermissionError: not allowed"


def test_cut_off_without_blocking_records_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "samba_child", lambda pid: False)
    s = R.RemoteSession("smb", "10.0.0.5", server_pid=9)
    state = tmp_path / "state.json"
    out = R.cut_off([s], {"remote_guard_block": False, "containment_state_file": str(state)},
                    system="Linux", runner=Run(done(0)))
    assert out["stopped"] == [] and out["skipped"] == []
    assert out["failed"] == [f"{s.label()}: pid 9 is not an smbd child serving one client"]
    assert not state.exists()


# ------------------------------------------------------------------ open-file memory
def test_open_file_memory_ignores_rows_without_a_path_or_session():
    m = R.OpenFileMemory()
    m.update([{"Path": "C:\\s\\a", "SessionId": ""}, {"Path": "", "SessionId": "3"}], now=0.0)
    assert m.holder("C:\\s\\a") is None


def test_open_file_memory_forgets_old_opens_and_two_writers_in_a_folder():
    m = R.OpenFileMemory(memory=1.0)
    m.update([{"Path": "/s/a", "SessionId": "1", "ClientComputerName": "10.0.0.5"},
              {"Path": "/s/b", "SessionId": "2", "ClientComputerName": "10.0.0.6"}], now=0.0)
    assert m.holder("/s/c") is None                    # two sessions in /s: no guess
    m.update([], now=5.0)
    assert m.holder("/s/a") is None and m._dirs == {}


# ------------------------------------------------------------------ SmbSessionSource
def test_poll_loop_survives_a_failing_poll(tmp_path, caplog):
    calls = []

    def poll():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("Get-SmbOpenFile broke")
        src._halt.set()
        return [{"Path": str(tmp_path / "a"), "SessionId": "4", "ClientComputerName": "10.0.0.7"}]

    src = R.SmbSessionSource([str(tmp_path)], poll_seconds=0.1, poll=poll,
                             actors=R.SessionActors())
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner.remote"):
        src._poll_loop()
    assert "SMB open-file poll failed" in caplog.text
    assert src.polls == 1
    assert src.memory.holder(str(tmp_path / "a")).client == "10.0.0.7"


class FakePopen:
    made: List[FakePopen] = []

    def __init__(self, argv, **kw):
        self.argv, self.kw = argv, kw
        self.stdout = iter(self.lines)
        self.killed = False
        FakePopen.made.append(self)

    lines: List[str] = []

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: Optional[float] = None) -> int:
        return 0


def test_poll_loop_reads_the_powershell_child(tmp_path, monkeypatch):
    FakePopen.made = []
    FakePopen.lines = [json.dumps([{"Path": str(tmp_path / "a"), "SessionId": "5",
                                    "ClientComputerName": "10.0.0.8"}]) + "\n",
                       "not json\n"]
    monkeypatch.setattr(R.subprocess, "Popen", FakePopen)
    src = R.SmbSessionSource([str(tmp_path)], poll_seconds=0.25, actors=R.SessionActors())
    src._poll_loop()
    (p,) = FakePopen.made
    assert p.argv[:4] == ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
    assert "Start-Sleep -Milliseconds 250 }" in p.argv[4] and "}}" not in p.argv[4]
    assert src.polls == 2
    assert src.memory.holder(str(tmp_path / "a")).client == "10.0.0.8"
    src.close()
    assert p.killed and src._proc is None


def test_poll_loop_stops_reading_once_halted(tmp_path, monkeypatch):
    FakePopen.made = []
    FakePopen.lines = ["[]\n", "[]\n"]
    monkeypatch.setattr(R.subprocess, "Popen", FakePopen)
    src = R.SmbSessionSource([str(tmp_path)], actors=R.SessionActors())
    src._halt.set()
    src._poll_loop()
    assert src.polls == 0


def test_poll_loop_without_powershell(tmp_path, monkeypatch, caplog):
    def missing(*a, **k):
        raise FileNotFoundError("powershell")

    monkeypatch.setattr(R.subprocess, "Popen", missing)
    src = R.SmbSessionSource([str(tmp_path)], actors=R.SessionActors())
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner.remote"):
        src._poll_loop()
    assert "could not start PowerShell" in caplog.text
    assert src._proc is None


class HangingChild:
    """A PowerShell child that ignores the kill."""

    def __init__(self) -> None:
        self.killed = False

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: Optional[float] = None) -> int:
        raise subprocess.TimeoutExpired("powershell", timeout or 0)


def test_close_tolerates_a_child_that_will_not_exit(tmp_path):
    src = R.SmbSessionSource([str(tmp_path)], poll=list, actors=R.SessionActors())
    p = HangingChild()
    src._proc = cast(subprocess.Popen, p)
    src.close()
    assert p.killed and src._proc is None and src._halt.is_set()


def test_start_runs_the_poller_thread(tmp_path, monkeypatch):
    seen = threading.Event()

    def poll():
        seen.set()
        return []

    import core.runtime_sources as S
    monkeypatch.setattr(S.WatchdogSource, "_start", lambda self: None)
    src = R.SmbSessionSource([str(tmp_path)], poll_seconds=0.1, poll=poll,
                             actors=R.SessionActors())
    src._start()
    try:
        assert seen.wait(5)
        assert src._poller is not None and src._poller.name == "aegis-smb-sessions"
    finally:
        src.close()
        src._poller.join(5)
    assert not src._poller.is_alive()


def test_attribute_counts_writes_no_session_held(tmp_path):
    src = R.SmbSessionSource([str(tmp_path)], poll=list, actors=R.SessionActors())
    assert src.attribute([str(tmp_path / "a")]) == []
    assert src.unattributed == 1


# ------------------------------------------------------------------ sessions_for
def test_sessions_for_an_actor_that_was_forgotten(monkeypatch):
    monkeypatch.setattr(R, "ACTORS", R.SessionActors())
    assert R.sessions_for(R.REMOTE_ACTOR_BASE + 99, ["a"], {}) == []


def test_sessions_for_a_samba_child_with_no_listed_session(monkeypatch):
    monkeypatch.setattr(R.platform, "system", lambda: "Linux")
    monkeypatch.setattr(R, "samba_child", lambda pid: pid == 400)
    seen = {}

    def sessions(pid, conf, runner=None):
        seen["args"] = (pid, conf)
        return []

    monkeypatch.setattr(R, "samba_sessions", sessions)
    (s,) = R.sessions_for(400, ["/srv/a", "/srv/b"], {"samba_conf": "/etc/smb.conf"})
    assert seen["args"] == (400, "/etc/smb.conf")
    assert (s.server_pid, s.client, s.files) == (400, "", ["/srv/a", "/srv/b"])
    assert R.sessions_for(401, ["/srv/a"], {}) is None


def test_sessions_for_a_samba_child_names_its_files(monkeypatch):
    monkeypatch.setattr(R.platform, "system", lambda: "Linux")
    monkeypatch.setattr(R, "samba_child", lambda pid: True)
    monkeypatch.setattr(R, "samba_sessions",
                        lambda pid, conf, runner=None: [R.RemoteSession("smb", "10.0.0.5")])
    (s,) = R.sessions_for(400, ["/srv/a"], {})
    assert s.files == ["/srv/a"]
