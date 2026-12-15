"""core/tamper.py, core/service_install.py and core/winservice.py (tamper protection).

Unit tests use fake children and clocks. The real-process tests start only a
tiny worker stand-in of their own (python -c ... writing a heartbeat) and kill
or suspend only that process. Installing the real system service is tested in
tests/test_tamper_service.py, on CI runners only (AEGIS_SERVICE_TEST=1)."""

import json
import os
import plistlib
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from core import service_install as SI
from core import tamper as T
from core import winservice as W
from core.mailer import validate_fields

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ run marker
def test_first_start_is_not_a_tamper(tmp_path):
    assert T.RunMarker(tmp_path, "worker").begin() is None


def test_clean_stop_is_not_a_tamper(tmp_path):
    m = T.RunMarker(tmp_path, "worker")
    m.begin()
    m.end()
    assert T.RunMarker(tmp_path, "worker").begin() is None


def test_unclean_stop_of_a_dead_process_is_reported(tmp_path):
    (tmp_path / "service_worker.json").write_text(json.dumps(
        {"pid": 2 ** 22 + 12345, "heartbeat": 100.0, "clean": False, "role": "worker"}))
    previous = T.RunMarker(tmp_path, "worker").begin()
    assert previous is not None and previous["heartbeat"] == 100.0


def test_a_running_instance_is_not_a_tamper(tmp_path):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        started = T._process_started(child.pid)
        (tmp_path / "service_worker.json").write_text(json.dumps(
            {"pid": child.pid, "heartbeat": 1.0, "clean": False, "process_started": started}))
        assert T.RunMarker(tmp_path, "worker").begin() is None
    finally:
        child.kill()
        child.wait()


def test_reused_pid_still_counts_as_unclean(tmp_path):
    """The old run's pid now belongs to another process (other start time)."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        (tmp_path / "service_worker.json").write_text(json.dumps(
            {"pid": child.pid, "heartbeat": 1.0, "clean": False, "process_started": 1.0}))
        assert T.RunMarker(tmp_path, "worker").begin() is not None
    finally:
        child.kill()
        child.wait()


def test_heartbeat_age(tmp_path):
    now = [1000.0]
    m = T.RunMarker(tmp_path, "worker", clock=lambda: now[0])
    m.begin()
    now[0] = 1042.0
    assert m.heartbeat_age(os.getpid()) == 42.0
    assert m.heartbeat_age(os.getpid() + 1) is None
    m.beat()
    assert m.heartbeat_age() == 0.0


# ------------------------------------------------------------------ supervisor (fakes)
class FakeChild:
    def __init__(self, pid, code=None):
        self.pid, self.code, self.killed, self.terminated = pid, code, False, False

    def poll(self):
        return self.code

    def kill(self):
        self.killed = True
        self.code = -9

    def terminate(self):
        self.terminated = True
        self.code = 0

    def wait(self, timeout=None):
        return self.code


def _supervisor(tmp_path, children, **kw):
    alerts = []
    spawned = []

    def spawn(cmd, env):
        assert env[T.SUPERVISOR_ENV] == str(os.getpid())
        child = children.pop(0)
        spawned.append(child)
        return child

    sup = T.Supervisor(["worker"], tmp_path, lambda e, d: alerts.append((e, d)), spawn=spawn,
                       poll=0.01, heartbeat=60, **kw)
    return sup, alerts, spawned


def test_supervisor_restarts_a_worker_that_exits_and_alerts(tmp_path):
    children = [FakeChild(11, code=137), FakeChild(12, code=1), FakeChild(13)]
    sup, alerts, spawned = _supervisor(tmp_path, children, backoff=(0.01, 0.02),
                                       stall_seconds=3600)

    def stop_when_third_runs():
        while len(spawned) < 3:
            time.sleep(0.01)
        sup.stop()

    threading.Thread(target=stop_when_third_runs).start()
    assert sup.run() == 0
    assert [e for e, _ in alerts] == ["worker_exited", "worker_exited"]
    assert alerts[0][1]["exit_code"] == 137 and alerts[1][1]["restart_in"] == 0.02
    assert spawned[2].terminated                          # orderly stop of the last one
    assert json.loads((tmp_path / "service_supervisor.json").read_text())["clean"] is True


def test_supervisor_reports_its_own_unclean_previous_stop(tmp_path):
    (tmp_path / "service_supervisor.json").write_text(json.dumps(
        {"pid": 2 ** 22 + 999, "heartbeat": 5.0, "clean": False}))
    sup, alerts, _ = _supervisor(tmp_path, [FakeChild(21)], stall_seconds=3600)
    threading.Timer(0.1, sup.stop).start()
    sup.run()
    assert alerts[0][0] == "service_unclean_stop"


def test_supervisor_alerts_on_an_administrator_stop_only(tmp_path):
    sup, alerts, _ = _supervisor(tmp_path, [FakeChild(31)], stall_seconds=3600)
    sup.orderly_stop_reason = "service_manager_stop"
    threading.Timer(0.05, sup.stop).start()
    sup.run()
    assert [e for e, _ in alerts] == ["service_stopped"]
    sup2, alerts2, _ = _supervisor(tmp_path, [FakeChild(32)], stall_seconds=3600)
    sup2.orderly_stop_reason = "system_shutdown"
    threading.Timer(0.05, sup2.stop).start()
    sup2.run()
    assert alerts2 == []


def test_frozen_worker_is_resumed_then_killed(tmp_path):
    now = [0.0]
    resumed = []
    frozen = FakeChild(41)
    sup, alerts, spawned = _supervisor(
        tmp_path, [frozen, FakeChild(42)], clock=lambda: now[0], stall_seconds=10,
        backoff=(0.0,), resume=lambda pid: resumed.append(pid) or True)
    marker = T.RunMarker(tmp_path, "worker", clock=lambda: now[0])
    marker._state = {"pid": 41, "heartbeat": 0.0, "clean": False}
    marker._write()

    def drive():
        while not spawned:
            time.sleep(0.01)
        now[0] = 11.0                    # heartbeat 11 s old: frozen
        while not alerts:
            time.sleep(0.01)
        now[0] = 30.0                    # still frozen after another stall period
        while len(spawned) < 2:
            time.sleep(0.01)
        sup.stop()

    threading.Thread(target=drive).start()
    sup.run()
    assert resumed == [41]
    assert alerts[0][0] == "worker_frozen" and alerts[0][1]["resumed"] is True
    assert frozen.killed and alerts[1][0] == "worker_exited"


def test_worker_without_a_first_heartbeat_gets_the_startup_allowance(tmp_path):
    now = [0.0]
    slow = FakeChild(51)
    sup, alerts, spawned = _supervisor(
        tmp_path, [slow, FakeChild(52)], clock=lambda: now[0], stall_seconds=10,
        startup_seconds=60, backoff=(0.0,), resume=lambda pid: True)

    def drive():
        while not spawned:
            time.sleep(0.01)
        now[0] = 30.0                    # no heartbeat yet, inside the start-up allowance
        time.sleep(0.2)
        seen = list(alerts)
        now[0] = 61.0                    # past it: counted as frozen
        while not alerts:
            time.sleep(0.01)
        sup.stop()
        drive.seen = seen

    t = threading.Thread(target=drive)
    t.start()
    sup.run()
    t.join(5)
    assert drive.seen == []
    assert alerts[0][0] == "worker_frozen" and alerts[0][1]["pid"] == 51


def test_startup_allowance_defaults_to_the_stall_limit(tmp_path):
    sup = T.Supervisor(["worker"], tmp_path, lambda e, d: None, stall_seconds=7)
    assert sup.startup_seconds == 7
    assert T.Supervisor(["worker"], tmp_path, lambda e, d: None).startup_seconds == T.STALL_SECONDS


def test_worker_watch_reports_a_lost_supervisor():
    lost = threading.Event()
    T.SupervisorWatch(12345, lost.set, interval=0.01, alive=lambda pid: False).start()
    assert lost.wait(2)


def test_supervisor_from_env():
    assert T.supervisor_from_env({T.SUPERVISOR_ENV: "77"}) == 77
    assert T.supervisor_from_env({T.SUPERVISOR_ENV: "x"}) == 0
    assert T.supervisor_from_env({}) == 0


# ------------------------------------------------------------------ real processes (ours)
HEARTBEAT_CHILD = (
    "import sys, time; sys.path.insert(0, {root!r});"
    "from core.tamper import RunMarker;"
    "m = RunMarker({state!r}, 'worker'); m.begin()\n"
    "while True:\n m.beat(); time.sleep(0.1)\n")


def _child_command(state):
    return [sys.executable, "-c", HEARTBEAT_CHILD.format(root=str(ROOT), state=str(state))]


def _wait(cond, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_real_worker_killed_is_restarted_with_an_alert(tmp_path):
    alerts = []
    spawned = []

    def spawn(cmd, env):
        child = subprocess.Popen(cmd, env=env)
        spawned.append(child)
        return child

    sup = T.Supervisor(_child_command(tmp_path), tmp_path, lambda e, d: alerts.append((e, d)),
                       spawn=spawn, poll=0.05, heartbeat=0.2, backoff=(0.1,), stall_seconds=30)
    runner = threading.Thread(target=sup.run)
    runner.start()
    try:
        assert _wait(lambda: spawned and T.RunMarker(tmp_path, "worker")
                     .heartbeat_age(spawned[0].pid) is not None)
        spawned[0].kill()                                  # our own stand-in only
        assert _wait(lambda: len(spawned) >= 2 and spawned[1].poll() is None)
        assert alerts and alerts[0][0] == "worker_exited"
    finally:
        sup.stop()
        runner.join(30)
    assert all(c.poll() is not None for c in spawned)


@pytest.mark.skipif(sys.platform == "win32", reason="SIGSTOP is POSIX; Windows suspends "
                    "through psutil the same way (covered by the fake-child test)")
def test_real_worker_suspended_is_resumed(tmp_path):
    alerts = []
    spawned = []

    def spawn(cmd, env):
        child = subprocess.Popen(cmd, env=env)
        spawned.append(child)
        return child

    sup = T.Supervisor(_child_command(tmp_path), tmp_path, lambda e, d: alerts.append((e, d)),
                       spawn=spawn, poll=0.05, heartbeat=0.2, backoff=(0.1,), stall_seconds=1.0,
                       # a loaded macOS runner took over 2 s to start the stand-in, which
                       # was then killed as frozen before its first heartbeat
                       startup_seconds=30)
    runner = threading.Thread(target=sup.run)
    runner.start()
    try:
        marker = T.RunMarker(tmp_path, "worker")
        assert _wait(lambda: spawned and marker.heartbeat_age(spawned[0].pid) is not None)
        os.kill(spawned[0].pid, signal.SIGSTOP)            # our own stand-in only
        assert _wait(lambda: any(e == "worker_frozen" for e, _ in alerts))
        assert _wait(lambda: (marker.heartbeat_age(spawned[0].pid) or 99) < 0.9)
        assert len(spawned) == 1                           # resumed, not replaced
    finally:
        sup.stop()
        runner.join(30)


# ------------------------------------------------------------------ alerts
def test_tamper_alert_fits_the_mail_and_webhook_shapes():
    alert = T.tamper_alert("worker_exited", {"pid": 5, "exit_code": -9, "path": "a\nb"})
    assert alert["kind"] == "tamper" and validate_fields(alert["email"]) == alert["email"]
    assert alert["email"]["reason_codes"] == ["tamper_worker_exited"]
    assert alert["webhook"]["event"] == "worker_exited"
    assert "\n" not in alert["webhook"]["detail"]["path"]


def test_tamper_alert_goes_to_every_channel():
    from core.outbox import channels_for
    cfg = {"webhook_url": "https://example.invalid/h", "webhook_min_verdict": "Critical",
           "alert_email_min_verdict": "Critical"}
    assert channels_for(T.tamper_alert("worker_frozen", {}), cfg, True) == ["webhook", "email"]


def test_unknown_event_is_not_passed_through():
    assert T.tamper_alert("anything else", {})["webhook"]["event"] == "service_unclean_stop"


def test_mail_subject_and_intro_exist():
    from core.mailer import INTROS, KINDS, SUBJECTS
    assert "tamper" in KINDS and "tamper" in SUBJECTS and "tamper" in INTROS


# ------------------------------------------------------------------ own files
def test_fingerprint_changes_are_found(tmp_path):
    (tmp_path / "core").mkdir()
    (tmp_path / "RansomwareScanner.py").write_text("a")
    (tmp_path / "core" / "x.py").write_text("b")
    base = T.program_fingerprint(tmp_path)
    (tmp_path / "core" / "x.py").write_text("changed")
    (tmp_path / "core" / "y.py").write_text("new")
    (tmp_path / "RansomwareScanner.py").unlink()
    diff = T.compare_fingerprints(base, T.program_fingerprint(tmp_path))
    assert diff == {"changed": ["core/x.py"], "missing": ["RansomwareScanner.py"],
                    "added": ["core/y.py"]}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX owners and modes")
def test_user_writable_program_files_are_reported(tmp_path):
    f = tmp_path / "f.py"
    f.write_text("x")
    if os.geteuid() != 0:
        assert T.writable_by_others([f]) == [str(f)]       # owned by a non-root user
    os.chmod(f, 0o666)
    assert str(f) in T.writable_by_others([f])


# ------------------------------------------------------------------ service definitions
def test_parse_env():
    assert SI.parse_env(["A=1", "B_2=x=y", "C="]) == {"A": "1", "B_2": "x=y", "C": ""}
    for bad in ("noequals", "=v", "A B=1", "A=1\nB=2"):
        with pytest.raises(ValueError):
            SI.parse_env([bad])


def test_systemd_unit_restarts_always_and_quotes():
    unit = SI.systemd_unit(["/opt/py 3/python", "/opt/a%b/RansomwareScanner.py", "--service-run"],
                           {"RUNTIME_GUARD": "1", "WATCH": 'a "b"'})
    assert "Restart=always" in unit and "RestartSec=1" in unit
    assert "StartLimitIntervalSec=0" in unit and "KillMode=mixed" in unit
    assert 'ExecStart="/opt/py 3/python" "/opt/a%%b/RansomwareScanner.py" "--service-run"' in unit
    assert 'Environment="WATCH=a \\"b\\""' in unit
    assert "User=" not in unit                               # runs as root


def test_launchd_daemon_keeps_alive():
    body = plistlib.loads(SI.launchd_plist(["/p", "--service-run"], {"A": "1"}, "/l.log"))
    assert body["KeepAlive"] is True and body["RunAtLoad"] is True
    assert body["ProgramArguments"] == ["/p", "--service-run"]
    assert body["EnvironmentVariables"] == {"A": "1"}


def test_install_refuses_without_admin(monkeypatch):
    monkeypatch.setattr(SI, "is_admin", lambda: False)
    ok, detail = SI.install_service("py", "s.py", {}, "l")
    assert not ok and "administrator" in detail
    assert not SI.remove_service()[0]


def test_systemd_install_writes_the_unit(tmp_path, monkeypatch):
    ran = []
    monkeypatch.setattr(SI.shutil, "which", lambda name: "/bin/" + name)
    monkeypatch.setattr(SI, "_run", lambda cmd: ran.append(cmd) or (0, ""))
    ok, path = SI._install_systemd(["py", "--service-run"], {}, unit_dir=tmp_path)
    assert ok and Path(path).read_text().startswith("[Unit]")
    assert ["systemctl", "enable", "--now", SI.SYSTEMD_UNIT] in ran
    assert SI._remove_systemd(unit_dir=tmp_path)[0] and not Path(path).exists()


def test_service_sddl_gives_users_no_stop_or_delete_right():
    assert W.risky_aces(W.SERVICE_SDDL) == []
    # the SYSTEM and Administrators aces do (they are not ordinary users)
    assert "WP" in W.SERVICE_SDDL and "SD" in W.SERVICE_SDDL
    # a descriptor that lets interactive users stop it is flagged
    assert W.risky_aces("D:(A;;CCLCSWRPWPLORC;;;IU)") == ["A;;CCLCSWRPWPLORC;;;IU"]
    assert W.risky_aces("D:(A;;0xf01ff;;;AU)") == ["A;;0xf01ff;;;AU"]


def test_windows_command_line_quotes():
    assert W.command_line([r"C:\Program Files\Aegis\a.exe", "--service-run"]) == \
        r'"C:\Program Files\Aegis\a.exe" --service-run'


# ------------------------------------------------------------------ worker glue
def test_background_worker_alerts_on_its_own_unclean_stop(tmp_path, monkeypatch):
    import RansomwareScanner as R
    (tmp_path / "service_worker.json").write_text(json.dumps(
        {"pid": 2 ** 22 + 4242, "heartbeat": 1.0, "clean": False}))
    sent = []
    monkeypatch.setitem(R.CONFIG, "service_state_dir", str(tmp_path))
    monkeypatch.delenv(T.SUPERVISOR_ENV, raising=False)
    monkeypatch.setattr(T, "make_alerter", lambda cfg: lambda e, d: sent.append((e, d)))
    parts = R._start_worker_tamper()
    R._stop_worker_tamper(parts)
    assert sent and sent[0][0] == "service_unclean_stop" and sent[0][1]["role"] == "background"
    assert json.loads((tmp_path / "service_worker.json").read_text())["clean"] is True


def test_worker_under_a_supervisor_leaves_the_alert_to_it(tmp_path, monkeypatch):
    import RansomwareScanner as R
    (tmp_path / "service_worker.json").write_text(json.dumps(
        {"pid": 2 ** 22 + 4243, "heartbeat": 1.0, "clean": False}))
    sent = []
    monkeypatch.setitem(R.CONFIG, "service_state_dir", str(tmp_path))
    monkeypatch.setenv(T.SUPERVISOR_ENV, str(os.getpid()))
    monkeypatch.setattr(T, "make_alerter", lambda cfg: lambda e, d: sent.append((e, d)))
    R._stop_worker_tamper(R._start_worker_tamper())
    assert sent == []


def test_integrity_check_alerts_on_changed_code(tmp_path, monkeypatch):
    import RansomwareScanner as R
    monkeypatch.setitem(R.CONFIG, "service_state_dir", str(tmp_path))
    real = R._own_fingerprint()
    fake = dict(real, **{"core/tamper.py": "0" * 64})
    (tmp_path / R.FINGERPRINT_FILE).write_text(json.dumps(fake))
    sent = []
    R._check_own_files(lambda e, d: sent.append((e, d)))
    assert sent == [("integrity_changed", {"changed": "core/tamper.py"})]
    (tmp_path / R.FINGERPRINT_FILE).write_text(json.dumps(real))
    sent.clear()
    R._check_own_files(lambda e, d: sent.append((e, d)))
    assert sent == []
