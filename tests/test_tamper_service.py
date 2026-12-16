"""Tamper protection end to end: install the real system service, try to stop it
as an ordinary user, kill and freeze it as an administrator, and check that it
comes back and alerts (through a webhook receiver on 127.0.0.1).

Runs only on CI runners with AEGIS_SERVICE_TEST=1: it installs a system
service (systemd / launchd / the Windows Service Control Manager) and needs
passwordless sudo (Linux, macOS) or an administrator session (Windows). The
service scans only an empty temporary folder; runtime protection, canaries and
the mailbox stay off. Only the service this test installed is killed, frozen
and removed."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "RansomwareScanner.py"

pytestmark = pytest.mark.skipif(os.environ.get("AEGIS_SERVICE_TEST") != "1",
                                reason="installs a system service: CI runners only "
                                       "(AEGIS_SERVICE_TEST=1)")

WIN = sys.platform == "win32"
MAC = sys.platform == "darwin"


def _sudo(cmd):
    return cmd if WIN else ["sudo", "-n"] + cmd


def _run(cmd, check=True, timeout=120):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise AssertionError(f"{cmd} -> {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


class _Receiver:
    def __init__(self):
        events = self.events = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                try:
                    events.append(json.loads(body))
                except ValueError:
                    pass
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"

    def tamper(self):
        return [e.get("event") for e in self.events if e.get("kind") == "tamper"]


def _wait(cond, timeout=120.0, step=0.5):
    end = time.time() + timeout
    while time.time() < end:
        value = cond()
        if value:
            return value
        time.sleep(step)
    return None


def _supervisor_pid():
    if WIN:
        from core.winservice import service_pid
        return service_pid()
    if MAC:
        out = _run(_sudo(["launchctl", "print", "system/com.abdelrahman.aegis-sentinel"]),
                   check=False).stdout
        for line in out.splitlines():
            if line.strip().startswith("pid = "):
                return int(line.split("=")[1])
        return 0
    out = _run(["systemctl", "show", "-p", "MainPID", "--value", "aegis-sentinel.service"],
               check=False).stdout.strip()
    return int(out or 0)


def _worker_pid(supervisor):
    import psutil
    # Only the background worker counts: right after a restart the supervisor
    # can also have a short-lived helper child, which was once taken for the
    # worker and was gone by the time the test tried to freeze it.
    try:
        kids = psutil.Process(supervisor).children()
    except psutil.Error:
        return 0
    unreadable = []
    for kid in kids:
        try:
            if "--background" in kid.cmdline():
                return int(kid.pid)
        except psutil.AccessDenied:
            unreadable.append(int(kid.pid))
        except psutil.Error:
            continue
    return unreadable[0] if unreadable else 0     # cannot tell: the old guess


def _pids():
    sup = _supervisor_pid()
    worker = _worker_pid(sup) if sup else 0
    return (sup, worker) if sup and worker else None


def _service_log(lines=120):
    """The service's own log, for a failure message (Linux: the journal)."""
    if WIN or MAC:
        return ""
    r = _run(_sudo(["journalctl", "-u", "aegis-sentinel.service", "--no-pager", "-o", "short-precise",
                    "-n", str(lines)]), check=False)
    return r.stdout[-8000:]


def _kill(pid, sig="KILL"):
    if WIN:
        _run(["taskkill", "/F", "/PID", str(pid)])
    else:
        _run(_sudo(["kill", f"-{sig}", str(pid)]))


@pytest.fixture
def service(tmp_path):
    receiver = _Receiver()
    scan = tmp_path / "scan"
    scan.mkdir()
    env = {"SCAN_DIRECTORIES": str(scan), "LLM_PROVIDER": "none",
           "WEBHOOK_URL": receiver.url, "WEBHOOK_SECRET": "ci-only-secret",
           "WEBHOOK_MIN_VERDICT": "Critical"}
    cmd = [sys.executable, str(SCRIPT), "--install-service"]
    for k, v in env.items():
        cmd += ["--service-env", f"{k}={v}"]
    out = _run(_sudo(cmd), timeout=180)
    print(out.stdout)
    try:
        yield receiver
    finally:
        print(_run(_sudo([sys.executable, str(SCRIPT), "--remove-service"]), check=False).stdout)


def test_service_resists_users_restarts_and_alerts(service):
    receiver = service
    first = _wait(_pids)
    assert first, "the service did not start a worker"
    sup, worker = first

    # 1. an ordinary user cannot stop it
    if WIN:
        from core.winservice import risky_aces, service_sddl
        sddl = service_sddl()
        print("service DACL:", sddl)
        assert risky_aces(sddl) == []
    else:
        for pid in (worker, sup):
            with pytest.raises(PermissionError):
                os.kill(pid, signal.SIGKILL)
        stop = (["launchctl", "bootout", "system/com.abdelrahman.aegis-sentinel"] if MAC
                else ["systemctl", "--no-ask-password", "stop", "aegis-sentinel.service"])
        assert _run(stop, check=False).returncode != 0
        assert _supervisor_pid() == sup

    # 2. the worker killed by an administrator: restarted, alerted
    _kill(worker)
    second = _wait(lambda: (p := _pids()) and p[1] != worker and p)
    assert second, "no new worker after the kill"
    assert _wait(lambda: "worker_exited" in receiver.tamper()), receiver.events

    # 3. the supervisor killed by an administrator: the service manager restarts
    #    it, and the new supervisor reports the unclean stop
    _kill(second[0])
    third = _wait(lambda: (p := _pids()) and p[0] != second[0] and p, timeout=180)
    assert third, "the service manager did not restart the service"
    assert _wait(lambda: "service_unclean_stop" in receiver.tamper()), receiver.events

    # 4. the worker frozen: resumed (the heartbeat goes stale after 60 s)
    if WIN:
        import psutil
        try:
            psutil.Process(third[1]).suspend()
        except psutil.AccessDenied:
            pytest.skip("cannot suspend a SYSTEM process from this session")
    else:
        r = _run(_sudo(["kill", "-STOP", str(third[1])]), check=False)
        # Diagnostics only: if the worker found after the restart is already
        # gone, show why (seen once in CI on Ubuntu, not reproduced locally).
        assert r.returncode == 0, (f"worker {third[1]} gone before it could be frozen: {r.stderr}"
                                   f"\nnow: {_pids()}\nevents: {receiver.tamper()}"
                                   f"\nservice log:\n{_service_log()}")
    assert _wait(lambda: "worker_frozen" in receiver.tamper(), timeout=200), receiver.events
    print("tamper events:", receiver.tamper())
