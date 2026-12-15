"""Tamper protection for the background service (owner's request, 2026-12-13).

Ransomware operators stop security agents before they encrypt. This module
makes stopping Aegis Sentinel's background service visible and short-lived:

* `RunMarker`: a small JSON file per role ("supervisor", "worker") with the
  process id, a heartbeat time and a `clean` flag written only on an orderly
  stop. A start that finds the previous marker unclean (killed, crashed,
  power cut) raises a tamper alert.
* `Supervisor`: what the installed system service runs (`--service-run`). It
  starts the background worker (`--background`), restarts it with a short
  backoff whenever it exits, raises an alert for every unexpected exit, and
  watches the worker's heartbeat: a frozen worker (for example one suspended
  with SIGSTOP or NtSuspendProcess) is resumed, and killed and restarted if it
  stays frozen.
* `SupervisorWatch`: the worker's side. When the supervisor that started it
  disappears, the worker ends too, so the service manager restarts both as one
  unit instead of leaving a stray worker behind.

Who can stop the service is decided by the operating system, not by this
module: `core/service_install.py` installs it as a system service (root /
LocalSystem) that an ordinary user's process can neither signal, stop nor
delete, and that the service manager restarts when it dies. An administrator or
root can always stop it; kernel-level self-protection is design only
(docs/TAMPER_PROTECTION.md).
"""

from __future__ import annotations

import json
import logging
import os
import subprocess  # nosec B404
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

logger = logging.getLogger("RansomwareScanner")

# New settings of this layer (documented defaults, listed in the PR for review).
HEARTBEAT_SECONDS = 5.0      # how often a running process writes its heartbeat
STALL_SECONDS = 60.0         # a worker heartbeat older than this counts as frozen
BACKOFF_SECONDS = (1.0, 2.0, 5.0, 10.0, 30.0)   # restart delays, the last one repeats
STABLE_SECONDS = 300.0       # a worker that ran this long resets the backoff
STOP_GRACE_SECONDS = 15.0    # an orderly stop waits this long before killing the worker

SUPERVISOR_ENV = "AEGIS_SUPERVISOR_PID"
EVENTS = ("service_unclean_stop", "service_stopped", "worker_exited", "worker_frozen",
          "integrity_changed")


def pid_alive(pid: int) -> bool:
    """True while a process with this id exists (any owner)."""
    if pid <= 0:
        return False
    try:
        import psutil
        return bool(psutil.pid_exists(pid))
    except ImportError:            # pragma: no cover - psutil ships with the app
        if sys.platform == "win32":
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True


def _process_started(pid: int) -> Optional[float]:
    try:
        import psutil
        return float(psutil.Process(pid).create_time())
    except Exception:
        return None


class RunMarker:
    """service_<role>.json in `folder`: who runs, since when, last heartbeat and
    whether the last run ended in order. Writes are atomic (temp file + rename)."""

    def __init__(self, folder: Any, role: str, clock: Callable[[], float] = time.time):
        self.folder = Path(folder)
        self.role = role
        self.clock = clock
        self.path = self.folder / f"service_{role}.json"
        self._state: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def read(self) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(self._state, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def begin(self) -> Optional[Dict[str, Any]]:
        """Start a run. Returns the previous run's marker when that run did not
        end in order and its process is gone (an unclean stop), else None. A
        previous run that is still alive is another instance: not a tamper."""
        previous = self.read()
        now = self.clock()
        with self._lock:
            self._state = {"pid": os.getpid(), "role": self.role, "started": now,
                           "heartbeat": now, "clean": False,
                           "process_started": _process_started(os.getpid())}
            self._write()
        if not previous or previous.get("clean"):
            return None
        pid = int(previous.get("pid") or 0)
        if pid != os.getpid() and pid_alive(pid) and \
                _process_started(pid) == previous.get("process_started"):
            logger.warning("Another %s (pid %d) is already running.", self.role, pid)
            return None
        return previous

    def beat(self) -> None:
        with self._lock:
            if not self._state:
                return
            self._state["heartbeat"] = self.clock()
            try:
                self._write()
            except OSError as e:
                logger.warning("Could not write the %s heartbeat: %s", self.role, e)

    def end(self) -> None:
        """An orderly stop: the next start raises no alert."""
        with self._lock:
            if not self._state:
                return
            self._state["clean"] = True
            self._state["heartbeat"] = self.clock()
            try:
                self._write()
            except OSError as e:
                logger.warning("Could not mark the %s stop as clean: %s", self.role, e)

    def heartbeat_age(self, pid: Optional[int] = None) -> Optional[float]:
        """Seconds since the marker's heartbeat; None when there is no marker or
        it belongs to another process than `pid`."""
        data = self.read()
        if not data or (pid is not None and int(data.get("pid") or 0) != pid):
            return None
        try:
            return max(0.0, self.clock() - float(data.get("heartbeat") or 0))
        except (TypeError, ValueError):
            return None


class Heartbeat:
    """A daemon thread that calls marker.beat() every `interval` seconds."""

    def __init__(self, marker: RunMarker, interval: float = HEARTBEAT_SECONDS):
        self.marker, self.interval = marker, interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=f"aegis-{marker.role}-heartbeat",
                                        daemon=True)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.marker.beat()

    def start(self) -> Heartbeat:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()


class SupervisorWatch:
    """The worker's side: when the supervisor process that started it is gone,
    call `on_lost` (the worker then ends in order; the service manager restarts
    the supervisor, which raises the alert and starts a new worker)."""

    def __init__(self, pid: int, on_lost: Callable[[], None], interval: float = 2.0,
                 alive: Callable[[int], bool] = pid_alive):
        self.pid, self.on_lost, self.interval, self.alive = pid, on_lost, interval, alive
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="aegis-supervisor-watch",
                                        daemon=True)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            if not self.alive(self.pid):
                logger.warning("The supervisor (pid %d) is gone; the worker stops so the "
                               "service restarts as one unit.", self.pid,
                               extra={"event": "tamper", "tamper": "supervisor_lost"})
                self.on_lost()
                return

    def start(self) -> SupervisorWatch:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()


def supervisor_from_env(environ: Mapping[str, str] = os.environ) -> int:
    try:
        return int(environ.get(SUPERVISOR_ENV, "") or 0)
    except ValueError:
        return 0


def resume_process(pid: int) -> bool:
    """Resume a suspended process (SIGCONT / NtResumeProcess through psutil)."""
    try:
        import psutil
        psutil.Process(pid).resume()
        return True
    except Exception as e:
        logger.warning("Could not resume pid %d: %s", pid, e)
        return False


class Supervisor:
    """Runs `command` (the background worker) until stop(), restarting it with
    backoff and reporting every unexpected exit or freeze through `alert`."""

    def __init__(self, command: Sequence[str], state_dir: Any,
                 alert: Callable[[str, Dict[str, Any]], None],
                 spawn: Callable[..., Any] = subprocess.Popen,
                 clock: Callable[[], float] = time.time,
                 stall_seconds: float = STALL_SECONDS,
                 backoff: Sequence[float] = BACKOFF_SECONDS,
                 stable_seconds: float = STABLE_SECONDS,
                 poll: float = 1.0, heartbeat: float = HEARTBEAT_SECONDS,
                 resume: Callable[[int], bool] = resume_process,
                 startup_seconds: Optional[float] = None):
        self.command = list(command)
        self.alert = alert
        self.spawn = spawn
        self.clock = clock
        self.stall_seconds = stall_seconds
        # how long a new worker may take to write its first heartbeat; by default
        # the same as stall_seconds (a worker that never starts beating is frozen)
        self.startup_seconds = stall_seconds if startup_seconds is None else startup_seconds
        self.backoff = list(backoff) or [1.0]
        self.stable_seconds = stable_seconds
        self.poll = poll
        self.heartbeat_interval = heartbeat
        self.resume = resume
        self.marker = RunMarker(state_dir, "supervisor", clock)
        self.worker_marker = RunMarker(state_dir, "worker", clock)
        self._stop = threading.Event()
        self.child: Any = None
        self.restarts = 0
        # why an orderly stop happened: "service_manager_stop" (an administrator
        # stopped the service: alerted), "system_shutdown" (not alerted), "" (unknown)
        self.orderly_stop_reason = ""

    # -------------------------------------------------------------- control
    def stop(self) -> None:
        """Orderly stop (service manager stop request, Ctrl+C)."""
        self._stop.set()

    def _start_child(self) -> Any:
        env = dict(os.environ)
        env[SUPERVISOR_ENV] = str(os.getpid())
        logger.info("Starting the background worker: %s", " ".join(self.command))
        return self.spawn(self.command, env=env)

    def _stop_child(self) -> None:
        child = self.child
        if child is None or child.poll() is not None:
            return
        try:
            child.terminate()
            child.wait(timeout=STOP_GRACE_SECONDS)
        except Exception:
            try:
                child.kill()
                child.wait(timeout=5)
            except Exception as e:      # pragma: no cover - best effort
                logger.warning("Could not stop the worker: %s", e)

    def _wait_or_stop(self, seconds: float) -> bool:
        """Sleep `seconds` unless stopped; True when stop() was called."""
        return self._stop.wait(seconds)

    # -------------------------------------------------------------- watching
    def _watch_child(self) -> Optional[int]:
        """Wait while the child runs. Returns its exit code, or None when stop()
        was called. A frozen child is resumed once, then killed."""
        frozen_since: Optional[float] = None
        started = self.clock()
        while not self._wait_or_stop(self.poll):
            code = self.child.poll()
            if code is not None:
                return int(code)
            age = self.worker_marker.heartbeat_age(self.child.pid)
            limit = self.stall_seconds
            if age is None:
                age = self.clock() - started        # no heartbeat yet
                limit = self.startup_seconds
            if age <= limit:
                frozen_since = None
                continue
            if frozen_since is None:
                frozen_since = self.clock()
                resumed = self.resume(self.child.pid)
                self.alert("worker_frozen", {"pid": self.child.pid,
                                             "heartbeat_age": round(age, 1),
                                             "resumed": resumed})
            elif self.clock() - frozen_since > self.stall_seconds:
                logger.warning("The worker (pid %d) is still frozen; killing it.", self.child.pid)
                try:
                    self.child.kill()
                except Exception as e:      # pragma: no cover - best effort
                    logger.warning("Could not kill the frozen worker: %s", e)
                frozen_since = None
        return None

    # -------------------------------------------------------------- main loop
    def run(self) -> int:
        previous = self.marker.begin()
        if previous is not None:
            self.alert("service_unclean_stop", {"previous_pid": previous.get("pid"),
                                                "last_heartbeat": previous.get("heartbeat")})
        beat = Heartbeat(self.marker, self.heartbeat_interval).start()
        attempt = 0
        try:
            while not self._stop.is_set():
                started = self.clock()
                self.child = self._start_child()
                code = self._watch_child()
                if code is None:              # stop() while running
                    break
                ran = self.clock() - started
                if ran >= self.stable_seconds:
                    attempt = 0
                delay = self.backoff[min(attempt, len(self.backoff) - 1)]
                attempt += 1
                self.restarts += 1
                self.alert("worker_exited", {"pid": self.child.pid, "exit_code": code,
                                             "ran_seconds": round(ran, 1),
                                             "restart_in": delay})
                if self._wait_or_stop(delay):
                    break
        finally:
            self._stop_child()
            beat.stop()
            self.marker.end()
        if self.orderly_stop_reason == "service_manager_stop":
            self.alert("service_stopped", {"by": "service manager (administrator)"})
        return 0


# ------------------------------------------------------------------ alerts
def tamper_alert(event: str, detail: Mapping[str, Any]) -> Dict[str, Any]:
    """The outbox entry for a tamper event (core/outbox.py shape)."""
    from core.mailer import clean_text
    from core.outbox import _alert_id
    when = time.strftime("%Y-%m-%d %H:%M:%S")
    event = event if event in EVENTS else "service_unclean_stop"
    safe = {str(k)[:40]: (v if isinstance(v, (int, float, bool)) or v is None
                          else clean_text(str(v), 200)) for k, v in list(detail.items())[:12]}
    alert_id = _alert_id("tamper", when, event, json.dumps(safe, sort_keys=True))
    email = {"alert_id": alert_id, "kind": "tamper", "verdict": "High",
             "risk_band": "70-100", "sha256": "", "file_name": "",
             "time": when, "scan_id": "", "reason_codes": [f"tamper_{event}"]}
    webhook = {"source": "aegis-sentinel", "alert_id": alert_id, "kind": "tamper",
               "verdict": "High", "checked_at": when, "event": event, "detail": safe,
               "host": clean_text(_hostname(), 120)}
    return {"id": alert_id, "kind": "tamper", "verdict": "High",
            "webhook": webhook, "email": email}


def _hostname() -> str:
    import socket
    try:
        return socket.gethostname()
    except OSError:
        return ""


def make_alerter(config: Mapping[str, Any]) -> Callable[[str, Dict[str, Any]], None]:
    """alert(event, detail): log it and send it to every configured channel
    (queued in the outbox when a channel is down)."""
    def alert(event: str, detail: Dict[str, Any]) -> None:
        logger.warning("Tamper event %s: %s", event, detail,
                       extra={"event": "tamper", "tamper": event})
        try:
            from core.outbox import queue_and_send
            queue_and_send([tamper_alert(event, detail)], config)
        except Exception as e:
            logger.error("Could not queue the tamper alert: %s", e)
    return alert


# ------------------------------------------------------------------ own files
def _program_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for name in ("RansomwareScanner.py",):
        if (root / name).is_file():
            files.append(root / name)
    for sub in ("core", "engine", "detectors", "rules"):
        folder = root / sub
        if folder.is_dir():
            files.extend(sorted(p for p in folder.rglob("*")
                                if p.is_file() and p.suffix in (".py", ".yar", ".yara")
                                and "__pycache__" not in p.parts))
    return files


def program_fingerprint(root: Any) -> Dict[str, str]:
    """sha256 of each of the program's own source and rule files under `root`."""
    import hashlib
    root = Path(root)
    out: Dict[str, str] = {}
    for path in _program_files(root):
        try:
            out[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            out[path.relative_to(root).as_posix()] = "unreadable"
    return out


def compare_fingerprints(baseline: Mapping[str, str], now: Mapping[str, str]) -> Dict[str, List[str]]:
    return {"changed": sorted(k for k in baseline if k in now and now[k] != baseline[k]),
            "missing": sorted(k for k in baseline if k not in now),
            "added": sorted(k for k in now if k not in baseline)}


def writable_by_others(paths: Sequence[Any]) -> List[str]:
    """POSIX: program files or folders an ordinary user could change (not owned
    by root, or group/other writable). An agent whose code a user can rewrite is
    not tamper-proof. Empty on Windows (the installer checks Program Files)."""
    if sys.platform == "win32":
        return []
    import stat
    bad: List[str] = []
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            bad.append(str(p))
    return bad
