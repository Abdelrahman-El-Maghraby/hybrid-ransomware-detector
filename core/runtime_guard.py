"""
Runtime protection: watch which process writes which files, and stop a process
that behaves like ransomware while it is still running.

WHY THIS EXISTS
---------------
Every other layer looks at a file at rest. The canaries (core/canary.py) catch
encryption that already started, about a second after a decoy changed, and the
folder monitor (core/folder_watch.py) scans a file after it was written. Neither
knows *which* process did the writing, and a fast encryptor can finish a folder
in that second. This module attributes every finished write to the process that
made it, keeps a short per-process history, and stops a process once that
history looks like encryption.

WHAT COUNTS (all new, documented defaults, docs/RUNTIME_PROTECTION.md)
------------------------------------------------------------------------
For each process, over the last RUNTIME_GUARD_WINDOW_SECONDS:
* encrypted-looking writes: a file it finished writing whose first 64 KiB is
  random (detectors.file_integrity.looks_encrypted) AND has no known format
  header (detect_format() == "unknown") AND is not a legitimate encrypted
  container (KeePass, age, LUKS, OpenPGP, "Salted__"). A copied photo, video or
  archive is random but has a header, so it does not count;
* ransom-note writes: a file it wrote whose name matches the ransom-note
  pattern the canaries already use (RANSOM_NOTE_RE).
A process trips when it has written RUNTIME_GUARD_ENCRYPTED_FILES distinct
encrypted-looking files in the window, or a ransom note plus
RUNTIME_GUARD_NOTE_FILES of them.

WHAT HAPPENS ON A TRIP
----------------------
The process and its children are suspended (or killed with
RUNTIME_GUARD_MODE=terminate) with the containment primitives the canary
response already uses (protected-process list, pid-reuse check, this tool and
its parents never touched), the suspension is recorded so `--resume-pid` can
undo it, an alert (kind "runtime") goes through the alert outbox, and any
actions in RUNTIME_GUARD_RESPONSE (lock_folders, network_off, script, ...) run.
A suspended process that runs again without `--resume-pid` was resumed by another
program: it is judged again, and killed at its third trip (CR-128).

WHERE THE EVENTS COME FROM (core/runtime_sources.py)
-----------------------------------------------------
* Linux with root (CAP_SYS_ADMIN): fanotify. The kernel reports the pid of the
  writer with each close-after-write, so attribution is exact.
* Windows as administrator (ETW) and macOS with Apple's entitlement (Endpoint
  Security): exact too.
* Everywhere else: file-system events (watchdog) say what changed, and looks at
  the files that processes have open show who did it. Best effort: a process that
  opens, writes and closes each file faster than the looks can be missed.

This is not an EDR. It acts after a write completed, so a few files are lost
before the trip; the recovery store (when enabled) is what brings them back.
Every public function here is bounded and never raises into its caller.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from detectors.file_integrity import (
    HEAD_BYTES,
    RANSOM_NOTE_RE,
    detect_format,
    encrypted_container_format,
    looks_encrypted,
)
from engine.fsutil import open_shared

logger = logging.getLogger("RansomwareScanner.runtime")

# New thresholds of this layer (documented config defaults; engine/config.py).
DEFAULT_WINDOW_SECONDS = 10.0
DEFAULT_ENCRYPTED_FILES = 10
DEFAULT_NOTE_FILES = 3
MAX_TRACKED_PIDS = 4096          # memory bound: oldest histories are dropped
MAX_EVENTS_PER_PID = 2048        # memory bound per process
MAX_FILES_IN_ALERT = 200


# ------------------------------------------------------------------ content
def encrypted_looking(head: bytes) -> bool:
    """True when `head` (a file's first bytes) looks like ransomware output:
    random, no known format, not a legitimate encrypted container."""
    if not head or not looks_encrypted(head):
        return False
    if encrypted_container_format(head):
        return False
    return detect_format(head) == "unknown"


def read_head(path: str, limit: int = HEAD_BYTES) -> Optional[bytes]:
    """The first `limit` bytes of a regular file, or None (gone, unreadable,
    not a regular file). Never follows the file into a FIFO or a device."""
    try:
        fd = open_shared(path)
    except OSError:
        return None
    try:
        import stat
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)


INHIBIT_REASON = "ran a command that deletes shadow copies or backups (T1490)"
INHIBIT_WMI_REASON = "deleted shadow copies through WMI (T1490)"
INHIBIT_API_REASON = "deleted shadow copies through the VSS API (T1490)"


def inhibit_reason(what: str) -> str:
    """The verdict reason for an "inhibit" event (core/vss_guard.py labels its own)."""
    if what.startswith("WMI: "):
        return INHIBIT_WMI_REASON
    if what.startswith("VSS API: "):
        return INHIBIT_API_REASON
    return INHIBIT_REASON

FILELESS_REASON = "ran code from memory or a fileless loader"
RESUMED_REASON = ", after another program had resumed it"
SUSPECT_REASON = ("ran a suspicious script or in-memory code and wrote encrypted-looking "
                  "files")
LATE_SECONDS = 1.0               # what a stopped process wrote before can still arrive so long
LAST_SUSPENSION = 2              # resumed twice by another program: the next stop kills
SUSPECT_SECONDS = 300.0          # a medium fileless finding marks the process this long


# ------------------------------------------------------------------ events
@dataclass
class FileEvent:
    """One finished write, or an explicit alert-only observation without a writer.

    `encrypted` is the content verdict when the source already read the file
    (fanotify reads through the event's own descriptor); None means the tracker
    reads it from `path` itself."""
    pid: int
    path: str
    ts: float = field(default_factory=time.monotonic)
    kind: str = "write"                       # "write" (closed after writing) or
    #                                           "inhibit" (a recovery-inhibition command;
    #                                           `path` is then the command line)
    encrypted: Optional[bool] = None
    process: str = ""                         # name, when the source knows it
    severity: str = ""                        # "memory" events (core/fileless.py):
    #                                           high trips alone, medium marks a suspect


@dataclass
class Verdict:
    pid: int
    process: str
    reason: str
    encrypted_files: List[str]
    notes: List[str]
    window: float
    rate: float                               # encrypted-looking files per second
    command: str = ""                         # the command line, for an "inhibit" trip
    resumed: int = 0                          # how often another program resumed it after a stop

    def summary(self) -> str:
        name = f"{self.process} (pid {self.pid})" if self.process else f"pid {self.pid}"
        if self.pid == 0:
            name = self.process or "Unknown writer"
        reason = self.reason + (RESUMED_REASON if self.resumed else "")
        if self.command:
            return f"{name} {reason}: {self.command[:300]}"
        return (f"{name} {reason}: {len(self.encrypted_files)} encrypted-looking "
                f"file(s) in {self.window:g} s ({self.rate:.1f}/s)"
                + (f", {len(self.notes)} ransom note(s)" if self.notes else ""))


class BehaviourTracker:
    """Per-process history of finished writes; decides when a process trips.

    Pure logic: no I/O except reading a file head when the event did not carry
    a content verdict (`reader`, replaceable in tests)."""

    def __init__(self, window: float = DEFAULT_WINDOW_SECONDS,
                 encrypted_files: int = DEFAULT_ENCRYPTED_FILES,
                 note_files: int = DEFAULT_NOTE_FILES,
                 reader: Callable[[str], Optional[bytes]] = read_head):
        self.window = max(0.5, float(window))
        self.encrypted_files = max(1, int(encrypted_files))
        self.note_files = max(1, int(note_files))
        self.reader = reader
        self._events: Dict[int, Deque[Tuple[float, str, str]]] = {}      # pid -> (ts, path, signal)
        self._names: Dict[int, str] = {}
        self._suspects: Dict[int, Tuple[float, str]] = {}   # pid -> (ts, finding)
        self.tripped: Set[int] = set()
        self._unknown: Deque[Tuple[float, str, str]] = deque(maxlen=MAX_EVENTS_PER_PID)
        self._shared: Deque[Tuple[float, str, str, int]] = deque(maxlen=MAX_EVENTS_PER_PID)   # ... of all, with the pid
        self._next_alert = float("-inf")

    def feed(self, event: FileEvent) -> Optional[Verdict]:
        """Record one event; return a Verdict the first time its process trips."""
        if event.kind == "unattributed":
            return self._unattributed(event) if event.pid == 0 else None
        if event.pid in self.tripped or event.pid <= 0:
            return None
        if event.kind == "inhibit":                # one such command is enough
            self.tripped.add(event.pid)
            self.forget(event.pid)
            return Verdict(event.pid, event.process or self._names.get(event.pid, ""),
                           inhibit_reason(event.path), [], [], self.window, 0.0, event.path)
        if event.kind == "memory":
            return self._memory(event)
        signal = self._signal(event)
        if event.process:
            self._names[event.pid] = event.process
        if signal is None:
            return None
        history = self._events.get(event.pid)
        if history is None:
            if len(self._events) >= MAX_TRACKED_PIDS:      # drop the stalest history
                stalest = min(self._events, key=lambda p: self._events[p][-1][0]
                              if self._events[p] else 0.0)
                self.forget(stalest)
            history = self._events[event.pid] = deque(maxlen=MAX_EVENTS_PER_PID)
        history.append((event.ts, event.path, signal))
        self._expire(history, event.ts)
        return self._judge(event.pid, history, event.ts) or self._together(event, signal)

    def _together(self, event: FileEvent, signal: str) -> Optional[Verdict]:
        """Processes that share the work, each below the line of one: many workers, or a script that
        starts an encryption tool once for each file. None of them is proven to be the one to stop,
        so this only raises an alert, at twice the number of files. (CR-132)"""
        self._shared.append((event.ts, event.path, signal, event.pid))
        while event.ts - self._shared[0][0] > self.window:
            self._shared.popleft()
        rest = [e for e in self._shared if e[3] not in self.tripped]
        writers = sorted({e[3] for e in rest})
        if len(writers) < 2 or event.ts < self._next_alert:
            return None
        verdict = self._judge(0, deque(e[:3] for e in rest), event.ts, 2 * self.encrypted_files)
        if verdict:
            names = sorted({self._names.get(p) or f"pid {p}" for p in writers})
            verdict.process = (f"{len(writers)} processes ({', '.join(names[:3])}"
                               f"{', …' if len(names) > 3 else ''})")
            self._next_alert = event.ts + self.window
            self._shared.clear()
        return verdict

    def _unattributed(self, event: FileEvent) -> Optional[Verdict]:
        """Use the file thresholds without assigning these writes to any process."""
        signal = self._signal(event)
        if signal is None:
            return None
        self._unknown.append((event.ts, event.path, signal))
        self._expire(self._unknown, event.ts)
        if event.ts < self._next_alert:
            return None
        verdict = self._judge(0, self._unknown, event.ts)
        if verdict:
            self._next_alert = event.ts + self.window
            self._unknown.clear()
        return verdict

    def _memory(self, event: FileEvent) -> Optional[Verdict]:
        """A fileless finding: high trips now; medium marks the process, which
        then trips at `note_files` encrypted-looking files (as with a note)."""
        name = event.process or self._names.get(event.pid, "")
        if event.process:
            self._names[event.pid] = event.process
        if event.severity == "high":
            self.tripped.add(event.pid)
            self.forget(event.pid)
            return Verdict(event.pid, name, FILELESS_REASON, [], [], self.window, 0.0,
                           event.path)
        if event.severity != "medium":
            return None
        if len(self._suspects) >= MAX_TRACKED_PIDS:
            self._suspects.pop(min(self._suspects, key=lambda p: self._suspects[p][0]))
        self._suspects[event.pid] = (event.ts, event.path)
        history = self._events.get(event.pid)
        if history:
            return self._judge(event.pid, history, event.ts)
        return None

    def suspect(self, pid: int, now: Optional[float] = None) -> str:
        """The medium finding that marks `pid`, while it lasts ('' if none)."""
        entry = self._suspects.get(pid)
        if entry is None:
            return ""
        if (time.monotonic() if now is None else now) - entry[0] > SUSPECT_SECONDS:
            self._suspects.pop(pid, None)
            return ""
        return entry[1]

    def has_encrypted(self, pid: int) -> bool:
        return any(s == "encrypted" for _t, _p, s in self._events.get(pid, ()))

    def _signal(self, event: FileEvent) -> Optional[str]:
        if RANSOM_NOTE_RE.search(os.path.basename(event.path)):
            return "note"
        encrypted = event.encrypted
        if encrypted is None:
            head = self.reader(event.path)
            encrypted = bool(head) and encrypted_looking(head or b"")
        return "encrypted" if encrypted else None

    def _expire(self, history: Deque[Tuple[float, str, str]], now: float) -> None:
        while history and now - history[0][0] > self.window:
            history.popleft()

    def _judge(self, pid: int, history: Deque[Tuple[float, str, str]], now: float,
               limit: int = 0) -> Optional[Verdict]:
        encrypted = sorted({p for _t, p, s in history if s == "encrypted"})
        notes = sorted({p for _t, p, s in history if s == "note"})
        command = ""
        if len(encrypted) >= (limit or self.encrypted_files):
            reason = "wrote encrypted-looking files at ransomware speed"
        elif notes and len(encrypted) >= self.note_files:
            reason = "wrote a ransom note and encrypted-looking files"
        elif pid and len(encrypted) >= self.note_files and self.suspect(pid, now):
            reason, command = SUSPECT_REASON, self.suspect(pid, now)
        else:
            return None
        span = max(now - history[0][0], 0.001)
        verdict = Verdict(pid, self._names.get(pid, ""), reason, encrypted, notes,
                          self.window, len(encrypted) / span, command)
        if pid:
            self.tripped.add(pid)
            self.forget(pid)
            self._suspects.pop(pid, None)
        return verdict

    def forget(self, pid: int) -> None:
        self._events.pop(pid, None)

    def release(self, pid: int) -> None:
        """Judge the writes of a process that tripped before from the start again."""
        self.tripped.discard(pid)
        self.forget(pid)

    def tracked(self) -> int:
        return len(self._events)


# ------------------------------------------------------------------ the guard
def go_first() -> None:
    """Windows: the calling thread comes before those of ordinary programs. An encryptor that
    keeps every processor busy made a look at the open files take five times as long (CR-49).
    While nothing looks encrypted the thread sleeps nearly all the time. On Linux a busy machine
    made no difference."""
    if sys.platform == "win32":
        k32 = ctypes.WinDLL("kernel32")
        k32.GetCurrentThread.restype = ctypes.c_void_p
        k32.SetThreadPriority.argtypes = [ctypes.c_void_p, ctypes.c_int]
        k32.SetThreadPriority(k32.GetCurrentThread(), 1)         # THREAD_PRIORITY_ABOVE_NORMAL


class EventSource:
    """Where FileEvents come from (core/runtime_sources.py). `events(stop)` yields
    batches until `stop` is set; `close()` releases the kernel or OS handle."""
    name = "none"

    def available(self) -> bool:                     # pragma: no cover - interface
        return False

    def events(self, stop: threading.Event) -> Iterable[List[FileEvent]]:   # pragma: no cover
        return iter(())

    def forget(self, pids: Sequence[int]) -> None:
        """These processes were stopped: they write nothing more."""

    def close(self) -> None:                         # pragma: no cover - interface
        pass


Stopper = Callable[[Verdict], Dict[str, Any]]


class RuntimeGuard:
    """Feeds a source's events to a tracker and stops what trips.

    `may_stop(pid)` is the last word on acting: the background service allows
    every process the containment rules allow; tests allow only the simulator
    they started. `released(pid)` tells that the user resumed a suspended process
    (`--resume-pid`): it is left alone for as long as it lives."""

    def __init__(self, source: EventSource, tracker: BehaviourTracker,
                 stopper: Stopper, on_trip: Optional[Callable[[Verdict, Dict[str, Any]], None]] = None,
                 may_stop: Callable[[int], bool] = lambda pid: True,
                 released: Callable[[int], bool] = lambda pid: False):
        self.source = source
        self.tracker = tracker
        self.stopper = stopper
        self.on_trip = on_trip
        self.may_stop = may_stop
        self.released = released
        self._stopped: Dict[int, Tuple[float, Optional[str]]] = {}     # pid -> (when, its start)
        self._resumed: Dict[int, int] = {}         # pid -> how often another program resumed it
        self.verdicts: List[Verdict] = []
        self.events_seen = 0
        self.recorder: Optional[Any] = None       # core.recovery.Recorder, when on
        self.fileless: Optional[Any] = None       # core.fileless.FilelessWatcher, when on
        self._lock = threading.Lock()              # the source and the watcher both call handle
        self._baseline: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._own = os.getpid()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        if self.running:
            return True
        if not self.source.available():
            return False
        self._stop.clear()
        if self.recorder is not None:
            self.recorder.start()
        if self.fileless is not None:
            self.fileless.start()
        self._thread = threading.Thread(target=self._loop, name="aegis-runtime-guard",
                                        daemon=True)
        self._thread.start()
        logger.info("Runtime protection started (%s source).", self.source.name)
        return True

    def stop(self) -> None:
        self._stop.set()
        if self.fileless is not None:
            self.fileless.stop()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None
        try:
            self.source.close()
        except Exception:
            pass
        if self.recorder is not None:
            self.recorder.stop()
            self.recorder.store.close()

    def status(self) -> Dict[str, Any]:
        out = {"running": self.running, "source": self.source.name,
               "events": self.events_seen, "tracked": self.tracker.tracked(),
               "tripped": [v.pid for v in self.verdicts]}
        if self.recorder is not None:
            out["recovery"] = dict(self.recorder.store.stats(), dropped=self.recorder.dropped)
        if self.fileless is not None:
            out["fileless"] = {"polls": self.fileless.polls,
                               "findings": len(self.fileless.findings)}
        return out

    def take_baseline(self, roots: Sequence[str], skip: Sequence[str] = ()) -> None:
        """Copy the protected folders into the recovery store in the background."""
        if self.recorder is None:
            return
        store = self.recorder.store

        def run() -> None:
            try:
                n = store.baseline(roots, skip)
                logger.info("File recovery: baseline copied %d file(s) (%d MB used).", n,
                            store.used_bytes() >> 20)
            except Exception:
                logger.exception("File recovery baseline failed")
        self._baseline = threading.Thread(target=run, name="aegis-recovery-baseline",
                                          daemon=True)
        self._baseline.start()

    def handle(self, batch: Sequence[FileEvent]) -> List[Verdict]:
        """Process one batch (the loop calls this; tests call it directly)."""
        with self._lock:
            return self._handle(batch)

    def _handle(self, batch: Sequence[FileEvent]) -> List[Verdict]:
        out = []
        for event in batch:
            if event.pid == self._own:
                continue
            self.events_seen += 1
            if self.recorder is not None and event.kind == "write":   # last good copy
                self.recorder.offer(event.path, event.encrypted, event.pid)
            try:
                if event.pid in self._stopped and self._runs_again(event):
                    self.tracker.release(event.pid)
                verdict = self.tracker.feed(event)
            except Exception:                          # one bad event never stops the guard
                logger.exception("Runtime protection could not judge an event")
                continue
            if verdict is None:
                if self.fileless is not None and event.kind == "write" \
                        and self.tracker.has_encrypted(event.pid):
                    self.fileless.inspect_later(event.pid)    # look at its memory too
                continue
            verdict.resumed = self._resumed.get(verdict.pid, 0)
            out.append(verdict)
            self.verdicts.append(verdict)
            self._act(verdict)
        return out

    def _runs_again(self, event: FileEvent) -> bool:
        """Whether a process that this guard stopped is at work again although nobody used
        `--resume-pid`: another program resumed it (or the system, when the terminal of a
        suspended program closes), or its number went to a later process. (CR-128)"""
        from core.containment import is_suspended, process_start
        when, start = self._stopped[event.pid]
        if event.ts - when < LATE_SECONDS or is_suspended(event.pid):
            return False
        del self._stopped[event.pid]
        if self.released(event.pid):
            return False
        if start is not None and process_start(event.pid) == start:
            self._resumed[event.pid] = self._resumed.get(event.pid, 0) + 1
        else:
            self._resumed.pop(event.pid, None)
        return True

    def _act(self, verdict: Verdict) -> None:
        if verdict.pid <= 0:
            outcome = _alert_only(verdict.process)
        elif not self.may_stop(verdict.pid):
            outcome = {"stopped": [], "skipped": [
                f"pid {verdict.pid}: outside the processes this guard may stop"],
                "failed": [], "pids": []}
        else:
            try:
                outcome = self.stopper(verdict)
            except Exception as e:
                outcome = {"stopped": [], "skipped": [], "failed": [f"{type(e).__name__}: {e}"],
                           "pids": []}
        stopped = list(outcome.get("pids") or [])
        from core.containment import process_start
        for pid in stopped:
            self._stopped[pid] = (time.monotonic(), process_start(pid))
        if outcome.get("stopped"):             # a remote session has no process of its own
            self.source.forget(stopped or [verdict.pid])
        if self.recorder is not None and verdict.pid > 0:
            try:
                self.recorder.forget([verdict.pid, *stopped])
            except Exception:
                logger.exception("Recovery store could not drop the stopped process's copies")
        logger.critical("RUNTIME PROTECTION: %s. Action: %s", verdict.summary(),
                        _outcome_text(outcome), extra={"event": "runtime_trip",
                                                       "pid": verdict.pid})
        if self.on_trip is not None:
            try:
                self.on_trip(verdict, outcome)
            except Exception:
                logger.exception("Runtime protection alert failed")

    def _loop(self) -> None:
        go_first()
        try:
            for batch in self.source.events(self._stop):
                if batch:
                    self.handle(batch)
                if self._stop.is_set():
                    break
        except Exception:
            logger.exception("Runtime protection event source stopped")


def _outcome_text(outcome: Mapping[str, Any]) -> str:
    parts = []
    for key, verb in (("stopped", "stopped"), ("skipped", "left alone"), ("failed", "failed")):
        if outcome.get(key):
            parts.append(f"{verb} " + "; ".join(map(str, outcome[key][:4])))
    return " | ".join(parts) or "nothing to stop (the process already ended)"


# ------------------------------------------------------------------ wiring
def _alert_only(writers: str = "") -> Dict[str, Any]:
    who = "several processes" if writers else "unknown writer"
    return {"stopped": [], "skipped": [f"{who}, alert only"],
            "failed": [], "pids": [], "mode": "alert_only"}


def make_stopper(config: Mapping[str, Any], system: str = "") -> Stopper:
    """Suspend (or kill) the tripped process tree with the containment rules."""
    terminate = str(config.get("runtime_guard_mode") or "suspend").lower() == "terminate"
    extra = [n for n in str(config.get("runtime_guard_exclude") or "").split(",") if n.strip()]
    state_file = config.get("containment_state_file")
    from core.containment import ancestors, process_table
    keep = ancestors(os.getpid(), process_table(system))    # this tool and its parents

    def stop(verdict: Verdict) -> Dict[str, Any]:
        if verdict.pid <= 0:
            return _alert_only()
        kill = terminate or verdict.resumed >= LAST_SUSPENSION
        from core.containment import contain_pids, record_suspended
        if config.get("remote_guard", True):
            # The writer is a file server (an smbd child, an SMB session on
            # Windows): end that client's session and block it, never the server.
            from core.remote_sessions import cut_off, sessions_for
            sessions = sessions_for(verdict.pid, verdict.encrypted_files + verdict.notes, config)
            if sessions is not None:
                if not sessions:
                    return {"stopped": [], "skipped": [f"pid {verdict.pid}: its SMB session "
                                                       "is already gone"],
                            "failed": [], "pids": [], "mode": "remote_cut_off", "remote": []}
                return cut_off(sessions, config, system)
        res = contain_pids([verdict.pid], terminate=kill, extra_protected=extra,
                           system=system, keep=keep)
        if res.pids and not kill and state_file:
            record_suspended(Path(str(state_file)), res.pids, system)
        return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                "pids": res.pids, "mode": "terminate" if kill else "suspend"}
    return stop


def resumed_by_user(config: Mapping[str, Any]) -> Callable[[int], bool]:
    """Whether `--resume-pid` took a process off the record of suspended ones."""
    state_file = config.get("containment_state_file")
    if not state_file or str(config.get("runtime_guard_mode") or "").lower() == "terminate":
        return lambda pid: False                   # nothing is recorded
    from core.containment import is_recorded
    return lambda pid: not is_recorded(Path(str(state_file)), pid)


def make_on_trip(config: Mapping[str, Any]) -> Callable[[Verdict, Dict[str, Any]], None]:
    """Queue the alert and run the configured RUNTIME_GUARD_RESPONSE actions."""
    def on_trip(verdict: Verdict, outcome: Dict[str, Any]) -> None:
        from core.outbox import queue_and_send, runtime_alert
        queue_and_send([runtime_alert(verdict, outcome)], config)
        if verdict.pid <= 0:
            return
        actions = str(config.get("runtime_guard_response") or "").strip()
        if actions:
            from core.response import respond
            alert = {"kind": "runtime", "touched": verdict.encrypted_files + verdict.notes,
                     "findings": [], "contained_pids": list(outcome.get("pids") or [])}
            respond(dict(config, canary_response=actions), alert)
    return on_trip


def guard_dirs(config: Mapping[str, Any]) -> List[str]:
    """RUNTIME_GUARD_DIRS, else the monitored folders (WATCH_DIRS)."""
    from core.folder_watch import split_dirs
    dirs = split_dirs(config.get("runtime_guard_dirs")) or split_dirs(config.get("watch_dirs"))
    return [d for d in dirs if os.path.isdir(d)]


def tracker_from_config(config: Mapping[str, Any]) -> BehaviourTracker:
    return BehaviourTracker(
        window=float(config.get("runtime_guard_window_seconds") or DEFAULT_WINDOW_SECONDS),
        encrypted_files=int(config.get("runtime_guard_encrypted_files") or DEFAULT_ENCRYPTED_FILES),
        note_files=int(config.get("runtime_guard_note_files") or DEFAULT_NOTE_FILES))


def remote_guard_from_config(config: Mapping[str, Any]) -> Optional[RuntimeGuard]:
    """Windows with REMOTE_GUARD on: a second guard whose writers are SMB
    sessions (core/remote_sessions.py). Elsewhere None: on Linux the file
    server's own child process is the writer the main guard already sees."""
    if not (config.get("runtime_guard") and config.get("remote_guard", True)):
        return None
    import platform as _platform
    if _platform.system() != "Windows":
        return None
    dirs = guard_dirs(config)
    if not dirs:
        return None
    from core.remote_sessions import SmbSessionSource
    source = SmbSessionSource(dirs, float(config.get("remote_guard_poll_seconds") or 0.5))
    if not source.available():
        return None
    return RuntimeGuard(source, tracker_from_config(config), make_stopper(config),
                        make_on_trip(config))


def guard_from_config(config: Mapping[str, Any]) -> Optional[RuntimeGuard]:
    """The guard RUNTIME_GUARD=on asks for, or None (off, nothing to watch, or no
    usable event source on this machine)."""
    if not config.get("runtime_guard"):
        return None
    dirs = guard_dirs(config)
    if not dirs:
        logger.warning("Runtime protection is on but no folder to watch: set "
                       "RUNTIME_GUARD_DIRS or WATCH_DIRS.")
        return None
    from core.runtime_sources import best_source
    source = best_source(dirs, str(config.get("runtime_guard_source") or "auto"),
                         es_helper=str(config.get("runtime_es_helper") or ""))
    if source is None:
        logger.warning("Runtime protection is on but no event source works here.")
        return None
    guard = RuntimeGuard(source, tracker_from_config(config), make_stopper(config),
                         make_on_trip(config), released=resumed_by_user(config))
    try:
        from core.fileless import watcher_from_config
        guard.fileless = watcher_from_config(config, guard.handle)
    except Exception:
        logger.exception("Fileless checks could not start; protection runs without them")
        guard.fileless = None
    if config.get("recovery_store"):
        from core.recovery import Recorder, recovery_dir, store_from_config
        try:
            guard.recorder = Recorder(store_from_config(config))
            guard.take_baseline(dirs, skip=[str(recovery_dir(config))])
        except Exception:
            logger.exception("File recovery store could not start; protection runs without it")
            guard.recorder = None
    return guard
