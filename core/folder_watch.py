"""
Folder monitoring (F1): scan files as they arrive in watched folders.

Desktop only (owner decision D-B): the desktop app and its background service on
Windows, macOS and Linux. The Docker edition and the REST API have no watcher.

    WATCH_DIRS=~/Downloads;~/Desktop      (";" on Windows, ";" or ":" elsewhere)

How a file gets scanned (threat model TMA-5: files an attacker can drop are
parsed with no user action):

  * Events (created, modified, moved, closed-after-write) only RECORD a path;
    nothing is opened from the event thread. Repeated events for one path
    collapse into one entry, so an event flood costs memory per file, not per
    event, and the queue is bounded (WATCH_MAX_QUEUE): beyond it new paths are
    dropped, logged and counted.
  * A file is scanned once, after its size and modification time have not
    changed for WATCH_SETTLE_SECONDS. Duplicates are skipped by path, size,
    modification time and SHA-256 (a touch that changes nothing is not
    rescanned).
  * Only regular files of a chosen type, whose real path is inside a watched
    folder: links are never followed out of a watched root. A name that is not in
    the list waits in a queue of its own, and once it has settled its first bytes
    decide (engine/file_types.py, CR-40): `update.dat` can be a program.
  * The app's own output is never scanned - app data (logs included),
    reports, quarantine, keys, the alert outbox, the cloud spool, the JSON
    Lines file, the cache database and the scan workers' temporary folders -
    and neither are canary files, so the monitor cannot loop on its own output.
  * Scans run only in isolated workers (engine/workers.py), on the monitor's
    own thread, so events are still recorded while a file is being parsed. If
    workers cannot start, monitoring PAUSES with a visible error (status(),
    the log) and retries after WATCH_RETRY_MINUTES; it never parses a file in
    this process (D-E).
  * Results go through the normal path: the report, the outputs and alerts
    (core/outputs.deliver), and automatic quarantine under the existing
    AUTO_QUARANTINE setting (F3). Quarantine refuses a file whose SHA-256 no
    longer matches the scanned one, so a file swapped in after the scan (a
    rename race) is never vaulted in its place.
"""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

if TYPE_CHECKING:
    from engine.scanner import RansomwareScanner

from engine import own_temp
from engine.file_types import BY_CONTENT, content_extension
from engine.fsutil import open_regular

logger = logging.getLogger("RansomwareScanner.monitor")

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the environment
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore[assignment]
    WATCHDOG_AVAILABLE = False

_EVENTS = frozenset({"created", "modified", "moved", "closed"})
SEEN_LIMIT = 10_000


def split_dirs(raw: Any) -> List[str]:
    """WATCH_DIRS: a list, or one string separated by ';' (and ':' outside Windows)."""
    import re
    if isinstance(raw, (list, tuple)):
        items = [str(x) for x in raw]
    else:
        items = re.split(r";" if os.name == "nt" else r"[;:]", str(raw or ""))
    return [os.path.expanduser(x.strip()) for x in items if x.strip()]


def _real(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _in_own_temp_folder(real: str) -> bool:
    """Inside a temporary folder this scanner made (engine.own_temp), recorded by
    path when it was made. A look-alike name is not enough (CR-32): another
    program's <temp>/hrd_evil/payload.exe is scanned, and so is
    ~/Downloads/hrd_invoice.docm (audit A4)."""
    return own_temp.contains(real)


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:                   # different drives on Windows
        return False


def own_folders(config: Mapping[str, Any]) -> List[str]:
    """Folders the scanner itself writes: never scanned by the monitor."""
    from engine.config import APP_DIR
    folders = [str(APP_DIR)]
    for key in ("report_directory", "quarantine_dir", "keystore_dir", "outbox_dir",
                "cloud_spool_dir", "data_dir"):
        if config.get(key):
            folders.append(str(config[key]))
    return [_real(f) for f in folders]


def own_files(config: Mapping[str, Any]) -> List[str]:
    """Single files the scanner writes outside its folders: JSON Lines, the cache."""
    files = []
    if config.get("jsonl_path"):
        files.append(str(config["jsonl_path"]))
    cache = str(config.get("cache_db_path") or "")
    if cache:
        files += [cache + suffix for suffix in ("", "-wal", "-shm", "-journal")]
    return [_real(f) for f in files]


def _not_taken(result: Mapping[str, Any]) -> bool:
    """True for a file no isolated worker could take (it was not scanned)."""
    from engine.workers import isolation_unavailable
    return isolation_unavailable(dict(result))


def _scanned_only(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The results of files a worker scanned (finished, failed or stopped)."""
    return [r for r in results if not _not_taken(r)]


@dataclass
class _Pending:
    size: int
    mtime_ns: int
    changed: float                       # last time size/mtime changed (monotonic)


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor: FolderMonitor):
        super().__init__()
        self.monitor = monitor

    def on_any_event(self, event):
        if event.event_type not in _EVENTS or event.is_directory:
            return
        if event.event_type == "closed" and "nowrite" in type(event).__name__.lower():
            return                       # a reader closing a file changes nothing
        path = getattr(event, "dest_path", "") or event.src_path
        self.monitor.note(path)


class FolderMonitor:
    """Watches folders and scans what settles. `scan_batch(paths)` returns the
    results of an isolated scan (default: the scanner's own path, with the
    report, outputs and automatic quarantine)."""

    def __init__(self, scanner: RansomwareScanner, roots: Iterable[str], settle: float = 2.0,
                 max_queue: int = 1000, retry_minutes: float = 5.0,
                 on_results: Optional[Callable[[List[Dict[str, Any]]], None]] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.scanner = scanner
        self.config = scanner.config
        self.roots = [_real(r) for r in roots if os.path.isdir(r)]
        self.missing = [r for r in roots if not os.path.isdir(r)]
        self.settle = float(settle)
        self.max_queue = int(max_queue)
        self.retry_seconds = float(retry_minutes) * 60
        self.on_results = on_results
        self._clock = clock
        self.exclude = own_folders(self.config)
        self.exts = tuple(e.lower() for e in (self.config.get("file_extensions") or ()))
        self.exclude_files = set(own_files(self.config))
        self._pending: Dict[str, _Pending] = {}
        # Other names, judged by content once they settle. Their own queue: a flood of
        # temporary files cannot push out a file whose name is on the list.
        self._unnamed: Dict[str, _Pending] = {}
        self._seen: OrderedDict[str, Tuple[int, int, str]] = OrderedDict()   # path -> size, mtime, sha
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._observer: Any = None
        self.paused_reason = ""
        self._paused_at = 0.0
        self.counts = {"queued": 0, "scanned": 0, "dropped": 0, "duplicates": 0, "ignored": 0}
        self.last_results: List[Dict[str, Any]] = []

    # ------------------------------------------------------------- control
    @property
    def available(self) -> bool:
        return WATCHDOG_AVAILABLE

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        """Start watching; False when watchdog is missing or no folder exists."""
        if not WATCHDOG_AVAILABLE:
            logger.error("Folder monitoring needs the 'watchdog' package (pip install watchdog).",
                         extra={"event": "monitor_unavailable"})
            return False
        for missing in self.missing:
            logger.warning("WATCH_DIRS: %s is not a folder; not watched.", missing)
        if not self.roots:
            return False
        observer = Observer()
        handler = _Handler(self)
        for root in self.roots:
            observer.schedule(handler, root, recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer
        # PR-F1: a new event per run; clearing a shared one revived a stopped loop
        # still finishing its scan, so two loops then ran for good.
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, args=(self._stop,),
                                        name="aegis-folder-monitor", daemon=True)
        self._thread.start()
        logger.info("Monitoring %d folder(s) for new and changed files.", len(self.roots),
                    extra={"event": "monitor_started", "files": len(self.roots)})
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        if self._thread is not None:
            self._thread.join(timeout=10)
            if self._thread.is_alive():
                logger.warning("Folder monitor stopped; a scan already running will finish "
                               "and report its results.", extra={"event": "monitor_stopping"})
            self._thread = None

    def resume(self) -> None:
        """Retry now after a pause (the GUI's retry action)."""
        with self._lock:
            self.paused_reason, self._paused_at = "", 0.0

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {"running": self.running, "folders": list(self.roots),
                    "pending": len(self._pending) + len(self._unnamed),
                    "paused": self.paused_reason,
                    **self.counts}

    # ------------------------------------------------------------- events
    def wanted(self, path: str) -> Optional[str]:
        """The real path when `path` should be scanned for its place and name, else None."""
        real, listed = self._place(path)
        return real if listed else None

    def _place(self, path: str) -> Tuple[Optional[str], bool]:
        """(real path, whether its type is on the list); (None, False) for a file that is
        not in a watched place or belongs to this program."""
        try:
            if os.path.islink(path):
                return None, False               # never follow a link
            real = _real(path)
        except OSError:
            return None, False
        if not any(_inside(real, root) for root in self.roots):
            return None, False                   # resolved outside every watched root
        if any(_inside(real, own) for own in self.exclude) or real in self.exclude_files:
            return None, False                   # the scanner's own output
        if os.path.basename(real).startswith("~$") or _in_own_temp_folder(real):
            return None, False
        listed = not self.exts or real.lower().endswith(self.exts)
        try:                                     # an unlisted name is no program if it is a decoy
            if listed and real in self.scanner.canaries.paths():
                return None, False
        except Exception:
            pass
        return real, listed

    def note(self, path: str) -> None:
        """Record a path from an event (cheap; nothing is opened)."""
        real, listed = self._place(path)
        if real is None or (not listed and BY_CONTENT.isdisjoint(self.exts)):
            with self._lock:
                self.counts["ignored"] += 1
            return
        queue = self._pending if listed else self._unnamed
        try:
            st = os.stat(real)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode):
            with self._lock:                     # FIFO, socket or device: nothing to scan
                self.counts["ignored"] += 1
            return
        now = self._clock()
        with self._lock:
            entry = queue.get(real)
            if entry is None:
                if len(queue) >= self.max_queue:
                    self.counts["dropped"] += 1
                    if self.counts["dropped"] in (1, 10, 100) or self.counts["dropped"] % 1000 == 0:
                        logger.warning("Folder monitor queue full (%d): %d file event(s) dropped.",
                                       self.max_queue, self.counts["dropped"],
                                       extra={"event": "monitor_queue_full"})
                    return
                queue[real] = _Pending(st.st_size, st.st_mtime_ns, now)
                self.counts["queued"] += 1
            elif (entry.size, entry.mtime_ns) != (st.st_size, st.st_mtime_ns):
                entry.size, entry.mtime_ns, entry.changed = st.st_size, st.st_mtime_ns, now

    # ------------------------------------------------------------- scanning
    def due(self) -> List[str]:
        """Paths that have settled; re-checks size and mtime first."""
        with self._lock:
            if self.paused_reason:
                if self._clock() - self._paused_at < self.retry_seconds:
                    return []
                logger.info("Folder monitor: retrying isolated scans after a pause.")
                self.paused_reason = ""
            ready, unnamed = self._settled(self._pending), self._settled(self._unnamed)
        programs = [p for p in unnamed if content_extension(p) in self.exts]
        with self._lock:
            self.counts["ignored"] += len(unnamed) - len(programs)
        return [p for p in ready + programs if self._new_content(p)]

    def _settled(self, queue: Dict[str, _Pending]) -> List[str]:
        """Takes the paths that no longer change off the queue (under the lock)."""
        now = self._clock()
        ready: List[str] = []
        for real, entry in list(queue.items()):
            if now - entry.changed < self.settle:
                continue
            try:
                st = os.stat(real)
            except OSError:
                del queue[real]                          # gone (deleted or renamed away)
                continue
            if (st.st_size, st.st_mtime_ns) != (entry.size, entry.mtime_ns):
                entry.size, entry.mtime_ns, entry.changed = st.st_size, st.st_mtime_ns, now
                continue
            del queue[real]
            seen = self._seen.get(real)
            if seen and seen[:2] == (st.st_size, st.st_mtime_ns):
                self.counts["duplicates"] += 1
                continue
            ready.append(real)
        return ready

    def _new_content(self, real: str) -> bool:
        """False when the file's SHA-256 equals the last scanned one for this path."""
        try:
            fh = open_regular(real)                 # never blocks on a FIFO or device
            if fh is None:
                return False
            with fh:                                # hashing reads bytes; it parses nothing
                st = os.fstat(fh.fileno())
                h = hashlib.sha256()
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
        except OSError:
            return False
        sha = h.hexdigest()
        with self._lock:
            seen = self._seen.get(real)
            self._seen[real] = (st.st_size, st.st_mtime_ns, sha)
            self._seen.move_to_end(real)
            while len(self._seen) > SEEN_LIMIT:
                self._seen.popitem(last=False)
            if seen and seen[2] == sha:
                self.counts["duplicates"] += 1
                return False
        return True

    def scan_due(self) -> List[Dict[str, Any]]:
        """One pass: scan what settled. Returns the results."""
        paths = self.due()
        if not paths:
            return []
        results = self.scan_batch(paths)
        unscanned = int(getattr(self.scanner, "last_not_scanned", 0) or 0)
        scanned = _scanned_only(results)
        if unscanned:
            # Only the files no worker took wait for the retry; the ones that
            # finished keep their outputs (scan_batch) and are not scanned again.
            retry = {str(r.get("file_path")) for r in results if _not_taken(r)}
            with self._lock:
                self.paused_reason = ("isolated scan workers could not start; no file was "
                                      "scanned in the main process")
                self._paused_at = self._clock()
                for p in paths:                    # retried after the pause
                    if p not in retry:
                        continue
                    self._seen.pop(p, None)
                    try:
                        st = os.stat(p)
                        self._pending[p] = _Pending(st.st_size, st.st_mtime_ns, 0.0)
                    except OSError:
                        pass
            logger.error("Folder monitoring paused: %s. %d file(s) will be retried in %.0f "
                         "minute(s).", self.paused_reason, unscanned, self.retry_seconds / 60,
                         extra={"event": "monitor_paused", "files": unscanned})
        if not scanned:
            return results
        with self._lock:
            self.counts["scanned"] += len(scanned)
        self.last_results = scanned
        if self.on_results is not None:
            try:
                self.on_results(scanned)
            except Exception as e:
                logger.error("Folder monitor: result callback failed: %s", e)
        return results

    def scan_batch(self, paths: List[str]) -> List[Dict[str, Any]]:
        """Isolated scan with the normal outputs: report, JSON Lines, alerts and
        automatic quarantine (inside _scan_targets)."""
        results = self.scanner._scan_targets(paths)
        scanned = _scanned_only(results)            # a file no worker took waits for the retry
        if not scanned:
            return results
        try:
            self.scanner.generate_report(scanned)
        except Exception as e:
            logger.error("Folder monitor: report failed: %s", e,
                         extra={"event": "monitor_output_error"})
        try:                                      # M17: alerts even when the report fails
            from core.outputs import deliver
            deliver(scanned, self.config)
        except Exception as e:
            logger.error("Folder monitor: outputs failed: %s", e,
                         extra={"event": "monitor_output_error"})
        return results

    def _loop(self, stop: threading.Event) -> None:
        while not stop.wait(0.5):
            try:
                self.scan_due()
            except Exception as e:                # the monitor must keep running
                logger.error("Folder monitor pass failed: %s: %s", type(e).__name__, e,
                             extra={"event": "monitor_error"})


def monitor_from_config(scanner: Any, config: Mapping[str, Any],
                        on_results: Optional[Callable[[List[Dict[str, Any]]], None]] = None
                        ) -> Optional[FolderMonitor]:
    roots = split_dirs(config.get("watch_dirs"))
    if not roots:
        return None
    return FolderMonitor(scanner, roots, float(config.get("watch_settle_seconds") or 2),
                         int(config.get("watch_max_queue") or 1000),
                         float(config.get("watch_retry_minutes") or 5), on_results)
