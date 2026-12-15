"""
Event sources for runtime protection (core/runtime_guard.py).

FanotifySource  Linux, root (CAP_SYS_ADMIN). The kernel's fanotify API in
                notification mode: one FAN_CLOSE_WRITE event per file closed
                after writing, carrying the writer's pid and an open
                descriptor to the file, so the content is read without a race
                on the name. Exact attribution; no polling.
WatchdogSource  Every platform, no special rights. File-system events
                (inotify / FSEvents / ReadDirectoryChangesW through watchdog),
                attributed to the processes that hold files open for writing
                in that folder (core/containment.find_holders: /proc, lsof or
                the Restart Manager). Best effort: a process that opens, writes
                and closes each file between two polls can be missed.

EtwSource       Windows, administrator (core/runtime_etw.py). A real-time ETW
                session on the Microsoft-Windows-Kernel-File provider: the
                kernel names the process behind each write. Observes only.

best_source() picks fanotify (Linux), ETW (Windows) or Endpoint Security then
FSEvents (macOS) where they work and falls back to watchdog. A Windows
minifilter driver (blocking) is designed in docs/RUNTIME_PROTECTION.md; it
needs a signed driver and is not built here.

EsSource        macOS, Apple's Endpoint Security entitlement, root and Full Disk
                Access (core/runtime_es.py). The deploy/macos-es helper (system
                extension or child process) names the process behind each
                write. Observes only.
FsEventsSource  macOS, no entitlement (core/runtime_macos.py). FSEvents for what
                changed, libproc samples (write counters, open files, working
                folder) for who wrote it; replaces the lsof lookup there.

Nothing here acts on a process: sources only report who wrote what.
"""

from __future__ import annotations

import ctypes
import logging
import os
import select
import struct
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

if TYPE_CHECKING:
    from watchdog.events import FileSystemEvent

    from core.containment import Holder

    HolderLookup = Callable[[Sequence[str], Sequence[str]], List[Holder]]

from core.runtime_guard import EventSource, FileEvent, encrypted_looking, read_head
from detectors.file_integrity import HEAD_BYTES

logger = logging.getLogger("RansomwareScanner.runtime")

# ------------------------------------------------------------------ fanotify
FAN_CLOSE_WRITE = 0x00000008
FAN_Q_OVERFLOW = 0x00004000
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_NOTIF = 0x00000000
FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010
FAN_MARK_FILESYSTEM = 0x00000100
AT_FDCWD = -100
_METADATA = struct.Struct("=IBBHQii")          # struct fanotify_event_metadata
FANOTIFY_METADATA_VERSION = 3
READ_SIZE = 64 * 1024
MAX_BATCH = 512
YIELD_EVERY = 4


def _real_roots(roots: Sequence[str]) -> List[str]:
    out = []
    for r in roots:
        try:
            out.append(os.path.normcase(os.path.realpath(r)))
        except OSError:
            continue
    return out


def _under(path: str, roots: Sequence[str]) -> bool:
    p = os.path.normcase(path)
    return any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for r in roots)


def _comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def parse_fanotify(buf: bytes) -> List[Tuple[int, int, int]]:
    """(mask, fd, pid) for each event in a read() buffer; stops at a short or
    malformed record (the kernel never splits one, a bug or a test might)."""
    out, off = [], 0
    while off + _METADATA.size <= len(buf):
        length, version, _res, _mlen, mask, fd, pid = _METADATA.unpack_from(buf, off)
        if length < _METADATA.size or version != FANOTIFY_METADATA_VERSION:
            break
        out.append((mask, fd, pid))
        off += length
    return out


class FanotifySource(EventSource):
    name = "fanotify"

    def __init__(self, roots: Sequence[str]):
        self.roots = _real_roots(roots)
        self._fd = -1
        self._error = ""
        self.overflows = 0

    @property
    def error(self) -> str:
        return self._error

    def available(self) -> bool:
        if self._fd >= 0:
            return True
        if not sys.platform.startswith("linux") or not self.roots:
            self._error = "fanotify is Linux only" if self.roots else "no folder to watch"
            return False
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            init, mark = libc.fanotify_init, libc.fanotify_mark
        except (OSError, AttributeError) as e:
            self._error = f"fanotify not in this C library: {e}"
            return False
        init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int,
                         ctypes.c_char_p]
        fd = init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
                  os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | getattr(os, "O_CLOEXEC", 0))
        if fd < 0:
            self._error = f"fanotify_init: {os.strerror(ctypes.get_errno())} (needs root)"
            return False
        for root in self.roots:
            ok = False
            for scope in (FAN_MARK_FILESYSTEM, FAN_MARK_MOUNT):   # 4.20+, then older kernels
                if mark(fd, FAN_MARK_ADD | scope, FAN_CLOSE_WRITE, AT_FDCWD,
                        root.encode()) == 0:
                    ok = True
                    break
            if not ok:
                self._error = f"fanotify_mark {root}: {os.strerror(ctypes.get_errno())}"
                os.close(fd)
                return False
        self._fd = fd
        return True

    def events(self, stop: threading.Event) -> Iterable[List[FileEvent]]:
        if not self.available():
            return
        own = os.getpid()
        while not stop.is_set():
            try:
                ready, _w, _x = select.select([self._fd], [], [], 0.2)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                buf = os.read(self._fd, READ_SIZE)
            except BlockingIOError:
                continue
            except OSError:
                return
            records = parse_fanotify(buf)
            # Small batches: a trip is judged after each few files, not after the
            # whole read (hundreds of events, each needing a content check).
            for i in range(0, len(records), YIELD_EVERY):
                yield self._decode_records(records[i:i + YIELD_EVERY], own)

    def _decode(self, buf: bytes, own: int) -> List[FileEvent]:
        return self._decode_records(parse_fanotify(buf), own)

    def _decode_records(self, records: Sequence[Tuple[int, int, int]],
                        own: int) -> List[FileEvent]:
        batch: List[FileEvent] = []
        now = time.monotonic()
        for mask, fd, pid in records:
            if mask & FAN_Q_OVERFLOW:
                self.overflows += 1
                logger.warning("Runtime protection: the kernel dropped events (queue full)")
            if fd < 0:
                continue
            try:
                if pid == own or len(batch) >= MAX_BATCH:
                    continue
                try:
                    path = os.readlink(f"/proc/self/fd/{fd}")
                except OSError:
                    continue
                if not _under(path, self.roots):
                    continue
                try:
                    head = os.pread(fd, HEAD_BYTES, 0)
                except OSError:
                    head = b""
                batch.append(FileEvent(pid, path, now, "write", encrypted_looking(head),
                                       _comm(pid)))
            finally:
                os.close(fd)
        return batch

    def close(self) -> None:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
        self._fd = -1


# ------------------------------------------------------------------ watchdog
try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the environment
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore[assignment]
    WATCHDOG_AVAILABLE = False

_CHANGE_EVENTS = frozenset({"created", "modified", "moved", "closed"})
ATTRIBUTION_MEMORY = 2.0     # seconds a folder's last writer still explains new events
MAX_PENDING_PATHS = 5000
MAX_FOLDER_LOOKUPS = 16     # per batch, where the lookup cannot name files (Windows)


class _Handler(FileSystemEventHandler):
    def __init__(self, source: WatchdogSource):
        super().__init__()
        self.source = source

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.event_type not in _CHANGE_EVENTS or event.is_directory:
            return
        path = getattr(event, "dest_path", "") or event.src_path
        if path:
            self.source.note(os.fsdecode(path))


class WatchdogSource(EventSource):
    name = "watchdog"

    def __init__(self, roots: Sequence[str], interval: float = 0.2,
                 holders: Optional[HolderLookup] = None):
        self.roots = [os.path.abspath(r) for r in roots if os.path.isdir(r)]
        self.interval = max(0.05, float(interval))
        self._holders = holders                 # tests may replace the lookup
        self._observer: Optional[Any] = None
        self._lock = threading.Lock()
        self._pending: Set[str] = set()
        self._recent: Dict[str, Tuple[float, int, str]] = {}   # folder -> (when, pid, name)
        self.unattributed = 0

    def available(self) -> bool:
        return WATCHDOG_AVAILABLE and bool(self.roots)

    def note(self, path: str) -> None:
        with self._lock:
            if len(self._pending) < MAX_PENDING_PATHS:
                self._pending.add(path)

    def _take(self) -> List[str]:
        with self._lock:
            out, self._pending = sorted(self._pending), set()
        return out

    def _start(self) -> None:
        observer = Observer()
        handler = _Handler(self)
        for r in self.roots:
            observer.schedule(handler, r, recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer

    def _lookup(self, dirs: Sequence[str], files: Sequence[str]) -> List[Holder]:
        if self._holders is not None:
            return self._holders(dirs, files)
        from core.containment import find_holders
        return find_holders(dirs, files)

    def _holders_by_folder(self, paths: Sequence[str]) -> List[Tuple[str, List[Holder]]]:
        """(folder, holders) pairs. Linux and macOS name the files each process
        holds; Windows' Restart Manager names only the processes, so there the
        lookup is made per folder (at most MAX_FOLDER_LOOKUPS per batch) to know
        where each one writes. Processes the guard would never stop (this tool,
        critical, system, indexing and antivirus processes) are left out: they
        would only hide the real writer when they scan the same new files."""
        from core.containment import borrows_protected_name
        own = os.getpid()

        def usable(found: List[Holder]) -> List[Holder]:
            # A protected name counts only for a program in a system folder, so
            # malware named like svchost.exe elsewhere is still the writer.
            return [h for h in found if h.pid != own and not h.critical
                    and not borrows_protected_name(h, runner=runner)]

        runner = subprocess.run if self._holders is None else None

        dirs = sorted({os.path.dirname(p) for p in paths})
        if not dirs:
            return []
        holders = usable(self._lookup(dirs, paths))
        if len(dirs) == 1 or all(h.files for h in holders):
            only = os.path.normcase(os.path.abspath(dirs[0])) if len(dirs) == 1 else ""
            return [(only, holders)]
        out = [("", [h for h in holders if h.files])]
        for d in dirs[:MAX_FOLDER_LOOKUPS]:
            mine = [p for p in paths if os.path.dirname(p) == d]
            out.append((os.path.normcase(os.path.abspath(d)),
                        [h for h in usable(self._lookup([d], mine)) if not h.files]))
        return out

    def attribute(self, paths: Sequence[str], now: Optional[float] = None) -> List[FileEvent]:
        """Turn changed paths into events for the processes that wrote them."""
        now = time.monotonic() if now is None else now
        by_file: Dict[str, List[Tuple[int, str]]] = {}
        by_dir: Dict[str, Set[Tuple[int, str]]] = {}
        for folder, holders in self._holders_by_folder(paths):
            for h in holders:
                for f in h.files:
                    key = os.path.normcase(os.path.abspath(f))
                    by_file.setdefault(key, []).append((h.pid, h.name))
                    by_dir.setdefault(os.path.dirname(key), set()).add((h.pid, h.name))
                if not h.files and folder:      # Windows: a process, not its files
                    by_dir.setdefault(folder, set()).add((h.pid, h.name))
        for d, who in by_dir.items():
            if len(who) == 1:
                pid, name = next(iter(who))
                self._recent[d] = (now, pid, name)
        out = []
        for p in paths:
            key = os.path.normcase(os.path.abspath(p))
            writers = by_file.get(key)
            if not writers:
                folder = os.path.dirname(key)
                folks = by_dir.get(folder)
                if folks and len(folks) == 1:
                    writers = list(folks)
                else:
                    recent = self._recent.get(folder)
                    if recent and now - recent[0] <= ATTRIBUTION_MEMORY:
                        writers = [(recent[1], recent[2])]
            if not writers:
                self.unattributed += 1
                continue
            head = read_head(p)
            verdict = bool(head) and encrypted_looking(head or b"")
            for pid, name in writers:
                out.append(FileEvent(pid, p, now, "write", verdict, name))
        return out

    def events(self, stop: threading.Event) -> Iterable[List[FileEvent]]:
        if not self.available():
            return
        if self._observer is None:
            self._start()
        while not stop.is_set():
            stop.wait(self.interval)
            paths = self._take()
            if paths:
                try:
                    yield self.attribute(paths)
                except Exception:
                    logger.exception("Runtime protection could not attribute file events")

    def close(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
        self._observer = None


def best_source(roots: Sequence[str], wanted: str = "auto",
                es_helper: str = "") -> Optional[EventSource]:
    """fanotify where it works (Linux, root), ETW where it works (Windows,
    administrator), Endpoint Security then FSEvents on macOS, else watchdog;
    None if none of them."""
    wanted = (wanted or "auto").lower()
    if wanted in ("auto", "etw") and (sys.platform == "win32" or wanted == "etw"):
        from core.runtime_etw import EtwSource
        etw = EtwSource(roots)
        if etw.available():
            return etw
        if wanted == "etw":
            logger.warning("Runtime protection: ETW unavailable (%s)", etw.error)
            return None
        logger.info("Runtime protection: ETW unavailable (%s); using file events "
                    "with best-effort attribution.", etw.error)
    if wanted in ("auto", "fanotify"):
        fan = FanotifySource(roots)
        if fan.available():
            return fan
        if wanted == "fanotify":
            logger.warning("Runtime protection: fanotify unavailable (%s)", fan.error)
            return None
        logger.info("Runtime protection: fanotify unavailable (%s); using file events "
                    "with best-effort attribution.", fan.error)
    if wanted in ("auto", "endpointsecurity") and (sys.platform == "darwin"
                                                    or wanted == "endpointsecurity"):
        from core.runtime_es import EsSource
        es = EsSource(roots, helper=es_helper)
        if es.available():
            return es
        if wanted == "endpointsecurity":
            logger.warning("Runtime protection: Endpoint Security unavailable (%s)", es.error)
            return None
        logger.info("Runtime protection: Endpoint Security unavailable (%s); using "
                    "FSEvents with sampled attribution.", es.error)
    if wanted in ("auto", "fsevents") and (sys.platform == "darwin" or wanted == "fsevents"):
        from core.runtime_macos import FsEventsSource
        fse = FsEventsSource(roots)
        if fse.available():
            return fse
        if wanted == "fsevents":
            logger.warning("Runtime protection: FSEvents with libproc unavailable here")
            return None
    if wanted in ("auto", "watchdog"):
        src = WatchdogSource(roots)
        return src if src.available() else None
    return None
