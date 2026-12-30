"""
Event sources for runtime protection (core/runtime_guard.py).

FanotifySource  Linux, root (CAP_SYS_ADMIN). The kernel's fanotify API in
                notification mode: one FAN_CLOSE_WRITE event per file closed
                after writing, carrying the writer's pid and an open
                descriptor to the file, so the content is read without a race
                on the name. Exact attribution; no polling.
WatchdogSource  Every platform, no special rights. File-system events
                (inotify / FSEvents / ReadDirectoryChangesW through watchdog)
                for what changed, and repeated looks at the files that
                processes have open (core/containment.look_up_holders: /proc, lsof
                or core/open_files.py) for who changed it. Best effort: a
                process that opens, writes and closes each file between two
                looks can be missed.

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
from dataclasses import dataclass, field
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Hashable,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

if TYPE_CHECKING:
    from watchdog.events import FileSystemEvent

    from core.containment import Holder

    HolderLookup = Callable[[Sequence[str], Sequence[str]], List[Holder]]

from core.open_files import FileState, Seen, least_written, state
from core.runtime_guard import EventSource, FileEvent, encrypted_looking, read_head
from detectors.file_integrity import HEAD_BYTES, RANSOM_NOTE_RE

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
MAX_PENDING_PATHS = 5000
WAIT_SECONDS = 10.0          # a suspicious change waits this long for its writer
LOOK_SECONDS = 2.0           # after the last one, open files are looked at this long; a file
#                              that was seen open explains a change this long
MIN_PROOFS = 2               # files shown to be its work before a process is the writer
HOT_CHANGES = 3              # so many waiting changes shorten the pause between looks
HOT_INTERVAL = 0.05          # to this, where a look is quick
LONGEST_PAUSE = 0.5          # after a look that took long: something else keeps the computer busy
MAX_LOOK_FOLDERS = 16        # the folders of the newest changes, per look
MAX_HELD_FILES = 8           # files seen open by one process and changed, asked about again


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


@dataclass
class _Change:
    """An encrypted-looking file or a ransom note whose writer is not known yet."""
    path: str
    when: float
    encrypted: bool
    state: Optional[FileState]
    reported: bool = False


class _Sighting(NamedTuple):
    """A file that a process had open at a look."""
    when: float
    state: FileState
    seen: Optional[Seen]                    # what Windows told; None: it was open for writing

    def still_written(self, later: Optional[FileState]) -> bool:
        """Was it changed again right after it was seen open? The times of the file itself say so,
        however late this tool came to look: an encryptor that keeps every processor busy holds it
        up, too."""
        passed = later.content[0] - self.state.content[0] if later else 0
        return 0 < passed <= LOOK_SECONDS * 1e9


@dataclass
class _Process:
    """What the looks showed about one process."""
    name: str
    started: Optional[str]
    held: Dict[Hashable, _Sighting] = field(default_factory=dict)   # file -> the last one
    wrote: Dict[Hashable, float] = field(default_factory=dict)      # shown to be its work
    maybe: Dict[Hashable, _Change] = field(default_factory=dict)    # its work, or done just before
    written: List[Tuple[float, int]] = field(default_factory=list)  # Windows: bytes in all, by when

    def grown(self) -> int:
        """Bytes it is known to have written since it was first seen."""
        return self.written[-1][1] - self.written[0][1] if self.written else 0

    def proofs(self) -> Dict[Hashable, float]:
        """The files shown to be its work, and when each changed. One that changed while
        Windows was asked who has it open counts only when the process has written as
        much: a virus scanner opens each file right after its writer closed it."""
        if self.grown() < least_written(c.state for c in self.maybe.values()):
            return self.wrote
        return {**{key: c.when for key, c in self.maybe.items()}, **self.wrote}


class WatchdogSource(EventSource):
    """File events say what changed, not who did it, and the system names the
    processes that have a file open, not its writer: Word has every document open
    that is on the screen. So nobody is the writer because of an open file alone.

    * An ordinary change is an event at once, without a writer (pid 0). The
      recovery store copies the new version, and no open file is looked at.
    * An encrypted-looking file or a ransom note waits for its writer, and looks
      record which process has which file open. A file that a process had open for
      writing, let go of, and that waits here since then, is a proof. Windows does
      not tell reading from writing; there the file must have been changed after it
      was seen open.
    * The process with the most proofs, at least MIN_PROOFS, is the writer of all
      that waits. Windows also tells how much it has written: when that cannot be
      all, only the files of the proofs are its work."""

    name = "watchdog"
    report_unattributed = True

    def __init__(self, roots: Sequence[str], interval: float = 0.2,
                 holders: Optional[HolderLookup] = None):
        self.roots = [os.path.abspath(r) for r in roots if os.path.isdir(r)]
        self.interval = max(0.05, float(interval))
        self._holders = holders                 # tests may replace the lookup
        self._observer: Optional[Any] = None
        self._lock = threading.Lock()
        self._pending: Dict[str, None] = {}                    # newest last
        self._waiting: Dict[Hashable, _Change] = {}            # newest last
        self._processes: Dict[int, _Process] = {}
        self._last_change = self._hot_until = float("-inf")
        self.look_seconds = 0.0                 # what the last look took
        self.unattributed = 0                   # suspicious changes without a writer

    def available(self) -> bool:
        return WATCHDOG_AVAILABLE and bool(self.roots)

    def note(self, path: str) -> None:
        with self._lock:
            if path in self._pending:
                del self._pending[path]             # the newest change goes last
            elif len(self._pending) >= MAX_PENDING_PATHS:
                return
            self._pending[path] = None

    def _take(self) -> List[str]:
        with self._lock:
            out, self._pending = list(self._pending), {}
        return out

    def _start(self) -> None:
        observer = Observer()
        handler = _Handler(self)
        for r in self.roots:
            observer.schedule(handler, r, recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer

    # -------------------------------------------------- who wrote it
    def attribute(self, paths: Sequence[str], now: Optional[float] = None) -> List[FileEvent]:
        """The events of the changed `paths`, and of earlier changes whose writer is
        known now."""
        now = time.monotonic() if now is None else now
        self._expire(now)
        events = self._judge(paths, now)
        if self._waiting and now - self._last_change <= LOOK_SECONDS:
            try:
                self._look(now)
            except Exception as e:                   # who was not found then is not known
                logger.warning("Runtime protection could not look at the open files: %s", e)
            events += self._explain()
        return events

    def waiting(self) -> int:
        """Suspicious changes that still wait for their writer."""
        return len(self._waiting)

    def forget(self, pids: Sequence[int]) -> None:
        """These were stopped: what still changes is the work of somebody else. The watcher of
        program memory calls this from a thread of its own."""
        for pid in pids:
            self._processes.pop(pid, None)

    def _judge(self, paths: Sequence[str], now: float) -> List[FileEvent]:
        ordinary = []
        for path in paths:
            head, seen = read_head(path), state(path)
            encrypted = bool(head) and encrypted_looking(head or b"")
            key = seen.file if seen else path
            if self._waiting.pop(key, None):         # judged again
                self.unattributed -= 1
            if not encrypted and not (seen and RANSOM_NOTE_RE.search(os.path.basename(path))):
                ordinary.append(FileEvent(0, path, now, "write", False))
                continue
            self._waiting[key] = _Change(path, now, encrypted, seen)
            self._last_change = now
            self.unattributed += 1
        if len(self._waiting) >= HOT_CHANGES and self._last_change == now:
            self._hot_until = now + LOOK_SECONDS
        return ordinary

    def _lookup(self, dirs: Sequence[str], files: Sequence[str]) -> List[Holder]:
        if self._holders is not None:
            return self._holders(dirs, files)
        from core.containment import look_up_holders
        # Linux lists the open files of each process, whatever their folder: there the
        # protected folders are asked about as a whole.
        return look_up_holders(self.roots if sys.platform.startswith("linux") else dirs, files)

    def _ask(self, files: Sequence[str] = ()) -> List[Holder]:
        """Who has `files` open, and others where files wait for their writer? Processes
        the guard would never stop (this tool, critical, system, indexing and antivirus
        processes) are left out. A protected name counts only for a program in a
        system folder: malware named like svchost.exe elsewhere may be the writer."""
        from core.containment import borrows_protected_name
        began = time.perf_counter()
        newest: Dict[str, str] = {}                  # folder -> its last changed file
        for change in reversed(list(self._waiting.values())):
            newest.setdefault(os.path.dirname(change.path), change.path)
        dirs = list(newest)[:MAX_LOOK_FOLDERS]
        runner = subprocess.run if self._holders is None else None
        try:
            return [h for h in self._lookup(dirs, [*files, *(newest[d] for d in dirs)])
                    if h.pid != os.getpid() and not h.critical
                    and not borrows_protected_name(h, runner=runner)]
        finally:
            self.look_seconds = time.perf_counter() - began

    def _process(self, h: Holder) -> _Process:
        known = self._processes.get(h.pid)
        if known is None or known.started != h.started:      # CR-36: a pid used again
            known = self._processes[h.pid] = _Process(h.name, h.started)
        return known

    def _look(self, now: float) -> None:
        """Note who has which file open, and judge what was let go since the last look."""
        asked = {key for p in list(self._processes.values())              # the newest of each
                 for key in [k for k in reversed(p.held) if k in self._waiting][:MAX_HELD_FILES]}
        still = set()
        for h in self._ask([self._waiting[key].path for key in asked]):
            process = self._process(h)
            for path in h.files:
                seen = h.seen.get(path)
                at = seen.state if seen else state(path)
                if at is not None:
                    process.held[at.file] = _Sighting(now, at, seen)
                    still.add((h.pid, at.file))
                if seen and seen.written is not None:
                    process.written.append((now, seen.written))
        for pid, process in list(self._processes.items()):
            for key in asked.intersection(process.held):
                if (pid, key) not in still:
                    self._let_go(process, key)

    def _let_go(self, process: _Process, key: Hashable) -> None:
        """`process` has closed a file that waits here. Is that its work?"""
        held, change = process.held[key], self._waiting[key]
        when, seen = held.when, held.seen
        if change.when > when + LOOK_SECONDS and not held.still_written(change.state):
            return                                   # changed later, by somebody else
        if seen is None:
            process.wrote[key] = change.when
        elif change.when > when and change.state and change.state.content != seen.state.content:
            if seen.same:
                process.wrote[key] = change.when
            else:
                process.maybe[key] = change
        else:
            return                                   # not changed since: it may have read it
        del process.held[key]

    def _explain(self) -> List[FileEvent]:
        """The events of what waits, once a process is shown to be the writer."""
        shown, processes = [], dict(self._processes)
        for pid, p in processes.items():
            proofs = p.proofs()
            if len(proofs) >= MIN_PROOFS:
                shown.append((len(proofs), p.grown(), max(proofs.values()), pid))
        if not shown:
            return []
        pid = max(shown)[-1]
        writer = processes[pid]
        mine = dict(self._waiting)
        if writer.written and 2 * writer.grown() < least_written(c.state for c in mine.values()):
            proofs = writer.proofs()
            mine = {key: c for key, c in mine.items() if key in proofs}
        for key in mine:
            del self._waiting[key]
        self.unattributed -= len(mine)
        return [FileEvent(pid, c.path, c.when, "write", c.encrypted, writer.name)
                for c in mine.values()]

    def _expire(self, now: float) -> None:
        old = now - WAIT_SECONDS
        self._waiting = {k: c for k, c in self._waiting.items() if c.when >= old}
        for pid, p in list(self._processes.items()):
            p.held = {k: held for k, held in p.held.items() if held.when >= old}
            p.wrote = {k: when for k, when in p.wrote.items() if when >= old}
            p.maybe = {k: c for k, c in p.maybe.items() if c.when >= old}
            p.written = [seen for seen in p.written if seen[0] >= old]
            if not (p.held or p.wrote or p.maybe):
                self.forget([pid])

    # -------------------------------------------------- the loop
    def pause(self, now: float) -> float:
        """Seconds until the next step. Shorter while several files wait for their
        writer: an encryptor has each file open for a moment only. Looks take at most
        half of the time, unless something else holds them up."""
        if now >= self._hot_until:
            return self.interval
        return min(max(HOT_INTERVAL, 3 * self.look_seconds),
                   max(self.interval, self.look_seconds), max(self.interval, LONGEST_PAUSE))

    def _batch(self, paths: Sequence[str]) -> List[FileEvent]:
        """Give attribution first chance, then report each unresolved change once.

        Retain evidence for a later identification. A delayed poll may already be
        beyond the attribution window, so save expiring observations before it.
        """
        if not self.report_unattributed or not self._waiting:
            return self.attribute(paths)
        now = time.monotonic()
        updated = set(paths)
        expired = [c for c in self._waiting.values() if not c.reported
                   and c.when < now - WAIT_SECONDS and c.path not in updated]
        batch = self.attribute(paths, now)
        due = [c for c in self._waiting.values() if not c.reported
               and c.when <= now - LOOK_SECONDS]
        for change in expired + due:
            change.reported = True
            batch.append(FileEvent(0, change.path, change.when, "unattributed", change.encrypted))
        return batch

    def events(self, stop: threading.Event) -> Iterable[List[FileEvent]]:
        if not self.available():
            return
        if self._observer is None:
            self._start()
        while not stop.is_set():
            stop.wait(self.pause(time.monotonic()))
            paths = self._take()
            if paths or self._waiting:
                try:
                    yield self._batch(paths)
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
