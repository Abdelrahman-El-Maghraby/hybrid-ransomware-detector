"""
macOS fallback source for runtime protection: FSEvents plus libproc sampling.

Without Apple's Endpoint Security entitlement (docs/RUNTIME_PROTECTION.md, 3.4)
macOS gives an unsigned program no event that names the process behind a file
write. The generic fallback (runtime_sources.WatchdogSource) asks `lsof` who
holds files open each time FSEvents reports a change; `lsof` takes from half a
second to several seconds on a busy Mac, so a writer that opens, writes and
closes each file in a few milliseconds is mostly gone before it is asked.

FsEventsSource keeps FSEvents (through watchdog) for *what* changed and asks
the kernel directly, through libproc, *who* is writing:

1. Every IDLE_INTERVAL it reads each process's logical write counter
   (proc_pid_rusage, RUSAGE_INFO_V4 ri_logical_writes). One cheap call per
   process; it only keeps a baseline.
2. While FSEvents is reporting changes under the protected folders (HOT_SECONDS
   after the last one) it samples every HOT_INTERVAL. Only processes whose
   write counter grew are looked at more closely: their open files
   (proc_pidinfo PROC_PIDLISTFDS, proc_pidfdinfo PROC_PIDFDVNODEPATHINFO) and
   their working folder (PROC_PIDVNODEPATHINFO).
3. A changed file is the work of the process that had it open for writing and
   has let go of it. An editor keeps its document open: that alone shows
   nothing (CR-50). Failing that, it is the work of the one process that works
   in the file's folder (a folder handle, or its working folder) and wrote at
   least as much as was changed there.
4. runtime_sources.WatchdogSource names a process once two files are shown to
   be its work, and then gives it every change that still waits for a writer.

What it still cannot do (stated in docs/RUNTIME_PROTECTION.md): it observes
only (no blocking), it can miss a writer that is never sampled while it has
something open in the folder, and without root it sees only the user's own
processes. The Endpoint Security client removes all three.

Nothing here acts on a process.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
import random
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Deque,
    Dict,
    Hashable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)

if TYPE_CHECKING:
    from core.containment import Holder

from core.open_files import least_written, state
from core.runtime_sources import LOOK_SECONDS, WatchdogSource

logger = logging.getLogger("RansomwareScanner.runtime")

# libproc / sys/proc_info.h
PROC_ALL_PIDS = 1
PROC_PIDLISTFDS = 1
PROC_PIDVNODEPATHINFO = 9
PROC_PIDFDVNODEPATHINFO = 2
PROX_FDTYPE_VNODE = 1
RUSAGE_INFO_V4 = 4
FWRITE = 0x0002
MAXPATHLEN = 1024
FDINFO_SIZE = 8                     # struct proc_fdinfo
VNODE_INFO_SIZE = 152               # struct vnode_info (vinfo_stat 136 + 16)
VNODE_INFO_PATH_SIZE = VNODE_INFO_SIZE + MAXPATHLEN            # 1176
FDINFO_WITH_PATH_SIZE = 24 + VNODE_INFO_PATH_SIZE              # 1200
VNODEPATHINFO_SIZE = 2 * VNODE_INFO_PATH_SIZE                  # 2352
RUSAGE_V4_SIZE = 16 + 35 * 8                                   # 296
LOGICAL_WRITES_OFFSET = 16 + 27 * 8                            # ri_logical_writes

# Sampling (documented defaults; new layer, no existing threshold changed)
IDLE_INTERVAL = 1.0       # baseline of write counters while nothing changes
HOT_INTERVAL = 0.05       # while files change under the protected folders
FAST_INTERVAL = 0.01      # while several encrypted-looking files wait for their writer
HOT_SECONDS = 3.0         # how long after the last change sampling stays fast
MEMORY_SECONDS = 5.0      # how long a sighting still explains a change
MAX_CPU_SHARE = 0.25      # a slow sample stretches the interval to stay under this


class Libproc:
    """The few libproc calls the sampler needs. Each returns None (or empty) when
    the process is gone or not ours to inspect."""

    def __init__(self, lib: Any = None):
        self.lib = lib or ctypes.CDLL(ctypes.util.find_library("proc") or "libproc.dylib")
        L = self.lib
        L.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                    ctypes.c_int]
        L.proc_listpids.restype = ctypes.c_int
        L.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                   ctypes.c_void_p, ctypes.c_int]
        L.proc_pidinfo.restype = ctypes.c_int
        L.proc_pidfdinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                     ctypes.c_void_p, ctypes.c_int]
        L.proc_pidfdinfo.restype = ctypes.c_int
        L.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        L.proc_pid_rusage.restype = ctypes.c_int
        L.proc_name.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        L.proc_name.restype = ctypes.c_int
        L.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        L.proc_pidpath.restype = ctypes.c_int

    def pids(self) -> List[int]:
        n = self.lib.proc_listpids(PROC_ALL_PIDS, 0, None, 0)
        if n <= 0:
            return []
        buf = (ctypes.c_int * (n // 4 + 64))()
        got = self.lib.proc_listpids(PROC_ALL_PIDS, 0, buf, ctypes.sizeof(buf))
        return [p for p in buf[:max(0, got) // 4] if p > 0]

    def writes(self, pid: int) -> Optional[int]:
        buf = ctypes.create_string_buffer(RUSAGE_V4_SIZE)
        if self.lib.proc_pid_rusage(pid, RUSAGE_INFO_V4, buf) != 0:
            return None
        return int.from_bytes(buf.raw[LOGICAL_WRITES_OFFSET:LOGICAL_WRITES_OFFSET + 8],
                              "little")

    def files(self, pid: int) -> List[Tuple[str, bool]]:
        """(path, open for writing) for every file and folder the process has open."""
        size = self.lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, None, 0)
        if size <= 0:
            return []
        buf = ctypes.create_string_buffer(size + 32 * FDINFO_SIZE)
        got = self.lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf, len(buf))
        out = []
        info = ctypes.create_string_buffer(FDINFO_WITH_PATH_SIZE)
        raw = buf.raw
        for off in range(0, max(0, got) - FDINFO_SIZE + 1, FDINFO_SIZE):
            fd = int.from_bytes(raw[off:off + 4], "little", signed=True)
            kind = int.from_bytes(raw[off + 4:off + 8], "little")
            if kind != PROX_FDTYPE_VNODE:
                continue
            if self.lib.proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, info,
                                       FDINFO_WITH_PATH_SIZE) != FDINFO_WITH_PATH_SIZE:
                continue
            flags = int.from_bytes(info.raw[0:4], "little")
            path = _c_string(info.raw[24 + VNODE_INFO_SIZE:FDINFO_WITH_PATH_SIZE])
            if path:
                out.append((path, bool(flags & FWRITE)))
        return out

    def cwd(self, pid: int) -> str:
        buf = ctypes.create_string_buffer(VNODEPATHINFO_SIZE)
        if self.lib.proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, buf,
                                 VNODEPATHINFO_SIZE) != VNODEPATHINFO_SIZE:
            return ""
        return _c_string(buf.raw[VNODE_INFO_SIZE:VNODE_INFO_PATH_SIZE])

    def name(self, pid: int) -> Tuple[str, str]:
        buf = ctypes.create_string_buffer(4 * MAXPATHLEN)
        n = self.lib.proc_pidpath(pid, buf, len(buf))
        exe = _c_string(buf.raw[:n]) if n > 0 else ""
        nbuf = ctypes.create_string_buffer(256)
        n = self.lib.proc_name(pid, nbuf, len(nbuf))
        return (_c_string(nbuf.raw[:max(0, n)]) or os.path.basename(exe)), exe


def _c_string(raw: bytes) -> str:
    end = raw.find(b"\0")
    return os.fsdecode(raw if end < 0 else raw[:end])


def libproc_or_none() -> Optional[Libproc]:
    if sys.platform != "darwin":
        return None
    try:
        return Libproc()
    except (OSError, AttributeError):
        return None


@dataclass
class Sighting:
    """A process had a file open for writing."""
    when: float
    pid: int


@dataclass
class _Proc:
    name: str = ""
    exe: str = ""
    writes: Optional[int] = None
    grew_at: float = -1e9
    grown: Deque[Tuple[float, int]] = field(default_factory=deque)   # (when, bytes written)
    open: Dict[Hashable, str] = field(default_factory=dict)   # open now: file -> its folder
    left: Dict[str, float] = field(default_factory=dict)      # folder of a file it let go
    folders: Dict[str, float] = field(default_factory=dict)   # folder it works in -> last seen


class WriterSampler:
    """Remembers which processes were writing, and where, from libproc samples."""

    def __init__(self, proc: Any, roots: Sequence[str], clock: Callable[[], float] = time.monotonic):
        self.proc = proc
        self.roots = [_norm(r) for r in roots]
        self.clock = clock
        self.procs: Dict[int, _Proc] = {}
        self.files: Dict[Hashable, Sighting] = {}     # file -> last write-open sighting
        self.own = os.getpid()
        self.samples = 0
        self.last_cost = 0.0

    def _under(self, path: str) -> bool:
        p = _norm(path)
        return any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for r in self.roots)

    def sample(self, look: bool = True) -> None:
        """One pass. With look=False only the write counters are refreshed."""
        start = time.perf_counter()
        now = self.clock()
        alive: Set[int] = set()
        for pid in self.proc.pids():
            if pid == self.own:
                continue
            alive.add(pid)
            w = self.proc.writes(pid)
            p = self.procs.get(pid)
            if p is None:
                p = self.procs[pid] = _Proc()
                p.writes = w                # first sight: a baseline only
                continue
            if w is not None and p.writes is not None and w > p.writes:
                p.grew_at = now
                p.grown.append((now, w - p.writes))
            p.writes = w
            if look and now - p.grew_at <= HOT_SECONDS:
                self._look(pid, p, now)
        for gone in set(self.procs) - alive:
            del self.procs[gone]
        self._forget(now)
        self.samples += 1
        self.last_cost = time.perf_counter() - start

    def _look(self, pid: int, p: _Proc, now: float) -> None:
        if not p.name:
            p.name, p.exe = self.proc.name(pid)
        opened: Dict[Hashable, str] = {}
        written = []
        for path, writing in self.proc.files(pid):
            if not self._under(path):
                continue
            if not writing and os.path.isdir(path):
                p.folders[_norm(path)] = now             # an open folder handle (readdir)
                continue
            key = _file(path)
            opened[key] = os.path.dirname(_norm(path))
            if writing:
                written.append(key)
        for key in set(p.open) - set(opened):
            p.left[p.open[key]] = now
        p.open = opened                      # before the sightings: writers() compares them
        for key in written:
            self.files[key] = Sighting(now, pid)
        cwd = self.proc.cwd(pid)
        if cwd and self._under(cwd):
            p.folders[_norm(cwd)] = now

    def _forget(self, now: float) -> None:
        for k in [k for k, s in self.files.items() if now - s.when > LOOK_SECONDS]:
            del self.files[k]
        for p in self.procs.values():
            for seen in (p.folders, p.left):
                for d in [d for d, t in seen.items() if now - t > MEMORY_SECONDS]:
                    del seen[d]
            while p.grown and now - p.grown[0][0] > MEMORY_SECONDS:
                p.grown.popleft()

    def writers(self, paths: Sequence[str]) -> Dict[int, List[str]]:
        """pid -> the given paths it is taken to have written."""
        now = self.clock()
        procs = dict(self.procs)                 # the sampling thread changes it
        out: Dict[int, List[str]] = {}
        rest: Dict[str, List[str]] = {}          # folder -> files nobody was seen with
        for path in paths:
            key = _file(path)
            seen = self.files.get(key)
            if seen is None or now - seen.when > LOOK_SECONDS or seen.pid not in procs:
                rest.setdefault(os.path.dirname(_norm(os.path.realpath(path))), []).append(path)
            elif key not in procs[seen.pid].open:
                out.setdefault(seen.pid, []).append(path)
        for folder, mine in rest.items():
            here = [pid for pid, p in procs.items() if now - p.grew_at <= MEMORY_SECONDS
                    and (folder in p.folders or folder in p.left)]
            if len(here) == 1 and folder in procs[here[0]].folders \
                    and self._wrote_enough(procs[here[0]], mine):
                out.setdefault(here[0], []).extend(mine)
        return out

    @staticmethod
    def _wrote_enough(p: _Proc, paths: Sequence[str]) -> bool:
        return sum(size for _when, size in list(p.grown)) >= least_written(map(state, paths))

    def identity(self, pid: int) -> Tuple[str, str]:
        p = self.procs.get(pid)
        if p is None:
            return "", ""
        if not p.name:
            p.name, p.exe = self.proc.name(pid)
        return p.name, p.exe


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _file(path: str) -> Hashable:
    """What names a file for the sampler: a renamed file stays the same one."""
    seen = state(path)                      # FSEvents and libproc may spell a path differently
    return seen.file if seen else _norm(os.path.realpath(path))


class FsEventsSource(WatchdogSource):
    """FSEvents for what changed, libproc samples for who wrote it (macOS)."""

    name = "fsevents"

    def __init__(self, roots: Sequence[str], interval: float = 0.2, proc: Any = None):
        super().__init__(roots, interval=interval)
        self._proc = proc if proc is not None else libproc_or_none()
        # sample real paths: FSEvents reports /private/var/... for /var/...
        self.roots = [os.path.realpath(r) for r in self.roots]
        self.sampler = WriterSampler(self._proc, self.roots) if self._proc else None
        self._sample_until = 0.0
        self._wake = threading.Event()
        self._halt = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def available(self) -> bool:
        return self.sampler is not None and super().available()

    def note(self, path: str) -> None:
        super().note(path)
        now = time.monotonic()
        if now >= self._sample_until:
            self._wake.set()                     # leave the slow pace at once
        self._sample_until = now + HOT_SECONDS

    def _start(self) -> None:
        assert self.sampler is not None
        self.sampler.sample(look=False)          # baselines before any change
        self._halt.clear()
        self._thread = threading.Thread(target=self._run, name="aegis-libproc-sampler",
                                        daemon=True)
        self._thread.start()
        super()._start()

    def _run(self) -> None:
        assert self.sampler is not None
        while not self._halt.is_set():
            now = time.monotonic()
            try:
                self.sampler.sample(look=now < self._sample_until)
            except Exception:
                logger.exception("Runtime protection: libproc sample failed")
            self._wake.wait(self._rest(now))
            self._wake.clear()

    def _rest(self, now: float) -> float:
        """Seconds until the next sample. They vary: a steady beat could always fall into
        the moment between two files of a writer that has a steady beat too."""
        assert self.sampler is not None
        interval = (FAST_INTERVAL if now < self._hot_until       # a writer is looked for
                    else HOT_INTERVAL if now < self._sample_until else IDLE_INTERVAL)
        cost = self.sampler.last_cost
        return max(interval, cost / MAX_CPU_SHARE - cost) * random.uniform(0.5, 1.5)  # nosec B311

    def _lookup(self, dirs: Sequence[str], files: Sequence[str]) -> List[Holder]:
        from core.containment import Holder
        if self.sampler is None:
            return []
        if self._holders is not None:
            return self._holders(dirs, files)
        out = []
        waiting = [change.path for change in self._waiting.values()]
        for pid, mine in self.sampler.writers(waiting).items():
            name, exe = self.sampler.identity(pid)
            out.append(Holder(pid=pid, name=name, exe=exe, files=list(mine)))
        return out

    def _look(self, now: float) -> None:
        """The samples have looked already: what they name is that process's work."""
        for h in self._ask():
            process = self._process(h)
            for path in h.files:
                seen = state(path)
                if seen is not None:
                    process.wrote[seen.file] = now

    def close(self) -> None:
        self._halt.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None
        super().close()


__all__ = ["FsEventsSource", "WriterSampler", "Libproc", "libproc_or_none",
           "IDLE_INTERVAL", "HOT_INTERVAL", "HOT_SECONDS", "MEMORY_SECONDS"]
