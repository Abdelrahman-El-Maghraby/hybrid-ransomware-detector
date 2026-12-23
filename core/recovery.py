"""
File recovery store: keep a recent good copy of the files in the protected
folders, so files encrypted before runtime protection stopped the process can
be brought back.

WHY THIS EXISTS
---------------
Runtime protection (core/runtime_guard.py) acts after a write completed, so the
first files of an attack are already encrypted when the process is suspended,
and an encryptor that finishes a folder in milliseconds finishes before any
stop. This store holds the content those files had *before*.

HOW
---
* When the guard starts, it takes a **baseline**: every regular file in the
  protected folders, newest first, until the size budget is used. Files that
  already look encrypted are skipped.
* While it runs, every changed file that does **not** look encrypted is copied
  again (the newest good version), once it has not changed for SETTLE_SECONDS: a
  file that is being encrypted looks harmless for a moment. Encrypted-looking and
  emptied files are never stored, so the copy that survives an attack is the last
  good one.
* Copies are content-addressed (SHA-256), zlib-compressed blobs in a private
  folder (0700), described in a SQLite index. Identical content is stored once.
* Bounds: RECOVERY_MAX_MB in total, RECOVERY_MAX_FILE_MB per file,
  RECOVERY_VERSIONS versions per path. Over budget, the oldest versions go
  first, and a file's only version goes last.
* `--recover DEST` writes the newest stored version of every damaged file
  (missing, or now encrypted-looking) into a new folder DEST that mirrors the
  original paths. It never overwrites anything, so a wrong guess costs nothing.

LIMITS
------
This is a copy on the same machine, not a backup. Ransomware that runs as the
same user can delete or encrypt the store too, unless the guard runs as another
user (fanotify mode runs as root, and the store is then root-owned). A version
that was encrypted before it could settle is not kept; the one before it is.
Files larger than RECOVERY_MAX_FILE_MB are not kept.
"""

from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
import stat
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from engine.fsutil import open_shared

logger = logging.getLogger("RansomwareScanner.recovery")

# Documented config defaults of this new feature (engine/config.py).
DEFAULT_MAX_MB = 1024
DEFAULT_MAX_FILE_MB = 32
DEFAULT_VERSIONS = 3
QUEUE_SIZE = 2048                  # pending copies; more are dropped and counted
SETTLE_SECONDS = 1.0               # a file is copied when it has not changed for this long
LONGEST_WAIT = 30.0                # or this often, when it never rests (a log)
BLOB_MAGIC = b"AEGISREC1\n"        # so a blob is never mistaken for ciphertext


def _private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _read_regular(path: str, limit: int, head: int = 0) -> Optional[bytes]:
    """Whole content of a regular file no larger than `limit` (or only its first
    `head` bytes), else None. Opened without following it into a FIFO or a device."""
    try:
        fd = open_shared(path)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        if head:
            return os.read(fd, head)
        chunks = []
        total = 0
        while True:
            part = os.read(fd, 1 << 20)
            if not part:
                break
            total += len(part)
            if total > limit:               # grew while we read
                return None
            chunks.append(part)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _looks_encrypted(data: bytes) -> bool:
    """The runtime guard's test (core/runtime_guard.encrypted_looking), kept
    here so this module needs nothing from the containment code: random, no
    known format header, not a legitimate encrypted container."""
    from detectors.file_integrity import (
        HEAD_BYTES,
        detect_format,
        encrypted_container_format,
        looks_encrypted,
    )
    head = data[:HEAD_BYTES]
    if not head or not looks_encrypted(head):
        return False
    if encrypted_container_format(head):
        return False
    return detect_format(head) == "unknown"


def _newly_random(now: bytes, before: bytes) -> bool:
    """True when a 1 KiB block at the start of `now` is random although the same
    block of the good copy `before` was not: a file that was encrypted only in
    part, as intermittent encryption does, or that a writer was stopped in the
    middle of. Only an unknown-format file counts, as in _looks_encrypted. An
    encrypted-container header counts only if the good copy had one too: about
    1 in 2,000 random buffers starts like a PGP packet, and a file that was not
    encrypted before is not a PGP file now just because its random first bytes
    say so."""
    from detectors.file_integrity import (
        HEAD_BYTES,
        MIN_RANDOMNESS_SAMPLE,
        detect_format,
        encrypted_container_format,
        looks_random,
    )
    now, before = now[:HEAD_BYTES], before[:HEAD_BYTES]
    if not now or detect_format(now) != "unknown":
        return False
    if encrypted_container_format(now) and encrypted_container_format(before):
        return False
    step = MIN_RANDOMNESS_SAMPLE
    for off in range(0, len(now) - step + 1, step):
        block, old = now[off:off + step], before[off:off + step]
        if block != old and looks_random(block) and not looks_random(old):
            return True
    return False


def _has_random_block(data: bytes) -> bool:
    """A cheap first look: some 1 KiB block at the start of `data` is random and
    the file has no known format. Only then is a stored copy worth reading to
    see whether that randomness is new (_newly_random)."""
    return _newly_random(data, b"")


@dataclass
class StoredVersion:
    path: str
    sha256: str
    size: int
    mtime: float
    saved_at: float


@dataclass
class RecoveryItem:
    path: str
    state: str                     # "missing", "encrypted" or "partial"
    version: StoredVersion


class RecoveryStore:
    """The store. Thread-safe: one lock around the index."""

    def __init__(self, root: Path, max_bytes: int = DEFAULT_MAX_MB << 20,
                 max_file_bytes: int = DEFAULT_MAX_FILE_MB << 20,
                 versions: int = DEFAULT_VERSIONS):
        self.root = Path(root)
        self.max_bytes = max(1, int(max_bytes))
        self.max_file_bytes = max(1, int(max_file_bytes))
        self.versions = max(1, int(versions))
        self.skipped_encrypted = 0
        self.skipped_large = 0
        self.skipped_budget = 0
        self._lock = threading.Lock()
        _private_dir(self.root)
        _private_dir(self.root / "objects")
        self._db = sqlite3.connect(str(self.root / "index.sqlite3"), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS versions (path TEXT NOT NULL, "
                         "sha256 TEXT NOT NULL, size INTEGER NOT NULL, mtime REAL NOT NULL, "
                         "saved_at REAL NOT NULL, pid INTEGER NOT NULL DEFAULT 0, "
                         "PRIMARY KEY (path, sha256))")
        self._db.execute("CREATE TABLE IF NOT EXISTS blobs (sha256 TEXT PRIMARY KEY, "
                         "stored INTEGER NOT NULL)")
        self._db.commit()
        try:
            os.chmod(self.root / "index.sqlite3", 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------ storing
    def _blob(self, sha: str) -> Path:
        return self.root / "objects" / sha[:2] / sha

    def save_bytes(self, path: str, data: bytes, mtime: float = 0.0, pid: int = 0,
                   evict: bool = True) -> Optional[str]:
        """Store `data` as the newest version of `path`, written by `pid` (0: the
        baseline, or a writer that is not known). Returns the SHA-256, or None when
        it is not stored (empty, too large, encrypted-looking, or, with
        evict=False, over the budget)."""
        if not data:                        # emptied, perhaps to be overwritten
            return None
        if len(data) > self.max_file_bytes:
            self.skipped_large += 1
            return None
        doubtful = _has_random_block(data)
        version = self.latest(path) if doubtful else None
        if _looks_encrypted(data) or (version and self._newly_random_since(version, data)):
            self.skipped_encrypted += 1
            return None
        if doubtful and version is None:    # a file encrypted in part, under a new name?
            evict = False                   # it is worth no other copy
        sha = hashlib.sha256(data).hexdigest()
        path = os.path.abspath(path)
        with self._lock:
            row = self._db.execute("SELECT stored FROM blobs WHERE sha256=?", (sha,)).fetchone()
            if row is None:
                blob = self._blob(sha)
                packed = BLOB_MAGIC + zlib.compress(data, 6)
                if not evict and self.used_bytes() + len(packed) > self.max_bytes:
                    self.skipped_budget += 1
                    return None
                _private_dir(blob.parent)
                tmp = blob.with_suffix(".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0),
                             0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(packed)
                os.replace(tmp, blob)
                self._db.execute("INSERT INTO blobs VALUES (?, ?)", (sha, len(packed)))
            self._db.execute("INSERT OR REPLACE INTO versions VALUES (?, ?, ?, ?, ?, ?)",
                             (path, sha, len(data), float(mtime), time.time(), int(pid)))
            self._trim_versions(path)
            self._evict()
            self._db.commit()
        return sha

    def _newly_random_since(self, version: StoredVersion, data: bytes) -> bool:
        """The start of `data` turned random since the newest stored copy: a file
        encrypted in part, or a writer stopped after its first piece. Not kept,
        whoever wrote it: when the event source could not name the writer (pid
        0), forget_writer cannot drop the copy later."""
        try:
            before = self.read(version)
        except (OSError, ValueError, zlib.error):
            return False
        return _newly_random(data, before)

    def save_file(self, path: str, pid: int = 0, evict: bool = True) -> Optional[str]:
        data = _read_regular(path, self.max_file_bytes)
        if data is None:
            try:
                if os.path.getsize(path) > self.max_file_bytes:
                    self.skipped_large += 1
            except OSError:
                pass
            return None
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            mtime = 0.0
        return self.save_bytes(path, data, mtime, pid, evict)

    def forget_writer(self, pids: Iterable[int]) -> int:
        """Drop every version written by these processes (the ones the guard
        stopped): a file they had only half encrypted may not look encrypted,
        and must not become the copy that is restored. Returns how many went."""
        wanted = sorted({int(p) for p in pids if int(p) > 0})
        if not wanted:
            return 0
        gone = 0
        with self._lock:
            for pid in wanted:
                gone += self._db.execute("DELETE FROM versions WHERE pid=?", (pid,)).rowcount
            self._drop_unused()
            self._db.commit()
        return int(gone or 0)

    def _trim_versions(self, path: str) -> None:
        rows = self._db.execute("SELECT sha256 FROM versions WHERE path=? "
                                "ORDER BY saved_at DESC", (path,)).fetchall()
        for (sha,) in rows[self.versions:]:
            self._db.execute("DELETE FROM versions WHERE path=? AND sha256=?", (path, sha))
        self._drop_unused()

    def _drop_unused(self) -> None:
        for (sha,) in self._db.execute("SELECT sha256 FROM blobs WHERE sha256 NOT IN "
                                       "(SELECT sha256 FROM versions)").fetchall():
            self._db.execute("DELETE FROM blobs WHERE sha256=?", (sha,))
            try:
                self._blob(sha).unlink()
            except OSError:
                pass

    def used_bytes(self) -> int:
        row = self._db.execute("SELECT COALESCE(SUM(stored), 0) FROM blobs").fetchone()
        return int(row[0])

    def _evict(self) -> None:
        """Over budget: drop the oldest versions, a file's only version last."""
        if self.used_bytes() <= self.max_bytes:
            return
        rows = self._db.execute(
            "SELECT v.path, v.sha256, (SELECT COUNT(*) FROM versions w WHERE w.path=v.path) "
            "FROM versions v ORDER BY v.saved_at ASC").fetchall()
        rows.sort(key=lambda r: r[2] == 1)          # stable: extra versions first
        for path, sha, _n in rows:
            if self.used_bytes() <= self.max_bytes:
                break
            self._db.execute("DELETE FROM versions WHERE path=? AND sha256=?", (path, sha))
            self._drop_unused()

    def baseline(self, roots: Sequence[str], skip: Sequence[str] = ()) -> int:
        """Copy the files under `roots`, newest first, until the budget is full
        (it never evicts to make room). Returns how many files were stored."""
        skip_real = [os.path.realpath(s) for s in skip]
        found: List[Tuple[float, str]] = []
        for root in roots:
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                real = os.path.realpath(dirpath)
                if any(real == s or real.startswith(s + os.sep) for s in skip_real):
                    dirnames[:] = []
                    continue
                for name in filenames:
                    p = os.path.join(dirpath, name)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode) and 0 < st.st_size <= self.max_file_bytes:
                        found.append((st.st_mtime, p))
        found.sort(reverse=True)
        stored = 0
        for _mtime, p in found:
            if self.skipped_budget:
                break
            with self._lock:
                row = self._db.execute(
                    "SELECT mtime FROM versions WHERE path=? ORDER BY saved_at DESC LIMIT 1",
                    (os.path.abspath(p),)).fetchone()
            if row is not None and row[0] == _mtime:
                continue                               # unchanged since the last copy
            if self.save_file(p, evict=False):
                stored += 1
        return stored

    # ------------------------------------------------------------ reading
    def latest(self, path: str) -> Optional[StoredVersion]:
        with self._lock:
            row = self._db.execute(
                "SELECT path, sha256, size, mtime, saved_at FROM versions WHERE path=? "
                "ORDER BY saved_at DESC LIMIT 1", (os.path.abspath(path),)).fetchone()
        return StoredVersion(*row) if row else None

    def paths(self) -> List[str]:
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT DISTINCT path FROM versions ORDER BY path").fetchall()]

    def read(self, version: StoredVersion) -> bytes:
        packed = self._blob(version.sha256).read_bytes()
        if not packed.startswith(BLOB_MAGIC):
            raise ValueError("recovery copy is damaged (bad header)")
        data = zlib.decompress(packed[len(BLOB_MAGIC):])
        if hashlib.sha256(data).hexdigest() != version.sha256:
            raise ValueError("recovery copy is damaged (checksum differs)")
        return data

    def damaged(self, under: Sequence[str] = ()) -> List[RecoveryItem]:
        """Stored paths whose file is now missing or encrypted-looking, or was
        changed since its good copy so that part of its start is now random or
        it is now empty ("partial": intermittent encryption, or a writer stopped
        mid-file, after it truncated the file and before it wrote)."""
        prefixes = [os.path.abspath(u) for u in under]
        out = []
        for path in self.paths():
            if prefixes and not any(path == p or path.startswith(p.rstrip(os.sep) + os.sep)
                                    for p in prefixes):
                continue
            version = self.latest(path)
            if version is None:
                continue
            if not os.path.lexists(path):
                out.append(RecoveryItem(path, "missing", version))
                continue
            from detectors.file_integrity import HEAD_BYTES
            head = _read_regular(path, 1 << 62, HEAD_BYTES)
            if head is None:
                continue
            if not head and version.size > 0:
                out.append(RecoveryItem(path, "partial", version))
            elif _looks_encrypted(head):
                out.append(RecoveryItem(path, "encrypted", version))
            elif self._partly_encrypted(path, head, version):
                out.append(RecoveryItem(path, "partial", version))
        return out

    def _partly_encrypted(self, path: str, head: bytes, version: StoredVersion) -> bool:
        try:
            unchanged = (os.path.getsize(path) == version.size
                         and os.path.getmtime(path) == version.mtime)
        except OSError:
            return False
        # Same size and time is not proof: an encryptor can put the old time
        # back. Only a start with no random block may skip the comparison.
        if (unchanged and not _has_random_block(head)) \
                or hashlib.sha256(head).hexdigest() == version.sha256:
            return False
        try:
            before = self.read(version)
        except (OSError, ValueError, zlib.error):
            return False
        return _newly_random(head, before)

    def restore(self, items: Iterable[RecoveryItem], dest: Path) -> Dict[str, List[str]]:
        """Write each item's stored copy under `dest`, mirroring its path. Never
        overwrites: an existing name gets a numbered suffix."""
        dest = Path(dest)
        _private_dir(dest)
        result: Dict[str, List[str]] = {"restored": [], "failed": []}
        for item in items:
            try:
                data = self.read(item.version)
                target = _unique(dest / _relative(item.path))
                if os.path.commonpath([os.path.abspath(target), os.path.abspath(dest)]) \
                        != os.path.abspath(dest):
                    raise ValueError("the stored path leads outside the destination")
                target.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_BINARY", 0), 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                result["restored"].append(str(target))
            except (OSError, ValueError, zlib.error) as e:
                result["failed"].append(f"{item.path}: {type(e).__name__}: {e}")
        return result

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            files = self._db.execute("SELECT COUNT(DISTINCT path) FROM versions").fetchone()[0]
            versions = self._db.execute("SELECT COUNT(*) FROM versions").fetchone()[0]
        return {"files": int(files), "versions": int(versions), "bytes": self.used_bytes(),
                "max_bytes": self.max_bytes, "skipped_encrypted": self.skipped_encrypted,
                "skipped_large": self.skipped_large, "skipped_budget": self.skipped_budget}

    def close(self) -> None:
        with self._lock:
            self._db.close()


def _relative(path: str) -> PurePath:
    """An absolute path as a relative one (drive letter kept as a folder).
    "." and ".." are dropped, so a stored path can never lead a restore out of
    its destination folder (self-pentest F3)."""
    p = PurePath(path)
    parts = [part.replace(":", "").strip("\\/") for part in p.parts]
    parts = [x for x in parts if x and x not in (".", "..")]
    return PurePath(*parts) if parts else PurePath("file")


def _unique(target: Path) -> Path:
    if not os.path.lexists(target):
        return target
    for n in range(1, 10_000):
        cand = target.with_name(f"{target.stem}.recovered-{n}{target.suffix}")
        if not os.path.lexists(cand):
            return cand
    raise OSError("no free name for the recovered file")


class Recorder:
    """Copies good writes in the background, so the guard never waits on disk.

    The guard hands every changed file to `offer()`; a worker thread copies it
    once it has settled, unless it now looks encrypted. The queue is bounded:
    under a flood the extra files are dropped (and counted), never the guard."""

    def __init__(self, store: RecoveryStore):
        self.store = store
        self.dropped = 0
        self.stopped_writers: Set[int] = set()
        # path -> (first offered, when to copy it, its last known writer)
        self._queue: Dict[str, Tuple[float, float, int]] = {}
        self._changed = threading.Condition()
        self._busy = self._hurry = self._ending = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is None:
            self._ending = False
            self._thread = threading.Thread(target=self._run, name="aegis-recovery",
                                            daemon=True)
            self._thread.start()

    def offer(self, path: str, encrypted: Optional[bool], pid: int = 0) -> None:
        if encrypted or pid in self.stopped_writers:
            return
        now = time.monotonic()
        with self._changed:
            if path not in self._queue and len(self._queue) >= QUEUE_SIZE:
                self.dropped += 1
                return
            if not self._queue:                 # else the worker waits for an earlier one
                self._changed.notify_all()
            first, _due, writer = self._queue.get(path, (now, 0.0, 0))
            self._queue[path] = (first, min(now + SETTLE_SECONDS, first + LONGEST_WAIT),
                                 pid or writer)

    def forget(self, pids: Iterable[int]) -> int:
        """The guard stopped these processes: keep nothing they wrote."""
        self.stopped_writers.update(int(p) for p in pids)
        return self.store.forget_writer(self.stopped_writers)

    def drain(self, timeout: float = 5.0) -> None:
        """Copy every offered file now, settled or not (tests, shutdown)."""
        with self._changed:
            self._hurry = True
            self._changed.notify_all()
            self._changed.wait_for(lambda: not self._queue and not self._busy, timeout)
            self._hurry = False

    def stop(self) -> None:
        if self._thread is not None:
            with self._changed:
                self._ending = True
                self._changed.notify_all()
            self._thread.join(timeout=5)
            self._thread = None
            with self._changed:
                self._queue.clear()             # no time left for these

    def _next(self) -> Optional[Tuple[str, int]]:
        """The next file to copy, when it is time for it; None when the recorder ends."""
        with self._changed:
            self._busy = False
            self._changed.notify_all()               # for drain()
            while True:
                path = min(self._queue, key=lambda p: self._queue[p][1], default=None)
                if path is None:
                    if self._ending:
                        return None
                    self._changed.wait()
                    continue
                rest = self._queue[path][1] - time.monotonic()
                if rest <= 0 or self._hurry or self._ending:
                    self._busy = True
                    return path, self._queue.pop(path)[2]
                self._changed.wait(rest)

    def _run(self) -> None:
        while True:
            item = self._next()
            if item is None:
                return
            path, pid = item
            try:
                if pid not in self.stopped_writers:
                    self.store.save_file(path, pid)
                    if pid in self.stopped_writers:          # stopped while we copied
                        self.store.forget_writer([pid])
            except Exception:
                logger.exception("Recovery copy failed")


# ------------------------------------------------------------------ wiring
def recovery_dir(config: Mapping[str, Any]) -> Path:
    return Path(str(config.get("recovery_dir")))


def store_from_config(config: Mapping[str, Any]) -> RecoveryStore:
    return RecoveryStore(
        recovery_dir(config),
        max_bytes=int(config.get("recovery_max_mb") or DEFAULT_MAX_MB) << 20,
        max_file_bytes=int(config.get("recovery_max_file_mb") or DEFAULT_MAX_FILE_MB) << 20,
        versions=int(config.get("recovery_versions") or DEFAULT_VERSIONS))


def iter_damaged_text(items: Sequence[RecoveryItem]) -> Iterator[str]:
    for it in items:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(it.version.saved_at))
        yield f"  {it.state:<9} {it.path}  (copy of {when}, {it.version.size} bytes)"
