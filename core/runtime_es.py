"""
Endpoint Security event source for runtime protection (macOS).

EsSource reads the JSON lines of the Aegis Sentinel Endpoint Security helper
(deploy/macos-es): exact per-write attribution from the kernel, like fanotify
on Linux and ETW on Windows. Two ways to reach the helper:

  socket  the helper runs as the installed system extension and listens on
          SOCKET_PATH (root only); its folders come from its own roots file.
  child   RUNTIME_ES_HELPER names the helper binary; EsSource starts it with
          the watched folders as arguments and reads its stdout.

The helper needs Apple's com.apple.developer.endpoint-security.client
entitlement, root and Full Disk Access. Without them its first line is an
error ("not_entitled", "not_privileged", "not_permitted") and available()
returns False, so best_source() falls back to FSEvents. Nothing here acts on
a process: the source only reports who wrote what, and the guard decides.

Every line is data from another process: unknown or malformed lines are
skipped, paths outside the watched folders are dropped again here, and the
helper's own lines never carry instructions.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import socket
import subprocess  # nosec B404
import sys
import threading
import time
from typing import IO, Any, Callable, Iterable, List, Optional, Sequence

from core.runtime_guard import EventSource, FileEvent

logger = logging.getLogger("RansomwareScanner.runtime")

SOCKET_PATH = "/var/run/aegis-sentinel-es.sock"
READY_TIMEOUT = 5.0          # seconds to wait for the helper's first line
BATCH_SECONDS = 0.1
MAX_LINE = 64 * 1024

# New layer defaults (listed in the PR for review): macOS commands that delete
# local Time Machine snapshots or turn backups off, the macOS side of T1490.
_MAC_RECOVERY = tuple(re.compile(p) for p in (
    r"\btmutil\s+(delete|deletelocalsnapshots|thinlocalsnapshots|disable)\b",
    r"\bdiskutil\s+apfs\s+deletesnapshot\b",
))


def inhibits_macos_recovery(command: str) -> bool:
    """True for a command line that deletes local snapshots or stops backups."""
    low = command.lower()
    return any(p.search(low) for p in _MAC_RECOVERY)


def _real_roots(roots: Sequence[str]) -> List[str]:
    out = []
    for r in roots:
        try:
            out.append(os.path.realpath(r))
        except OSError:
            continue
    return out


def _under(path: str, roots: Sequence[str]) -> bool:
    seps = {"/", os.sep}
    return any(path == r or any(path.startswith(r.rstrip(s) + s) for s in seps) for r in roots)


class HelperError(Exception):
    """The helper refused to start (its first line was an error)."""


def parse_line(line: str, roots: Sequence[str], own: int) -> Optional[FileEvent]:
    """A FileEvent for one helper line, or None for anything else."""
    try:
        msg = json.loads(line)
    except ValueError:
        return None
    if not isinstance(msg, dict):
        return None
    kind, pid, path = msg.get("type"), msg.get("pid"), msg.get("path")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or pid == own:
        return None
    if not isinstance(path, str):
        return None
    raw = msg.get("process")
    process = raw if isinstance(raw, str) else ""
    if kind in ("write", "rename"):
        if not _under(path, roots):
            return None
        return FileEvent(pid=pid, path=path, process=process)
    if kind == "exec":
        command = msg.get("extra")
        if isinstance(command, str) and inhibits_macos_recovery(command):
            return FileEvent(pid=pid, path=command, kind="inhibit", process=process)
    return None


class EsSource(EventSource):
    """Endpoint Security events from the helper; see the module docstring."""

    name = "endpointsecurity"

    def __init__(self, roots: Sequence[str], helper: str = "",
                 socket_path: Optional[str] = None,
                 command: Optional[Sequence[str]] = None,
                 own_pid: Optional[int] = None):
        self.roots = _real_roots(roots)
        self.helper = helper
        self.socket_path = socket_path or SOCKET_PATH
        self._command = list(command) if command else None   # tests: a fake producer
        self.own = os.getpid() if own_pid is None else own_pid
        self._error = ""
        self._proc: Optional[subprocess.Popen[str]] = None
        self._sock: Optional[socket.socket] = None
        self._stream: Optional[IO[str]] = None
        self._lines: queue.Queue[Optional[str]] = queue.Queue()
        self._reader: Optional[threading.Thread] = None
        self.skipped = 0

    @property
    def error(self) -> str:
        return self._error

    # ------------------------------------------------------------ starting
    def _open(self) -> IO[str]:
        if self._command is None and os.path.exists(self.socket_path):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(READY_TIMEOUT)
            sock.connect(self.socket_path)
            sock.settimeout(None)
            self._sock = sock
            return sock.makefile("r", encoding="utf-8", errors="replace", newline="\n")
        cmd = self._command or ([self.helper, "--", *self.roots] if self.helper else None)
        if not cmd:
            raise HelperError("no Endpoint Security helper is installed (no system "
                              "extension socket, RUNTIME_ES_HELPER not set)")
        self._proc = subprocess.Popen(  # nosec B603
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
        assert self._proc.stdout is not None
        return self._proc.stdout

    def _read(self, stream: IO[str]) -> None:
        try:
            for line in iter(lambda: stream.readline(MAX_LINE), ""):
                self._lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self._lines.put(None)

    def available(self) -> bool:
        if self._stream is not None:
            return True
        if sys.platform != "darwin" and self._command is None:
            self._error = "Endpoint Security is macOS only"
            return False
        if not self.roots:
            self._error = "no folder to watch"
            return False
        try:
            stream = self._open()
        except (OSError, HelperError) as e:
            self._error = str(e)
            self.close()
            return False
        self._stream = stream
        self._reader = threading.Thread(target=self._read, args=(stream,),
                                        name="aegis-es-reader", daemon=True)
        self._reader.start()
        try:
            first = self._lines.get(timeout=READY_TIMEOUT)
        except queue.Empty:
            first = None
            self._error = "the Endpoint Security helper did not answer"
        if first is not None:
            try:
                msg = json.loads(first)
            except ValueError:
                msg = None
            if isinstance(msg, dict) and msg.get("type") == "ready":
                return True
            if isinstance(msg, dict) and msg.get("type") == "error":
                code, detail = str(msg.get("code", ""))[:40], str(msg.get("detail", ""))[:200]
                self._error = f"{code}: {detail}" if detail else code
            else:
                self._error = "the Endpoint Security helper sent an unexpected first line"
        elif not self._error:
            self._error = "the Endpoint Security helper stopped before it was ready"
        self.close()
        return False

    # ------------------------------------------------------------ events
    def events(self, stop: threading.Event) -> Iterable[List[FileEvent]]:
        if not self.available():
            if self._error:
                logger.warning("Runtime protection: Endpoint Security unavailable (%s)",
                               self._error)
            return
        ended = False
        while not stop.is_set() and not ended:
            batch: List[FileEvent] = []
            deadline = time.monotonic() + BATCH_SECONDS
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                try:
                    line = self._lines.get(timeout=left)
                except queue.Empty:
                    break
                if line is None:
                    ended = True
                    break
                ev = parse_line(line, self.roots, self.own)
                if ev is None:
                    self.skipped += 1
                else:
                    batch.append(ev)
            if batch:
                yield batch
        if ended and not stop.is_set():
            logger.warning("Runtime protection: the Endpoint Security helper stopped")

    def close(self) -> None:
        stream, self._stream = self._stream, None
        if self._proc is not None:
            proc, self._proc = self._proc, None
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
            if proc.stdout is not None:
                proc.stdout.close()
        if self._sock is not None:
            sock, self._sock = self._sock, None
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError):
                pass


def es_source_or_none(roots: Sequence[str], helper: str = "",
                      log: Callable[..., Any] = logger.info) -> Optional[EsSource]:
    src = EsSource(roots, helper=helper)
    if src.available():
        return src
    log("Runtime protection: Endpoint Security unavailable (%s)", src.error)
    return None
