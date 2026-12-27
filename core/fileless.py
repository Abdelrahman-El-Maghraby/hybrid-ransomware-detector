"""
Fileless and in-memory coverage for runtime protection.

Ransomware that never writes its own program to disk (an encoded PowerShell
loader, a LOLBin that fetches script, an ELF run from memfd, a DLL loaded
reflectively) leaves no file for the file layers to scan. This module looks
at running processes instead:

  classify_command   command lines of script hosts and LOLBins (encoded
                     PowerShell, mshta/rundll32 script URLs, regsvr32 scriptlets,
                     certutil/bitsadmin downloads, base64 piped to a shell...).
  memfd_exe          Linux: a process whose program is a memfd (no file at all).
  exec_regions       executable memory not backed by a file, and RWX memory
                     (Linux /proc/PID/maps, Windows VirtualQueryEx).
  MemoryScanner      YARA rules in rules/memory/ run against a process's memory
                     (yara-python's pid scan).
  FilelessWatcher    polls new processes, runs the checks above, and hands
                     FileEvent(kind="memory") to the runtime guard.

Severity:
  high    trips the guard on its own (like a shadow-deletion command):
          a memfd program, rundll32 running javascript:, a regsvr32 scriptlet
          from a URL, an assembly loaded from base64 in PowerShell, or a
          memory rule marked high.
  medium  marks the process as a suspect: it then trips at RUNTIME_GUARD_NOTE_FILES
          encrypted-looking files (3), as a ransom note does, instead of 10.
          Encoded PowerShell, download-and-run, other LOLBin use, medium rules.
  low     logged only: executable memory without a file, RWX memory. JIT
          runtimes (PowerShell, .NET, Node, Java, browsers) have plenty of it.

Everything here reads; nothing acts on a process. The guard decides, under
its containment rules.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import logging
import os
import queue
import re
import subprocess  # nosec B404
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core.runtime_guard import FileEvent
from engine.config import BUNDLED_RULES_DIR

logger = logging.getLogger("RansomwareScanner.runtime")

HIGH, MEDIUM, LOW = "high", "medium", "low"
RULES_DIR = BUNDLED_RULES_DIR / "memory"       # memory rules; never used on files

# New layer defaults (listed in the PR for review).
POLL_SECONDS = 1.0
YARA_TIMEOUT = 15            # seconds per process memory scan
MAX_CMDLINE = 32 * 1024
MAX_INSPECT_QUEUE = 256
REGION_NOTE_LIMIT = 8        # regions described in a low finding


@dataclass
class Finding:
    pid: int
    process: str
    severity: str
    reason: str
    detail: str = ""

    def text(self) -> str:
        return f"{self.reason}: {self.detail[:300]}" if self.detail else self.reason

    def event(self) -> FileEvent:
        return FileEvent(pid=self.pid, path=self.text(), kind="memory",
                         process=self.process, severity=self.severity)


# ------------------------------------------------------------------ command lines
_PS_HOSTS = ("powershell", "pwsh", "powershell_ise")
_ENC = re.compile(r"(?:^|\s)[-/]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|"
                  r"ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+['\"]?"
                  r"([a-z0-9+/=]{16,})", re.I)
_PS_HIGH = (
    re.compile(r"reflection\.assembly\]::load\w*\s*\(\s*\[(?:system\.)?convert\]::"
               r"frombase64string", re.I),
    re.compile(r"virtualalloc.{0,400}createthread|createthread.{0,400}virtualalloc", re.I | re.S),
)
_PS_MEDIUM = (
    (re.compile(r"\b(?:iex|invoke-expression)\b.{0,300}\b(?:downloadstring|downloaddata|"
                r"invoke-webrequest|iwr|invoke-restmethod|irm|net\.webclient)\b|"
                r"\b(?:downloadstring|invoke-webrequest|iwr|invoke-restmethod|irm)\b.{0,300}"
                r"\|\s*(?:iex|invoke-expression)\b", re.I | re.S),
     "PowerShell downloads and runs script"),
    (re.compile(r"frombase64string.{0,300}\b(?:iex|invoke-expression)\b|"
                r"\b(?:iex|invoke-expression)\b.{0,300}frombase64string", re.I | re.S),
     "PowerShell runs script decoded from base64"),
    (re.compile(r"\[(?:system\.)?reflection\.assembly\]::load", re.I),
     "PowerShell loads an assembly in memory"),
)
# (process names, pattern, severity, reason)
_LOLBINS: Tuple[Tuple[Tuple[str, ...], re.Pattern[str], str, str], ...] = (
    (("rundll32",), re.compile(r"\bjavascript:|\bvbscript:", re.I), HIGH,
     "rundll32 runs script from its command line"),
    (("regsvr32",), re.compile(r"/i:\s*['\"]?(?:https?|ftp)://.{0,400}scrobj", re.I | re.S), HIGH,
     "regsvr32 runs a scriptlet from a URL"),
    (("mshta",), re.compile(r"\b(?:javascript|vbscript):|https?://", re.I), MEDIUM,
     "mshta runs script from the command line or a URL"),
    (("certutil",), re.compile(r"[-/]urlcache\b.{0,200}[-/]f\b|[-/]f\b.{0,200}[-/]urlcache\b|"
                               r"[-/]decode(?:hex)?\b", re.I | re.S), MEDIUM,
     "certutil downloads or decodes a file"),
    (("bitsadmin",), re.compile(r"[-/]transfer\b|[-/]addfile\b", re.I), MEDIUM,
     "bitsadmin transfers a file"),
    (("wmic",), re.compile(r"\bprocess\s+call\s+create\b", re.I), MEDIUM,
     "wmic starts a process"),
    (("cscript", "wscript"), re.compile(r"(?:^|\s)['\"]?(?:https?://|\\\\)", re.I), MEDIUM,
     "Windows Script Host runs a remote script"),
    (("sh", "bash", "dash", "zsh", "ksh"),
     re.compile(r"base64\s+(?:-d|--decode|-D)\b.{0,200}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|da|z|k)?sh\b",
                re.I | re.S), MEDIUM, "a shell runs script decoded from base64"),
    (("sh", "bash", "dash", "zsh", "ksh"),
     re.compile(r"\b(?:curl|wget)\b[^|]{0,300}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|da|z|k)?sh\b",
                re.I | re.S), MEDIUM, "a shell downloads and runs script"),
    (("python", "python3", "python2", "perl", "ruby", "node"),
     re.compile(r"(?:^|\s)-(?:c|e)\b.{0,400}(?:b64decode|base64|fromcharcode).{0,400}"
                r"\b(?:exec|eval)\b|(?:^|\s)-(?:c|e)\b.{0,400}\b(?:exec|eval)\b.{0,400}"
                r"(?:b64decode|base64)", re.I | re.S), MEDIUM,
     "an interpreter runs code decoded from base64"),
)


def _base(name: str) -> str:
    b = re.split(r"[\\/]", name.strip().strip('"'))[-1].lower()
    return b[:-4] if b.endswith(".exe") else b


def _program(cmdline: str) -> str:
    cmd = cmdline.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return _base(cmd[1:end] if end > 0 else cmd[1:])
    return _base(cmd.split(None, 1)[0]) if cmd else ""


def decode_powershell(b64: str) -> str:
    """The text of -EncodedCommand (base64 of UTF-16LE); '' if it is not that."""
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except (binascii.Error, ValueError):
        return ""
    try:
        return raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return ""


def classify_command(cmdline: str, process: str = "") -> Optional[Tuple[str, str, str]]:
    """(severity, reason, detail) for a suspicious command line, else None."""
    if not cmdline:
        return None
    cmd = cmdline[:MAX_CMDLINE]
    prog = _base(process) if process else _program(cmd)
    if not prog:
        return None
    if prog in _PS_HOSTS:
        m = _ENC.search(cmd)
        decoded = decode_powershell(m.group(1)) if m else ""
        body = cmd + "\n" + decoded
        for pat in _PS_HIGH:
            if pat.search(body):
                return HIGH, "PowerShell loads and runs code in memory", (decoded or cmd)[:300]
        for pat, reason in _PS_MEDIUM:
            if pat.search(body):
                return MEDIUM, reason, (decoded or cmd)[:300]
        if m and decoded:
            return MEDIUM, "PowerShell runs an encoded command", decoded[:300]
        return None
    for names, pat, severity, reason in _LOLBINS:
        if prog in names and pat.search(cmd):
            return severity, reason, cmd[:300]
    return None


# ------------------------------------------------------------------ process facts
def memfd_exe(pid: int) -> str:
    """Linux: the memfd name when the process runs a program from memory, else ''."""
    if not sys.platform.startswith("linux"):
        return ""
    try:
        target = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""
    return target if target.startswith("/memfd:") else ""


@dataclass
class Regions:
    unbacked_exec: int = 0          # executable, no file behind it
    rwx: int = 0                    # writable and executable at once
    samples: List[str] = field(default_factory=list)
    checked: bool = False

    def finding(self, pid: int, process: str) -> Optional[Finding]:
        if not (self.unbacked_exec or self.rwx):
            return None
        return Finding(pid, process, LOW, "executable memory without a file",
                       f"{self.unbacked_exec} unbacked executable, {self.rwx} RWX region(s): "
                       + ", ".join(self.samples[:REGION_NOTE_LIMIT]))


_SPECIAL = ("[vdso]", "[vsyscall]", "[vectors]", "[sigpage]", "[uprobes]")


def parse_maps(text: str) -> Regions:
    """Regions from the text of /proc/PID/maps."""
    out = Regions(checked=True)
    for line in text.splitlines():
        bits = line.split(None, 5)
        if len(bits) < 5 or len(bits[1]) < 4:
            continue
        perms = bits[1]
        if perms[2] != "x":
            continue
        path = bits[5].strip() if len(bits) > 5 else ""
        if path in _SPECIAL:
            continue
        unbacked = (not path or path.startswith(("[anon", "/memfd:"))
                    or path in ("[heap]", "[stack]") or path.endswith(" (deleted)"))
        rwx = perms[1] == "w"
        if unbacked:
            out.unbacked_exec += 1
        if rwx:
            out.rwx += 1
        if unbacked or rwx:
            out.samples.append(f"{bits[0]} {perms} {path or 'anonymous'}")
    return out


class _MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", ctypes.c_uint32), ("PartitionId", ctypes.c_uint16),
                ("RegionSize", ctypes.c_size_t), ("State", ctypes.c_uint32),
                ("Protect", ctypes.c_uint32), ("Type", ctypes.c_uint32)]


MEM_COMMIT, MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE = 0x1000, 0x20000, 0x40000, 0x1000000
PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY = \
    0x10, 0x20, 0x40, 0x80
_EXEC = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY


def _windows_regions(pid: int) -> Regions:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_MBI),
                                   ctypes.c_size_t]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    h = k32.OpenProcess(0x0400, 0, pid)          # PROCESS_QUERY_INFORMATION
    out = Regions()
    if not h:
        return out
    try:
        mbi, addr = _MBI(), 0
        limit = (1 << 47) if ctypes.sizeof(ctypes.c_void_p) == 8 else (1 << 31)
        steps = 0
        while addr < limit and steps < 200000:
            steps += 1
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                      ctypes.sizeof(mbi)):
                break
            size = int(mbi.RegionSize or 0)
            if size <= 0:
                break
            if mbi.State == MEM_COMMIT and mbi.Protect & _EXEC:
                unbacked = mbi.Type == MEM_PRIVATE
                rwx = bool(mbi.Protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) \
                    and mbi.Type != MEM_IMAGE
                if unbacked:
                    out.unbacked_exec += 1
                if rwx:
                    out.rwx += 1
                if unbacked or rwx:
                    out.samples.append(f"{addr:#x}+{size:#x} prot={mbi.Protect:#x} "
                                       f"type={'private' if unbacked else 'mapped'}")
            addr += size
        out.checked = True
    finally:
        k32.CloseHandle(h)
    return out


def exec_regions(pid: int) -> Regions:
    """Executable memory without a file and RWX memory; Regions(checked=False)
    where the OS gives no view (macOS without the task port) or access fails."""
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace") as fh:
                return parse_maps(fh.read())
        except OSError:
            return Regions()
    if sys.platform == "win32":
        try:
            return _windows_regions(pid)
        except (OSError, AttributeError):
            return Regions()
    return Regions()


def command_line(pid: int) -> str:
    """A process's command line ('' when it is gone or closed to us)."""
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                raw = fh.read(MAX_CMDLINE)
        except OSError:
            return ""
        return raw.replace(b"\0", b" ").decode("utf-8", "replace").strip()
    if sys.platform == "win32":
        from core.runtime_etw import command_line as win_cmd
        return win_cmd(pid)[:MAX_CMDLINE]
    try:
        from core.containment import trusted_which
        ps = trusted_which("ps") or "/bin/ps"
        out = subprocess.run([ps, "-ww", "-o", "args=", "-p", str(int(pid))],  # nosec B603
                             capture_output=True, text=True, timeout=5, check=False)
        return (out.stdout or "").strip()[:MAX_CMDLINE]
    except (OSError, subprocess.SubprocessError):
        return ""


def bulk_command_lines() -> Optional[Dict[int, str]]:
    """macOS: every process's command line from one ps call (None elsewhere,
    where reading them one by one is cheap)."""
    if sys.platform != "darwin":
        return None
    try:
        from core.containment import trusted_which
        ps = trusted_which("ps") or "/bin/ps"
        out = subprocess.run([ps, "-A", "-ww", "-o", "pid=,args="],  # nosec B603
                             capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    lines: Dict[int, str] = {}
    for line in (out or "").splitlines():
        bits = line.strip().split(None, 1)
        if bits and bits[0].isdigit():
            lines[int(bits[0])] = (bits[1] if len(bits) > 1 else "")[:MAX_CMDLINE]
    return lines


# ------------------------------------------------------------------ YARA on memory
class MemoryScanner:
    """rules/memory/*.yar against a process's memory. Each rule's meta
    `severity` is high, medium or low (default medium)."""

    def __init__(self, rules_dir: Path = RULES_DIR, timeout: int = YARA_TIMEOUT):
        self.timeout = timeout
        self.error = ""
        self.startup_warning = ""
        self.completed = 0
        self._failures: Dict[str, int] = {}
        self._warned: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._rules: Any = None
        try:
            import yara
        except ImportError:
            self.error = self.startup_warning = "yara-python is not installed"
            return
        files = sorted(Path(rules_dir).glob("*.yar"))
        if not files:
            self.startup_warning = "no memory rules"
            self.error = f"no memory rules in {rules_dir}"
            return
        try:
            self._rules = yara.compile(filepaths={p.name: str(p) for p in files})
        except Exception as e:  # yara.Error and friends
            self.startup_warning = "memory rules did not compile"
            self.error = f"memory rules did not compile: {e}"

    @property
    def available(self) -> bool:
        return self._rules is not None

    @property
    def failures(self) -> Dict[str, int]:
        """Skipped reads by category, without per-process data."""
        with self._lock:
            return self._failures.copy()

    def _incomplete(self, pid: int, reason: str) -> None:
        now = time.monotonic()
        with self._lock:
            count = self._failures.get(reason, 0) + 1
            self._failures[reason] = count
            if now - self._warned.get(reason, float("-inf")) < 60:
                return
            self._warned[reason] = now
        logger.warning("Memory scan of pid %d incomplete (%s, %d total in this category)",
                       pid, reason, count)

    def scan(self, pid: int, process: str = "") -> List[Finding]:
        if self._rules is None:
            self._incomplete(pid, "unavailable")
            return []
        try:
            matches = self._rules.match(pid=int(pid), timeout=self.timeout)
        except Exception as e:
            # Some bindings have their own TimeoutError. Never log raw error
            # text or infer a specific cause from an opaque native error.
            reason = "scan error"
            if isinstance(e, PermissionError):
                reason = "permission denied"
            elif isinstance(e, ProcessLookupError):
                reason = "process ended"
            elif isinstance(e, TimeoutError) or type(e).__name__ == "TimeoutError":
                reason = "timeout"
            self._incomplete(pid, reason)
            return []
        with self._lock:
            self.completed += 1
        out = []
        for m in matches:
            sev = str(m.meta.get("severity", MEDIUM)).lower()
            if sev not in (HIGH, MEDIUM, LOW):
                sev = MEDIUM
            desc = str(m.meta.get("description", ""))[:200]
            out.append(Finding(pid, process, sev, f"memory matches YARA rule {m.rule}", desc))
        return out


# ------------------------------------------------------------------ inspection
def inspect(pid: int, process: str = "", cmdline: Optional[str] = None,
            scanner: Optional[MemoryScanner] = None, deep: bool = False) -> List[Finding]:
    """All findings for one process. `deep` adds the region check and the
    memory scan (done for flagged processes and on request)."""
    out: List[Finding] = []
    cmd = command_line(pid) if cmdline is None else cmdline
    hit = classify_command(cmd, process)
    if hit:
        out.append(Finding(pid, process, hit[0], hit[1], hit[2]))
    memfd = memfd_exe(pid)
    if memfd:
        out.append(Finding(pid, process, HIGH, "runs a program from memory (memfd)", memfd))
    if deep or out:
        regions = exec_regions(pid)
        low = regions.finding(pid, process)
        if low:
            out.append(low)
        if scanner is not None:
            out.extend(scanner.scan(pid, process))
    return out


Emit = Callable[[List[FileEvent]], Any]
Table = Callable[[], Dict[int, Tuple[int, str]]]


class FilelessWatcher:
    """Polls for new processes and inspects them; `inspect_later(pid)` queues a
    deep look (the guard asks for one when a process writes encrypted-looking
    files). Findings go to `emit` as FileEvent(kind="memory")."""

    def __init__(self, emit: Emit, interval: float = POLL_SECONDS,
                 scanner: Optional[MemoryScanner] = None,
                 table: Optional[Table] = None, own_pid: Optional[int] = None,
                 inspector: Callable[..., List[Finding]] = inspect):
        self.emit = emit
        self.interval = max(0.1, float(interval))
        self.scanner = scanner
        if table is None:
            from core.containment import process_table
            table = process_table
        self.table = table
        self.own = os.getpid() if own_pid is None else own_pid
        self.inspector = inspector
        self._seen: Set[int] = set()
        self._deep_done: Set[int] = set()
        self._later: queue.Queue[int] = queue.Queue(MAX_INSPECT_QUEUE)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.findings: List[Finding] = []
        self.polls = 0

    def inspect_later(self, pid: int) -> None:
        if pid in self._deep_done or pid == self.own:
            return
        try:
            self._later.put_nowait(pid)
        except queue.Full:
            pass

    def _report(self, found: Sequence[Finding]) -> None:
        if not found:
            return
        self.findings.extend(found)
        for f in found:
            level = logging.WARNING if f.severity != LOW else logging.INFO
            logger.log(level, "Fileless check: %s (pid %d) %s [%s]", f.process or "?", f.pid,
                       f.text(), f.severity)
        events = [f.event() for f in found if f.severity in (HIGH, MEDIUM)]
        if events:
            self.emit(events)

    def poll_once(self) -> List[Finding]:
        self.polls += 1
        table = self.table()
        found: List[Finding] = []
        fresh = [p for p in table if p not in self._seen and p != self.own and p > 4]
        cmds = bulk_command_lines() if fresh else None
        for pid in fresh:
            name = table[pid][1]
            self._seen.add(pid)
            try:
                hits = self.inspector(pid, name, scanner=self.scanner,
                                      cmdline=cmds.get(pid, "") if cmds is not None else None)
            except Exception:
                logger.debug("Fileless check of pid %d failed", pid, exc_info=True)
                continue
            if hits:
                self._deep_done.add(pid)
            found.extend(hits)
        self._seen &= set(table)                  # pids are reused
        self._deep_done &= set(table)
        while True:
            try:
                pid = self._later.get_nowait()
            except queue.Empty:
                break
            if pid in self._deep_done or pid not in table:
                continue
            self._deep_done.add(pid)
            try:
                found.extend(self.inspector(pid, table[pid][1], scanner=self.scanner, deep=True))
            except Exception:
                logger.debug("Deep check of pid %d failed", pid, exc_info=True)
        self._report(found)
        return found

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                logger.exception("Fileless check failed")
            self._stop.wait(self.interval)

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="aegis-fileless", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None


def watcher_from_config(config: Any, emit: Emit) -> Optional[FilelessWatcher]:
    if not config.get("runtime_fileless", True):
        return None
    scanner = MemoryScanner() if config.get("runtime_fileless_yara", True) else None
    if scanner is not None and not scanner.available:
        logger.warning("Fileless check without memory scanning (%s)",
                       getattr(scanner, "startup_warning", scanner.error))
        scanner = None
    return FilelessWatcher(emit, interval=float(config.get("runtime_fileless_interval")
                                                 or POLL_SECONDS), scanner=scanner)


def coverage() -> Dict[str, bool]:
    """What this machine supports, for logs and the FP check."""
    linux, win = sys.platform.startswith("linux"), sys.platform == "win32"
    return {"command_lines": True, "memfd": linux, "regions": linux or win,
            "memory_yara": linux or win or (sys.platform == "darwin" and os.geteuid() == 0)}


def wait_for(predicate: Callable[[], bool], seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()
