"""
Best-effort user-space containment when a canary tripwire fires.

This is damage mitigation, not prevention. An EDR stops an encrypting process
before or while it writes, from inside the kernel. This tool only learns about
encryption after a canary changed, so what it can do is shorten the damage:

* **Find the writer.** Processes that have files open in the folders where a
  canary changed are found with the operating system's own interfaces:
    - Linux:   /proc/<pid>/fd and fdinfo - only handles open for writing count;
    - macOS:   lsof (-F output) - only handles opened 'w' or 'u' count;
    - Windows: core/open_files.py, which opens the files for their attributes
               only and so disturbs no other program. A Windows holder alone
               cannot authorise a decoy stop.
  Ransomware that opens, encrypts and closes each file quickly may have no
  handle open at the moment of the check; then nothing is found and the other
  actions (folder lock, network off) still apply.
* **Stop it.** The decoy response stops each process that holds the changed
  file open for writing, confirmed again with a process handle or identity
  token. It targets only these processes. Runtime protection separately
  handles trees after attributing writes.
* **Never stop the system or this tool.** Skipped: this process and its
  ancestors (the GUI, the terminal), process IDs 0/1/4, a list of system,
  indexing and antivirus processes that open files on their own (search
  indexers, Defender, Spotlight ...), processes that Windows itself needs
  (IsProcessCritical), and on POSIX processes of other users (and system
  binaries when running as root).

* **Lock the folders.** Write access to the configured folders is removed:
  `chmod a-w` on POSIX (original modes are saved and restored by
  `--unlock-folders`), and on Windows an inheritable deny-write ACE for
  Everyone with icacls (`/remove:d` undoes it).

Every function here is bounded and returns results instead of raising.
"""

from __future__ import annotations

import ctypes
import itertools
import json
import logging
import ntpath
import os
import platform
import posixpath
import signal
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from core.tools import (
    trusted_which as trusted_which,  # re-exported: callers and tests use core.containment.trusted_which
)

if TYPE_CHECKING:
    from core.open_files import Seen

logger = logging.getLogger("RansomwareScanner.containment")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]
TIMEOUT = 30
MAX_FILES_PER_DIR = 20_000        # listed for one look (Windows)
FOLLOWING_FILES = 8               # files next in line in all folders of a look
MAX_LOCK_ENTRIES = 50_000         # files + folders whose permissions are changed

# Processes that open other programs' files by design. Lower-case names.
PROTECTED_NAMES = frozenset({
    # Windows core
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "explorer.exe",
    "sihost.exe", "fontdrvhost.exe", "taskhostw.exe", "runtimebroker.exe",
    # Windows indexing / antivirus
    "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe", "msmpeng.exe",
    "nissrv.exe", "mssense.exe", "securityhealthservice.exe", "mpdefendercoreservice.exe",
    # macOS
    "kernel_task", "launchd", "mds", "mds_stores", "mdworker", "mdworker_shared", "fseventsd",
    "finder", "quicklookuiservice", "com.apple.quicklook.thumbnailsagent", "revisiond",
    "backupd", "xprotect", "xprotectservice",
    # Linux
    "init", "systemd", "kthreadd", "tracker-miner-fs", "tracker-miner-fs-3", "baloo_file",
    "clamd", "freshclam",
})
_SYSTEM_PREFIXES = ("/usr/sbin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/", "/System/")

# Where the programs behind PROTECTED_NAMES really live. A process that only
# borrows such a name (malware calling itself svchost.exe from a user folder,
# ATT&CK T1036.005) gets no protection. When the program's path cannot be read,
# the name alone still protects it: stopping a real system process is worse.
_POSIX_SYSTEM_DIRS = {
    "Linux": ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"),
    "Darwin": ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/",
               "/Library/Apple/"),
}


@dataclass
class Holder:
    pid: int
    name: str
    exe: str = ""
    files: List[str] = field(default_factory=list)
    uid: Optional[int] = None
    critical: bool = False
    started: Optional[str] = None     # CR-36: when the process started, as found
    # Windows: what was seen of each file. Reading cannot be told from writing there;
    # only a file that was changed after that shows who wrote it.
    seen: Dict[str, Seen] = field(default_factory=dict)

    def label(self) -> str:
        return f"{self.name or '?'} (pid {self.pid})"


@dataclass
class ContainmentResult:
    stopped: List[str] = field(default_factory=list)       # "name (pid n) + k child(ren)"
    skipped: List[str] = field(default_factory=list)       # "name (pid n): reason"
    failed: List[str] = field(default_factory=list)
    pids: List[int] = field(default_factory=list)          # every process acted on

    @property
    def ok(self) -> bool:
        return not self.failed

    def summary(self, verb: str) -> str:
        if not (self.stopped or self.skipped or self.failed):
            return "no process had files open in the canary folders"
        parts = []
        if self.stopped:
            parts.append(f"{verb} " + "; ".join(self.stopped))
        if self.skipped:
            parts.append("left alone " + "; ".join(self.skipped[:4]))
        if self.failed:
            parts.append("could not stop " + "; ".join(self.failed[:4]))
        return " | ".join(parts)


# ------------------------------------------------------------------ process table
def process_table(system: str = "") -> Dict[int, Tuple[int, str]]:
    """pid -> (parent pid, name) for every visible process."""
    system = system or platform.system()
    try:
        if system == "Linux":
            return _linux_table()
        if system == "Windows":
            return _windows_table()
        return _ps_table()
    except Exception as e:                  # a containment helper never raises
        logger.warning("Could not list processes: %s", e)
        return {}


def _linux_table(proc: str = "/proc") -> Dict[int, Tuple[int, str]]:
    table = {}
    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        try:
            with open(f"{proc}/{entry}/stat", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        name = raw[raw.find("(") + 1:raw.rfind(")")]
        rest = raw[raw.rfind(")") + 2:].split()
        if len(rest) >= 2:
            table[int(entry)] = (int(rest[1]), name)
    return table


def _ps_table(runner: Runner = subprocess.run) -> Dict[int, Tuple[int, str]]:
    ps = trusted_which("ps") or "/bin/ps"
    out = runner([ps, "-A", "-o", "pid=,ppid=,comm="], capture_output=True, text=True,
                 timeout=TIMEOUT, check=False).stdout or ""
    table = {}
    for line in out.splitlines():
        bits = line.split(None, 2)
        if len(bits) == 3 and bits[0].isdigit() and bits[1].isdigit():
            table[int(bits[0])] = (int(bits[1]), os.path.basename(bits[2].strip()))
    return table


def ancestors(pid: int, table: Dict[int, Tuple[int, str]]) -> Set[int]:
    """`pid` and its parents that are still running. A parent ID missing from
    the table belongs to a process that has exited; the system can give that ID
    to a new process (Windows does so quickly), which must not inherit this
    tool's protection, so the walk stops there."""
    seen: Set[int] = {pid} if pid else set()
    pid = table.get(pid, (0, ""))[0]
    while pid and pid not in seen and pid in table:
        seen.add(pid)
        pid = table[pid][0]
    return seen


def started_after_me(pid: int, system: str = "", runner: Runner = subprocess.run) -> bool:
    """True when `pid` provably started after this process, so it cannot be one
    of its parents (its ID was reused after a parent exited). False when either
    start time is unknown or not comparable (ps text on macOS)."""
    me, it = process_start(os.getpid(), system, runner), process_start(pid, system, runner)
    try:
        return me is not None and it is not None and int(it) > int(me)
    except ValueError:
        return False


def descendants(pid: int, table: Dict[int, Tuple[int, str]],
                started: Optional[Callable[[int], Optional[str]]] = None) -> List[int]:
    """`pid` and every process below it, parents first (a stopped parent cannot
    start new children while the rest of the tree is being stopped).

    `started` (pid -> start time) drops a "child" that started before its parent.
    Windows keeps the parent ID of a process after that parent exits, so when the
    ID is reused, older unrelated processes look like children of the new one."""
    children: Dict[int, List[int]] = {}
    for p, (pp, _name) in table.items():
        children.setdefault(pp, []).append(p)
    order, seen = [pid], {pid}
    for p in order:                         # breadth first; `order` grows as we go
        for c in sorted(children.get(p, [])):
            if c not in seen and not (started and _started_before(c, p, started)):
                seen.add(c)
                order.append(c)
    return order


def _started_before(child: int, parent: int,
                    started: Callable[[int], Optional[str]]) -> bool:
    """True when `child` provably started before `parent` (so it is not its child)."""
    c, p = started(child), started(parent)
    try:
        return c is not None and p is not None and int(c) < int(p)
    except ValueError:
        return False


def _start_lookup(system: str, runner: Runner) -> Optional[Callable[[int], Optional[str]]]:
    """Start-time lookup for descendants(): Windows only (elsewhere an orphan gets a
    new parent, so a stale parent ID cannot point at a newer process)."""
    if system != "Windows":
        return None
    return lambda p: process_start(p, system, runner)


# ------------------------------------------------------------------ who holds files
def find_holders(dirs: Sequence[str], files: Sequence[str] = (), system: str = "",
                 runner: Runner = subprocess.run) -> List[Holder]:
    """look_up_holders, and nobody when that failed."""
    try:
        return look_up_holders(dirs, files, system, runner)
    except Exception as e:
        logger.warning("Could not look up processes holding canary files: %s", e)
        return []


def look_up_holders(dirs: Sequence[str], files: Sequence[str] = (), system: str = "",
                    runner: Runner = subprocess.run) -> List[Holder]:
    """Processes with files open in `dirs` (Linux/macOS: open for writing). Windows
    asks about `files` first and then goes on after the last of them. Raises when the
    system did not answer: nobody found and nobody asked are not the same."""
    system = system or platform.system()
    # /proc and lsof name files by their real path, whatever link leads to the folder
    real = os.path.abspath if system == "Windows" else os.path.realpath
    roots = [os.path.normcase(real(d)) for d in dirs if d]
    if not roots:
        return []
    if system == "Linux":
        holders = _linux_holders(roots)
    elif system == "Windows":
        holders = _windows_holders(*_candidate_files(roots, files))
    else:
        holders = _lsof_holders(roots, runner)
    for h in holders:                     # CR-36: compared again right before a signal
        if h.started is None:
            h.started = process_start(h.pid, system, runner)
    return holders


def process_start(pid: int, system: str = "", runner: Runner = subprocess.run,
                  proc: str = "/proc") -> Optional[str]:
    """When `pid` started, as text that changes when the pid is reused (CR-36); None
    when it cannot be read (gone). Linux: /proc start time in ticks; Windows: the
    creation FILETIME; others: ps lstart."""
    system = system or platform.system()
    try:
        if system == "Linux":
            raw = _read(f"{proc}/{pid}/stat")
            rest = raw[raw.rfind(")") + 2:].split()
            return rest[19] if len(rest) > 19 else None
        if system == "Windows":
            return _windows_start(pid)
        ps = trusted_which("ps") or "/bin/ps"
        out = runner([ps, "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True,
                     timeout=TIMEOUT, check=False).stdout or ""
        return out.strip() or None
    except Exception:
        return None


def _under(path: str, roots: Sequence[str]) -> bool:
    p = os.path.normcase(path)
    return any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for r in roots)


def _linux_holders(roots: Sequence[str], proc: str = "/proc") -> List[Holder]:
    out = []
    me = os.getpid()
    for entry in os.listdir(proc):
        if not entry.isdigit() or int(entry) == me:
            continue
        base = f"{proc}/{entry}"
        files = []
        try:
            fds = os.listdir(f"{base}/fd")
        except OSError:                      # another user's process, or gone
            continue
        for fd in fds:
            try:
                target = os.readlink(f"{base}/fd/{fd}")
            except OSError:
                continue
            if not target.startswith("/") or not _under(target, roots):
                continue
            if _linux_fd_writable(f"{base}/fdinfo/{fd}"):
                files.append(target)
        if files:
            out.append(Holder(int(entry), _read(f"{base}/comm").strip(),
                              _readlink(f"{base}/exe"), sorted(set(files)),
                              _owner(base)))
    return out


def _linux_fd_writable(fdinfo: str) -> bool:
    for line in _read(fdinfo).splitlines():
        if line.startswith("flags:"):
            return int(line.split()[1], 8) & 3 in (1, 2)          # O_WRONLY / O_RDWR
    return False


def _lsof_holders(roots: Sequence[str], runner: Runner) -> List[Holder]:
    lsof = trusted_which("lsof") or next(
        (p for p in ("/usr/sbin/lsof", "/usr/bin/lsof") if os.path.isfile(p)), None)
    if not lsof:
        logger.warning("lsof not found: cannot tell which process holds the canary files")
        return []
    argv = [lsof, "-nP", "-w", "-F", "pcan"]
    for r in roots:
        argv += ["+d", r]
    done = runner(argv, capture_output=True, text=True, timeout=TIMEOUT, check=False)
    return _parse_lsof(done.stdout or "", roots)


def _parse_lsof(text: str, roots: Sequence[str]) -> List[Holder]:
    holders: Dict[int, Holder] = {}
    cur: Optional[Holder] = None
    mode = ""
    for line in text.splitlines():
        tag, value = line[:1], line[1:]
        if tag == "p" and value.isdigit():
            cur = holders.setdefault(int(value), Holder(int(value), ""))
            mode = ""
        elif cur is None:
            continue
        elif tag == "c":
            cur.name = value
        elif tag == "f":
            mode = ""
        elif tag == "a":
            mode = value
        elif tag == "n" and mode in ("w", "u") and _under(value, roots):
            cur.files.append(value)
    me = os.getpid()
    return [h for h in holders.values() if h.files and h.pid != me]


def _candidate_files(roots: Sequence[str],
                     files: Sequence[str]) -> Tuple[List[str], List[str], List[str]]:
    """What to ask about, in this order: `files`; the files that are next in line; the rest of
    each folder. An encryptor goes through a folder in order, so the file it has open now comes
    soon after the last one of `files` there."""
    first = {os.path.normcase(f): f for f in files if f and os.path.isfile(f)}
    following: Dict[str, str] = {}
    others: Dict[str, str] = {}
    for r in roots:
        last = next((f.upper() for f in reversed(files)
                     if os.path.normcase(os.path.dirname(f)) == r), "")
        try:
            with os.scandir(r) as it:
                names = sorted((e.path for e in itertools.islice(it, MAX_FILES_PER_DIR)
                                if e.is_file(follow_symlinks=False)), key=str.upper)
        except OSError:
            continue
        at = next((i for i, name in enumerate(names) if name.upper() > last), 0)
        near = max(1, FOLLOWING_FILES // len(roots)) if last else 0
        for i, name in enumerate(names[at:] + names[:at]):
            if os.path.normcase(name) not in first:
                (following if i < near else others)[os.path.normcase(name)] = name
    return list(first.values()), list(following.values()), list(others.values())


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _readlink(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _owner(path: str) -> Optional[int]:
    try:
        return os.stat(path).st_uid
    except OSError:
        return None


# ------------------------------------------------------------------ what is protected
def _windows_system_dirs() -> Tuple[str, ...]:
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
    pd = os.environ.get("ProgramData") or r"C:\ProgramData"
    dirs = (os.path.join(root, "System32"), os.path.join(root, "SysWOW64"),
            os.path.join(root, "SystemApps"),
            os.path.join(pf, "Windows Defender"),
            os.path.join(pf, "Windows Defender Advanced Threat Protection"),
            os.path.join(pd, "Microsoft", "Windows Defender", "Platform"))
    return tuple(d.replace("/", "\\").rstrip("\\").lower() + "\\" for d in dirs)


def _windows_flat_dirs() -> Tuple[str, ...]:
    """System32 and SysWOW64: protected programs sit directly in them. Some of
    their subfolders are writable by ordinary users (Tasks, spool\\drivers\\color,
    Microsoft\\Crypto\\RSA\\MachineKeys), so a protected name one level down is
    a disguise, not the system program."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    return tuple(os.path.join(root, d).replace("/", "\\").rstrip("\\").lower() + "\\"
                 for d in ("System32", "SysWOW64"))


def _windows_root_programs() -> Tuple[str, ...]:
    """Protected programs that sit directly in the Windows folder."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    return tuple(os.path.join(root, n).replace("/", "\\").lower() for n in ("explorer.exe",))


def runs_from_system_location(exe: str, system: str = "") -> Optional[bool]:
    """True when `exe` is in a folder only the system writes to, False when it is
    elsewhere, None when the path is unknown (empty or not absolute)."""
    system = system or platform.system()
    path = (exe or "").strip()
    if path.endswith(" (deleted)"):           # Linux: binary replaced by an update
        path = path[:-len(" (deleted)")]
    if system == "Windows":
        path = path.replace("/", "\\")
        if path.startswith("\\\\?\\"):
            path = path[4:]
        if len(path) < 3 or path[1:3] != ":\\":
            return None
        low = ntpath.normpath(path).lower()
        folder = ntpath.dirname(low) + "\\"
        flat = _windows_flat_dirs()
        if low.startswith(flat):
            return folder in flat
        return low.startswith(_windows_system_dirs()) or low in _windows_root_programs()
    if not path.startswith("/"):
        return None
    norm = posixpath.normpath(path)
    return norm.startswith(_POSIX_SYSTEM_DIRS.get(system, _POSIX_SYSTEM_DIRS["Linux"]))


def borrows_protected_name(h: Holder, extra_names: Iterable[str] = (), system: str = "",
                           runner: Optional[Runner] = None) -> bool:
    """True when `h` has a protected name and must be treated as protected: its
    program runs from a system folder, or its path cannot be read. Names the user
    added (extra_names) protect by name alone, since their programs live anywhere.
    When the path is missing it is looked up once (runner given) and stored."""
    name = (h.name or "").lower()
    base = os.path.basename((h.exe or "").replace("\\", "/")).lower()
    extra = {n.strip().lower() for n in extra_names if n.strip()}
    if name in extra or base in extra:
        return True
    if name not in PROTECTED_NAMES and base not in PROTECTED_NAMES:
        return False
    system = system or platform.system()
    where = runs_from_system_location(h.exe, system)
    # Linux holders already carry /proc/<pid>/exe; elsewhere the lookup lists only
    # names, so the path is read here, for the few processes this applies to.
    if where is None and runner is not None and h.pid > 0 and system != "Linux":
        found = process_exe(h.pid, system, runner)
        if found:
            h.exe = found
            where = runs_from_system_location(found, system)
    if where is False:
        logger.warning("%s uses the name of a protected process but runs from %s; "
                       "it is not protected", h.label(), h.exe)
    return where is not False


def protection_reason(h: Holder, keep: Set[int], extra_names: Iterable[str] = (),
                      uid: Optional[int] = None, system: str = "",
                      runner: Optional[Runner] = None) -> str:
    """Why this process must not be stopped ("" when it may be)."""
    if h.pid in keep:
        return "this scanner or the program that started it"
    if h.pid in (0, 1, 4):
        return "system process"
    if h.critical:
        return "critical to Windows"
    if borrows_protected_name(h, extra_names, system, runner):
        return "protected system / indexing / antivirus process"
    if uid is None:
        uid = os.getuid() if hasattr(os, "getuid") else None
    if uid is not None and h.uid is not None:
        if uid != 0 and h.uid != uid:
            return "belongs to another user"
        if uid == 0 and h.uid == 0 and (h.exe or "").startswith(_SYSTEM_PREFIXES):
            return "system binary"
    return ""


# ------------------------------------------------------------------ suspend / kill
def signal_processes(pids: Sequence[int], terminate: bool, system: str = "") -> List[str]:
    """Suspend (or kill) each pid; returns a failure note per pid that could not be."""
    system = system or platform.system()
    failures = []
    for pid in pids:
        try:
            if system == "Windows":
                _windows_stop(pid, terminate)
            else:
                os.kill(pid, signal.SIGKILL if terminate else signal.SIGSTOP)
        except ProcessLookupError:
            continue                          # already gone
        except (OSError, AttributeError) as e:
            failures.append(f"pid {pid}: {e}")
    return failures


def resume(pid: int, system: str = "") -> str:
    """Undo a suspension (POSIX SIGCONT / NtResumeProcess). Returns "" or an error."""
    system = system or platform.system()
    try:
        if system == "Windows":
            _windows_call(pid, "NtResumeProcess")
        else:
            os.kill(pid, signal.SIGCONT)
        return ""
    except (OSError, AttributeError) as e:
        return str(e)


def is_suspended(pid: int, system: str = "") -> Optional[bool]:
    """Whether `pid` is suspended now. None when it ended, or when this system does not tell."""
    system = system or platform.system()
    try:
        if system == "Linux":
            raw = _read(f"/proc/{pid}/stat")
            state = raw[raw.rfind(")") + 2:][:1]
            return None if state in ("", "Z", "X") else state in ("T", "t")
        if system == "Darwin":
            from engine.helper_processes import MacProcesses
            return MacProcesses().suspended(pid)
    except (OSError, AttributeError):
        pass
    return None


_pidfd_open = getattr(os, "pidfd_open", None)
_pidfd_send = getattr(signal, "pidfd_send_signal", None)
_pidfd_close = os.close


def _same_decoy(name: str, identity: Tuple[int, int]) -> bool:
    try:
        info = os.lstat(name)
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_ino != 0
            and (info.st_dev, info.st_ino) == identity)


def _decoy_writers(confirmed: Dict[str, Tuple[int, int]], system: str,
                   runner: Runner) -> Dict[str, List[Holder]]:
    """The writable holders of each changed decoy that still has its identity. No ordinary program
    writes a decoy, so several holders are several suspects: a fork must not save them. (CR-120)"""
    from core.canary import norm_path
    active = {norm_path(name): ident for name, ident in confirmed.items()
              if _same_decoy(name, ident)}
    if not active:
        return {}
    roots = sorted({os.path.dirname(p) for p in active})
    candidates: Dict[str, Dict[int, Holder]] = {}
    for h in find_holders(roots, list(active), system, runner):
        for name in h.files:
            key = os.path.normcase(name)
            if key in active:
                candidates.setdefault(key, {})[h.pid] = h
    return {p: list(mine.values()) for p, mine in candidates.items() if _same_decoy(p, active[p])}


def _stop_decoy_writer(holder: Holder, confirmed: Dict[str, Tuple[int, int]],
                       initial_files: Set[str], system: str, runner: Runner, terminate: bool,
                       keep: Set[int], extra: Iterable[str]) -> str:
    """Pin a candidate, repeat the evidence check, then signal by identity only."""
    from engine.helper_processes import MacProcesses
    pid = holder.pid
    fd = None
    mac = None
    identity = None
    try:
        if system == "Linux":
            if _pidfd_open is None or _pidfd_send is None:
                raise OSError("process handles unavailable")
            fd = _pidfd_open(pid)
        else:
            mac = MacProcesses()
            identity = mac.read(pid)
            if identity is None:
                return "unknown process identity"
        # A different changed file cannot confirm the original observation.
        fresh = next((h for name, mine in _decoy_writers(confirmed, system, runner).items()
                      if name in initial_files for h in mine if h.pid == pid), None)
        if (fresh is None or not fresh.started or fresh.started != holder.started
                or fresh.name != holder.name or not fresh.name):
            return "writer could not be confirmed"
        if system == "Darwin":
            fresh.uid = _ps_uid(pid, system, runner)
            fresh.exe = process_exe(pid, system, runner)
        if fresh.uid is None:
            return "unknown process owner"
        why = protection_reason(fresh, keep, extra, system=system, runner=runner)
        if why:
            return why
        if process_start(pid, system, runner) != fresh.started:
            return "process identity changed"
        sig = getattr(signal, "SIGKILL" if terminate else "SIGSTOP")
        if fd is not None and _pidfd_send is not None:
            _pidfd_send(fd, sig)
        elif mac is None or identity is None or not mac.signal(
                pid, identity[0], sig, version=identity[3]):
            raise OSError("identity-checked stop refused")
        return ""
    finally:
        if fd is not None:
            _pidfd_close(fd)


def _contain_decoys(confirmed: Dict[str, Tuple[int, int]], terminate: bool,
                    extra: Iterable[str], system: str, runner: Runner) -> ContainmentResult:
    res = ContainmentResult()
    if not confirmed or system not in ("Linux", "Darwin"):
        res.skipped.append("no confirmed writable decoy handle, alert only")
        return res
    table = process_table(system)
    if os.getpid() not in table:
        res.skipped.append("cannot verify the process tree, alert only")
        return res
    keep = ancestors(os.getpid(), table)
    writers = _decoy_writers(confirmed, system, runner)
    for pid, h in {h.pid: h for mine in writers.values() for h in mine}.items():
        if pid not in table or pid <= 0 or not h.started:
            res.skipped.append(f"{h.label()}: unknown process identity")
            continue
        initial_files = {name for name, mine in writers.items() if any(w.pid == pid for w in mine)}
        try:
            why = _stop_decoy_writer(h, confirmed, initial_files, system, runner, terminate, keep, extra)
        except Exception as exc:  # an identity provider failure affects this candidate alone
            res.failed.append(f"{h.label()}: verified stop failed ({type(exc).__name__})")
            continue
        if why:
            res.skipped.append(f"{h.label()}: {why}")
        else:
            res.stopped.append(h.label())
            res.pids.append(pid)
    if not writers:
        res.skipped.append("no writer of a changed decoy found, alert only")
    return res


def contain(dirs: Sequence[str], files: Sequence[str] = (), terminate: bool = False,
            extra_protected: Iterable[str] = (), system: str = "",
            runner: Runner = subprocess.run, *,
            confirmed: Optional[Dict[str, Tuple[int, int]]] = None) -> ContainmentResult:
    """The decoy response always supplies confirmed files, even when empty."""
    system = system or platform.system()
    if confirmed is not None:
        return _contain_decoys(confirmed, terminate, extra_protected, system, runner)
    res = ContainmentResult()
    holders = find_holders(dirs, files, system, runner)
    if not holders:
        return res
    table = process_table(system)
    keep = ancestors(os.getpid(), table)
    for h in holders:
        if h.pid in table:
            h.name = h.name or table[h.pid][1]
        why = protection_reason(h, keep, extra_protected, system=system, runner=runner)
        if why:
            res.skipped.append(f"{h.label()}: {why}")
            continue
        if h.started is not None and process_start(h.pid, system, runner) != h.started:
            res.skipped.append(f"{h.label()}: its pid now belongs to another process "
                               "(start time changed); not stopped")
            continue
        tree = [p for p in descendants(h.pid, table, _start_lookup(system, runner))
                if p not in keep] or [h.pid]
        failed = signal_processes(tree, terminate, system)
        if failed and len(failed) == len(tree):
            res.failed.append(f"{h.label()}: {failed[0]}")
            continue
        res.pids += [p for p in tree if p not in res.pids]
        extra = len(tree) - 1
        res.stopped.append(h.label() + (f" + {extra} child process(es)" if extra else ""))
    return res


def contain_pids(pids: Sequence[int], terminate: bool = False,
                 extra_protected: Iterable[str] = (), system: str = "",
                 runner: Runner = subprocess.run,
                 keep: Optional[Set[int]] = None) -> ContainmentResult:
    """Stop known processes (runtime protection names the writer itself) with the
    same rules as contain(): protected names, this tool and its parents, other
    users, the pid-reuse check, and each process with its children.

    Speed matters here: the named process is stopped as soon as it passes the
    checks, before the (slower) full process table is read for its children.
    `keep` (this tool and its parents) can be computed once in advance."""
    system = system or platform.system()
    res = ContainmentResult()
    table: Dict[int, Tuple[int, str]] = {}
    if keep is None or system != "Linux":
        table = process_table(system)
        keep = keep if keep is not None else ancestors(os.getpid(), table)
    for pid in pids:
        h = _describe(pid, system, table, runner)
        if h is None:
            continue                            # already gone
        why = protection_reason(h, keep, extra_protected, system=system, runner=runner)
        if why and pid in keep and pid != os.getpid() and started_after_me(pid, system, runner):
            # `keep` was computed earlier; this ID was a parent's and is now reused
            why = protection_reason(h, keep - {pid}, extra_protected, system=system,
                                    runner=runner)
        if why:
            res.skipped.append(f"{h.label()}: {why}")
            continue
        if h.started is not None and process_start(pid, system, runner) != h.started:
            res.skipped.append(f"{h.label()}: its pid now belongs to another process "
                               "(start time changed); not stopped")
            continue
        failed = signal_processes([pid], terminate, system)      # the writer first
        if failed:
            res.failed.append(f"{h.label()}: {failed[0]}")
            continue
        table = table or process_table(system)
        rest = [p for p in descendants(pid, table, _start_lookup(system, runner))
                if p not in keep and p != pid]
        signal_processes(rest, terminate, system)
        tree = [pid] + rest
        res.pids += [p for p in tree if p not in res.pids]
        res.stopped.append(h.label() + (f" + {len(rest)} child process(es)" if rest else ""))
    return res


def _describe(pid: int, system: str, table: Dict[int, Tuple[int, str]],
              runner: Runner) -> Optional[Holder]:
    """Name, program, owner and start time of `pid`; None when it is not running."""
    if system == "Linux":
        base = f"/proc/{pid}"
        name = _read(f"{base}/comm").strip()
        if not name and not os.path.exists(base):
            return None
        h = Holder(pid, name, _readlink(f"{base}/exe"), uid=_owner(base))
    else:
        if pid not in table:
            return None
        h = Holder(pid, table[pid][1], uid=_ps_uid(pid, system, runner))
    h.started = process_start(pid, system, runner)
    return h


def process_exe(pid: int, system: str = "", runner: Runner = subprocess.run) -> str:
    """Full path of the program `pid` runs, "" when it cannot be read."""
    system = system or platform.system()
    try:
        if system == "Linux":
            return _readlink(f"/proc/{pid}/exe")
        if system == "Windows":
            return _windows_image(pid)
        ps = trusted_which("ps") or "/bin/ps"
        out = runner([ps, "-o", "comm=", "-p", str(pid)], capture_output=True, text=True,
                     timeout=TIMEOUT, check=False).stdout or ""
        path = out.strip()
        return path if path.startswith("/") else ""
    except Exception:
        return ""


def _ps_uid(pid: int, system: str, runner: Runner) -> Optional[int]:
    """The owner of `pid` on macOS / BSD (ps), None on Windows or when unknown."""
    if system == "Windows":
        return None
    try:
        ps = trusted_which("ps") or "/bin/ps"
        out = runner([ps, "-o", "uid=", "-p", str(pid)], capture_output=True, text=True,
                     timeout=TIMEOUT, check=False).stdout or ""
        return int(out.strip()) if out.strip().isdigit() else None
    except Exception:
        return None


def record_suspended(state_file: Path, pids: Sequence[int], system: str = "") -> None:
    """Remember which processes the tripwire suspended, with their program names, so
    they can be resumed later - and nothing else."""
    table = process_table(system)
    state = _load_state(state_file)
    suspended = state.setdefault("suspended", {})
    for pid in pids:
        suspended[str(pid)] = table.get(pid, (0, ""))[1]
    _save_state(state_file, state)


def is_recorded(state_file: Path, pid: int) -> bool:
    return str(pid) in _load_state(state_file).get("suspended", {})


def resume_recorded(state_file: Path, pids: Optional[Sequence[int]] = None,
                    system: str = "", who: str = "") -> Tuple[List[int], List[str]]:
    """Resume processes the tripwire suspended: all recorded ones, or those of `pids`.
    A pid that was not recorded, or that now belongs to another program (the id was
    reused after the process ended), is refused. Every resume is audit-logged.
    Returns (resumed, problems)."""
    state = _load_state(state_file)
    recorded: Dict[str, str] = state.get("suspended", {})
    table = process_table(system)
    wanted = [int(p) for p in recorded] if pids is None else list(pids)
    resumed, problems = [], []
    for pid in wanted:
        name = recorded.get(str(pid))
        if name is None:
            problems.append(f"pid {pid}: not suspended by the tripwire (refused)")
            continue
        current = table.get(pid, (0, None))[1]
        if current is None:
            recorded.pop(str(pid))
            problems.append(f"pid {pid}: no longer running")
            continue
        if name and current != name:
            problems.append(f"pid {pid}: now belongs to {current!r}, not {name!r} (refused)")
            continue
        error = resume(pid, system)
        if error:
            problems.append(f"pid {pid}: {error}")
            continue
        recorded.pop(str(pid))
        resumed.append(pid)
        logger.warning("RESUMED pid %d (%s) suspended by the tripwire, by %s", pid,
                       name or "?", who or "unknown user",
                       extra={"event": "containment_resume"})
    _save_state(state_file, state)
    return resumed, problems


# ------------------------------------------------------------------ folder lock
def lock_folders(dirs: Sequence[str], state_file: Path, system: str = "",
                 runner: Runner = subprocess.run) -> Tuple[List[str], List[str]]:
    """Remove write access to `dirs`. Returns (locked folders, problems)."""
    system = system or platform.system()
    locked, problems = [], []
    state = _load_state(state_file)
    # L-A5: the record is saved before each change, so a crash, a kill or a full
    # disk never leaves files read-only that --unlock-folders cannot restore.
    unsaved = f"{state_file}: the folder-lock record cannot be saved; nothing was changed"
    if not _save_state(state_file, state):
        return [], [unsaved]
    for d in dirs:
        if not d or not os.path.isdir(d):
            problems.append(f"{d}: not a folder")
            continue
        d = os.path.abspath(d)
        try:
            if system == "Windows":
                icacls = trusted_which("icacls") or trusted_which("icacls.exe")
                if not icacls:
                    raise OSError("icacls not found")
                denied = state.setdefault("windows_denied", [])
                if d not in denied:
                    denied.append(d)
                if not _save_state(state_file, state):
                    problems.append(unsaved)
                    break
                done = runner([icacls, d, "/deny", "*S-1-1-0:(OI)(CI)(W,D,DC)", "/C", "/Q"],
                              capture_output=True, text=True, timeout=TIMEOUT, check=False)
                if done.returncode != 0:
                    raise OSError((done.stderr or done.stdout or "").strip()[:200])
            else:
                modes = state.setdefault("posix_modes", {})
                entries, cut = _posix_entries(d)
                for path, mode in entries:
                    modes.setdefault(path, mode)
                if not _save_state(state_file, state):
                    problems.append(unsaved)
                    break
                for path, _mode in entries:      # files first, folders last (os.walk order)
                    try:
                        os.chmod(path, modes[path] & ~0o222)
                    except OSError:
                        continue
                if cut:
                    problems.append(f"{d}: more than {MAX_LOCK_ENTRIES:,} entries; "
                                    "the rest stay writable")
            locked.append(d)
        except OSError as e:
            problems.append(f"{d}: {e}")
    _save_state(state_file, state)
    return locked, problems


def _posix_entries(root: str) -> Tuple[List[Tuple[str, int]], bool]:
    """(path, current mode) of the files and folders under `root` (no links), at
    most MAX_LOCK_ENTRIES, and whether the cap cut the walk."""
    paths: List[str] = []
    cut = False
    for top, _subdirs, names in os.walk(root):
        paths.extend(os.path.join(top, n) for n in names)
        paths.append(top)
        if len(paths) >= MAX_LOCK_ENTRIES:
            cut = True
            break
    entries = []
    for path in paths:
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISLNK(st.st_mode):
            entries.append((path, stat.S_IMODE(st.st_mode)))
    return entries, cut


def unlock_folders(state_file: Path, system: str = "",
                   runner: Runner = subprocess.run) -> Tuple[int, List[str]]:
    """Undo lock_folders(). Returns (entries restored, problems)."""
    system = system or platform.system()
    state = _load_state(state_file)
    restored, problems = 0, []
    modes: Dict[str, int] = state.get("posix_modes", {})
    for path in sorted(modes, key=len):      # folders before their contents
        try:
            os.chmod(path, int(modes[path]))
            restored += 1
        except OSError as e:
            problems.append(f"{path}: {e}")
    icacls = ((trusted_which("icacls") or trusted_which("icacls.exe"))
              if system == "Windows" else None)
    for d in state.get("windows_denied", []):
        if not icacls:
            problems.append(f"{d}: icacls not found")
            continue
        done = runner([icacls, d, "/remove:d", "*S-1-1-0", "/C", "/Q"], capture_output=True,
                      text=True, timeout=TIMEOUT, check=False)
        if done.returncode == 0:
            restored += 1
        else:
            problems.append(f"{d}: {(done.stderr or '').strip()[:200]}")
    if not problems:
        # Drop only what the folder lock recorded: the list of processes the
        # tripwire suspended must survive, or --resume-pid refuses them.
        state.pop("posix_modes", None)
        state.pop("windows_denied", None)
        if state:
            _save_state(state_file, state)
        else:
            try:
                state_file.unlink()
            except OSError:
                pass
    return restored, problems


def _load_state(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(path: Path, state: Dict[str, Any]) -> bool:
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        from engine.fsutil import write_atomic  # L-A3: never a half-written record
        write_atomic(path, json.dumps(state, indent=1).encode("utf-8"))
        return True
    except OSError as e:
        logger.error("Could not save the folder-lock state (%s): %s", path, e)
        return False


# ------------------------------------------------------------------ Windows APIs
PROCESS_TERMINATE = 0x0001
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x00000002


def _last_error() -> int:
    return int(getattr(ctypes, "get_last_error", lambda: 0)())


def _win(name: str) -> Any:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError("Windows only")
    return win_dll(name, use_last_error=True)


class _ProcessEntry(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32),
                ("th32ProcessID", ctypes.c_uint32), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", ctypes.c_uint32), ("cntThreads", ctypes.c_uint32),
                ("th32ParentProcessID", ctypes.c_uint32), ("pcPriClassBase", ctypes.c_int32),
                ("dwFlags", ctypes.c_uint32), ("szExeFile", ctypes.c_wchar * 260)]


def _windows_table() -> Dict[int, Tuple[int, str]]:
    k32 = _win("kernel32")
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    k32.Process32FirstW.argtypes = k32.Process32NextW.argtypes = [ctypes.c_void_p,
                                                                   ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return {}
    table = {}
    try:
        entry = _ProcessEntry()
        entry.dwSize = ctypes.sizeof(entry)
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            table[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), entry.szExeFile)
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return table


def _windows_call(pid: int, fn: str) -> None:
    k32, ntdll = _win("kernel32"), _win("ntdll")
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    access = PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
    handle = k32.OpenProcess(access, False, pid)
    if not handle:
        raise OSError(f"OpenProcess failed (error {_last_error()})")
    try:
        if fn == "TerminateProcess":
            k32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            if not k32.TerminateProcess(handle, 1):
                raise OSError(f"TerminateProcess failed (error {_last_error()})")
        else:
            call = getattr(ntdll, fn)
            call.argtypes = [ctypes.c_void_p]
            status = call(handle)
            if status:
                raise OSError(f"{fn} returned NTSTATUS 0x{status & 0xFFFFFFFF:08x}")
    finally:
        k32.CloseHandle(handle)


def _windows_image(pid: int) -> str:
    """QueryFullProcessImageNameW: the program's full Win32 path, "" when denied."""
    k32 = _win("kernel32")
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                               ctypes.c_wchar_p,
                                               ctypes.POINTER(ctypes.c_uint32)]
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        size = ctypes.c_uint32(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return ""
        return buf.value
    finally:
        k32.CloseHandle(handle)


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


def _filetime(t: _FileTime) -> int:
    return (int(t.high) << 32) | int(t.low)


def _windows_start(pid: int) -> Optional[str]:
    """The creation time of `pid` (GetProcessTimes)."""
    k32 = _win("kernel32")
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        times = [_FileTime() for _ in range(4)]
        k32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.c_void_p] * 4
        if not k32.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]):
            return None
        return str(_filetime(times[0]))
    finally:
        k32.CloseHandle(handle)


def _windows_stop(pid: int, terminate: bool) -> None:
    _windows_call(pid, "TerminateProcess" if terminate else "NtSuspendProcess")


def _windows_critical(pid: int) -> bool:
    """IsProcessCritical: Windows itself stops when this process ends. False when it
    cannot be read; such a process cannot be stopped from here either."""
    k32 = _win("kernel32")
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.IsProcessCritical.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    try:
        critical = ctypes.c_int(0)
        return bool(k32.IsProcessCritical(handle, ctypes.byref(critical)) and critical.value)
    finally:
        k32.CloseHandle(handle)


def _windows_holders(first: Sequence[str], following: Sequence[str] = (),
                     others: Sequence[str] = ()) -> List[Holder]:
    """The processes that have one of these files open, by the name of their program file:
    PROTECTED_NAMES lists program files, not titles such as "Python" (CR-50)."""
    from core.open_files import in_use
    held: Dict[int, Holder] = {}
    for seen in in_use(first, following, others) if first or following or others else ():
        h = held.setdefault(seen.pid, Holder(seen.pid, ""))
        h.files.append(seen.path)
        h.seen[seen.path] = seen
    for h in held.values():
        h.exe, h.critical = _windows_image(h.pid), _windows_critical(h.pid)
        h.name = ntpath.basename(h.exe)
    if not all(h.name for h in held.values()):       # another user's, or a protected one
        table = _windows_table()
        for h in held.values():
            h.name = h.name or table.get(h.pid, (0, ""))[1]
    return list(held.values())
