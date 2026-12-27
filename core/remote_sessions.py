"""
Remote encryption over a network share: find the client and cut it off.

WHY THIS EXISTS
---------------
Most ransomware incidents now encrypt file servers from another machine: the
encryptor runs on a compromised laptop and rewrites files on the server through
SMB. On the server the runtime guard (core/runtime_guard.py) sees the writes,
but the process that made them is the file server itself (Samba's `smbd` child
on Linux, the kernel's System process on Windows). Suspending that process is
either refused (system binary, pid 4) or wrong (it serves every user). The
guilty party is a *session*: a client address and an account.

WHAT THIS MODULE DOES
---------------------
* Linux / Samba: each client connection is served by its own `smbd` child, and
  fanotify reports that child's pid with every write. `smbstatus --json` maps
  the pid to its session (client address, user, session id). Cut-off: that one
  child is killed (it serves only this client; the main `smbd` and every other
  client keep running) and the client's address is blocked on the SMB ports
  with an iptables rule tagged `aegis-remote`.
* Windows: the SMB server writes as the System process, which the ETW source
  deliberately ignores (its lazy writer flushes everyone's data). A separate
  source (`SmbSessionSource`) watches the protected folders for finished writes
  and compares them with the files each SMB session has open for writing
  (`Get-SmbOpenFile`, polled): a session is the writer once two of its files are
  shown to be encrypted. Cut-off: `Close-SmbSession
  -Force` on that session and an inbound firewall rule for the client's
  address on the SMB ports (group "Aegis Sentinel remote block").

Blocks are recorded in the containment state file and removed with
`--unblock-remote`. Addresses in REMOTE_GUARD_NEVER_BLOCK are never blocked.
Nothing here touches a session the guard did not attribute writes to.

NOT BUILT (design only, docs/REMOTE_ENCRYPTION.md): NFS (kernel nfsd threads,
no per-client process), macOS file sharing, the Windows SMB server ETW provider
(exact per-operation attribution), and blocking at a network firewall instead
of the host's own.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import platform
import subprocess  # nosec B404
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Hashable,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from core.containment import Holder
from core.open_files import state

logger = logging.getLogger("RansomwareScanner.remote")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]

# New defaults of this layer (engine/config.py, docs/REMOTE_ENCRYPTION.md).
DEFAULT_PORTS = "445,139"
DEFAULT_POLL_SECONDS = 0.5        # Windows: how often the SMB open-file list is read
OPEN_MEMORY_SECONDS = 3.0         # Windows: how long a seen open still attributes a write
WRITE_ACCESS = 0x2 | 0x4          # FILE_WRITE_DATA, FILE_APPEND_DATA in an access mask
COMMAND_TIMEOUT = 15
RULE_TAG = "aegis-remote"
WINDOWS_RULE_GROUP = "Aegis Sentinel remote block"
REMOTE_ACTOR_BASE = 1 << 40       # synthetic "pids" for SMB sessions (above any real pid)
SAMBA_NAMES = frozenset({"smbd"})


@dataclass
class RemoteSession:
    protocol: str                 # "smb"
    client: str                   # the client's IP address
    user: str = ""
    session_id: str = ""
    server_pid: int = 0           # Linux: the smbd child serving it; Windows: 0
    machine: str = ""
    files: List[str] = field(default_factory=list)

    def label(self) -> str:
        who = f" as {self.user}" if self.user else ""
        return f"SMB session {self.session_id or '?'} from {self.client}{who}"


def _run(cmd: Sequence[str], runner: Runner = subprocess.run,
         timeout: int = COMMAND_TIMEOUT) -> subprocess.CompletedProcess[str]:
    return runner(list(cmd), capture_output=True, text=True, timeout=timeout,
                  check=False)


def _exe_name(pid: int) -> str:
    try:
        return os.path.basename(os.readlink(f"/proc/{pid}/exe")).replace(" (deleted)", "")
    except OSError:
        return ""


def _ppid(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
            return int(fh.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def samba_child(pid: int) -> bool:
    """True for an smbd process whose parent is smbd too: a per-client child,
    never the main daemon (Linux, /proc)."""
    if pid <= 1 or _exe_name(pid) not in SAMBA_NAMES:
        return False
    parent = _ppid(pid)
    return parent > 1 and _exe_name(parent) in SAMBA_NAMES


# ------------------------------------------------------------------ Samba
def parse_smbstatus_json(text: str, pid: Optional[int] = None) -> List[RemoteSession]:
    """Sessions from `smbstatus --json` (Samba 4.16+), optionally only the ones
    served by smbd child `pid`."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    sessions = data.get("sessions") if isinstance(data, dict) else None
    if not isinstance(sessions, dict):
        return []
    out = []
    for sid, s in sessions.items():
        if not isinstance(s, dict):
            continue
        try:
            spid = int(((s.get("server_id") or {}).get("pid")) or 0)
        except (TypeError, ValueError):
            spid = 0
        if pid is not None and spid != pid:
            continue
        client = str(s.get("remote_machine") or "")
        host = str(s.get("hostname") or "")
        if host.startswith(("ipv4:", "ipv6:")):           # "ipv4:10.0.0.5:51234"
            addr = host.split(":", 1)[1].rsplit(":", 1)[0]
            client = addr.strip("[]") or client
        out.append(RemoteSession("smb", client, str(s.get("username") or ""),
                                 str(s.get("session_id") or sid), spid,
                                 str(s.get("remote_machine") or "")))
    return out


def samba_sessions(pid: int, conf: str = "", runner: Runner = subprocess.run) -> List[RemoteSession]:
    cmd = ["smbstatus", "--json"] + (["-s", conf] if conf else [])
    try:
        res = _run(cmd, runner)
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("smbstatus failed: %s", e)
        return []
    if res.returncode != 0:
        logger.warning("smbstatus failed (%s): %s", res.returncode, (res.stderr or "")[:200])
        return []
    return parse_smbstatus_json(res.stdout, pid)


# ------------------------------------------------------------------ Windows
_PS_OPEN_FILES = ("Get-SmbOpenFile | Select-Object SessionId,ClientComputerName,"
                  "ClientUserName,Path,Permissions | ConvertTo-Json -Compress -Depth 2")


def parse_smb_open_files(text: str) -> List[Dict[str, Any]]:
    """Rows of `Get-SmbOpenFile | ConvertTo-Json` (one object or a list)."""
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    rows = data if isinstance(data, list) else [data]
    return [r for r in rows if isinstance(r, dict) and r.get("Path")]


def _powershell(script: str, runner: Runner = subprocess.run) -> subprocess.CompletedProcess[str]:
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], runner)


def windows_open_files(runner: Runner = subprocess.run) -> List[Dict[str, Any]]:
    try:
        res = _powershell(_PS_OPEN_FILES, runner)
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("Get-SmbOpenFile failed: %s", e)
        return []
    return parse_smb_open_files(res.stdout if res.returncode == 0 else "")


def client_address(name: str) -> str:
    """Get-SmbOpenFile names the client by address, IPv6 in brackets."""
    return name.strip().strip("[]")


# ------------------------------------------------------------------ cut-off
def ports(config: Mapping[str, Any]) -> List[int]:
    out = []
    for p in str(config.get("remote_guard_ports") or DEFAULT_PORTS).split(","):
        p = p.strip()
        if p.isdigit() and 0 < int(p) < 65536:
            out.append(int(p))
    return out or [445, 139]


def never_block(config: Mapping[str, Any]) -> Set[str]:
    return {a.strip() for a in str(config.get("remote_guard_never_block") or "").split(",")
            if a.strip()}


def _valid_ip(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr)
        return True
    except ValueError:
        return False


def iptables_rule(client: str, port_list: Sequence[int]) -> List[str]:
    """The rule body (after -I/-D INPUT) that drops a client on the SMB ports."""
    return ["-s", client, "-p", "tcp", "-m", "multiport", "--dports",
            ",".join(str(p) for p in port_list), "-m", "comment", "--comment", RULE_TAG,
            "-j", "DROP"]


def _iptables(client: str) -> str:
    return "ip6tables" if ":" in client else "iptables"


def block_client(client: str, config: Mapping[str, Any], system: str = "",
                 runner: Runner = subprocess.run) -> Tuple[Optional[Dict[str, Any]], str]:
    """Block `client` on the SMB ports. Returns (record to keep, problem)."""
    system = system or platform.system()
    if not _valid_ip(client):
        return None, f"not an IP address: {client!r}"
    if client in never_block(config):
        return None, f"{client} is in REMOTE_GUARD_NEVER_BLOCK"
    if system == "Windows" and ipaddress.ip_address(client).is_loopback:
        # Windows Firewall does not filter loopback traffic; ending the session
        # is all that can be done for a local client reaching the share.
        return None, f"{client} is loopback, which Windows Firewall does not filter"
    port_list = ports(config)
    try:
        if system == "Linux":
            tool = _iptables(client)
            res = _run([tool, "-I", "INPUT", *iptables_rule(client, port_list)], runner)
            if res.returncode != 0:
                return None, f"{tool} failed: {(res.stderr or '').strip()[:200]}"
            return {"system": "Linux", "tool": tool, "client": client, "ports": port_list}, ""
        if system == "Windows":
            name = f"{WINDOWS_RULE_GROUP} {client}"
            script = ("New-NetFirewallRule -DisplayName '{n}' -Group '{g}' -Direction Inbound "
                      "-Action Block -Protocol TCP -LocalPort {p} -RemoteAddress '{c}' "
                      "| Out-Null").format(n=name, g=WINDOWS_RULE_GROUP,
                                           p=",".join(map(str, port_list)), c=client)
            res = _powershell(script, runner)
            if res.returncode != 0:
                first = next((ln for ln in (res.stderr or "").splitlines() if ln.strip()), "")
                return None, f"New-NetFirewallRule failed: {first.strip()[:300]}"
            return {"system": "Windows", "rule": name, "client": client, "ports": port_list}, ""
    except (OSError, subprocess.SubprocessError) as e:
        return None, f"{type(e).__name__}: {e}"
    return None, f"blocking is not supported on {system}"


def unblock(record: Mapping[str, Any], runner: Runner = subprocess.run) -> str:
    """Remove one recorded block; returns a problem or ""."""
    try:
        if record.get("system") == "Linux":
            client = str(record.get("client") or "")
            if not _valid_ip(client):
                return f"bad record {record!r}"
            tool = "ip6tables" if record.get("tool") == "ip6tables" else "iptables"
            res = _run([tool, "-D", "INPUT", *iptables_rule(client, list(record.get("ports") or []))],
                       runner)
            return "" if res.returncode == 0 else f"{tool}: {(res.stderr or '').strip()[:200]}"
        if record.get("system") == "Windows":
            name = str(record.get("rule") or "")
            if not name.startswith(WINDOWS_RULE_GROUP) or "'" in name:
                return f"bad record {record!r}"
            res = _powershell(f"Remove-NetFirewallRule -DisplayName '{name}'", runner)
            return "" if res.returncode == 0 else (res.stderr or "").strip()[:200]
    except (OSError, subprocess.SubprocessError) as e:
        return f"{type(e).__name__}: {e}"
    return f"bad record {record!r}"


def _load(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def record_blocks(state_file: Path, records: Iterable[Mapping[str, Any]]) -> None:
    from core.containment import _save_state
    state = _load(state_file)
    blocks = [b for b in state.get("remote_blocks", []) if isinstance(b, dict)]
    blocks += [dict(r, at=time.strftime("%Y-%m-%d %H:%M:%S")) for r in records]
    state["remote_blocks"] = blocks
    _save_state(state_file, state)


def unblock_recorded(state_file: Path, runner: Runner = subprocess.run) -> Tuple[List[str], List[str]]:
    """--unblock-remote: remove every recorded block. (done, problems)"""
    from core.containment import _save_state
    state = _load(state_file)
    done, problems, keep = [], [], []
    for rec in state.get("remote_blocks", []):
        if not isinstance(rec, dict):
            continue
        err = unblock(rec, runner)
        if err:
            problems.append(f"{rec.get('client')}: {err}")
            keep.append(rec)
        else:
            done.append(str(rec.get("client")))
    state["remote_blocks"] = keep
    _save_state(state_file, state)
    return done, problems


def end_session(session: RemoteSession, system: str = "",
                runner: Runner = subprocess.run) -> str:
    """Disconnect one session. Returns a problem or ""."""
    system = system or platform.system()
    try:
        if system == "Windows":
            sid = session.session_id
            if not sid.isdigit():
                return f"bad session id {sid!r}"
            res = _powershell(f"Close-SmbSession -SessionId {sid} -Force", runner)
            return "" if res.returncode == 0 else (res.stderr or "").strip()[:200]
        if session.server_pid and samba_child(session.server_pid):
            os.kill(session.server_pid, 9)
            return ""
        return f"pid {session.server_pid} is not an smbd child serving one client"
    except (OSError, subprocess.SubprocessError) as e:
        return f"{type(e).__name__}: {e}"


def cut_off(sessions: Sequence[RemoteSession], config: Mapping[str, Any], system: str = "",
            runner: Runner = subprocess.run) -> Dict[str, Any]:
    """End each session and block each client address. The outcome uses the
    runtime guard's keys (stopped / skipped / failed) plus `remote`."""
    stopped: List[str] = []
    skipped: List[str] = []
    failed: List[str] = []
    blocked: List[Dict[str, Any]] = []
    for s in sessions:
        err = end_session(s, system, runner)
        (failed.append(f"{s.label()}: {err}") if err else stopped.append(f"ended {s.label()}"))
    if config.get("remote_guard_block", True):
        for client in sorted({s.client for s in sessions if s.client}):
            rec, err = block_client(client, config, system, runner)
            if rec:
                blocked.append(rec)
                stopped.append(f"blocked {client} on ports "
                               + ",".join(str(p) for p in rec["ports"]))
            else:
                skipped.append(f"{client} not blocked: {err}")
    state_file = config.get("containment_state_file")
    if blocked and state_file:
        record_blocks(Path(str(state_file)), blocked)
    return {"stopped": stopped, "skipped": skipped, "failed": failed, "pids": [],
            "mode": "remote_cut_off",
            "remote": [dict(asdict(s), files=s.files[:20]) for s in sessions]}


# ------------------------------------------------------------------ Windows source
class SessionActors:
    """Synthetic actor ids for SMB sessions, so the per-process tracker can keep
    one history per session."""

    def __init__(self) -> None:
        self._ids: Dict[Tuple[str, str], int] = {}
        self._sessions: Dict[int, RemoteSession] = {}
        self._lock = threading.Lock()

    def actor(self, session: RemoteSession) -> int:
        key = (session.session_id, session.client)
        with self._lock:
            if key not in self._ids:
                self._ids[key] = REMOTE_ACTOR_BASE + len(self._ids) + 1
            aid = self._ids[key]
            self._sessions[aid] = session
            return aid

    def session(self, actor: int) -> Optional[RemoteSession]:
        with self._lock:
            return self._sessions.get(actor)


def is_remote_actor(pid: int) -> bool:
    return pid > REMOTE_ACTOR_BASE


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


__all__ = ["RemoteSession", "samba_child", "samba_sessions", "parse_smbstatus_json",
           "parse_smb_open_files", "windows_open_files", "cut_off", "block_client",
           "unblock_recorded", "SessionActors", "is_remote_actor"]


# The process-wide registry: the SMB source creates actors, the stopper reads them.
ACTORS = SessionActors()

_PS_LOOP = (
    "$ErrorActionPreference='SilentlyContinue'; while ($true) { "
    "$r = @(Get-SmbOpenFile | Select-Object "
    "SessionId,ClientComputerName,ClientUserName,Path,Permissions); "
    "[Console]::Out.WriteLine((ConvertTo-Json -InputObject $r -Compress -Depth 2)); "
    "[Console]::Out.Flush(); Start-Sleep -Milliseconds {ms} }}")


def _opener(opened: Mapping[Hashable, Tuple[float, int]], key: Hashable, path: str) -> int:
    """The actor that had this file open, 0 if none: by the file, and by the name it has
    or had ("a.docx.locked" was "a.docx" when Windows was asked)."""
    hit, name, ending = opened.get(key), _norm(path), "."
    while hit is None and ending:
        hit = opened.get(name)
        name, ending = os.path.splitext(name)
    return hit[1] if hit else 0


def _source_base() -> Any:
    from core.runtime_sources import WatchdogSource
    return WatchdogSource


class SmbSessionSource(_source_base()):  # type: ignore[misc]
    """Windows: finished writes under the protected folders, attributed to an SMB
    session by the rule of the base class: the writer has shown two files to be its
    work. A file is shown to be a session's work when the session had it open for
    writing and it looks encrypted now. A colleague who reads files there, or has a
    document open, is not the writer (CR-50). Nothing has to be let go first: a
    client keeps a file open for seconds after its program closed it.

    `poll` is replaceable in tests; by default a PowerShell loop (our own child
    process) prints Get-SmbOpenFile every `poll_seconds`."""
    name = "smb-sessions"
    report_unattributed = False  # the main watcher sees these same local changes

    def __init__(self, roots: Sequence[str], poll_seconds: float = DEFAULT_POLL_SECONDS,
                 poll: Optional[Callable[[], List[Dict[str, Any]]]] = None,
                 actors: Optional[SessionActors] = None, interval: float = 0.2):
        super().__init__(roots, interval=interval)
        self.poll_seconds = max(0.1, float(poll_seconds))
        self._poll = poll
        self.actors = actors or ACTORS
        # file, and its path -> (when it was last seen open for writing, actor)
        self._opened: Dict[Hashable, Tuple[float, int]] = {}
        self._mem_lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._poller: Optional[threading.Thread] = None
        self._halt = threading.Event()
        self.polls = 0

    def available(self) -> bool:
        return super().available() and (self._poll is not None or platform.system() == "Windows")

    def seen(self, rows: Sequence[Mapping[str, Any]], now: Optional[float] = None) -> None:
        """One answer of Get-SmbOpenFile."""
        now = time.monotonic() if now is None else now
        opened: Dict[Hashable, Tuple[float, int]] = {}
        for r in rows:
            path, sid = str(r.get("Path") or ""), str(r.get("SessionId") or "")
            access = r.get("Permissions")           # not told: it may have been for writing
            if not path or not sid or (isinstance(access, int) and not access & WRITE_ACCESS):
                continue
            actor = self.actors.actor(RemoteSession(
                "smb", client_address(str(r.get("ClientComputerName") or "")),
                str(r.get("ClientUserName") or ""), sid))
            opened[_norm(path)] = (now, actor)
            at = state(path)
            if at is not None:
                opened[at.file] = (now, actor)
        with self._mem_lock:
            self._opened = {k: v for k, v in self._opened.items()
                            if now - v[0] <= OPEN_MEMORY_SECONDS}
            self._opened.update(opened)
            self.polls += 1

    def _poll_loop(self) -> None:
        if self._poll is not None:
            while not self._halt.is_set():
                try:
                    self.seen(self._poll())
                except Exception:
                    logger.exception("SMB open-file poll failed")
                self._halt.wait(self.poll_seconds)
            return
        script = _PS_LOOP.replace("{ms}", str(int(self.poll_seconds * 1000))).replace("}}", "}")
        try:
            self._proc = subprocess.Popen(  # nosec B603 B607
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError as e:
            logger.warning("SMB session watch could not start PowerShell: %s", e)
            return
        assert self._proc.stdout is not None
        for line in self._proc.stdout:
            if self._halt.is_set():
                break
            self.seen(parse_smb_open_files(line))

    def _start(self) -> None:
        super()._start()
        self._poller = threading.Thread(target=self._poll_loop, name="aegis-smb-sessions",
                                        daemon=True)
        self._poller.start()

    def _look(self, now: float) -> None:
        with self._mem_lock:
            opened = dict(self._opened)
        for key, change in self._waiting.items():
            actor = _opener(opened, key, change.path)
            session = self.actors.session(actor)
            if session is not None:
                writer = Holder(actor, f"SMB {session.client} {session.user}".strip())
                self._process(writer).wrote[key] = now

    def close(self) -> None:
        self._halt.set()
        if self._proc is not None:
            try:
                self._proc.kill()
                self._proc.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
            self._proc = None
        super().close()


def sessions_for(pid: int, verdict_files: Sequence[str], config: Mapping[str, Any]
                 ) -> Optional[List[RemoteSession]]:
    """The remote session(s) behind a tripped writer, or None when the writer is
    not a file server (the ordinary process containment applies then)."""
    if is_remote_actor(pid):
        s = ACTORS.session(pid)
        if s is None:
            return []
        return [RemoteSession(s.protocol, s.client, s.user, s.session_id, s.server_pid,
                              s.machine, list(verdict_files))]
    if platform.system() == "Linux" and samba_child(pid):
        found = samba_sessions(pid, str(config.get("samba_conf") or ""))
        if not found:      # still that client's own child: ending it ends the client
            found = [RemoteSession("smb", "", "", "", pid)]
        for s in found:
            s.files = list(verdict_files)
        return found
    return None


__all__ += ["SmbSessionSource", "ACTORS", "sessions_for"]
