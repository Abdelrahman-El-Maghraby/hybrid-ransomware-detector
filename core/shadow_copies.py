"""
Recovery from Windows shadow copies (Volume Shadow Copy Service, VSS).

The recovery store (core/recovery.py) keeps copies the runtime guard made.
Windows may also hold shadow copies of a whole volume (System Restore, backup
software, a scheduled task). They are read-only, cost nothing to read, and go
back further than the store, so they are the second place to look. Ransomware
knows this and deletes them first (`vssadmin delete shadows /all`); the
runtime guard's ETW source stops a process that runs such a command
(core/runtime_etw.py).

This module only reads. It lists shadow copies (Win32_ShadowCopy through
PowerShell), finds a file's copy under the shadow's device
(`\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopyN\\...`), and writes good copies
into a new folder, newest shadow first, never over an existing file. It never
creates or deletes a shadow copy.
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess  # nosec B404
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from core.recovery import _looks_encrypted, _newly_random, _private_dir, _unique

MAX_FILE_BYTES = 256 * 1024 * 1024     # larger files are listed, not restored
MAX_FILES = 100_000                    # files examined per shadow copy
HEAD = 64 * 1024

LIST_COMMAND = ("Get-CimInstance Win32_ShadowCopy | Select-Object ID, DeviceObject, "
                "VolumeName, @{n='Created';e={$_.InstallDate.ToString('o')}} | "
                "ConvertTo-Json -Compress")


@dataclass
class Shadow:
    id: str
    device: str        # \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3
    volume: str        # \\?\Volume{guid}\
    created: str       # ISO time; sorts newest last


def parse_listing(text: str) -> List[Shadow]:
    """PowerShell's JSON (one object or a list) -> shadows, newest first."""
    text = (text or "").strip()
    if not text:
        return []
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    out = [Shadow(str(d.get("ID") or ""), str(d.get("DeviceObject") or ""),
                  str(d.get("VolumeName") or ""), str(d.get("Created") or ""))
           for d in data if isinstance(d, dict) and d.get("DeviceObject")]
    return sorted(out, key=lambda s: s.created, reverse=True)


def _powershell(command: str, timeout: float = 60.0) -> str:
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32",
                       "WindowsPowerShell", "v1.0", "powershell.exe")
    done = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", command],  # nosec B603
                          capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise OSError(done.stderr.strip()[:300] or f"powershell exited {done.returncode}")
    return done.stdout


def list_shadows(run: Optional[Callable[[str], str]] = None) -> List[Shadow]:
    """Shadow copies on this machine, newest first; [] off Windows."""
    if run is None:
        if sys.platform != "win32":
            return []
        run = _powershell
    return parse_listing(run(LIST_COMMAND))


def volume_of(path: str) -> Tuple[str, str]:
    """(mount point, volume GUID path) of the volume holding `path`, e.g.
    ('C:\\\\', '\\\\?\\Volume{...}\\'); ('', '') when unknown."""
    if sys.platform != "win32":
        return "", ""
    from core.runtime_etw import _dll
    k32: Any = _dll("kernel32")
    mount = ctypes.create_unicode_buffer(1024)
    if not k32.GetVolumePathNameW(os.path.abspath(path), mount, len(mount)):
        return "", ""
    guid = ctypes.create_unicode_buffer(1024)
    if not k32.GetVolumeNameForVolumeMountPointW(mount.value, guid, len(guid)):
        return mount.value, ""
    return mount.value, guid.value


def shadow_path(shadow: Shadow, path: str, mount: str) -> str:
    """The copy of `path` inside `shadow` (mount is the volume's mount point)."""
    rel = os.path.abspath(path)[len(mount):].lstrip("\\/")
    return shadow.device.rstrip("\\/") + os.sep + rel


def _head(path: str, n: int = HEAD) -> Optional[bytes]:
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return None


def needs_restore(live: str, copy_head: bytes) -> str:
    """Why the live file needs its shadow copy back ('' when it does not)."""
    if not os.path.lexists(live):
        return "missing"
    head = _head(live)
    if head is None:
        return ""
    if _looks_encrypted(head) and not _looks_encrypted(copy_head):
        return "encrypted"
    if head != copy_head and _newly_random(head, copy_head):
        return "partial"
    return ""


def _walk(top: str, limit: int) -> Iterator[str]:
    n = 0
    for dirpath, _dirs, files in os.walk(top):
        for f in files:
            yield os.path.join(dirpath, f)
            n += 1
            if n >= limit:
                return


def plan(folder: str, shadows: Sequence[Shadow], mount: str, volume: str
         ) -> List[Tuple[str, str, str]]:
    """(live path, shadow path, reason) for each damaged file under `folder`
    that a shadow copy of its volume holds in a good state, newest shadow first."""
    folder = os.path.abspath(folder)
    out: List[Tuple[str, str, str]] = []
    done: Set[str] = set()
    for shadow in shadows:
        if volume and shadow.volume and shadow.volume.lower() != volume.lower():
            continue
        top = shadow_path(shadow, folder, mount)
        if not os.path.isdir(top):
            continue
        for copy in _walk(top, MAX_FILES):
            rel = os.path.relpath(copy, top)
            live = os.path.join(folder, rel)
            key = os.path.normcase(live)
            if key in done:
                continue
            head = _head(copy)
            if head is None or _looks_encrypted(head):
                continue                      # this shadow already has it encrypted
            reason = needs_restore(live, head)
            if reason:
                out.append((live, copy, reason))
                done.add(key)
    return out


def restore(items: Sequence[Tuple[str, str, str]], dest: Path) -> Dict[str, List[str]]:
    """Copy each planned shadow file into `dest`, mirroring its path; never
    overwrites (an existing name gets a numbered suffix)."""
    from core.recovery import _relative
    dest = Path(dest)
    _private_dir(dest)
    result: Dict[str, List[str]] = {"restored": [], "failed": [], "too_large": []}
    for live, copy, _reason in items:
        try:
            if os.path.getsize(copy) > MAX_FILE_BYTES:
                result["too_large"].append(live)
                continue
            target = _unique(dest / _relative(live))
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as out, open(copy, "rb") as src:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            result["restored"].append(str(target))
        except OSError as e:
            result["failed"].append(f"{live}: {type(e).__name__}: {e}")
    return result
