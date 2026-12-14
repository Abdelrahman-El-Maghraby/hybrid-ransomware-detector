"""Shadow copy deletion with no tell-tale command line (Windows).

The ETW guard already stops a process whose command line deletes shadow copies
(`vssadmin delete shadows`, `wmic shadowcopy delete`, ...). Ransomware can do
the same without starting any such program:

* through WMI from its own process (`Win32_ShadowCopy` DeleteInstance or the
  Delete method, or shrinking `Win32_ShadowStorage` so Windows purges them);
* through the VSS COM API in `vssapi.dll` (IVssBackupComponents::DeleteSnapshots).

Two signals, both from the guard's own ETW session:

1. **WMI**: the Microsoft-Windows-WMI-Activity provider logs each WMI operation
   as it starts, with the operation text and the client's process id. A local
   operation that deletes a shadow copy or changes shadow storage trips its
   client process at once.
2. **VSS API**: Microsoft-Windows-Kernel-Process image-load events name each
   process that loads `vssapi.dll`. The number of shadow copy devices
   (`\\Device\\HarddiskVolumeShadowCopyN`) is read every second; when it drops,
   the processes that loaded `vssapi.dll` in the last few minutes and are not
   on the allow list (Windows' own backup and restore components) trip.

Both are observations: the operation that started is not undone, the client is
stopped before it can delete more. See docs/RUNTIME_PROTECTION.md.
"""

from __future__ import annotations

import ctypes
import logging
import os
import re
import sys
import uuid
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("RansomwareScanner.runtime")

WMI_ACTIVITY = uuid.UUID("1418EF04-B0B4-4623-BF7E-D74AB47BBDAA")
EV_WMI_OPERATION_START = 11
KW_IMAGE = 0x40                       # Microsoft-Windows-Kernel-Process image loads
EV_IMAGE_LOAD = 5

# New defaults (documented; for the owner's review)
API_WINDOW_SECONDS = 300.0            # a vssapi.dll load counts this long
COUNT_INTERVAL_SECONDS = 1.0          # how often the shadow devices are counted
DEFAULT_ALLOW = ("vssvc.exe", "wbengine.exe", "svchost.exe", "sdclt.exe", "srtasks.exe",
                 "rstrui.exe", "systempropertiesprotection.exe", "vds.exe", "wmiprvse.exe",
                 "services.exe", "lsass.exe", "msmpeng.exe", "trustedinstaller.exe",
                 "tiworker.exe", "mrt.exe")

# "Start IWbemServices::DeleteInstance - root\cimv2 : Win32_ShadowCopy.ID=..."
# "Start IWbemServices::ExecMethod - root\cimv2 : Win32_ShadowCopy.ID=...::Delete"
# "Start IWbemServices::PutInstance - root\cimv2 : Win32_ShadowStorage..."
_WMI_DELETE = re.compile(
    r"IWbemServices::(?:DeleteInstance(?:Async)?\b[^\n]*\bWin32_ShadowCopy\b"
    r"|ExecMethod(?:Async)?\b[^\n]*\bWin32_ShadowCopy\b[^\n]*::\s*Delete\b"
    r"|(?:PutInstance|ExecMethod)(?:Async)?\b[^\n]*\bWin32_ShadowStorage\b)",
    re.IGNORECASE)


def wmi_deletes_shadows(operation: str) -> bool:
    """True for a WMI-Activity operation text that deletes shadow copies or
    changes shadow storage (which can make Windows purge them)."""
    return bool(operation) and bool(_WMI_DELETE.search(operation))


def allow_list(value: Optional[str] = None) -> Set[str]:
    """VSS_API_ALLOW (comma-separated program names) plus the built-in list."""
    raw = os.environ.get("VSS_API_ALLOW", "") if value is None else value
    extra = {n.strip().lower() for n in raw.split(",") if n.strip()}
    return set(DEFAULT_ALLOW) | extra


def is_vssapi(image_name: str) -> bool:
    return image_name.replace("/", "\\").lower().rsplit("\\", 1)[-1] == "vssapi.dll"


class ApiDeletionWatch:
    """Who loaded vssapi.dll recently, and did the shadow copy count drop?"""

    def __init__(self, allow: Optional[Iterable[str]] = None,
                 window: float = API_WINDOW_SECONDS):
        self.allow = {a.lower() for a in (allow if allow is not None else allow_list())}
        self.window = window
        self.loaded: Dict[int, float] = {}
        self.last_count: Optional[int] = None
        self.drops = 0

    def load(self, pid: int, now: float) -> None:
        if pid > 4:
            self.loaded[pid] = now

    def tick(self, count: Optional[int], now: float, name_of: Callable[[int], str],
             alive: Callable[[int], bool]) -> List[Tuple[int, str]]:
        """Feed the current count; return (pid, description) for each process to
        stop when it dropped."""
        cutoff = now - self.window
        self.loaded = {p: t for p, t in self.loaded.items() if t >= cutoff}
        if count is None:
            return []
        before, self.last_count = self.last_count, count
        if before is None or count >= before:
            return []
        self.drops += 1
        out = []
        for pid in sorted(self.loaded):
            name = (name_of(pid) or "").lower()
            if name in self.allow or not alive(pid):
                continue
            out.append((pid, f"shadow copies {before} -> {count} after it loaded vssapi.dll"))
        if not out:
            logger.warning("Shadow copies dropped from %d to %d with no process to stop "
                           "(Windows purging old copies, or an allowed program).",
                           before, count)
        return out


# ------------------------------------------------------------------ counting
class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort),
                ("Buffer", ctypes.c_void_p)]


class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ulong), ("RootDirectory", ctypes.c_void_p),
                ("ObjectName", ctypes.POINTER(_UNICODE_STRING)), ("Attributes", ctypes.c_ulong),
                ("SecurityDescriptor", ctypes.c_void_p),
                ("SecurityQualityOfService", ctypes.c_void_p)]


class _OBJECT_DIRECTORY_INFORMATION(ctypes.Structure):
    _fields_ = [("Name", _UNICODE_STRING), ("TypeName", _UNICODE_STRING)]


DIRECTORY_QUERY = 0x0001
STATUS_MORE_ENTRIES = 0x00000105
STATUS_NO_MORE_ENTRIES = 0x8000001A


def shadow_names(directory: str = "\\Device") -> Optional[List[str]]:
    """Names of the shadow copy devices, or None when they cannot be read."""
    if sys.platform != "win32":
        return None
    ntdll = getattr(ctypes, "WinDLL")("ntdll")  # noqa: B009 (Windows-only name)
    ntdll.NtOpenDirectoryObject.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong,
                                            ctypes.POINTER(_OBJECT_ATTRIBUTES)]
    ntdll.NtQueryDirectoryObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                                             ctypes.c_ubyte, ctypes.c_ubyte,
                                             ctypes.POINTER(ctypes.c_ulong),
                                             ctypes.POINTER(ctypes.c_ulong)]
    ntdll.NtOpenDirectoryObject.restype = ctypes.c_ulong
    ntdll.NtQueryDirectoryObject.restype = ctypes.c_ulong
    text = ctypes.create_unicode_buffer(directory)
    name = _UNICODE_STRING(len(directory) * 2, len(directory) * 2 + 2, ctypes.addressof(text))
    attrs = _OBJECT_ATTRIBUTES(ctypes.sizeof(_OBJECT_ATTRIBUTES), None, ctypes.pointer(name),
                               0x40, None, None)                 # OBJ_CASE_INSENSITIVE
    handle = ctypes.c_void_p()
    if ntdll.NtOpenDirectoryObject(ctypes.byref(handle), DIRECTORY_QUERY, ctypes.byref(attrs)):
        return None
    out: List[str] = []
    try:
        buf = ctypes.create_string_buffer(64 * 1024)
        context, returned = ctypes.c_ulong(0), ctypes.c_ulong(0)
        restart = 1
        while True:
            st = ntdll.NtQueryDirectoryObject(handle, buf, len(buf), 0, restart,
                                              ctypes.byref(context), ctypes.byref(returned))
            restart = 0
            if st not in (0, STATUS_MORE_ENTRIES):
                if st != STATUS_NO_MORE_ENTRIES:
                    return None
                break
            size = ctypes.sizeof(_OBJECT_DIRECTORY_INFORMATION)
            i = 0
            while True:
                info = _OBJECT_DIRECTORY_INFORMATION.from_buffer(buf, i * size)
                if not info.Name.Length:
                    break
                n = ctypes.wstring_at(info.Name.Buffer, info.Name.Length // 2)
                if n.lower().startswith("harddiskvolumeshadowcopy") and n not in out:
                    out.append(n)          # paged queries can repeat an entry
                i += 1
    finally:
        getattr(ctypes, "windll").kernel32.CloseHandle(handle)  # noqa: B009
    return _one_name_each(out)


_PREFIX = "harddiskvolumeshadowcopy"


def _one_name_each(names: List[str]) -> List[str]:
    """Newer Windows lists each shadow copy twice, as a numbered device and as
    a GUID-named one. Keep the numbered names when there are any."""
    numbered = [n for n in names if n[len(_PREFIX):].isdigit()]
    return numbered if numbered else names


def shadow_count() -> Optional[int]:
    names = shadow_names()
    return None if names is None else len(names)


def providers() -> Sequence[Tuple[uuid.UUID, int]]:
    """Extra ETW providers for the guard's session (all WMI-Activity keywords)."""
    return [(WMI_ACTIVITY, 0)]


__all__ = ["wmi_deletes_shadows", "allow_list", "is_vssapi", "ApiDeletionWatch",
           "shadow_names", "shadow_count", "providers", "WMI_ACTIVITY", "KW_IMAGE",
           "EV_IMAGE_LOAD", "EV_WMI_OPERATION_START"]
