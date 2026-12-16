"""
Windows event source for runtime protection: Event Tracing for Windows (ETW).

EtwSource opens a private real-time ETW session with the
Microsoft-Windows-Kernel-File provider. The kernel reports each file opened
(`Create`, with its name and a FileObject key), each write on that FileObject
and each close of its last handle (`Cleanup`), and every event carries the ID
of the process that issued it. So the writer is named by the kernel, like
fanotify on Linux, and not guessed from who holds files open afterwards.

A file counts when a process wrote to it (a Write event, or SetInformation or
Rename that changes its length or name) and then closed it (Cleanup), or, if no
Cleanup arrives, `SETTLE_SECONDS` after its last write. Cached writes can take
the fast I/O path, which logs no Write event; so a file also counts for a
process when its modified time falls between that process's Create and Cleanup
(minus `MTIME_SLACK` for the coarse file clock). A reader of a file that was
changed before it opened it is not named. Its first 64 KiB are
then read once and judged by the same tracker as every other source.

Needs administrator rights (or the Performance Log Users group). It observes:
it cannot block a write, so the first files are still lost (file recovery
brings them back). Blocking before the write needs a file-system minifilter
driver signed by Microsoft; that is designed in docs/RUNTIME_PROTECTION.md and
not built.

Only ctypes against advapi32 and tdh; no new dependency. The module imports on
every platform; the session is only opened on Windows.
"""

from __future__ import annotations

import ctypes
import logging
import os
import queue
import string
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core import vss_guard
from core.runtime_guard import EventSource, FileEvent, encrypted_looking, read_head

logger = logging.getLogger("RansomwareScanner.runtime")

SESSION_NAME = "AegisSentinelRuntimeGuard"
KERNEL_FILE = uuid.UUID("EDD08927-9CC4-4E65-B970-C2560FB5C289")
# Microsoft-Windows-Kernel-File keywords
KW_FILENAME = 0x10
KW_FILEIO = 0x20
KW_CREATE = 0x80
KW_WRITE = 0x200
KW_RENAME_SETLINK_PATH = 0x800
KW_CREATE_NEW_FILE = 0x1000
FILE_KEYWORDS = KW_FILENAME | KW_FILEIO | KW_CREATE | KW_WRITE | KW_CREATE_NEW_FILE
# Event IDs (manifest of Microsoft-Windows-Kernel-File)
EV_CREATE = 12
EV_CLEANUP = 13
EV_WRITE = 16
EV_SET_INFORMATION = 17
EV_RENAME = 19
EV_CREATE_NEW_FILE = 30
FILE_EVENTS = (EV_CREATE, EV_CREATE_NEW_FILE, EV_WRITE, EV_CLEANUP, EV_SET_INFORMATION, EV_RENAME)
# FILE_INFORMATION_CLASS values that change a file's content, length or name: a
# reader never sets these. Rename 10, Allocation 19, EndOfFile 20, ValidDataLength
# 39, RenameEx 65.
MODIFYING_INFO = frozenset({10, 19, 20, 39, 65})
FILETIME_UNIX_OFFSET = 11_644_473_600   # seconds from 1601 to 1970

# Microsoft-Windows-Kernel-Process: process starts, to catch shadow-copy deletion
KERNEL_PROCESS = uuid.UUID("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716")
KW_PROCESS = 0x10
EV_PROCESS_START = 1
EV_INHIBIT = -1             # internal: a started process whose command line deletes backups
EV_VSSAPI = -2              # internal: a process loaded vssapi.dll
EV_WMI_DELETE = -3          # internal: a WMI operation that deletes shadow copies
EV_FILELESS = -4            # internal: a started script host or LOLBin (core/fileless.py)

SETTLE_SECONDS = 0.5        # a written file with no Cleanup counts after this quiet time
MTIME_SLACK = 0.05          # file times tick about every 16 ms; allow this much before an open
MAX_OPEN_OBJECTS = 200_000  # FileObject -> name map; the oldest half is dropped past this
MAX_QUEUE = 100_000         # raw events waiting for the reader; more are counted as lost
SYSTEM_PIDS = frozenset({0, 4})     # idle and System: lazy writer and paging I/O

# ETW constants
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_USE_MS_FLUSH_TIMER = 0x00000010     # FlushTimer in ms (Windows 8+)
FLUSH_MS = 100          # how long a part-filled buffer may wait before delivery
EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_VERBOSE = 5
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
ERROR_ALREADY_EXISTS = 183
ERROR_ACCESS_DENIED = 5
ERROR_CANCELLED = 1223
INVALID_PROCESSTRACE_HANDLE = (1 << 64) - 1 if ctypes.sizeof(ctypes.c_void_p) == 8 \
    else (1 << 32) - 1


# ------------------------------------------------------------------ structures
class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def of(cls, u: uuid.UUID) -> GUID:
        g = cls()
        ctypes.memmove(ctypes.byref(g), u.bytes_le, 16)
        return g


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", ctypes.c_uint32), ("ProviderId", ctypes.c_uint32),
                ("HistoricalContext", ctypes.c_uint64), ("TimeStamp", ctypes.c_int64),
                ("Guid", GUID), ("ClientContext", ctypes.c_uint32), ("Flags", ctypes.c_uint32)]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", ctypes.c_uint32),
                ("MinimumBuffers", ctypes.c_uint32), ("MaximumBuffers", ctypes.c_uint32),
                ("MaximumFileSize", ctypes.c_uint32), ("LogFileMode", ctypes.c_uint32),
                ("FlushTimer", ctypes.c_uint32), ("EnableFlags", ctypes.c_uint32),
                ("AgeLimit", ctypes.c_int32), ("NumberOfBuffers", ctypes.c_uint32),
                ("FreeBuffers", ctypes.c_uint32), ("EventsLost", ctypes.c_uint32),
                ("BuffersWritten", ctypes.c_uint32), ("LogBuffersLost", ctypes.c_uint32),
                ("RealTimeBuffersLost", ctypes.c_uint32), ("LoggerThreadId", ctypes.c_void_p),
                ("LogFileNameOffset", ctypes.c_uint32), ("LoggerNameOffset", ctypes.c_uint32)]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("Id", ctypes.c_ushort), ("Version", ctypes.c_ubyte),
                ("Channel", ctypes.c_ubyte), ("Level", ctypes.c_ubyte),
                ("Opcode", ctypes.c_ubyte), ("Task", ctypes.c_ushort),
                ("Keyword", ctypes.c_uint64)]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [("Size", ctypes.c_ushort), ("HeaderType", ctypes.c_ushort),
                ("Flags", ctypes.c_ushort), ("EventProperty", ctypes.c_ushort),
                ("ThreadId", ctypes.c_uint32), ("ProcessId", ctypes.c_uint32),
                ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID),
                ("EventDescriptor", EVENT_DESCRIPTOR), ("ProcessorTime", ctypes.c_uint64),
                ("ActivityId", GUID)]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [("ProcessorIndex", ctypes.c_ushort), ("LoggerId", ctypes.c_ushort)]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", ctypes.c_ushort), ("UserDataLength", ctypes.c_ushort),
                ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p)]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [("Size", ctypes.c_ushort), ("FieldTypeFlags", ctypes.c_ushort),
                ("Version", ctypes.c_uint32), ("ThreadId", ctypes.c_uint32),
                ("ProcessId", ctypes.c_uint32), ("TimeStamp", ctypes.c_int64),
                ("Guid", GUID), ("ProcessorTime", ctypes.c_uint64)]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", ctypes.c_uint32),
                ("ParentInstanceId", ctypes.c_uint32), ("ParentGuid", GUID),
                ("MofData", ctypes.c_void_p), ("MofLength", ctypes.c_uint32),
                ("ClientContext", ctypes.c_uint32)]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ushort) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay",
                                               "wHour", "wMinute", "wSecond",
                                               "wMilliseconds")]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [("Bias", ctypes.c_int32), ("StandardName", ctypes.c_uint16 * 32),
                ("StandardDate", SYSTEMTIME), ("StandardBias", ctypes.c_int32),
                ("DaylightName", ctypes.c_uint16 * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", ctypes.c_int32)]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", ctypes.c_uint32), ("Version", ctypes.c_uint32),
                ("ProviderVersion", ctypes.c_uint32), ("NumberOfProcessors", ctypes.c_uint32),
                ("EndTime", ctypes.c_int64), ("TimerResolution", ctypes.c_uint32),
                ("MaximumFileSize", ctypes.c_uint32), ("LogFileMode", ctypes.c_uint32),
                ("BuffersWritten", ctypes.c_uint32), ("LogInstanceGuid", GUID),
                ("LoggerName", ctypes.c_wchar_p), ("LogFileName", ctypes.c_wchar_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", ctypes.c_int64),
                ("PerfFreq", ctypes.c_int64), ("StartTime", ctypes.c_int64),
                ("ReservedFlags", ctypes.c_uint32), ("BuffersLost", ctypes.c_uint32)]


EVENT_RECORD_CALLBACK = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    None, ctypes.POINTER(EVENT_RECORD))


def _dll(name: str) -> Any:
    win_dll: Any = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError("Windows only")
    return win_dll(name, use_last_error=True)


def _last_error() -> int:
    return int(getattr(ctypes, "get_last_error", lambda: 0)())


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [("LogFileName", ctypes.c_wchar_p), ("LoggerName", ctypes.c_wchar_p),
                ("CurrentTime", ctypes.c_int64), ("BuffersRead", ctypes.c_uint32),
                ("ProcessTraceMode", ctypes.c_uint32), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", ctypes.c_void_p),
                ("BufferSize", ctypes.c_uint32), ("Filled", ctypes.c_uint32),
                ("EventsLost", ctypes.c_uint32), ("EventRecordCallback", EVENT_RECORD_CALLBACK),
                ("IsKernelTrace", ctypes.c_uint32), ("Context", ctypes.c_void_p)]


class PROPERTY_DATA_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("PropertyName", ctypes.c_uint64), ("ArrayIndex", ctypes.c_uint32),
                ("Reserved", ctypes.c_uint32)]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_uint16), ("MaximumLength", ctypes.c_uint16),
                ("Buffer", ctypes.c_void_p)]


# ------------------------------------------------------------------ helpers
def command_line(pid: int) -> str:
    """The command line of a running process ('' when it is gone or closed to
    us). NtQueryInformationProcess(ProcessCommandLineInformation), Windows 8.1+."""
    if sys.platform != "win32":
        return ""
    k32, nt = _dll("kernel32"), _dll("ntdll")
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    nt.NtQueryInformationProcess.restype = ctypes.c_int32
    nt.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                                             ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    h = k32.OpenProcess(0x1000, 0, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ""
    try:
        size = ctypes.c_uint32(0)
        nt.NtQueryInformationProcess(h, 60, None, 0, ctypes.byref(size))
        if not size.value or size.value > 1 << 20:
            return ""
        buf = ctypes.create_string_buffer(size.value)
        if nt.NtQueryInformationProcess(h, 60, buf, size.value, ctypes.byref(size)) != 0:
            return ""
        us = UNICODE_STRING.from_buffer(buf)
        return ctypes.wstring_at(us.Buffer, us.Length // 2) if us.Buffer else ""
    finally:
        k32.CloseHandle(h)


def inhibits_recovery(command: str) -> bool:
    """True for a command line that deletes shadow copies or backups or turns
    off Windows recovery (the PE layer's T1490 patterns: vssadmin delete
    shadows, wmic shadowcopy delete, Win32_ShadowCopy .Delete(), wbadmin
    delete, bcdedit recoveryenabled no ...)."""
    from detectors.pe_analysis import _RECOVERY
    low = command.lower()
    return any(p.search(low) for p in _RECOVERY)


def device_map(query: Optional[Callable[[str], str]] = None) -> Dict[str, str]:
    """Kernel device prefix -> drive, e.g. '\\device\\harddiskvolume3' -> 'C:'."""
    out: Dict[str, str] = {}
    if query is None:
        if sys.platform != "win32":
            return out
        k32 = _dll("kernel32")

        def query(drive: str) -> str:
            buf = ctypes.create_unicode_buffer(1024)
            n = k32.QueryDosDeviceW(drive, buf, len(buf))
            return buf.value if n else ""
    for letter in string.ascii_uppercase:
        target = query(letter + ":")
        if target:
            out[target.rstrip("\\").lower()] = letter + ":"
    return out


def dos_path(nt_path: str, devices: Dict[str, str]) -> str:
    """'\\Device\\HarddiskVolume3\\x\\y' -> 'C:\\x\\y'; '' when no drive maps it."""
    low = nt_path.lower()
    for prefix, drive in devices.items():
        if low == prefix or low.startswith(prefix + "\\"):
            return drive + nt_path[len(prefix):]
    if low.startswith("\\??\\"):
        return nt_path[4:]
    return ""


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(_dll("shell32").IsUserAnAdmin())
    except Exception:
        return False


class _Tracked:
    """What the source knows about one written file."""
    __slots__ = ("pid", "path", "last", "closed")

    def __init__(self, pid: int, path: str, last: float):
        self.pid, self.path, self.last, self.closed = pid, path, last, False


def _mtime(path: str) -> Optional[float]:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


class FileWrites:
    """Turns raw Create / Write / Cleanup records into finished writes.

    Pure logic so it can be tested on every platform: feed() takes
    (event id, pid, file object, name) and ready() returns the (pid, path)
    pairs whose writes are finished."""

    def __init__(self, roots: Sequence[str], devices: Dict[str, str],
                 settle: float = SETTLE_SECONDS, own_pid: Optional[int] = None,
                 mtime: Callable[[str], Optional[float]] = _mtime):
        # The kernel names files by their long, final path; a root given in
        # 8.3 form (C:\\Users\\RUNNER~1\\...) or through a junction is matched by
        # its real path too, and reported paths keep the root as it was given.
        self.roots: List[Tuple[str, str]] = []
        for r in roots:
            given = os.path.abspath(r).rstrip("\\/")
            for key in {os.path.normcase(given), os.path.normcase(os.path.realpath(r)).rstrip("\\/")}:
                self.roots.append((key, given))
        self.devices = devices
        self.settle = settle
        self.own = os.getpid() if own_pid is None else own_pid
        self.mtime = mtime
        self._names: Dict[int, str] = {}                  # FileObject -> DOS path, in roots
        self._dirty: Dict[Tuple[int, int], _Tracked] = {}  # (pid, FileObject) -> write
        self._opened: Dict[Tuple[int, int], float] = {}   # (pid, FileObject) -> open time
        self._closed: List[Tuple[int, str, float, float]] = []  # open, no write seen

    def _inside(self, path: str) -> str:
        """`path` under the root it falls in, spelled as that root was given;
        "" when it is outside every root."""
        p = os.path.normcase(path)
        for key, given in self.roots:
            if p == key or p.startswith(key + os.sep):
                return given + path[len(key):]
        return ""

    def feed(self, event_id: int, pid: int, file_object: int, name: str, now: float,
             wall: float = 0.0) -> None:
        """`now` is a monotonic time for the settle delay; `wall` is the event's
        own time (seconds since 1970), compared with the file's modified time."""
        mine = pid in SYSTEM_PIDS or pid == self.own
        if event_id in (EV_CREATE, EV_CREATE_NEW_FILE):
            path = dos_path(name, self.devices) if name else ""
            path = self._inside(path) if path else ""
            if path:
                if len(self._names) >= MAX_OPEN_OBJECTS:
                    for k in list(self._names)[: MAX_OPEN_OBJECTS // 2]:
                        del self._names[k]
                    for key in list(self._opened)[: MAX_OPEN_OBJECTS // 2]:
                        del self._opened[key]
                self._names[file_object] = path
                if not mine and wall:
                    self._opened[(pid, file_object)] = wall
            else:
                self._names.pop(file_object, None)          # a reused FileObject
        elif event_id in (EV_WRITE, EV_SET_INFORMATION, EV_RENAME):
            if mine:
                return
            known = self._names.get(file_object)
            if known:
                t = self._dirty.get((pid, file_object))
                if t is None:
                    self._dirty[(pid, file_object)] = _Tracked(pid, known, now)
                else:
                    t.last, t.closed = now, False
        elif event_id == EV_CLEANUP:
            written = False
            for (_pid, fo), t in self._dirty.items():
                if fo == file_object:
                    t.closed = True
                    t.last = now
                    written = True
            opened = self._opened.pop((pid, file_object), None)
            known = self._names.get(file_object)
            if opened is not None and known and not written and wall:
                # Cached writes can take the fast I/O path, which logs no Write
                # event: the file's modified time tells whether it changed
                # while this process had it open.
                self._closed.append((pid, known, opened, wall))

    def ready(self, now: float) -> List[Tuple[int, str]]:
        out = []
        for key, t in list(self._dirty.items()):
            if t.closed or now - t.last >= self.settle:
                out.append((t.pid, t.path))
                del self._dirty[key]
        for pid, path, opened, closed in self._closed:
            m = self.mtime(path)
            if m is not None and opened - MTIME_SLACK <= m <= closed + self.settle:
                out.append((pid, path))
        self._closed = []
        return out


# ------------------------------------------------------------------ the session
class EtwSession:
    """A private real-time ETW session. Windows only."""

    def __init__(self, name: str = SESSION_NAME, flush_ms: int = FLUSH_MS):
        self.name = name
        self.flush_ms = max(10, int(flush_ms))
        self.handle = ctypes.c_uint64(0)
        self.trace = ctypes.c_uint64(INVALID_PROCESSTRACE_HANDLE)
        self._callback: Any = None
        self._props_buf: Optional[ctypes.Array[ctypes.c_char]] = None
        self.error = ""

    def _properties(self) -> ctypes.Array[ctypes.c_char]:
        size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 2 * (len(self.name) + 1) + 2 * 1024
        buf = ctypes.create_string_buffer(size)
        props = EVENT_TRACE_PROPERTIES.from_buffer(buf)
        props.Wnode.BufferSize = size
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 2                       # system time (FILETIME)
        props.Wnode.Guid = GUID.of(uuid.uuid4())
        props.BufferSize = 8                                # KiB: small buffers reach
        props.MinimumBuffers = 64                           # the reader sooner
        props.MaximumBuffers = 512
        # Without the millisecond flag a half-full buffer waits up to a second,
        # long enough for a fast encryptor to finish a small folder.
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_USE_MS_FLUSH_TIMER
        props.FlushTimer = self.flush_ms
        props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
        return buf

    def start(self, providers: Sequence[Tuple[uuid.UUID, int]]) -> bool:
        adv = _dll("advapi32")
        adv.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_wchar_p,
                                    ctypes.c_void_p]
        adv.ControlTraceW.argtypes = [ctypes.c_uint64, ctypes.c_wchar_p, ctypes.c_void_p,
                                      ctypes.c_uint32]
        adv.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.POINTER(GUID), ctypes.c_uint32,
                                       ctypes.c_ubyte, ctypes.c_uint64, ctypes.c_uint64,
                                       ctypes.c_uint32, ctypes.c_void_p]
        buf = self._properties()
        rc = adv.StartTraceW(ctypes.byref(self.handle), self.name, buf)
        if rc == ERROR_ALREADY_EXISTS:                       # left over from a crash
            adv.ControlTraceW(0, self.name, self._properties(), EVENT_TRACE_CONTROL_STOP)
            buf = self._properties()
            rc = adv.StartTraceW(ctypes.byref(self.handle), self.name, buf)
        if rc != 0:
            self.error = ("ETW needs administrator rights" if rc == ERROR_ACCESS_DENIED
                          else f"StartTrace failed ({rc})")
            return False
        self._props_buf = buf
        for guid, keywords in providers:
            g = GUID.of(guid)
            rc = adv.EnableTraceEx2(self.handle, ctypes.byref(g),
                                    EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                                    keywords, 0, 0, None)
            if rc != 0:
                self.error = f"EnableTraceEx2 failed for {guid} ({rc})"
                self.stop()
                return False
        return True

    def run(self, on_record: Callable[[Any], None]) -> None:
        """Deliver events to on_record until stop(); blocks (run it on a thread)."""
        adv = _dll("advapi32")
        adv.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
        adv.OpenTraceW.restype = ctypes.c_uint64
        adv.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32,
                                     ctypes.c_void_p, ctypes.c_void_p]
        self._callback = EVENT_RECORD_CALLBACK(on_record)
        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = self.name
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._callback
        self.trace = ctypes.c_uint64(adv.OpenTraceW(ctypes.byref(logfile)))
        if self.trace.value == INVALID_PROCESSTRACE_HANDLE:
            self.error = f"OpenTrace failed ({_last_error()})"
            return
        rc = adv.ProcessTrace(ctypes.byref(self.trace), 1, None, None)
        if rc not in (0, ERROR_CANCELLED):
            self.error = f"ProcessTrace ended ({rc})"

    def events_lost(self) -> int:
        if self._props_buf is None:
            return 0
        adv = _dll("advapi32")
        buf = self._properties()
        if adv.ControlTraceW(self.handle, None, buf, 0) != 0:   # EVENT_TRACE_CONTROL_QUERY
            return 0
        return int(EVENT_TRACE_PROPERTIES.from_buffer(buf).EventsLost)

    def stop(self) -> None:
        if sys.platform != "win32":
            return
        adv = _dll("advapi32")
        if self.trace.value != INVALID_PROCESSTRACE_HANDLE:
            adv.CloseTrace(self.trace)
            self.trace = ctypes.c_uint64(INVALID_PROCESSTRACE_HANDLE)
        if self._props_buf is not None:
            adv.ControlTraceW(self.handle, None, self._properties(), EVENT_TRACE_CONTROL_STOP)
            self._props_buf = None


class TdhReader:
    """Reads named properties from an event with the Trace Data Helper."""

    def __init__(self) -> None:
        self.tdh = _dll("tdh")
        self.tdh.TdhGetPropertySize.argtypes = [ctypes.POINTER(EVENT_RECORD), ctypes.c_uint32,
                                                ctypes.c_void_p, ctypes.c_uint32,
                                                ctypes.POINTER(PROPERTY_DATA_DESCRIPTOR),
                                                ctypes.POINTER(ctypes.c_uint32)]
        self.tdh.TdhGetProperty.argtypes = [ctypes.POINTER(EVENT_RECORD), ctypes.c_uint32,
                                            ctypes.c_void_p, ctypes.c_uint32,
                                            ctypes.POINTER(PROPERTY_DATA_DESCRIPTOR),
                                            ctypes.c_uint32, ctypes.c_void_p]
        self._names: Dict[str, ctypes.Array[ctypes.c_wchar]] = {}

    def raw(self, record: ctypes._Pointer[EVENT_RECORD], name: str) -> Optional[bytes]:
        wname = self._names.get(name)
        if wname is None:
            wname = self._names[name] = ctypes.create_unicode_buffer(name)
        desc = PROPERTY_DATA_DESCRIPTOR(ctypes.addressof(wname), 0xFFFFFFFF, 0)
        size = ctypes.c_uint32(0)
        if self.tdh.TdhGetPropertySize(record, 0, None, 1, ctypes.byref(desc),
                                       ctypes.byref(size)) != 0 or not size.value:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if self.tdh.TdhGetProperty(record, 0, None, 1, ctypes.byref(desc), size.value,
                                   buf) != 0:
            return None
        return buf.raw

    def number(self, record: ctypes._Pointer[EVENT_RECORD], name: str) -> Optional[int]:
        raw = self.raw(record, name)
        return int.from_bytes(raw, "little") if raw else None

    def text(self, record: ctypes._Pointer[EVENT_RECORD], name: str) -> str:
        raw = self.raw(record, name)
        if not raw:
            return ""
        return raw.decode("utf-16-le", "replace").split("\x00", 1)[0]


def _alive(pid: int) -> bool:
    from core.containment import process_table
    try:
        return pid in process_table()
    except Exception:
        return False


# ------------------------------------------------------------------ the source
class EtwSource(EventSource):
    """Kernel-named writers on Windows (administrator)."""
    name = "etw"

    def __init__(self, roots: Sequence[str], interval: float = 0.1,
                 settle: float = SETTLE_SECONDS, watch_processes: bool = True):
        self.roots = [os.path.abspath(r) for r in roots if os.path.isdir(r)]
        self.interval = max(0.02, float(interval))
        self.settle = settle
        self.watch_processes = watch_processes
        self.error = ""
        self.lost = 0                          # raw events dropped by this source's queue
        self._raw: queue.Queue[Tuple[int, int, int, str, float, float]] = queue.Queue(MAX_QUEUE)
        self.seen: Dict[int, int] = {}         # raw events by id, for diagnostics
        self._session: Optional[EtwSession] = None
        self._thread: Optional[threading.Thread] = None
        self._names: Dict[int, str] = {}
        self._proc_guid = b""
        self._wmi_guid = b""
        # Shadow copies deleted through WMI or the VSS API (core/vss_guard.py)
        self.api_watch = vss_guard.ApiDeletionWatch()
        self.count_shadows: Callable[[], Optional[int]] = vss_guard.shadow_count
        self._next_count = 0.0

    def available(self) -> bool:
        if sys.platform != "win32":
            self.error = "ETW is Windows only"
            return False
        if not self.roots:
            self.error = "no folder to protect"
            return False
        if not is_admin():
            self.error = "ETW needs administrator rights"
            return False
        return True

    def _on_record(self, rec: ctypes._Pointer[EVENT_RECORD]) -> None:
        try:
            r = rec.contents
            eid = r.EventHeader.EventDescriptor.Id
            provider = bytes(r.EventHeader.ProviderId)
            if provider == self._proc_guid:
                if eid == EV_PROCESS_START:
                    pid = self._tdh.number(rec, "ProcessID") or 0
                    cmd = command_line(pid) if pid else ""    # read now: such tools exit fast
                    if cmd and inhibits_recovery(cmd):
                        self._raw.put_nowait((EV_INHIBIT, pid, 0, cmd, time.monotonic(), 0.0))
                    elif cmd:
                        from core.fileless import classify_command
                        hit = classify_command(cmd)
                        if hit:
                            text = f"{hit[1]}: {hit[2]}"
                            self._raw.put_nowait((EV_FILELESS, pid, 0, text, time.monotonic(),
                                                  1.0 if hit[0] == "high" else 0.5))
                elif eid == vss_guard.EV_IMAGE_LOAD and \
                        vss_guard.is_vssapi(self._tdh.text(rec, "ImageName")):
                    pid = self._tdh.number(rec, "ProcessID") or 0
                    self._raw.put_nowait((EV_VSSAPI, pid, 0, "", time.monotonic(), 0.0))
                return
            if provider == self._wmi_guid:
                if eid == vss_guard.EV_WMI_OPERATION_START:
                    op = self._tdh.text(rec, "Operation")
                    if vss_guard.wmi_deletes_shadows(op):
                        pid = self._tdh.number(rec, "ClientProcessId") or 0
                        local = self._tdh.number(rec, "IsLocal")
                        self._raw.put_nowait((EV_WMI_DELETE, pid if local != 0 else 0, 0,
                                              op.strip()[:300], time.monotonic(), 0.0))
                return
            if eid not in FILE_EVENTS:
                return
            self.seen[eid] = self.seen.get(eid, 0) + 1
            if eid in (EV_SET_INFORMATION, EV_RENAME) and \
                    self._tdh.number(rec, "InfoClass") not in MODIFYING_INFO:
                return
            fo = self._tdh.number(rec, "FileObject") or 0
            name = self._tdh.text(rec, "FileName") if eid in (EV_CREATE,
                                                               EV_CREATE_NEW_FILE) else ""
            wall = r.EventHeader.TimeStamp / 1e7 - FILETIME_UNIX_OFFSET   # system time
            self._raw.put_nowait((eid, int(r.EventHeader.ProcessId), fo, name,
                                  time.monotonic(), wall))
        except queue.Full:
            self.lost += 1
        except Exception:                      # never raise into ProcessTrace
            self.lost += 1

    def _start(self) -> bool:
        self._tdh = TdhReader()
        self._proc_guid = bytes(GUID.of(KERNEL_PROCESS))
        self._wmi_guid = bytes(GUID.of(vss_guard.WMI_ACTIVITY))
        providers = [(KERNEL_FILE, FILE_KEYWORDS)]
        if self.watch_processes:
            providers.append((KERNEL_PROCESS, KW_PROCESS | vss_guard.KW_IMAGE))
            providers.extend(vss_guard.providers())
        session = EtwSession()
        if not session.start(providers):
            self.error = session.error
            return False
        self._session = session
        self._thread = threading.Thread(target=session.run, args=(self._on_record,),
                                        name="aegis-etw", daemon=True)
        self._thread.start()
        time.sleep(0.5)                        # let ProcessTrace connect
        return True

    def _name_of(self, pid: int) -> str:
        if pid not in self._names:
            from core.containment import process_table
            try:
                self._names[pid] = (process_table().get(pid) or (0, ""))[1]
            except Exception:
                self._names[pid] = ""
        return self._names[pid]

    def events(self, stop: threading.Event) -> Iterable[List[FileEvent]]:
        if not self.available() or (self._session is None and not self._start()):
            if self.error:
                logger.warning("Runtime protection: ETW unavailable (%s)", self.error)
            return
        writes = FileWrites(self.roots, device_map(), self.settle)
        while not stop.is_set():
            stop.wait(self.interval)
            batch = []
            while True:
                try:
                    eid, pid, fo, name, ts, wall = self._raw.get_nowait()
                except queue.Empty:
                    break
                if eid == EV_INHIBIT:
                    self._names.pop(pid, None)          # a new process: look its name up
                    batch.append(FileEvent(pid, name, ts, "inhibit", None, self._name_of(pid)))
                elif eid == EV_VSSAPI:
                    self._names.pop(pid, None)
                    self.api_watch.load(pid, ts)
                elif eid == EV_WMI_DELETE:
                    if pid > 4:
                        batch.append(FileEvent(pid, f"WMI: {name}", ts, "inhibit", None,
                                               self._name_of(pid)))
                    else:
                        logger.critical("Shadow copies deleted through WMI from another "
                                        "machine or an unknown process: %s", name)
                elif eid == EV_FILELESS:                # `wall` carries the severity
                    self._names.pop(pid, None)
                    batch.append(FileEvent(pid, name, ts, "memory", None, self._name_of(pid),
                                           "high" if wall >= 1.0 else "medium"))
                else:
                    writes.feed(eid, pid, fo, name, ts, wall)
            batch.extend(self._api_deletions())
            seen: Set[Tuple[int, str]] = set()
            for pid, path in writes.ready(time.monotonic()):
                if (pid, path) in seen:
                    continue
                seen.add((pid, path))
                head = read_head(path)
                batch.append(FileEvent(pid, path, time.monotonic(), "write",
                                       bool(head) and encrypted_looking(head or b""),
                                       self._name_of(pid)))
            if batch:
                yield batch

    def _api_deletions(self) -> List[FileEvent]:
        """Every COUNT_INTERVAL_SECONDS: did the shadow copy count drop?"""
        now = time.monotonic()
        if not self.watch_processes or now < self._next_count:
            return []
        self._next_count = now + vss_guard.COUNT_INTERVAL_SECONDS
        try:
            count = self.count_shadows()
        except Exception:
            count = None
        hits = self.api_watch.tick(count, now, self._name_of, _alive)
        return [FileEvent(pid, f"VSS API: {what}", now, "inhibit", None, self._name_of(pid))
                for pid, what in hits]

    def close(self) -> None:
        if self._session is not None:
            self._session.stop()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._session = None
        self._thread = None
