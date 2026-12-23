"""
Which files do other programs have open on Windows? Asked without getting in their way.

The Restart Manager, the documented way to ask, opens each file for itself alone for a
moment, and a program that opens or saves the file in that moment fails ("used by another
process"). Runtime protection asks again and again while files are being encrypted: with the
Restart Manager 11 of every 1,000 saves of a program that replaces the old file failed (measured
on Windows Server 2025, CR-49).

Here each file is opened for its attributes only, which no sharing mode refuses, and two
questions are asked:

1. **Is it in use?** A filter oplock is granted only when nobody else has the file open
   (FSCTL_REQUEST_FILTER_OPLOCK). It is given back at once; a program that opens the file in
   between waits for that instead of failing. This costs about 0.03 ms.
2. **By whom?** Only for a file in use: NtQueryInformationFile with
   FileProcessIdsUsingFileInformation, which the Restart Manager asks too. Microsoft calls it
   "reserved for system use", so an answer that does not come means "not known". This takes 1 to
   10 ms, longer than a fast encryptor has a file open. So the state of the file is read before
   it, and again after it.

Both work with the rights of an ordinary user, on NTFS, ReFS, exFAT and FAT32. A network folder
refuses the oplock, so there the second question is asked for every file. Neither says
whether a program reads or writes: `Seen` tells whether the file was changed since, and how much
the program has written.

A file that somebody has open, in whatever way, cannot be replaced by another one: a program that
saves by replacing can still fail when a look is at that very file.
"""

from __future__ import annotations

import ctypes
import itertools
import os
import time
from typing import Hashable, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from core.containment import _last_error, _win

FILE_READ_ATTRIBUTES = 0x0080
SHARE_ALL = 0x7                              # read, write and delete
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000            # an oplock needs it
FSCTL_REQUEST_FILTER_OPLOCK = 0x0009005C
ERROR_IO_PENDING = 997                       # the oplock is granted
FILE_PROCESS_IDS = 47                        # FileProcessIdsUsingFileInformation
MAX_PROCESSES = 64                           # a file more programs have open is left out
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MAX_SECONDS = 0.25                           # for one look
NEXT_SECONDS = 0.03                          # the files next in line are watched this long, or
NEXT_ANSWERS = 4                             # until so many of them were found in use
MIN_WRITTEN = 4096                           # bytes an encryptor writes to a file at least
_NO_HANDLE = (None, 0, ctypes.c_void_p(-1).value)


class FileState(NamedTuple):
    """What tells whether a file was changed. Its attribute times are left out on purpose: a sync
    client moves them when it has uploaded the file."""
    file: Hashable                           # device and number: a rename keeps them
    content: Tuple[int, int]                 # time of the last write, size


def state(path: str) -> Optional[FileState]:
    """The state of a file, None when it is gone. Reads nothing of its content."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    # some network folders give no numbers: there the path names the file
    file = (st.st_dev, st.st_ino) if st.st_ino else os.path.normcase(os.path.abspath(path))
    return FileState(file, (st.st_mtime_ns, st.st_size))


def least_written(states: Iterable[Optional[FileState]]) -> int:
    """Bytes that whoever encrypted these files has written at least. Some families do only the
    first 4 KB of each."""
    return sum(min(s.content[1], MIN_WRITTEN) for s in states if s)


class Seen(NamedTuple):
    """A file that a process has open."""
    path: str
    pid: int
    state: FileState                         # when the file was found in use
    same: bool                               # still the same when the process was known
    written: Optional[int]                   # bytes the process has written so far


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "reads", "writes", "others", "bytes_read", "bytes_written", "other_bytes")]


class _Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", ctypes.c_uint32), ("OffsetHigh", ctypes.c_uint32),
                ("hEvent", ctypes.c_void_p)]


class _Asker:
    """The calls for one look, and the event an oplock request needs."""

    def __init__(self) -> None:
        self.k32, self.ntdll = _win("kernel32"), _win("ntdll")
        handle, number, pointer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
        k32 = self.k32
        k32.CreateFileW.restype = k32.CreateEventW.restype = handle
        k32.CreateFileW.argtypes = [ctypes.c_wchar_p, number, number, pointer, number, number,
                                    handle]
        k32.DeviceIoControl.argtypes = [handle, number, pointer, number, pointer, number,
                                        pointer, pointer]
        k32.CancelIoEx.argtypes = [handle, pointer]
        k32.GetOverlappedResult.argtypes = [handle, pointer, pointer, ctypes.c_int]
        k32.CloseHandle.argtypes = [handle]
        k32.OpenProcess.restype = handle
        k32.OpenProcess.argtypes = [number, ctypes.c_int, number]
        k32.GetProcessIoCounters.argtypes = [handle, pointer]
        self.ntdll.NtQueryInformationFile.restype = number
        self.ntdll.NtQueryInformationFile.argtypes = [handle, pointer, pointer, number,
                                                      ctypes.c_int]
        self.event = k32.CreateEventW(None, True, False, None)

    def close(self) -> None:
        self.k32.CloseHandle(self.event)

    def users(self, path: str) -> Optional[List[Seen]]:
        """Who else has `path` open; None when nobody has, [] when it is not known."""
        handle = self.k32.CreateFileW(path, FILE_READ_ATTRIBUTES, SHARE_ALL, None, OPEN_EXISTING,
                                      FILE_FLAG_OVERLAPPED, None)
        if handle in _NO_HANDLE:
            return None
        try:
            if self._unused(handle):
                return None
            before = state(path)
            pids = self._processes(handle)
        finally:
            self.k32.CloseHandle(handle)
        same = before == state(path)
        return [Seen(path, pid, before, same, self._written(pid)) for pid in pids if before]

    def _unused(self, handle: int) -> bool:
        """True when nobody else has the file open: the filter oplock was granted."""
        request, got = _Overlapped(hEvent=self.event), ctypes.c_uint32()
        if self.k32.DeviceIoControl(handle, FSCTL_REQUEST_FILTER_OPLOCK, None, 0, None, 0,
                                    ctypes.byref(got), ctypes.byref(request)) \
                or _last_error() != ERROR_IO_PENDING:
            return False
        self.k32.CancelIoEx(handle, ctypes.byref(request))       # given back at once
        self.k32.GetOverlappedResult(handle, ctypes.byref(request), ctypes.byref(got), True)
        return True

    def _processes(self, handle: int) -> List[int]:
        status, ids = (ctypes.c_void_p * 2)(), (ctypes.c_size_t * (1 + MAX_PROCESSES))()
        if self.ntdll.NtQueryInformationFile(handle, status, ids, ctypes.sizeof(ids),
                                             FILE_PROCESS_IDS) != 0:
            return []
        count = ctypes.cast(ids, ctypes.POINTER(ctypes.c_uint32))[0]
        return [int(p) for p in ids[1:1 + count] if p != os.getpid()]    # our handle counts too

    def _written(self, pid: int) -> Optional[int]:
        """Bytes the process has written since it began, wherever; None when it is not known."""
        handle = self.k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle in _NO_HANDLE:
            return None
        try:
            counters = _IoCounters()
            ok = self.k32.GetProcessIoCounters(handle, ctypes.byref(counters))
            return int(counters.bytes_written) if ok else None
        finally:
            self.k32.CloseHandle(handle)


def in_use(first: Sequence[str], following: Sequence[str] = (), others: Sequence[str] = (),
           seconds: float = MAX_SECONDS) -> List[Seen]:
    """The files that other processes have open. All of `first` are asked about. Then those in
    `following`, which are next in line, again and again: a fast encryptor has each file open for
    a few thousandths of a second. Then `others`, as far as `seconds` reach. Raises OSError
    anywhere but on Windows."""
    asker, end = _Asker(), time.perf_counter() + seconds
    found: List[Seen] = []
    busy: Set[str] = set()

    def ask(path: str) -> None:
        users = None if path in busy else asker.users(path)
        if users is not None:
            busy.add(path)
            found.extend(users)

    try:
        for path in first:
            ask(path)
        until = time.perf_counter() + NEXT_SECONDS
        enough = len(busy) + min(NEXT_ANSWERS, len(following))
        for path in itertools.cycle(following):
            if len(busy) >= enough or time.perf_counter() > until:
                break
            ask(path)
        for path in others:
            if time.perf_counter() > end:
                break
            ask(path)
    finally:
        asker.close()
    return found


__all__ = ["FileState", "state", "least_written", "Seen", "in_use"]
