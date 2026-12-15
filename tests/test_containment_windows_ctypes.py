"""A1 (part 5.7): the Windows ctypes layer of core/containment.py on any platform.

The process table (Toolhelp), suspend/resume/terminate, process start times and
the Restart Manager lookup are reached through `_win()`. Coverage is measured on
Linux, where these paths never run, and the real Restart Manager test needs
Windows. Here `_win()` returns fake DLLs that fill the same structures, so the
decoding and every failure branch are checked. Nothing is suspended or stopped:
the fakes only record the calls."""

import ctypes
import os

import pytest

from core import containment as c


class _Fn:
    """A callable that accepts argtypes/restype like a ctypes function."""

    def __init__(self, func):
        self.func = func

    def __call__(self, *args):
        return self.func(*args)


class FakeDll:
    def __init__(self, **functions):
        self.calls = []
        for name, func in functions.items():
            setattr(self, name, _Fn(self._recording(name, func)))

    def _recording(self, name, func):
        def call(*args):
            self.calls.append(name)
            return func(*args)
        return call


def _use(monkeypatch, **dlls):
    monkeypatch.setattr(c, "_win", lambda name: dlls[name])


def test_win_needs_windll(monkeypatch):
    monkeypatch.delattr(ctypes, "WinDLL", raising=False)
    with pytest.raises(OSError, match="Windows only"):
        c._win("kernel32")


# --------------------------------------------------------------- Toolhelp

def _toolhelp(entries, snapshot=0x10):
    state = {"i": 0}

    def fill(_snap, ref):
        if state["i"] >= len(entries):
            return 0
        pid, ppid, exe = entries[state["i"]]
        state["i"] += 1
        entry = ref._obj
        assert entry.dwSize == ctypes.sizeof(c._ProcessEntry)
        entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile = pid, ppid, exe
        return 1

    return FakeDll(CreateToolhelp32Snapshot=lambda flags, pid: snapshot,
                   Process32FirstW=fill, Process32NextW=fill,
                   CloseHandle=lambda handle: 1)


def test_windows_table_reads_every_process_and_closes_the_snapshot(monkeypatch):
    k32 = _toolhelp([(4, 0, "System"), (800, 4, "explorer.exe"), (900, 800, "notepad.exe")])
    _use(monkeypatch, kernel32=k32)
    assert c._windows_table() == {4: (0, "System"), 800: (4, "explorer.exe"),
                                  900: (800, "notepad.exe")}
    assert k32.calls[-1] == "CloseHandle"


@pytest.mark.parametrize("snapshot", [0, ctypes.c_void_p(-1).value])
def test_windows_table_without_a_snapshot_is_empty(monkeypatch, snapshot):
    k32 = _toolhelp([(4, 0, "System")], snapshot=snapshot)
    _use(monkeypatch, kernel32=k32)
    assert c._windows_table() == {}
    assert "CloseHandle" not in k32.calls


# ------------------------------------------------- suspend, resume, terminate

def _process_dlls(handle=0x20, terminate=1, status=0):
    k32 = FakeDll(OpenProcess=lambda access, inherit, pid: handle,
                  CloseHandle=lambda h: 1,
                  TerminateProcess=lambda h, code: terminate)
    ntdll = FakeDll(NtSuspendProcess=lambda h: status, NtResumeProcess=lambda h: status)
    return k32, ntdll


@pytest.mark.parametrize("fn", ["TerminateProcess", "NtSuspendProcess", "NtResumeProcess"])
def test_windows_call_succeeds_and_closes_the_handle(monkeypatch, fn):
    k32, ntdll = _process_dlls()
    _use(monkeypatch, kernel32=k32, ntdll=ntdll)
    c._windows_call(1234, fn)
    assert k32.calls[-1] == "CloseHandle"
    assert fn in k32.calls + ntdll.calls


def test_windows_call_reports_a_process_it_cannot_open(monkeypatch):
    k32, ntdll = _process_dlls(handle=0)
    _use(monkeypatch, kernel32=k32, ntdll=ntdll)
    with pytest.raises(OSError, match="OpenProcess failed"):
        c._windows_call(1234, "NtSuspendProcess")
    assert "CloseHandle" not in k32.calls


def test_windows_call_reports_a_refused_terminate(monkeypatch):
    k32, ntdll = _process_dlls(terminate=0)
    _use(monkeypatch, kernel32=k32, ntdll=ntdll)
    with pytest.raises(OSError, match="TerminateProcess failed"):
        c._windows_call(1234, "TerminateProcess")
    assert k32.calls[-1] == "CloseHandle"


def test_windows_call_reports_the_ntstatus_of_a_refused_suspend(monkeypatch):
    k32, ntdll = _process_dlls(status=-1073741790)        # STATUS_ACCESS_DENIED
    _use(monkeypatch, kernel32=k32, ntdll=ntdll)
    with pytest.raises(OSError, match="NtSuspendProcess returned NTSTATUS 0xc0000022"):
        c._windows_call(1234, "NtSuspendProcess")
    assert k32.calls[-1] == "CloseHandle"


@pytest.mark.parametrize("terminate, fn", [(True, "TerminateProcess"),
                                           (False, "NtSuspendProcess")])
def test_windows_stop_picks_terminate_or_suspend(monkeypatch, terminate, fn):
    seen = []
    monkeypatch.setattr(c, "_windows_call", lambda pid, name: seen.append((pid, name)))
    c._windows_stop(55, terminate)
    assert seen == [(55, fn)]


# ------------------------------------------------------------- start time

def _times_dll(handle=0x30, ok=1, creation=(0x89ABCDEF, 0x01D9)):
    def times(h, created, exited, kernel, user):
        created._obj.low, created._obj.high = creation
        return ok
    return FakeDll(OpenProcess=lambda access, inherit, pid: handle,
                   CloseHandle=lambda h: 1, GetProcessTimes=times)


def test_windows_start_is_the_creation_filetime(monkeypatch):
    k32 = _times_dll()
    _use(monkeypatch, kernel32=k32)
    assert c._windows_start(1234) == str((0x01D9 << 32) | 0x89ABCDEF)
    assert k32.calls[-1] == "CloseHandle"


def test_windows_start_is_unknown_when_the_process_cannot_be_read(monkeypatch):
    _use(monkeypatch, kernel32=_times_dll(handle=0))
    assert c._windows_start(1234) is None
    k32 = _times_dll(ok=0)
    _use(monkeypatch, kernel32=k32)
    assert c._windows_start(1234) is None
    assert k32.calls[-1] == "CloseHandle"


# -------------------------------------------------------- Restart Manager

class FakeRm:
    """Restart Manager stand-in: `holders` are (pid, name, type, (low, high))."""

    def __init__(self, holders, start=0, register=0, first=c.ERROR_MORE_DATA, second=0):
        self.holders, self.results = holders, {"start": start, "register": register,
                                               "first": first, "second": second}
        self.registered = None
        self.ended = False
        self.RmStartSession = _Fn(self._start)
        self.RmRegisterResources = _Fn(self._register)
        self.RmGetList = _Fn(self._get_list)
        self.RmEndSession = _Fn(self._end)

    def _start(self, session, flags, key):
        session._obj.value = 7
        return self.results["start"]

    def _register(self, session, count, files, *rest):
        self.registered = [files[i] for i in range(count)]
        return self.results["register"]

    def _get_list(self, session, needed, count, info, reasons):
        needed._obj.value = len(self.holders)
        if info is None:
            return self.results["first"]
        for i, (pid, name, kind, (low, high)) in enumerate(self.holders):
            info[i].Process.dwProcessId = pid
            info[i].Process.ProcessStartTime.low = low
            info[i].Process.ProcessStartTime.high = high
            info[i].strAppName = name
            info[i].ApplicationType = kind
        count._obj.value = len(self.holders)
        return self.results["second"]

    def _end(self, session):
        self.ended = True
        return 0


def test_restart_manager_lists_the_holders_but_not_this_process(monkeypatch):
    rm = FakeRm([(4321, "Editor", 1, (5, 1)), (os.getpid(), "me", 1, (0, 0)),
                 (99, "csrss", c.RM_CRITICAL, (7, 0))])
    _use(monkeypatch, rstrtmgr=rm)
    holders = c._restart_manager_holders(["C:\\data\\a.docx", "C:\\data\\b.xlsx"])
    assert rm.registered == ["C:\\data\\a.docx", "C:\\data\\b.xlsx"] and rm.ended
    assert [(h.pid, h.name, h.critical, h.started) for h in holders] == [
        (4321, "Editor", False, str((1 << 32) | 5)), (99, "csrss", True, "7")]


def test_restart_manager_with_no_files_opens_no_session(monkeypatch):
    rm = FakeRm([])
    _use(monkeypatch, rstrtmgr=rm)
    assert c._restart_manager_holders([]) == []
    assert rm.registered is None and not rm.ended


def test_restart_manager_session_failures_raise(monkeypatch):
    _use(monkeypatch, rstrtmgr=FakeRm([], start=5))
    with pytest.raises(OSError, match="RmStartSession failed"):
        c._restart_manager_holders(["C:\\a"])
    rm = FakeRm([], register=87)
    _use(monkeypatch, rstrtmgr=rm)
    with pytest.raises(OSError, match="RmRegisterResources failed"):
        c._restart_manager_holders(["C:\\a"])
    assert rm.ended                                       # the session is always closed


@pytest.mark.parametrize("holders, first, second", [
    ([], c.ERROR_MORE_DATA, 0),                   # nothing holds the files
    ([(4321, "Editor", 1, (0, 0))], 5, 0),        # first query failed
    ([(4321, "Editor", 1, (0, 0))], c.ERROR_MORE_DATA, 5),   # second query failed
])
def test_restart_manager_query_failures_find_no_holder(monkeypatch, holders, first, second):
    rm = FakeRm(holders, first=first, second=second)
    _use(monkeypatch, rstrtmgr=rm)
    assert c._restart_manager_holders(["C:\\a"]) == []
    assert rm.ended
