"""A1 (part 5.7): the Windows ctypes layer of core/containment.py on any platform.

The process table (Toolhelp), suspend/resume/terminate, process start times and
the critical flag are reached through `_win()`. Coverage is measured on Linux,
where these paths never run. Here `_win()` returns fake DLLs that fill the same
structures, so the decoding and every failure branch are checked. Nothing is
suspended or stopped: the fakes only record the calls. Who has a file open is
asked in core/open_files.py (tests/test_open_files.py)."""

import ctypes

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


# ------------------------------------------------- who has the files open

def _critical_dll(critical, handle=0x40, ok=1):
    def ask(h, answer):
        answer._obj.value = critical
        return ok
    return FakeDll(OpenProcess=lambda access, inherit, pid: handle, CloseHandle=lambda h: 1,
                   IsProcessCritical=ask)


def test_windows_says_which_process_it_needs(monkeypatch):
    k32 = _critical_dll(1)
    _use(monkeypatch, kernel32=k32)
    assert c._windows_critical(600) is True and k32.calls[-1] == "CloseHandle"
    _use(monkeypatch, kernel32=_critical_dll(0))
    assert c._windows_critical(1234) is False
    _use(monkeypatch, kernel32=_critical_dll(1, ok=0))
    assert c._windows_critical(1234) is False
    k32 = _critical_dll(1, handle=0)                      # another user's process
    _use(monkeypatch, kernel32=k32)
    assert c._windows_critical(1234) is False and "CloseHandle" not in k32.calls


def test_holders_are_named_by_their_program_file(monkeypatch):
    """PROTECTED_NAMES lists program files. The title that Windows gives (Python, Microsoft Word,
    Antimalware Service Executable) matched none of them (CR-50)."""
    from core import open_files
    letter, table_ = "C:\\d\\letter.docx", "C:\\d\\table.xlsx"
    found = [open_files.Seen(path, pid, open_files.FileState(path, (5, 10)), True, None)
             for path, pid in ((letter, 700), (letter, 701), (table_, 700), (table_, 702))]
    asked = []

    def in_use(*parts):
        asked.append(parts)
        return found

    programs = {700: r"C:\Office\WINWORD.EXE", 701: r"C:\Defender\MsMpEng.exe"}
    monkeypatch.setattr(open_files, "in_use", in_use)
    monkeypatch.setattr(c, "_windows_image", lambda pid: programs.get(pid, ""))
    monkeypatch.setattr(c, "_windows_critical", lambda pid: pid == 702)
    monkeypatch.setattr(c, "_windows_table", lambda: {702: (4, "csrss.exe")})
    word, defender, csrss = c._windows_holders([letter], [table_], [])
    assert (word.pid, word.name, word.exe, word.files) == (
        700, "WINWORD.EXE", programs[700], [letter, table_])
    assert word.seen == {letter: found[0], table_: found[2]} and not word.critical
    assert (defender.name, defender.files) == ("MsMpEng.exe", [letter])
    # the path of this one cannot be read: the process table knows its name
    assert (csrss.name, csrss.exe, csrss.critical) == ("csrss.exe", "", True)
    assert asked == [([letter], [table_], [])]
    assert c._windows_holders([]) == [] and len(asked) == 1       # nothing to ask about
