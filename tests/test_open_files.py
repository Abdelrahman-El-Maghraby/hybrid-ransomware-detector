"""core/open_files.py: who has a file open on Windows, asked without disturbing anybody (CR-49).

Fake DLLs that keep the rules of the real calls check each step on every system. The tests at the
end ask Windows itself, about files that the test's own child processes have open."""

import ctypes
import os
import subprocess
import sys
import time
from collections import Counter

import pytest

from core import open_files as O

windows = pytest.mark.skipif(sys.platform != "win32", reason="the real calls: Windows")


# ------------------------------------------------------------------ the state of a file
def test_a_file_is_known_by_its_number_and_a_change_by_time_and_size(tmp_path):
    path, moved = tmp_path / "a.docx", tmp_path / "a.docx.locked"
    path.write_bytes(b"12345")
    before = O.state(str(path))
    assert before is not None and before.content[1] == 5
    path.rename(moved)
    assert O.state(str(moved)) == before and O.state(str(path)) is None
    os.chmod(moved, 0o600)                              # attributes are no content
    assert O.state(str(moved)) == before
    moved.write_bytes(b"123456")
    after = O.state(str(moved))
    assert after is not None and after.file == before.file and after.content != before.content
    os.utime(moved, ns=(1, before.content[0]))          # the old time put back: the size tells
    assert O.state(str(moved)).content != before.content


def test_a_file_system_without_numbers_and_a_bad_path(tmp_path, monkeypatch):
    real = os.stat(tmp_path)
    monkeypatch.setattr(O.os, "stat", lambda path: os.stat_result((*real[:1], 0, *real[2:])))
    assert O.state(str(tmp_path)).file == os.path.normcase(str(tmp_path))
    monkeypatch.undo()
    assert O.state("a\0b") is None


# ------------------------------------------------------------------ the calls
class Dll:
    """Functions that accept argtypes and restype, as ctypes gives them, and keep a list."""

    def __init__(self, log, **functions):
        for name, answer in functions.items():
            setattr(self, name, self.recorded(log, name, answer))

    @staticmethod
    def recorded(log, name, answer):
        def call(*args):
            log.append((name, *args))
            return answer(*args)
        return call


class Windows:
    """kernel32 and ntdll for a few made-up files: path -> the processes that have it open."""

    REFUSED = 300                                        # ERROR_OPLOCK_NOT_GRANTED

    def __init__(self, monkeypatch, files, refused=REFUSED, status=0, written=None,
                 meanwhile=lambda path: None):
        self.files, self.refused, self.status = files, refused, status
        self.written, self.meanwhile = written or {}, meanwhile
        self.error, self.log = 0, []
        k32 = Dll(self.log, CreateEventW=lambda *a: 0xE, CreateFileW=self.open, CloseHandle=int,
                  DeviceIoControl=self.oplock, CancelIoEx=lambda *a: 1,
                  GetOverlappedResult=lambda *a: 0, OpenProcess=self.process,
                  GetProcessIoCounters=self.counters)
        ntdll = Dll(self.log, NtQueryInformationFile=self.query)
        monkeypatch.setattr(O, "_win", lambda name: {"kernel32": k32, "ntdll": ntdll}[name])
        monkeypatch.setattr(O, "_last_error", lambda: self.error)

    def names(self):
        return [call[0] for call in self.log]

    def asked(self):
        """The files that were opened, in order."""
        return [os.path.basename(call[1]) for call in self.log if call[0] == "CreateFileW"]

    def path(self, handle):
        return list(self.files)[handle - 0x100]

    def open(self, path, access, share, security, how, flags, template):
        return 0x100 + list(self.files).index(path) if path in self.files \
            else ctypes.c_void_p(-1).value

    def oplock(self, handle, code, *rest):
        assert code == O.FSCTL_REQUEST_FILTER_OPLOCK
        assert rest[-1]._obj.hEvent == 0xE
        self.error = self.refused if self.files[self.path(handle)] else O.ERROR_IO_PENDING
        return 0

    def query(self, handle, status, ids, size, kind):
        assert kind == O.FILE_PROCESS_IDS and size == ctypes.sizeof(ids)
        pids = [*self.files[self.path(handle)], os.getpid()]        # our own handle counts
        ctypes.cast(ids, ctypes.POINTER(ctypes.c_uint32))[0] = len(pids)
        ids[1:1 + len(pids)] = pids
        self.meanwhile(self.path(handle))
        return self.status

    def process(self, access, inherit, pid):
        assert access == O.PROCESS_QUERY_LIMITED_INFORMATION
        return 0x9000 + pid if pid in self.written else None        # None: not ours to ask

    def counters(self, handle, out):
        out._obj.bytes_written = self.written[handle - 0x9000]
        return 1


@pytest.fixture
def paths(tmp_path):
    out = [str(tmp_path / name) for name in ("free.txt", "busy.docx", "shared.xlsx")]
    for path in out:
        with open(path, "w") as fh:
            fh.write("x")
    return out


@pytest.fixture
def clock(monkeypatch):
    """Each question costs a thousandth of a second."""
    now = [100.0]

    def tick():
        now[0] += 0.001
        return now[0]
    monkeypatch.setattr(O.time, "perf_counter", tick)


def brief(found):
    return [(os.path.basename(seen.path), seen.pid) for seen in found]


def test_only_files_in_use_are_asked_about_and_nothing_stays_open(monkeypatch, paths):
    free, busy, shared = paths
    fake = Windows(monkeypatch, {free: [], busy: [700], shared: [701, 702]},
                   written={700: 9_000_000_000, 701: 0})
    assert O.in_use(paths) == [
        O.Seen(busy, 700, O.state(busy), True, 9_000_000_000),
        O.Seen(shared, 701, O.state(shared), True, 0),
        O.Seen(shared, 702, O.state(shared), True, None)]           # another user's process
    for call in (c for c in fake.log if c[0] == "CreateFileW"):
        # only attributes, everything shared: no other program is refused because of this
        assert call[2:4] == (0x80, 0x7)
    ours = [c for c in fake.log if c[0] in ("DeviceIoControl", "CancelIoEx", "GetOverlappedResult",
                                           "NtQueryInformationFile", "CloseHandle")]
    assert [(c[0], c[1]) for c in ours] == [
        ("DeviceIoControl", 0x100), ("CancelIoEx", 0x100), ("GetOverlappedResult", 0x100),
        ("CloseHandle", 0x100),                          # nobody has it: the oplock is given back
        ("DeviceIoControl", 0x101), ("NtQueryInformationFile", 0x101), ("CloseHandle", 0x101),
        ("CloseHandle", 0x9000 + 700),
        ("DeviceIoControl", 0x102), ("NtQueryInformationFile", 0x102), ("CloseHandle", 0x102),
        ("CloseHandle", 0x9000 + 701), ("CloseHandle", 0xE)]


def test_the_state_is_the_one_from_before_the_long_question(monkeypatch, paths):
    """The answer takes longer than a fast encryptor has the file open: read after it, the state was
    that of the finished file, and nothing could show who had changed it."""
    def finish(path):
        with open(path, "ab") as fh:
            fh.write(b"encrypted")
    Windows(monkeypatch, {paths[1]: [700], paths[2]: [700]},
            meanwhile=lambda path: finish(path) if path == paths[1] else None)
    changed, quiet = O.in_use(paths[1:])
    assert changed.state.content[1] == 1 and not changed.same
    assert O.state(paths[1]).content[1] == 10
    assert quiet.state == O.state(paths[2]) and quiet.same


def test_the_files_next_in_line_are_asked_about_until_somebody_opens_them(monkeypatch, paths):
    """A fast encryptor has each file open for a few thousandths of a second: one question for
    each file, and it was never found."""
    first, following, other = paths
    fake = Windows(monkeypatch, {first: [], following: [], other: []})
    ask = O._Asker.users

    def users(self, path):
        fake.files[following] = [700] if len(fake.asked()) == 5 else []
        return ask(self, path)
    monkeypatch.setattr(O._Asker, "users", users)
    assert brief(O.in_use([first], [following], [other])) == [("busy.docx", 700)]
    assert fake.asked() == ["free.txt"] + ["busy.docx"] * 5 + ["shared.xlsx"]


def test_the_watch_ends_when_nobody_opens_them(monkeypatch, paths, clock):
    fake = Windows(monkeypatch, {path: [] for path in paths})
    assert O.in_use([], paths[:2], paths[2:]) == []
    asked = fake.asked()
    assert asked.pop() == "shared.xlsx" and asked[:4] == ["free.txt", "busy.docx"] * 2
    assert 28 <= len(asked) <= 31                        # 0.03 s


def test_the_watch_ends_when_enough_was_found(monkeypatch, tmp_path, clock):
    names = [str(tmp_path / f"{i}.txt") for i in range(8)]
    for name in names:
        with open(name, "w") as fh:
            fh.write("x")
    fake = Windows(monkeypatch, {name: [700] for name in names})
    # one that is asked about anyway is not one of the four
    assert brief(O.in_use(names[:1], names)) == [(f"{i}.txt", 700) for i in range(5)]
    assert fake.asked() == [f"{i}.txt" for i in range(5)]


def test_a_look_ends_in_time_but_not_before_the_files_that_matter(monkeypatch, paths, clock):
    fake = Windows(monkeypatch, {path: [700] for path in paths})
    assert brief(O.in_use(paths[:2], (), paths[2:] * 9, seconds=0.0015)) == [
        ("free.txt", 700), ("busy.docx", 700)]
    assert fake.asked() == ["free.txt", "busy.docx"] and fake.log[-1] == ("CloseHandle", 0xE)


def test_a_network_folder_that_refuses_the_oplock_is_asked_by_process(monkeypatch, paths):
    fake = Windows(monkeypatch, {paths[1]: [700]}, refused=1)
    assert brief(O.in_use(paths[1:2])) == [("busy.docx", 700)]
    assert fake.names().count("NtQueryInformationFile") == 1


def test_a_file_that_cannot_be_asked_about_is_not_known(monkeypatch, paths):
    fake = Windows(monkeypatch, {paths[1]: [700]}, status=0xC0000004)
    assert O.in_use([paths[0], paths[1]]) == []          # not openable; and no answer
    assert fake.names().count("CloseHandle") == 2        # the file that opened, and the event


def test_a_file_that_is_gone_by_then_is_left_out(monkeypatch, paths):
    Windows(monkeypatch, {paths[1]: [700]})
    os.unlink(paths[1])
    assert O.in_use(paths[1:2]) == []


def test_an_error_in_between_leaves_nothing_open(monkeypatch, paths):
    fake = Windows(monkeypatch, {paths[1]: [700]})
    monkeypatch.setattr(O._Asker, "_processes", lambda self, handle: 1 // 0)
    with pytest.raises(ZeroDivisionError):
        O.in_use(paths[1:2])
    assert [c[1] for c in fake.log if c[0] == "CloseHandle"] == [0x100, 0xE]


def test_the_least_that_an_encryptor_has_written(paths):
    """Some families encrypt only the first 4 KB of each file."""
    states = [O.FileState(i, (1, size)) for i, size in enumerate((100, 4096, 5_000_000))]
    assert O.least_written([*states, None]) == 100 + 4096 + 4096


@pytest.mark.skipif(sys.platform == "win32", reason="the calls exist there")
def test_there_is_no_answer_anywhere_else(paths):
    with pytest.raises(OSError, match="Windows only"):
        O.in_use(paths)


# ------------------------------------------------------------------ Windows itself
HOLD = """import ctypes, sys, time
from ctypes import wintypes
k32 = ctypes.WinDLL("kernel32")
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
handle = k32.CreateFileW(sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3]), None, 3, 0, None)
print("ready" if handle not in (None, wintypes.HANDLE(-1).value) else "failed", flush=True)
sys.stdin.readline()
"""


def child(*args):
    return subprocess.Popen([sys.executable, "-c", *map(str, args)], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)


@windows
@pytest.mark.parametrize("access, share", [("80000000", 7), ("C0000000", 1), ("C0000000", 0)],
                         ids=["reads", "writes", "alone"])
def test_windows_names_who_has_a_file_open(paths, access, share):
    holder = child(HOLD, paths[1], access, share)
    try:
        assert holder.stdout.readline().strip() == "ready"
        (seen,) = O.in_use(paths, seconds=5)
        assert seen[:4] == (paths[1], holder.pid, O.state(paths[1]), True)
        assert seen.written is not None and seen.written >= 6         # it wrote "ready" at least
    finally:
        holder.communicate("", timeout=30)
    assert O.in_use(paths, seconds=5) == []


SAVE = """import sys, time
until, saves, failed = time.monotonic() + float(sys.argv[1]), 0, []
while time.monotonic() < until:
    for name in sys.argv[2:]:
        saves += 1
        try:
            with open(name, "r+b") as fh:
                fh.write(b"y" * 5000)
                time.sleep(0.02 if saves % 50 == 0 else 0)
        except OSError as e:
            failed.append(f"{e.winerror}: {e.strerror}")
print(saves, "|".join(failed), sep=":::")
"""


@windows
def test_programs_can_save_while_we_look(tmp_path):
    """The Restart Manager opens each file for itself alone: 3 of 1,000 saves failed."""
    files = [str(tmp_path / f"{i}.txt") for i in range(20)]
    for name in files:
        with open(name, "wb") as fh:
            fh.write(b"x" * 5000)
    saver, seen = child(SAVE, 8, *files), Counter()
    while saver.poll() is None:
        seen.update(found.pid for found in O.in_use(files))
        time.sleep(0.02)
    saves, failed = saver.communicate(timeout=30)[0].strip().split(":::")
    assert failed == "", f"{len(failed.split('|'))} of {saves} saves failed: {failed[:300]}"
    assert int(saves) > 500 and set(seen) == {saver.pid}
