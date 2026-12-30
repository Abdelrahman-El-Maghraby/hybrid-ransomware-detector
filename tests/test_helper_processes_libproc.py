"""A1 (part 5.7): the libproc layer of engine/helper_processes.py on any platform.

MacProcesses talks to macOS libproc through ctypes. These tests hand it a fake
library that fills the same structures, so the decoding, the bounds and the
audit-token signal can be checked on Linux and Windows too. Nothing is signalled:
the fake only records what would have been sent."""

import ctypes
import types

import pytest

from engine import helper_processes as hp
from engine.helper_processes import MAX_HELPERS, Descendants, MacProcesses


class _Fn:
    """A callable that accepts argtypes/restype like a ctypes function."""

    def __init__(self, func):
        self.func = func

    def __call__(self, *args):
        return self.func(*args)


class FakeLibproc:
    """pid -> (unique, parent_unique, ppid, version, parent_version, pgid)."""

    def __init__(self, procs):
        self.procs = dict(procs)
        self.short = set()            # pids whose read returns too few bytes
        self.wrong_pid = set()        # pids whose structure names another pid
        self.child_count = None       # override the count proc_listchildpids returns
        self.signal_result = 0
        self.sent = []
        self.proc_pidinfo = _Fn(self._pidinfo)
        self.proc_listchildpids = _Fn(self._children)
        self.proc_listpgrppids = _Fn(self._group)
        self.proc_signal_with_audittoken = _Fn(self._signal)

    def _pidinfo(self, pid, flavor, arg, ref, size):
        assert flavor == 18 and arg == 0
        info = self.procs.get(pid)
        if info is None:
            return 0
        if pid in self.short:
            return size - 1
        data = ref._obj
        unique, parent_unique, ppid, version, parent_version, pgid = info
        data.bsd.pid = pid + 1 if pid in self.wrong_pid else pid
        data.bsd.ppid = ppid
        data.bsd.pgid = pgid
        data.identity.unique = unique
        data.identity.parent_unique = parent_unique
        data.identity.version = version
        data.identity.parent_version = parent_version
        return size

    @staticmethod
    def _fill(buf, pids, count):
        for i, pid in enumerate(pids[:len(buf)]):
            buf[i] = pid
        return len(pids) if count is None else count

    def _children(self, pid, buf, size):
        assert size == ctypes.sizeof(buf)
        kids = [p for p, info in sorted(self.procs.items()) if info[2] == pid]
        return self._fill(buf, kids, self.child_count)

    def _group(self, pgid, buf, size):
        members = [p for p, info in sorted(self.procs.items()) if info[5] == pgid]
        return self._fill(buf, members, None)

    def _signal(self, ref, sig):
        token = ref._obj
        self.sent.append((token[5], token[7], sig))
        return self.signal_result


def _tree():
    #          unique parent_unique ppid version parent_version pgid
    return {10: (100, 1, 1, 7, 0, 10),
            20: (200, 100, 10, 8, 7, 10),
            30: (300, 200, 20, 9, 8, 10)}


def test_constructor_declares_the_libproc_signatures():
    lib = FakeLibproc(_tree())
    MacProcesses(lib)
    assert lib.proc_pidinfo.restype is ctypes.c_int
    assert len(lib.proc_pidinfo.argtypes) == 5
    assert lib.proc_listchildpids.argtypes[0] is ctypes.c_int
    assert lib.proc_listpgrppids.restype is ctypes.c_int
    assert lib.proc_signal_with_audittoken.argtypes == [ctypes.c_void_p, ctypes.c_int]


def test_read_decodes_the_identity_structure():
    procs = MacProcesses(FakeLibproc(_tree()))
    assert procs.read(20) == (200, 100, 10, 8, 7)
    assert procs.read(99) is None                     # no such process


def test_read_fails_closed_on_short_foreign_or_anonymous_records():
    lib = FakeLibproc({**_tree(), 40: (0, 100, 10, 1, 7, 10)})
    lib.short.add(20)
    lib.wrong_pid.add(30)
    procs = MacProcesses(lib)
    assert procs.read(20) is None                     # short structure
    assert procs.read(30) is None                     # names another pid
    assert procs.read(40) is None                     # no unique id


def test_children_and_group_are_bounded_and_skip_empty_slots():
    tree = {1000 + i: (5000 + i, 100, 10, 1, 7, 10) for i in range(MAX_HELPERS + 20)}
    lib = FakeLibproc(tree)
    procs = MacProcesses(lib)
    assert len(procs.children(10)) == MAX_HELPERS
    assert len(procs.group(10)) == MAX_HELPERS
    lib.child_count = -1                              # libproc error
    assert procs.children(10) == []
    lib.child_count = 5                               # count above the pids filled in
    lib.procs = {1000: (5000, 100, 10, 1, 7, 10)}
    assert procs.children(10) == [1000]               # zero slots are not pids


def test_signal_uses_the_audit_token_of_the_same_process_generation():
    lib = FakeLibproc(_tree())
    procs = MacProcesses(lib)
    assert procs.signal(20, 200, 9) is True
    assert lib.sent == [(20, 8, 9)]                   # pid and pid version in the token


def test_signal_refuses_a_reused_or_vanished_pid():
    lib = FakeLibproc(_tree())
    procs = MacProcesses(lib)
    assert procs.signal(20, 201, 9) is False          # unique id changed: pid reused
    assert procs.signal(99, 1, 9) is False            # gone
    assert lib.sent == []


def test_signal_reports_a_kernel_refusal():
    lib = FakeLibproc(_tree())
    lib.signal_result = -1
    assert MacProcesses(lib).signal(30, 300, 15) is False
    assert lib.sent == [(30, 9, 15)]


def test_descendants_over_the_ctypes_layer_find_and_stop_the_tree():
    lib = FakeLibproc(_tree())
    track = Descendants(10, MacProcesses(lib))
    assert track.root == 100 and track.root_version == 7
    track.collect(force=True)
    assert track.known == {20: 200, 30: 300}
    track.stop(9)
    assert sorted(lib.sent) == [(20, 8, 9), (30, 9, 9)]
    assert track.known == {}


def test_track_descendants_is_macos_only(monkeypatch):
    monkeypatch.setattr(hp, "sys", types.SimpleNamespace(platform="linux"))
    assert hp.track_descendants(10) is None
    monkeypatch.setattr(hp, "sys", types.SimpleNamespace(platform="darwin"))
    assert hp.track_descendants(None) is None


def test_track_descendants_on_macos(monkeypatch):
    monkeypatch.setattr(hp, "sys", types.SimpleNamespace(platform="darwin"))
    lib = FakeLibproc(_tree())
    monkeypatch.setattr(hp, "MacProcesses", lambda: MacProcesses(lib))
    tracker = hp.track_descendants(10)
    assert isinstance(tracker, Descendants) and tracker.root == 100
    assert hp.track_descendants(99) is None           # root not readable: no tracker


@pytest.mark.parametrize("error", [OSError("no libproc"), AttributeError("no symbol")])
def test_track_descendants_without_libproc_fails_closed(monkeypatch, error):
    monkeypatch.setattr(hp, "sys", types.SimpleNamespace(platform="darwin"))

    def unavailable():
        raise error
    monkeypatch.setattr(hp, "MacProcesses", unavailable)
    assert hp.track_descendants(10) is None


def test_decoy_stop_requires_the_program_version_that_held_the_file():
    lib = FakeLibproc(_tree())
    processes = MacProcesses(lib)
    assert not processes.signal(20, 200, 19, version=7)
    assert not lib.sent
    assert processes.signal(20, 200, 19, version=8)
    assert lib.sent == [(20, 8, 19)]
