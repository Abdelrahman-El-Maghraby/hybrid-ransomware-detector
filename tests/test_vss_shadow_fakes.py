"""Shadow copy counting and recovery (core/vss_guard.py, core/shadow_copies.py)
on every platform: the Windows object directory, kernel32's volume lookups
and PowerShell are replaced by fakes, so no shadow copy is read, made or
deleted. The live Windows tests in test_vss_guard.py and test_shadow_copies.py
still cover the real calls on a Windows runner."""

from __future__ import annotations

import ctypes
import os
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, cast

import pytest

from core import shadow_copies as V
from core import vss_guard as G

PLAIN = b"Quarterly report\n" * 4000


class Fn:
    """A C function stand-in that takes argtypes and restype like a ctypes export."""

    def __init__(self, impl: Callable[..., int]):
        self.impl = impl
        self.calls: List[tuple] = []
        self.argtypes: Any = None
        self.restype: Any = None

    def __call__(self, *args: Any) -> int:
        self.calls.append(args)
        return self.impl(*args)


# ------------------------------------------------------------------ ApiDeletionWatch
def test_api_watch_skips_allowed_and_dead_loaders_inside_the_window(caplog):
    w = G.ApiDeletionWatch(allow=["vssvc.exe"], window=300)
    assert w.tick(5, 0.0, name_of=lambda p: "", alive=lambda p: True) == []
    w.load(10, 1.0)                            # Windows' own service, by name
    w.load(11, 1.0)                            # exited before the drop
    hits = w.tick(4, 2.0, name_of={10: "VSSVC.EXE", 11: "evil.exe"}.get,
                  alive=lambda pid: pid != 11)
    assert hits == []
    assert w.drops == 1
    assert "Shadow copies dropped from 5 to 4 with no process to stop" in caplog.text


def test_api_watch_names_a_loader_with_no_readable_name():
    w = G.ApiDeletionWatch(allow=[], window=300)
    w.tick(2, 0.0, name_of=lambda p: "", alive=lambda p: True)
    w.load(77, 1.0)
    unnamed = cast(Callable[[int], str], lambda p: None)     # a process gone mid-lookup
    hits = w.tick(0, 2.0, name_of=unnamed, alive=lambda p: True)
    assert hits == [(77, "shadow copies 2 -> 0 after it loaded vssapi.dll")]


# ------------------------------------------------------------------ shadow_names()
class FakeNtdll:
    """The NT object directory \\Device, paged: each query fills the caller's
    buffer with _OBJECT_DIRECTORY_INFORMATION records ending in an empty one."""

    def __init__(self, pages: Sequence[Sequence[str]], last_status: int = G.STATUS_NO_MORE_ENTRIES,
                 open_status: int = 0):
        self.pages = list(pages)
        self.last_status = last_status
        self.open_status = open_status
        self.opened: Optional[str] = None
        self.keep: List[Any] = []                 # name buffers the records point at
        self.NtOpenDirectoryObject = Fn(self._open)
        self.NtQueryDirectoryObject = Fn(self._query)

    def _open(self, handle_ref, access, attrs_ref) -> int:
        attrs = attrs_ref._obj
        name = attrs.ObjectName.contents
        self.opened = ctypes.wstring_at(name.Buffer, name.Length // 2)
        assert access == G.DIRECTORY_QUERY
        handle_ref._obj.value = 0x1234
        return self.open_status

    def _query(self, handle, buf, size, single, restart, ctx_ref, ret_ref) -> int:
        assert handle.value == 0x1234 and single == 0
        if not self.pages:
            return self.last_status
        names = self.pages.pop(0)
        ctypes.memset(buf, 0, size)
        rec = ctypes.sizeof(G._OBJECT_DIRECTORY_INFORMATION)
        for i, n in enumerate(names):
            text = ctypes.create_unicode_buffer(n)
            self.keep.append(text)
            info = G._OBJECT_DIRECTORY_INFORMATION.from_buffer(buf, i * rec)
            info.Name = G._UNICODE_STRING(len(n) * 2, len(n) * 2 + 2, ctypes.addressof(text))
        return G.STATUS_MORE_ENTRIES if self.pages else 0


class FakeKernel32:
    def __init__(self) -> None:
        self.closed: List[int] = []
        self.CloseHandle = Fn(self._close)

    def _close(self, handle: Any) -> int:
        self.closed.append(handle.value)
        return 1


def _windows(monkeypatch, ntdll: FakeNtdll) -> FakeKernel32:
    k32 = FakeKernel32()
    monkeypatch.setattr(G.sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **k: ntdll, raising=False)
    monkeypatch.setattr(ctypes, "windll", type("W", (), {"kernel32": k32})(), raising=False)
    return k32


GUID = "HarddiskVolumeShadowCopy{5a0e1d2c-0000-4000-8000-000000000001}"


def test_shadow_names_reads_every_page_once_and_keeps_numbered_names(monkeypatch):
    ntdll = FakeNtdll([["HarddiskVolume1", "HarddiskVolumeShadowCopy1", GUID],
                       ["HarddiskVolumeShadowCopy1", "harddiskvolumeshadowcopy7", "Null"]])
    k32 = _windows(monkeypatch, ntdll)
    assert G.shadow_names() == ["HarddiskVolumeShadowCopy1", "harddiskvolumeshadowcopy7"]
    assert ntdll.opened == "\\Device"
    restarts = [c[4] for c in ntdll.NtQueryDirectoryObject.calls]
    assert restarts == [1, 0, 0]                   # restart only on the first query
    assert k32.closed == [0x1234]


def test_shadow_count_counts_the_names(monkeypatch):
    _windows(monkeypatch, FakeNtdll([["HarddiskVolumeShadowCopy1", "HarddiskVolumeShadowCopy2"]]))
    assert G.shadow_count() == 2


def test_shadow_names_keeps_guid_names_when_none_are_numbered(monkeypatch):
    _windows(monkeypatch, FakeNtdll([[GUID, "Harddisk0"]]))
    assert G.shadow_names() == [GUID]


def test_shadow_names_with_none_is_empty_not_unknown(monkeypatch):
    _windows(monkeypatch, FakeNtdll([[]]))
    assert G.shadow_names() == []
    assert G.shadow_count() == 0


def test_shadow_names_unknown_when_the_directory_cannot_be_opened(monkeypatch):
    ntdll = FakeNtdll([["HarddiskVolumeShadowCopy1"]], open_status=0xC0000022)
    k32 = _windows(monkeypatch, ntdll)
    assert G.shadow_names() is None
    assert G.shadow_count() is None
    assert ntdll.NtQueryDirectoryObject.calls == []
    assert k32.closed == []


def test_shadow_names_unknown_when_a_query_fails(monkeypatch):
    ntdll = FakeNtdll([["HarddiskVolumeShadowCopy1"]], last_status=0xC0000022)
    k32 = _windows(monkeypatch, ntdll)
    assert G.shadow_names() is None                # a half-read list is not a count
    assert k32.closed == [0x1234]                  # the handle is still closed


def test_shadow_names_reads_another_directory(monkeypatch):
    ntdll = FakeNtdll([[]])
    _windows(monkeypatch, ntdll)
    G.shadow_names("\\GLOBAL??")
    assert ntdll.opened == "\\GLOBAL??"


# ------------------------------------------------------------------ PowerShell listing
class Done:
    def __init__(self, code: int, out: str = "", err: str = ""):
        self.returncode, self.stdout, self.stderr = code, out, err


def test_powershell_runs_the_system_copy_without_a_profile(monkeypatch):
    seen: Dict[str, Any] = {}

    def run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return Done(0, "[]")

    monkeypatch.setenv("SystemRoot", "D:\\Win")
    monkeypatch.setattr(V.subprocess, "run", run)
    assert V._powershell("Get-Thing", timeout=5) == "[]"
    assert seen["argv"] == [os.path.join("D:\\Win", "System32", "WindowsPowerShell", "v1.0",
                                         "powershell.exe"),
                            "-NoProfile", "-NonInteractive", "-Command", "Get-Thing"]
    assert seen["kw"] == {"capture_output": True, "text": True, "timeout": 5}


@pytest.mark.parametrize("err, message", [
    ("Access denied\n", "Access denied"),
    ("", "powershell exited 1"),
    ("x" * 500, "x" * 300),
])
def test_powershell_failure_raises_a_short_error(monkeypatch, err, message):
    monkeypatch.setattr(V.subprocess, "run", lambda argv, **kw: Done(1, "", err))
    with pytest.raises(OSError) as e:
        V._powershell("Get-Thing")
    assert str(e.value) == message


def test_list_shadows_on_windows_uses_powershell(monkeypatch):
    commands: List[str] = []

    def ps(cmd, timeout=60.0):
        commands.append(cmd)
        return ('{"ID":"{a}","DeviceObject":"\\\\\\\\?\\\\GLOBALROOT\\\\Device\\\\X1",'
                '"VolumeName":"V","Created":"2026-12-01T00:00:00"}')

    monkeypatch.setattr(V.sys, "platform", "win32")
    monkeypatch.setattr(V, "_powershell", ps)
    shadows = V.list_shadows()
    assert commands == [V.LIST_COMMAND]
    assert [(s.id, s.volume) for s in shadows] == [("{a}", "V")]


def test_list_shadows_off_windows_never_runs_anything(monkeypatch):
    monkeypatch.setattr(V.sys, "platform", "linux")

    def boom(*a, **k):
        raise AssertionError("ran PowerShell off Windows")

    monkeypatch.setattr(V, "_powershell", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    assert V.list_shadows() == []


# ------------------------------------------------------------------ volume_of()
class FakeVolumes:
    def __init__(self, mount: str, guid: str):
        def path_name(path, buf, size):
            self.asked = path
            if not mount:
                return 0
            buf.value = mount
            return 1

        def guid_name(mp, buf, size):
            self.mount_asked = mp
            if not guid:
                return 0
            buf.value = guid
            return 1

        self.GetVolumePathNameW = Fn(path_name)
        self.GetVolumeNameForVolumeMountPointW = Fn(guid_name)


@pytest.mark.parametrize("mount, guid, expected", [
    ("C:\\", "\\\\?\\Volume{1}\\", ("C:\\", "\\\\?\\Volume{1}\\")),
    ("C:\\", "", ("C:\\", "")),
    ("", "\\\\?\\Volume{1}\\", ("", "")),
])
def test_volume_of_on_windows(monkeypatch, mount, guid, expected):
    import core.runtime_etw as E

    vols = FakeVolumes(mount, guid)
    monkeypatch.setattr(V.sys, "platform", "win32")
    monkeypatch.setattr(E, "_dll", lambda name: vols)
    assert V.volume_of("data/a.txt") == expected
    assert vols.asked == os.path.abspath("data/a.txt")


def test_volume_of_off_windows_is_unknown(monkeypatch):
    monkeypatch.setattr(V.sys, "platform", "linux")
    assert V.volume_of("/tmp/a") == ("", "")


# ------------------------------------------------------------------ plan() and restore()
def _shadow(tmp_path, name: str, files: Dict[str, bytes], volume: str = "",
            created: str = "2026-12-12T00:00:00") -> V.Shadow:
    root = tmp_path / name
    (root / "docs").mkdir(parents=True)
    for f, data in files.items():
        (root / "docs" / f).write_bytes(data)
    return V.Shadow("{" + name + "}", str(root), volume, created)


def _live(tmp_path):
    live = tmp_path / "live"
    (live / "docs").mkdir(parents=True)
    return live


def test_plan_skips_other_volumes_and_shadows_without_the_folder(tmp_path):
    live = _live(tmp_path)
    other = _shadow(tmp_path, "other", {"a.txt": PLAIN}, volume="\\\\?\\Volume{B}\\")
    empty = V.Shadow("{e}", str(tmp_path / "nothing-here"), "\\\\?\\Volume{A}\\", "")
    same = _shadow(tmp_path, "same", {"a.txt": PLAIN}, volume="\\\\?\\VOLUME{a}\\")
    items = V.plan(str(live / "docs"), [other, empty, same], str(live), "\\\\?\\Volume{A}\\")
    assert [(os.path.basename(a), c.startswith(str(tmp_path / "same"))) for a, c, _ in items] \
        == [("a.txt", True)]


def test_plan_takes_each_file_from_the_newest_good_shadow_only(tmp_path):
    live = _live(tmp_path)
    newer = _shadow(tmp_path, "newer", {"a.txt": PLAIN})
    older = _shadow(tmp_path, "older", {"a.txt": PLAIN, "b.txt": PLAIN})
    items = V.plan(str(live / "docs"), [newer, older], str(live), "")
    got = sorted((os.path.basename(a), os.path.basename(os.path.dirname(os.path.dirname(c))))
                 for a, c, _ in items)
    assert got == [("a.txt", "newer"), ("b.txt", "older")]


def test_plan_stops_at_the_file_limit(tmp_path, monkeypatch):
    live = _live(tmp_path)
    s = _shadow(tmp_path, "snap", {f"{i}.txt": PLAIN for i in range(5)})
    monkeypatch.setattr(V, "MAX_FILES", 2)
    assert len(V.plan(str(live / "docs"), [s], str(live), "")) == 2


def test_plan_skips_a_shadow_file_it_cannot_read(tmp_path, monkeypatch):
    live = _live(tmp_path)
    s = _shadow(tmp_path, "snap", {"a.txt": PLAIN, "b.txt": PLAIN})
    real_open = open

    def fake_open(path, *a, **k):
        if str(path).endswith(os.path.join("snap", "docs", "a.txt")):
            raise PermissionError("locked")
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", fake_open)
    items = V.plan(str(live / "docs"), [s], str(live), "")
    assert [os.path.basename(a) for a, _c, _r in items] == ["b.txt"]


def test_needs_restore_leaves_an_unreadable_live_file_alone(tmp_path, monkeypatch):
    live = tmp_path / "a.txt"
    live.write_bytes(os.urandom(4096))
    monkeypatch.setattr(V, "_head", lambda p, n=V.HEAD: None)
    assert V.needs_restore(str(live), PLAIN) == ""


def test_head_of_a_missing_file_is_none(tmp_path):
    assert V._head(str(tmp_path / "gone")) is None


def test_restore_lists_large_files_and_failures_without_stopping(tmp_path, monkeypatch):
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 10)
    gone = tmp_path / "gone.txt"
    monkeypatch.setattr(V, "MAX_FILE_BYTES", 5)
    items = [(str(tmp_path / "live" / "big.bin"), str(big), "missing"),
             (str(tmp_path / "live" / "gone.txt"), str(gone), "missing"),
             (str(tmp_path / "live" / "small.txt"), str(tmp_path / "small.txt"), "missing")]
    (tmp_path / "small.txt").write_bytes(b"ok")
    res = V.restore(items, tmp_path / "out")
    assert res["too_large"] == [items[0][0]]
    assert len(res["failed"]) == 1
    assert res["failed"][0].startswith(items[1][0] + ": FileNotFoundError: ")
    assert len(res["restored"]) == 1
    assert open(res["restored"][0], "rb").read() == b"ok"


def test_the_guard_asks_etw_for_every_wmi_activity_keyword():
    assert G.providers() == [(G.WMI_ACTIVITY, 0)]
    assert str(G.WMI_ACTIVITY).lower() == "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa"
