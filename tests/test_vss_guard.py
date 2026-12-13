"""Shadow copy deletion through WMI or the VSS API, with no command line.

The unit tests run everywhere. The real ones need Windows, administrator
rights and AEGIS_VSS_TEST=1 (CI's throwaway runner): each makes its own shadow
copy, starts a harmless simulator child that deletes only that shadow copy
(through WMI, or through vssapi.dll), and expects the ETW guard to stop that
child. A third one checks that ordinary shadow copy reads and a new shadow copy
trip nothing. Only the test's own shadow copies are deleted.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from core import vss_guard as G
from core.runtime_guard import (
    INHIBIT_API_REASON,
    INHIBIT_REASON,
    INHIBIT_WMI_REASON,
    BehaviourTracker,
    FileEvent,
    inhibit_reason,
)

# Operation texts as Microsoft-Windows-WMI-Activity event 11 writes them
DELETE_INSTANCE = ('Start IWbemServices::DeleteInstance - root\\cimv2 : '
                   'Win32_ShadowCopy.ID="{7C2F0A4E-1B1E-4C8A-9F0E-2F3B4C5D6E7F}"')
EXEC_DELETE = ('Start IWbemServices::ExecMethod - root\\cimv2 : '
               'Win32_ShadowCopy.ID="{7C2F0A4E-1B1E-4C8A-9F0E-2F3B4C5D6E7F}"::Delete')
STORAGE = ('Start IWbemServices::PutInstance - root\\cimv2 : '
           'Win32_ShadowStorage.DiffVolume="Win32_Volume.DeviceID=..."')
BENIGN = [
    "Start IWbemServices::ExecMethod - root\\cimv2 : Win32_ShadowCopy::Create",
    "Start IWbemServices::ExecQuery - root\\cimv2 : SELECT * FROM Win32_ShadowCopy",
    "Start IWbemServices::GetObject - root\\cimv2 : Win32_ShadowCopy",
    "Start IWbemServices::ExecQuery - root\\cimv2 : select * from Win32_ShadowStorage",
    "Start IWbemServices::DeleteInstance - root\\cimv2 : Win32_Environment.Name=\"X\"",
    "Start IWbemServices::ExecMethod - root\\cimv2 : Win32_Process::Create",
    "",
]


def test_wmi_operations_that_delete_shadow_copies_are_recognised():
    for op in (DELETE_INSTANCE, EXEC_DELETE, STORAGE, DELETE_INSTANCE.replace(
            "DeleteInstance", "DeleteInstanceAsync")):
        assert G.wmi_deletes_shadows(op), op
    for op in BENIGN:
        assert not G.wmi_deletes_shadows(op), op


def test_vssapi_is_matched_by_file_name():
    assert G.is_vssapi("\\Device\\HarddiskVolume3\\Windows\\System32\\VSSAPI.DLL")
    assert G.is_vssapi("C:/Windows/SysWOW64/vssapi.dll")
    assert not G.is_vssapi("C:\\Windows\\System32\\vssapi.dll.mui")
    assert not G.is_vssapi("C:\\x\\notvssapi.dll")


def test_allow_list_adds_to_the_built_in_names(monkeypatch):
    monkeypatch.setenv("VSS_API_ALLOW", "Veeam.Agent.exe, backup.exe ,")
    names = G.allow_list()
    assert {"veeam.agent.exe", "backup.exe", "vssvc.exe", "wbengine.exe"} <= names
    assert G.allow_list("") == set(G.DEFAULT_ALLOW)


def _tick(w, count, now, names=None, alive=lambda pid: True):
    names = names or {}
    return w.tick(count, now, lambda pid: names.get(pid, "evil.exe"), alive)


def test_api_watch_trips_only_when_the_count_drops_after_a_vssapi_load():
    w = G.ApiDeletionWatch(allow=["vssvc.exe"], window=300)
    assert _tick(w, 3, 0.0) == []              # first reading is the baseline
    w.load(1234, 1.0)
    assert _tick(w, 3, 2.0) == []              # loaded, nothing deleted
    assert _tick(w, 4, 3.0) == []              # a new shadow copy
    hits = _tick(w, 2, 4.0)
    assert [p for p, _ in hits] == [1234] and "4 -> 2" in hits[0][1]
    assert w.drops == 1


def test_api_watch_leaves_allowed_dead_and_old_loaders_alone():
    w = G.ApiDeletionWatch(allow=["vssvc.exe"], window=10)
    _tick(w, 5, 0.0)
    w.load(10, 1.0)                            # allowed: Windows' own service
    w.load(11, 1.0)                            # gone by the time of the drop
    w.load(12, 1.0)                            # loaded too long ago
    w.load(4, 1.0)                             # System is never a candidate
    hits = _tick(w, 4, 20.0, names={10: "VSSVC.EXE"}, alive=lambda pid: pid != 11)
    assert hits == []
    w.load(13, 21.0)
    assert [p for p, _ in _tick(w, 3, 22.0)] == [13]


def test_api_watch_ignores_an_unreadable_count():
    w = G.ApiDeletionWatch(allow=[])
    _tick(w, 2, 0.0)
    w.load(50, 0.5)
    assert _tick(w, None, 1.0) == []
    assert [p for p, _ in _tick(w, 1, 2.0)] == [50]   # compared with the last real count


def test_inhibit_reasons_name_the_route():
    assert inhibit_reason("vssadmin delete shadows /all") == INHIBIT_REASON
    assert inhibit_reason("WMI: " + DELETE_INSTANCE) == INHIBIT_WMI_REASON
    assert inhibit_reason("VSS API: shadow copies 3 -> 2") == INHIBIT_API_REASON
    v = BehaviourTracker().feed(FileEvent(777, "WMI: " + EXEC_DELETE, 1.0, "inhibit", None,
                                          "x.exe"))
    assert v is not None and v.reason == INHIBIT_WMI_REASON and v.command.startswith("WMI: ")


def test_etw_source_turns_a_count_drop_into_an_inhibit_event(tmp_path, monkeypatch):
    from core import runtime_etw as E
    src = E.EtwSource([str(tmp_path)])
    counts = iter([5, 5, 4])
    src.count_shadows = lambda: next(counts)
    monkeypatch.setattr(src, "_name_of", lambda pid: "evil.exe")
    monkeypatch.setattr(E, "_alive", lambda pid: True)
    assert src._api_deletions() == []          # baseline
    src.api_watch.load(4321, time.monotonic())
    src._next_count = 0.0
    assert src._api_deletions() == []
    src._next_count = 0.0
    (ev,) = src._api_deletions()
    assert ev.pid == 4321 and ev.kind == "inhibit" and ev.path.startswith("VSS API: ")
    assert inhibit_reason(ev.path) == INHIBIT_API_REASON


def test_counting_is_off_where_it_cannot_work():
    if sys.platform != "win32":
        assert G.shadow_names() is None and G.shadow_count() is None


# ------------------------------------------------------------------ real (Windows CI)
REAL = sys.platform == "win32" and os.environ.get("AEGIS_VSS_TEST") == "1"
real = pytest.mark.skipif(not REAL, reason="makes real shadow copies: Windows CI only "
                                           "(AEGIS_VSS_TEST=1, administrator)")

# The VSS API simulator: deletes only the shadow copy whose id it is given, through
# IVssBackupComponents::DeleteSnapshots, then waits to be stopped.
API_SIM = r'''
import ctypes, sys, time, uuid
from ctypes import POINTER, WINFUNCTYPE, byref, c_long, c_ulong, c_void_p, c_ubyte, c_ushort
class GUID(ctypes.Structure):
    _fields_ = [("a", c_ulong), ("b", c_ushort), ("c", c_ushort), ("d", c_ubyte * 8)]
def guid(s):
    u = uuid.UUID(s); g = GUID(); ctypes.memmove(byref(g), u.bytes_le, 16); return g
ole = ctypes.windll.ole32
ole.CoInitializeEx(None, 0)
ole.CoInitializeSecurity(None, -1, None, None, 6, 3, None, 0x40, None)
vss = ctypes.WinDLL("vssapi")
obj = c_void_p()
hr = vss.CreateVssBackupComponentsInternal(byref(obj))
assert hr == 0, hex(hr & 0xFFFFFFFF)
def call(i, *args):
    vt = ctypes.cast(obj, POINTER(POINTER(c_void_p))).contents
    types = [type(a) for a in args]
    return WINFUNCTYPE(c_long, c_void_p, *types)(vt[i])(obj, *args)
hr = call(5, c_void_p(None))                    # InitializeForBackup
assert hr == 0, ("InitializeForBackup", hex(hr & 0xFFFFFFFF))
hr = call(35, c_long(-1))                       # SetContext(VSS_CTX_ALL)
assert hr == 0, ("SetContext", hex(hr & 0xFFFFFFFF))
deleted, bad = c_long(0), GUID()
hr = call(39, guid(sys.argv[1]), c_long(3), c_long(1), ctypes.pointer(deleted),
          ctypes.pointer(bad))                  # DeleteSnapshots(id, VSS_OBJECT_SNAPSHOT, force)
print("deleted", hr & 0xFFFFFFFF, deleted.value, flush=True)
time.sleep(120)
'''


def _ps(cmd):
    from core.shadow_copies import _powershell
    return _powershell(cmd, timeout=180)


def _make_shadow():
    from core.shadow_copies import volume_of
    mount, _vol = volume_of(os.getcwd())
    sid = _ps("$r = (Get-WmiObject -List Win32_ShadowCopy).Create('" + mount
              + "', 'ClientAccessible'); if ($r.ReturnValue -ne 0) "
              "{ throw \"Create returned $($r.ReturnValue)\" }; $r.ShadowID").strip()
    assert sid.startswith("{"), sid
    return sid


def _delete_shadow(sid):
    _ps("Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '" + sid
        + "' } | Remove-CimInstance")


def _guard(tmp_path, child_ref, stopped):
    from core.containment import ancestors, contain_pids, process_table
    from core.runtime_etw import EtwSource
    from core.runtime_guard import RuntimeGuard
    keep = ancestors(os.getpid(), process_table())

    def stopper(v):
        res = contain_pids([v.pid], keep=keep)
        stopped.extend(res.pids)
        return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                "pids": res.pids}
    return RuntimeGuard(EtwSource([str(tmp_path)]), BehaviourTracker(), stopper,
                        may_stop=lambda pid: bool(child_ref) and pid == child_ref[0].pid)


def _wait(cond, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not cond():
        time.sleep(0.05)


@real
def test_counting_sees_a_new_shadow_copy():
    before = G.shadow_names()
    assert before is not None
    sid = _make_shadow()
    try:
        _wait(lambda: len(G.shadow_names() or []) > len(before), 30)
        new = set(G.shadow_names() or []) - set(before)
        assert len(new) == 1, f"before={before}, after={G.shadow_names()}"
    finally:
        _delete_shadow(sid)
    _wait(lambda: not new & set(G.shadow_names() or []), 30)
    assert not new & set(G.shadow_names() or []), G.shadow_names()


@real
def test_wmi_deletion_from_powershell_is_stopped(tmp_path):
    sid = _make_shadow()
    child, stopped = [], []
    guard = _guard(tmp_path, child, stopped)
    assert guard.start()
    try:
        time.sleep(2.0)
        child.append(subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '" + sid
             + "' } | Remove-CimInstance; Start-Sleep -Seconds 120"]))
        _wait(lambda: bool(stopped), 60)
        assert guard.verdicts, f"no trip; ETW events seen: {guard.source.seen}"
        v = guard.verdicts[0]
        assert v.pid == child[0].pid and v.reason == INHIBIT_WMI_REASON, v
        assert "Win32_ShadowCopy" in v.command
        assert stopped == [child[0].pid]
    finally:
        guard.stop()
        if child:
            child[0].kill()
            child[0].wait(timeout=30)
        _delete_shadow(sid)


@real
def test_vss_api_deletion_is_stopped(tmp_path):
    sid = _make_shadow()
    child, stopped = [], []
    guard = _guard(tmp_path, child, stopped)
    assert guard.start()
    try:
        time.sleep(3.0)                             # first count is the baseline
        child.append(subprocess.Popen([sys.executable, "-c", API_SIM, sid],
                                      stdout=subprocess.PIPE, text=True))
        _wait(lambda: bool(stopped), 60)
        assert guard.verdicts, (f"no trip; drops={guard.source.api_watch.drops}, "
                                f"loaders={guard.source.api_watch.loaded}, "
                                f"count={G.shadow_count()}")
        v = guard.verdicts[0]
        assert v.pid == child[0].pid and v.reason == INHIBIT_API_REASON, v
        assert stopped == [child[0].pid]
    finally:
        guard.stop()
        if child:
            child[0].kill()
            child[0].wait(timeout=30)
        _delete_shadow(sid)


@real
def test_reading_and_making_shadow_copies_trips_nothing(tmp_path):
    child, stopped = [], []
    guard = _guard(tmp_path, child, stopped)
    assert guard.start()
    made = ""
    try:
        time.sleep(2.0)
        _ps("Get-CimInstance Win32_ShadowCopy | Out-Null; "
            "Get-CimInstance Win32_ShadowStorage | Out-Null; vssadmin list shadows | Out-Null; exit 0")
        made = _make_shadow()
        _ps("Get-WmiObject Win32_ShadowCopy | Select-Object ID | Out-Null")
        time.sleep(3.0)
        assert guard.verdicts == []
    finally:
        guard.stop()
        if made:
            _delete_shadow(made)


def test_each_shadow_copy_is_counted_once():
    both = ["HarddiskVolumeShadowCopy{fdf04d69-f6b5-11f1-9a94-7ced8d872bf0}",
            "HarddiskVolumeShadowCopy1", "HarddiskVolumeShadowCopy2",
            "HarddiskVolumeShadowCopy{fdf04d5f-f6b5-11f1-9a94-7ced8d872bf0}"]
    assert G._one_name_each(both) == ["HarddiskVolumeShadowCopy1", "HarddiskVolumeShadowCopy2"]
    guids = ["HarddiskVolumeShadowCopy{fdf04d69-f6b5-11f1-9a94-7ced8d872bf0}"]
    assert G._one_name_each(guids) == guids
    assert G._one_name_each([]) == []
