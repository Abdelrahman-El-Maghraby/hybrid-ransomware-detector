"""Shadow-copy (VSS) recovery and the runtime guard's shadow-deletion trip.

Most tests run everywhere, with a plain folder standing in for a shadow copy.
The last test makes a real shadow copy and needs Windows, administrator rights
and AEGIS_VSS_TEST=1, which only CI sets on its throwaway Windows runner: it
snapshots the volume of a fresh temporary folder, damages a file there,
restores it from the snapshot and deletes only the snapshot it made."""

import json
import os
import subprocess
import sys
import time

import pytest

from core import shadow_copies as V
from core.runtime_etw import inhibits_recovery
from core.runtime_guard import INHIBIT_REASON, BehaviourTracker, FileEvent, RuntimeGuard

PLAIN = b"Quarterly report\n" * 4000


def test_listing_is_parsed_newest_first():
    one = {"ID": "{a}", "DeviceObject": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1",
           "VolumeName": "\\\\?\\Volume{x}\\", "Created": "2026-12-01T10:00:00"}
    two = dict(one, ID="{b}", DeviceObject=one["DeviceObject"][:-1] + "2",
               Created="2026-12-10T10:00:00")
    assert [s.id for s in V.parse_listing(json.dumps([one, two]))] == ["{b}", "{a}"]
    assert [s.id for s in V.parse_listing(json.dumps(one))] == ["{a}"]
    assert V.parse_listing("") == [] and V.parse_listing("  ") == []
    assert V.list_shadows(lambda cmd: json.dumps(two))[0].id == "{b}"


def test_inhibition_commands_are_recognised():
    for cmd in ("vssadmin delete shadows /all /quiet",
                "C:\\Windows\\system32\\cmd.exe /c vssadmin.exe Delete Shadows /All /Quiet",
                "wmic shadowcopy delete",
                "wbadmin delete catalog -quiet",
                "bcdedit /set {default} recoveryenabled No"):
        assert inhibits_recovery(cmd), cmd
    for cmd in ("vssadmin list shadows", "notepad.exe report.txt", "wbadmin get versions"):
        assert not inhibits_recovery(cmd), cmd


def test_one_inhibition_command_trips_the_tracker():
    t = BehaviourTracker()
    v = t.feed(FileEvent(321, "vssadmin delete shadows /all /quiet", kind="inhibit",
                         process="vssadmin.exe"))
    assert v and v.pid == 321 and v.reason == INHIBIT_REASON
    assert "vssadmin delete shadows" in v.summary() and v.encrypted_files == []
    assert t.feed(FileEvent(321, "again", kind="inhibit")) is None        # once


def test_the_guard_stops_it_and_keeps_no_copy_of_a_command(tmp_path):
    class Rec:
        offered = []

        def offer(self, *a):
            self.offered.append(a)

        def forget(self, pids):
            return 0
    stopped = []
    guard = RuntimeGuard(type("S", (), {"name": "x", "available": lambda s: True,
                                        "close": lambda s: None})(),
                         BehaviourTracker(), lambda v: stopped.append(v.pid) or {"pids": []},
                         may_stop=lambda pid: pid == 777)
    guard.recorder = Rec()
    out = guard.handle([FileEvent(777, "wmic shadowcopy delete", kind="inhibit")])
    assert out and stopped == [777] and Rec.offered == []


def _fake(tmp_path, files):
    live, shadow = tmp_path / "live", tmp_path / "snap"
    for root in (live, shadow):
        (root / "docs").mkdir(parents=True)
    for name, data in files.items():
        (shadow / "docs" / name).write_bytes(data)
    s = V.Shadow("{s}", str(shadow), "", "2026-12-12T00:00:00")
    return live, s


def test_plan_finds_missing_encrypted_and_partial_files(tmp_path):
    rand = os.urandom(70000)
    live, s = _fake(tmp_path, {"a.txt": PLAIN, "b.txt": PLAIN, "c.txt": PLAIN,
                               "d.txt": PLAIN, "e.bin": rand})
    (live / "docs" / "b.txt").write_bytes(os.urandom(len(PLAIN)))            # encrypted
    (live / "docs" / "c.txt").write_bytes(os.urandom(2048) + PLAIN[2048:])   # first block
    (live / "docs" / "d.txt").write_bytes(PLAIN)                             # intact
    (live / "docs" / "e.bin").write_bytes(rand)                              # random in both
    items = V.plan(str(live / "docs"), [s], str(live), "")
    got = {os.path.basename(a): r for a, _c, r in items}
    assert got == {"a.txt": "missing", "b.txt": "encrypted", "c.txt": "partial"}
    res = V.restore(items, tmp_path / "out")
    assert len(res["restored"]) == 3 and not res["failed"]
    for p in res["restored"]:
        assert open(p, "rb").read() == PLAIN
    again = V.restore(items[:1], tmp_path / "out")                  # never overwrites
    assert again["restored"][0] != res["restored"][0]


def test_an_older_shadow_fills_in_what_the_newer_one_lost(tmp_path):
    live, newer = _fake(tmp_path, {"a.txt": os.urandom(5000)})    # encrypted when taken
    older_dir = tmp_path / "older" / "docs"
    older_dir.mkdir(parents=True)
    (older_dir / "a.txt").write_bytes(PLAIN)
    older = V.Shadow("{o}", str(tmp_path / "older"), "", "2026-12-01T00:00:00")
    (live / "docs" / "a.txt").write_bytes(os.urandom(5000))
    items = V.plan(str(live / "docs"), [newer, older], str(live), "")
    assert [(os.path.basename(a), c.startswith(str(tmp_path / "older"))) for a, c, _ in items] \
        == [("a.txt", True)]


def test_cli_needs_a_folder(tmp_path):
    import RansomwareScanner as RS
    args = type("A", (), {"recover_under": [], "recover_shadows": str(tmp_path / "o")})()
    with pytest.raises(SystemExit):
        RS._recover_from_shadows(args)


# ------------------------------------------------------------------ real VSS (CI only)
VSS = os.environ.get("AEGIS_VSS_TEST") == "1"


def _ps(cmd):
    return V._powershell(cmd, timeout=180)


@pytest.mark.skipif(not (VSS and sys.platform == "win32"),
                    reason="makes a real shadow copy: Windows CI only (AEGIS_VSS_TEST=1)")
def test_a_real_shadow_copy_brings_back_an_encrypted_file(tmp_path):
    from core.runtime_etw import is_admin
    assert is_admin(), "needs administrator rights"
    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "report.txt").write_bytes(PLAIN)
    mount, volume = V.volume_of(str(folder))
    assert mount and volume
    made = _ps("$r = (Get-WmiObject -List Win32_ShadowCopy).Create('" + mount
               + "', 'ClientAccessible'); if ($r.ReturnValue -ne 0) "
               "{ throw \"Create returned $($r.ReturnValue)\" }; $r.ShadowID").strip()
    try:
        (folder / "report.txt").write_bytes(os.urandom(len(PLAIN)))          # "encrypted"
        mine = [s for s in V.list_shadows() if s.id.lower() == made.lower()]
        assert mine, f"new shadow {made} not listed"
        items = V.plan(str(folder), mine, mount, volume)
        assert [(os.path.basename(a), r) for a, _c, r in items] == [("report.txt", "encrypted")]
        res = V.restore(items, tmp_path / "out")
        assert len(res["restored"]) == 1 and open(res["restored"][0], "rb").read() == PLAIN
    finally:                                   # delete only the shadow this test made
        _ps("Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '" + made
            + "' } | Remove-CimInstance")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows")
def test_command_line_of_a_running_process():
    from core.runtime_etw import command_line
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "marker-x1"])
    try:
        time.sleep(0.5)
        assert "marker-x1" in command_line(child.pid)
    finally:
        child.kill()
        child.wait(timeout=30)
