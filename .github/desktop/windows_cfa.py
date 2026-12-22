"""Controlled Folder Access on a disposable Windows runner
(.github/workflows/desktop-platforms.yml). Needs administrator rights.

    python .github/desktop/windows_cfa.py OUT_FILE

Records Defender's Controlled Folder Access setting, runs the scanner's own
controlled_folder_access response action (core/response.py) for a temporary
folder and reads the setting back. Then it turns on Defender's real-time
protection (off on the runner image) and has a program built here, unsigned
and never seen before, write into the protected folder and into an unprotected
one: Controlled Folder Access must refuse the first and allow the second. The
original Controlled Folder Access setting, folder list and real-time setting
are restored. Exit 0 when the action did what it says; a Defender that is not
running, or real-time protection that cannot be turned on, is reported as
such, not as a pass.
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.response import ControlledFolderAccessAction  # noqa: E402


def ps(script):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=120)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def prefs():
    rc, out, err = ps("Get-MpPreference | Select-Object EnableControlledFolderAccess,"
                      "ControlledFolderAccessProtectedFolders | ConvertTo-Json -Compress")
    if rc != 0 or not out:
        return None, err
    return json.loads(out), ""


WRITER = r"""
using System; using System.IO;
public static class Writer {
    public static int Main(string[] a) {
        try { File.WriteAllText(a[0], "x"); Console.WriteLine("written"); return 0; }
        catch (Exception e) { Console.WriteLine(e.GetType().Name + ": " + e.Message); return 5; }
    }
}
"""


def build_writer(folder):
    """A tiny console program compiled here: unsigned, with no reputation."""
    src, exe = folder / "writer.cs", folder / "aegis-cfa-writer.exe"
    src.write_text(WRITER)
    rc, out, err = ps(f"Add-Type -TypeDefinition (Get-Content -Raw '{src}') "
                      f"-OutputAssembly '{exe}' -OutputType ConsoleApplication")
    return exe if exe.is_file() else None, (out + " " + err).strip()


def run_writer(exe, target):
    r = subprocess.run([str(exe), str(target)], capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout or r.stderr).strip()


def check_block(folder, say):
    """Real-time protection on, then an unknown program writes. Returns failures."""
    tools = Path(tempfile.mkdtemp(prefix="aegis_cfa_tools_"))   # not protected
    exe, note = build_writer(tools)
    if exe is None:
        say(f"INFO  the test writer could not be built: {note[:300]}")
        say("RESULT  blocking not checked")
        return 0
    _, rtp, _ = ps("(Get-MpComputerStatus).RealTimeProtectionEnabled")
    was_on = rtp.lower() == "true"
    if not was_on:
        ps("Set-MpPreference -DisableRealtimeMonitoring $false")
    try:
        on = False
        for _ in range(30):
            _, rtp, _ = ps("(Get-MpComputerStatus).RealTimeProtectionEnabled")
            if rtp.lower() == "true":
                on = True
                break
            time.sleep(2)
        say(f"INFO  real-time protection: {'on' if on else 'could not be turned on'}"
            f" (was {'on' if was_on else 'off'})")
        if not on:
            say("RESULT  real-time protection is off: blocking not checked")
            return 0
        rc_free, out_free = run_writer(exe, tools / "free.txt")
        say(f"{'PASS' if rc_free == 0 else 'FAIL'}  the unknown program writes outside the "
            f"protected folder: {out_free}")
        blocked, out_prot = False, ""
        for _ in range(15):                        # the setting can take a moment to apply
            rc, out_prot = run_writer(exe, folder / "written-by-an-unknown-program.txt")
            if rc != 0:
                blocked = True
                break
            try:
                (folder / "written-by-an-unknown-program.txt").unlink(missing_ok=True)
            except PermissionError:                # applied since the write: Python is refused too
                continue
            time.sleep(2)
        say(f"{'PASS' if blocked else 'FAIL'}  Controlled Folder Access refuses its write "
            f"into the protected folder: {out_prot}")
        _, events, err = ps("Get-WinEvent -FilterHashtable @{LogName="
                            "'Microsoft-Windows-Windows Defender/Operational'; Id=1123,1124}"
                            " -MaxEvents 3 | ForEach-Object { $m = $_.Message -replace '\\s+',' ';"
                            " $_.Id.ToString() + ' ' + $_.TimeCreated.ToString('s') + ' ' +"
                            " $m.Substring(0, [Math]::Min(300, $m.Length)) }")
        say(f"INFO  Defender events 1123/1124 (Controlled Folder Access): "
            f"{events or err[:200] or 'none'}")
        # Control: the same program, the same path, with Controlled Folder Access off.
        ps("Set-MpPreference -EnableControlledFolderAccess Disabled")
        allowed, out_ctl = False, ""
        for _ in range(15):
            rc, out_ctl = run_writer(exe, folder / "written-by-an-unknown-program.txt")
            if rc == 0:
                allowed = True
                break
            time.sleep(2)
        say(f"{'PASS' if allowed else 'FAIL'}  with Controlled Folder Access off, the same "
            f"write succeeds (so the refusal was Controlled Folder Access): {out_ctl}")
        return sum(0 if ok else 1 for ok in (rc_free == 0, blocked, allowed))
    finally:
        if not was_on:
            ps("Set-MpPreference -DisableRealtimeMonitoring $true")
            _, rtp, _ = ps("(Get-MpComputerStatus).RealTimeProtectionEnabled")
            say(f"INFO  real-time protection restored to off: now {rtp}")


def main(out_file):
    lines, bad = [], 0

    def say(text):
        print(text)
        lines.append(text)

    rc, status, err = ps("Get-MpComputerStatus | Select-Object AMServiceEnabled,"
                         "RealTimeProtectionEnabled,AMRunningMode | ConvertTo-Json -Compress")
    say(f"INFO  Defender status: {status or err}")
    before, err = prefs()
    if before is None:
        say(f"INFO  Get-MpPreference failed: {err[:300]}")
        say("RESULT  Defender is not available on this runner: Controlled Folder Access not checked")
        Path(out_file).write_text("\n".join(lines) + "\n")
        return 0
    say(f"INFO  before: {json.dumps(before)}")

    folder = Path(tempfile.mkdtemp(prefix="aegis_cfa_"))
    alert = {"touched": [str(folder / "canary.docx")]}
    try:
        res = ControlledFolderAccessAction({}).run(alert)
        say(f"INFO  action: {res.line()}")
        after, _ = prefs()
        say(f"INFO  after: {json.dumps(after)}")
        enabled = after and after.get("EnableControlledFolderAccess") in (1, "Enabled")
        listed = after and str(folder).lower() in [
            str(p).lower() for p in (after.get("ControlledFolderAccessProtectedFolders") or [])]
        for what, ok in (("the action reports success", res.ok),
                         ("Controlled Folder Access is enabled", enabled),
                         ("the folder is protected", listed)):
            say(f"{'PASS' if ok else 'FAIL'}  {what}")
            bad += 0 if ok else 1
        bad += check_block(folder, say)
    finally:
        mode = (before or {}).get("EnableControlledFolderAccess", 0)
        mode = {0: "Disabled", 1: "Enabled", 2: "AuditMode"}.get(mode, mode)
        ps(f"Remove-MpPreference -ControlledFolderAccessProtectedFolders '{folder}'")
        ps(f"Set-MpPreference -EnableControlledFolderAccess {mode}")
        restored, _ = prefs()
        same = restored and restored.get("EnableControlledFolderAccess") == before.get(
            "EnableControlledFolderAccess")
        say(f"{'PASS' if same else 'FAIL'}  original setting restored: {json.dumps(restored)}")
        bad += 0 if same else 1
    Path(out_file).write_text("\n".join(lines) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
