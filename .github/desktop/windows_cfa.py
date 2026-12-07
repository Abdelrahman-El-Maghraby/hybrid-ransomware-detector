"""Controlled Folder Access on a disposable Windows runner
(.github/workflows/desktop-platforms.yml). Needs administrator rights.

    python .github/desktop/windows_cfa.py OUT_FILE

Records Defender's Controlled Folder Access setting, runs the scanner's own
controlled_folder_access response action (core/response.py) for a temporary
folder, reads the setting back, tries a write into the folder from this
(unknown, unsigned) program, and restores the original setting and folder
list. Exit 0 when the action did what it says; a Defender that is not running
on the runner is reported as such, not as a pass.
"""

import json
import subprocess
import sys
import tempfile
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
        try:
            (folder / "written-by-an-unknown-program.txt").write_text("x")
            say("INFO  a write from python.exe into the folder was allowed "
                "(Defender's real-time protection decides; see the status above)")
        except OSError as e:
            say(f"INFO  a write from python.exe into the folder was blocked: {e}")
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
