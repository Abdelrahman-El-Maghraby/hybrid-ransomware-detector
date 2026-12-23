"""CR-54 on Windows itself: the shell writes shortcuts and says what they start, and the reader has
to see the same; and the shortcuts that the other tests write byte by byte have to mean to Windows
what they mean here. Nothing is started, and the only server is this computer."""

import json
import os
import subprocess
import sys

import pytest

from detectors.script_analysis import ScriptAnalyzer
from detectors.shortcuts import ShortcutAnalyzer
from tests import lnk_builder as lnk
from tests.lnk_examples import ORDINARY_SHORTCUTS

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows writes and reads the shortcuts")

SYSTEM = "C:\\Windows\\System32\\"
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
$out = foreach ($one in (Get-Content -Raw -Encoding UTF8 $env:LNK_JOB | ConvertFrom-Json)) {
  if ($one.target) {
    $link = $shell.CreateShortcut($one.path)
    $link.TargetPath = $one.target; $link.Arguments = $one.arguments; $link.Save()
  }
  $link = $shell.CreateShortcut($one.path)
  [pscustomobject]@{target = $link.TargetPath; arguments = $link.Arguments}
}
[IO.File]::WriteAllText($env:LNK_JOB, (ConvertTo-Json -InputObject @($out)))
"""


def windows(folder, jobs):
    """Let the shell write (where there is a target) and read shortcuts."""
    job = folder / "job.json"
    job.write_text(json.dumps(jobs), encoding="utf-8")
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SCRIPT], capture_output=True,
                          text=True, errors="replace", timeout=120, env={**os.environ, "LNK_JOB": str(job)})
    assert done.returncode == 0, done.stderr
    return json.loads(job.read_text(encoding="utf-8-sig"))


def ours(path):
    result = ShortcutAnalyzer(ScriptAnalyzer()).analyze_file(path)
    assert result is not None and not result.unread
    return result


def test_what_windows_writes_is_read_as_windows_reads_it(tmp_path):
    (tmp_path / "a folder").mkdir()
    (tmp_path / "a folder" / "notes.txt").write_text("x", encoding="utf-8")
    wanted = {
        "program": (SYSTEM + "notepad.exe", ""), "arguments": (SYSTEM + "cmd.exe", "/k \"echo hello\""),
        "name alone": ("cmd.exe", "/c dir"), "variable": ("%windir%\\system32\\cmd.exe", "/c dir"),
        "missing": ("C:\\nothing\\here.exe", "/x"), "panel": (SYSTEM + "sysdm.cpl", ""),
        "library": ("rundll32.exe", "shell32.dll,Control_RunDLL desk.cpl"),
        "folder": (str(tmp_path / "a folder"), ""), "document": (str(tmp_path / "a folder" / "notes.txt"), ""),
        "server": ("\\\\localhost\\c$\\Windows\\notepad.exe", "")}
    # Windows writes these as numbers
    wanted.update({folder: (os.path.join(os.environ["USERPROFILE"], folder, "notes.txt"), "") for folder in (
        "Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos", "Links", "Contacts", "Saved Games", "Favorites")})
    jobs = [{"path": str(tmp_path / f"{name}.lnk"), "target": target, "arguments": arguments}
            for name, (target, arguments) in wanted.items()]
    for job, theirs in zip(jobs, windows(tmp_path, jobs)):
        result = ours(job["path"])
        target = os.path.expandvars(result.target).lower()
        assert (target, result.arguments) == (theirs["target"].lower(), theirs["arguments"]), job["path"]
        assert result.signs == {}, job["path"]


def test_windows_reads_the_examples_as_the_reader_does(tmp_path):
    examples = {name: data for name, data in ORDINARY_SHORTCUTS.items()
                if not any(server in data.replace(b"\0", b"") for server in (b"fileserver", b"nas."))}
    path = "\\\\localhost\\c$\\Windows\\notepad.exe"
    network, server, _, *files = lnk.items(path)
    examples["server.lnk"], examples["server as Windows writes it.lnk"] = lnk.shortcut(path), lnk.made_by_windows(path)
    examples["share alone.lnk"] = lnk.shortcut(listed=[network, server, lnk.share("c$"), *files], info="")
    for name, data in examples.items():
        (tmp_path / name).write_bytes(data)
    jobs = [{"path": str(tmp_path / name), "target": "", "arguments": ""} for name in examples]
    read = {}
    for job, theirs in zip(jobs, windows(tmp_path, jobs)):
        result = ours(job["path"])
        read[os.path.basename(job["path"])] = (theirs["target"], theirs["arguments"])
        if theirs["target"]:                                  # "" for a web address, an app or a control panel
            assert (result.target.lower(), result.arguments) == (theirs["target"].lower(), theirs["arguments"]), job["path"]
    assert [name for name, (target, _) in read.items() if not target] == ["Calendar.lnk", "Mouse.lnk", "Bookmark.lnk"]
