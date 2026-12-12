"""rules/ransomware_encryptors.yar: ransomware written as scripts, and
boot-record overwriters. For each rule an inert synthetic sample with the
whole chain matches; the same code without one link (here: an encryption or
backup tool with no ransom wording, or nothing removed) does not. Nothing
here runs; the .onion name is not a real one."""

from pathlib import Path

import pytest

from detectors.yara_engine import YARA_AVAILABLE, YaraEngine

pytestmark = pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python not installed")
RULES = Path(__file__).resolve().parent.parent / "rules"
NOTE = 'Set-Content README.txt "Your files are locked. Pay 0.1 bitcoin."'

PS = """$aes = [System.Security.Cryptography.Aes]::Create()
Get-ChildItem C:\\Users -Recurse -File | ForEach-Object {
  $enc = $aes.CreateEncryptor()
  $data = [IO.File]::ReadAllBytes($_.FullName)
  [IO.File]::WriteAllBytes($_.FullName + '.locked', $enc.TransformFinalBlock($data, 0, $data.Length))
  Remove-Item $_.FullName -Force
}
"""
PY = """import os
from cryptography.fernet import Fernet
f = Fernet(key)
for root, dirs, files in os.walk(home):
    for name in files:
        path = os.path.join(root, name)
        open(path + '.enc', 'wb').write(f.encrypt(open(path, 'rb').read()))
        os.remove(path)
"""
WSH = """var fso = new ActiveXObject("Scripting.FileSystemObject");
function walk(folder) {
  for (var e = new Enumerator(folder.SubFolders); !e.atEnd(); e.moveNext()) walk(e.item());
  for (var f = new Enumerator(folder.Files); !f.atEnd(); f.moveNext()) {
    var out = CryptoJS.AES.encrypt(read(f.item()), key);
    write(f.item().Path + ".locked", out); fso.DeleteFile(f.item().Path);
  }
}
"""
MBR = (b"MZ" + b"\x00" * 62 + "\\\\.\\PhysicalDrive0".encode("utf-16le")
       + b" CreateFileW WriteFile ")
RANSOM_SCREEN = b"Ooops, your important files are encrypted. Send $300 worth of Bitcoin."

CASES = {
    "PowerShell_Recursive_File_Encryption": (
        PS + NOTE,
        PS),                                                     # no ransom wording
    "Python_Recursive_File_Encryption": (
        PY + "open('README.txt','w').write('Your files are encrypted. Send bitcoin.')",
        PY.replace("os.remove(path)", "pass") + "# your files, backed up"),  # original kept
    "WSH_Script_File_Encryption": (
        WSH + 'write("README.txt", "Your files are encrypted. Pay in bitcoin.");',
        WSH),                                                    # no ransom wording
    "Boot_Record_Overwrite_With_Ransom_Screen": (
        MBR + RANSOM_SCREEN,
        MBR + b"Disk check finished."),                          # a disk tool
}


@pytest.fixture(scope="module")
def engine():
    return YaraEngine(rules_dir=str(RULES))


def _rules(engine, tmp_path, data):
    p = tmp_path / "sample.bin"
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return {m.rule for m in engine.scan_file(str(p)).matches}


@pytest.mark.parametrize("rule", sorted(CASES))
def test_the_whole_chain_matches(engine, tmp_path, rule):
    assert rule in _rules(engine, tmp_path, CASES[rule][0])


@pytest.mark.parametrize("rule", sorted(CASES))
def test_a_missing_link_does_not(engine, tmp_path, rule):
    assert rule not in _rules(engine, tmp_path, CASES[rule][1])


def test_utf16_script_matches_too(engine, tmp_path):
    # PowerShell saved as UTF-16 (Windows PowerShell's default for > and Out-File)
    data = (PS + NOTE).encode("utf-16le")
    assert "PowerShell_Recursive_File_Encryption" in _rules(engine, tmp_path, data)


def test_a_boot_screen_without_a_program_does_not_match(engine, tmp_path):
    # an article quoting the strings is not a Windows program
    article = b"The sample opens \\\\.\\PhysicalDrive0, calls WriteFile and shows: " + RANSOM_SCREEN
    assert "Boot_Record_Overwrite_With_Ransom_Screen" not in _rules(engine, tmp_path, article)
