"""CR-71. Static fragments with placeholders only. Never call command handlers."""

import pytest

from detectors.script_analysis import ScriptAnalyzer
from tests.test_scanner_integration import _indicators, scanner  # noqa: F401


@pytest.mark.parametrize("name,text", [
    ("batch.bat", "manage-bde -protectors -delete VOLUME\nmanage-bde -on VOLUME -pw"),
    ("volume.vbs", 'query "Win32_EncryptableVolume"\nitem.DeleteKeyProtectors\nitem.Encrypt 7'),
    ("volume.ps1", "Remove-BitLockerKeyProtector TARGET\nEnable-BitLocker TARGET"),
    ("pack.cmd", "rar a -hp -df PLACEHOLDER"),
    ("pack.bat", "winrar.exe a -df -p PLACEHOLDER"),
    ("move.cmd", "rar m -hp PLACEHOLDER"),
])
def test_encryption_and_loss_of_access_are_combined(scanner, tmp_path, name, text):
    path = tmp_path / "scan" / name
    path.write_text(text)
    r = scanner.scan_file(str(path))
    assert "script_behaviour" in _indicators(r)
    assert r["risk_score"] >= 50
    assert "destructive_encryption" in r["scan_results"]["script_analysis"]["behaviour"]


@pytest.mark.parametrize("text", [
    "manage-bde -status VOLUME",
    "manage-bde -on VOLUME -pw",
    "manage-bde -protectors -delete VOLUME",
    "Get-BitLockerVolume\nEnable-BitLocker TARGET",
    'query "Win32_EncryptableVolume"\nitem.Encrypt 7',
    'query "Win32_EncryptableVolume"\nitem.DeleteKeyProtectors\nitem.GetEncryptionMethod',
    "rar a -hp PLACEHOLDER",
    "winrar a -df PLACEHOLDER",
    "rar a -p- -df PLACEHOLDER",
    "rar a -p PLACEHOLDER\nrar a -df PLACEHOLDER",
    "rar x -p PLACEHOLDER",
    "library.rar archived with -hp and -df",
])
def test_routine_encryption_and_backup_do_not_count(tmp_path, text):
    result = ScriptAnalyzer().analyze_file(tmp_path / "admin.cmd", text.encode())
    assert "destructive_encryption" not in result.categories
