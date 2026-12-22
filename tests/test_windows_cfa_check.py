"""The Controlled Folder Access check of .github/desktop/windows_cfa.py.

The setting takes a moment to apply. Once it applied between the test program's write
and the script's own clean-up of the file, Windows refused the clean-up, and the check
died on a protection that works (run 50933928945)."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("windows_cfa", ROOT / ".github/desktop/windows_cfa.py")
cfa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfa)


@pytest.mark.parametrize("applies, failures", [(True, 0), (False, 1)])
def test_a_protection_that_starts_during_the_clean_up_counts(tmp_path, monkeypatch, applies, failures):
    """`applies`: whether the protection starts at all; without it the check must fail."""
    protected, state = tmp_path / "protected", {"on": False}
    protected.mkdir()

    def write(_exe, target):
        if state["on"] and target.parent == protected:
            return 5, "UnauthorizedAccessException"
        target.write_text("x")
        return 0, "written"

    def unlink(path, missing_ok=False):
        state["on"] = applies                           # it applies just now
        if applies:
            raise PermissionError(5, "Access is denied", str(path))

    def powershell(script):
        if "EnableControlledFolderAccess Disabled" in script:
            state["on"] = False
        return 0, "True", ""

    monkeypatch.setattr(cfa, "ps", powershell)
    monkeypatch.setattr(cfa, "build_writer", lambda folder: (folder / "writer.exe", ""))
    monkeypatch.setattr(cfa, "run_writer", write)
    monkeypatch.setattr(cfa.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(cfa.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    monkeypatch.setattr(Path, "unlink", unlink)
    said = []
    assert cfa.check_block(protected, said.append) == failures
    assert any(line.startswith("PASS  Controlled Folder Access refuses its write") for line in said) == applies
