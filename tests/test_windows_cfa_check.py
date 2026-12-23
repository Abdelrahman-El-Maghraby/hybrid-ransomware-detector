"""The Controlled Folder Access check of .github/desktop/windows_cfa.py.

The setting takes a moment to apply. Once it applied between the test program's write
and the script's own clean-up of the file, Windows refused the clean-up, and the check
died on a protection that works (run 50933928945).

A refused clean-up does not mean that the protection applied: another program can hold
the new file (run 50945902976). Each try waits, or all of them are over in a moment."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("windows_cfa", ROOT / ".github/desktop/windows_cfa.py")
cfa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfa)


PASSED = "PASS  Controlled Folder Access refuses its write"


def _check(tmp_path, monkeypatch, state, unlink, sleep):
    """Runs the check on a stand-in for Windows; (failures, what it said)."""
    protected = tmp_path / "protected"
    protected.mkdir()

    def write(_exe, target):
        if state["on"] and target.parent == protected:
            return 5, "UnauthorizedAccessException"
        target.write_text("x")
        return 0, "written"

    def powershell(script):
        if "EnableControlledFolderAccess Disabled" in script:
            state["on"] = False
        return 0, "True", ""

    monkeypatch.setattr(cfa, "ps", powershell)
    monkeypatch.setattr(cfa, "build_writer", lambda folder: (folder / "writer.exe", ""))
    monkeypatch.setattr(cfa, "run_writer", write)
    monkeypatch.setattr(cfa.time, "sleep", sleep)
    monkeypatch.setattr(cfa.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    monkeypatch.setattr(Path, "unlink", unlink)
    said = []
    return cfa.check_block(protected, said.append), said


@pytest.mark.parametrize("applies, failures", [(True, 0), (False, 1)])
def test_a_protection_that_starts_during_the_clean_up_counts(tmp_path, monkeypatch, applies, failures):
    """`applies`: whether the protection starts at all; without it the check must fail."""
    state = {"on": False}

    def unlink(path, missing_ok=False):
        state["on"] = applies                           # it applies just now
        if applies:
            raise PermissionError(5, "Access is denied", str(path))

    failed, said = _check(tmp_path, monkeypatch, state, unlink, lambda _seconds: None)
    assert failed == failures
    assert any(line.startswith(PASSED) for line in said) == applies


def test_a_file_that_another_program_holds_does_not_use_up_the_tries(tmp_path, monkeypatch):
    """The clean-up is refused from the first try on; the protection starts 6 s later."""
    state = {"on": False, "waited": 0.0}

    def unlink(path, missing_ok=False):
        raise PermissionError(32, "The file is used by another process", str(path))

    def sleep(seconds):
        state["waited"] += seconds
        state["on"] = state["waited"] >= 6

    failed, said = _check(tmp_path, monkeypatch, state, unlink, sleep)
    assert failed == 0
    assert any(line.startswith(PASSED) for line in said)
