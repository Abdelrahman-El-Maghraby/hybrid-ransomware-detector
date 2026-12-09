import csv
import io
import os
from pathlib import Path

import docx
import pytest
from pypdf import PdfReader

from core.canary import CANARY_TEMPLATES, CanaryManager


@pytest.fixture
def setup(tmp_path):
    d1, d2 = tmp_path / "Downloads", tmp_path / "Documents"
    d1.mkdir()
    d2.mkdir()
    mgr = CanaryManager(tmp_path / "data" / "canaries.json")
    created = mgr.deploy([d1, d2, tmp_path / "does-not-exist"])
    return mgr, d1, d2, created


def _canary(d: Path, ext: str) -> Path:
    return next(d / name for name, _ in CANARY_TEMPLATES if name.endswith(ext))


def test_deploy_creates_valid_realistic_documents(setup):
    mgr, d1, d2, created = setup
    assert len(created) == 2 * len(CANARY_TEMPLATES)
    assert len(mgr.entries()) == len(created)
    text = "\n".join(p.text for p in docx.Document(str(_canary(d1, ".docx"))).paragraphs)
    assert "Finance Records" in text
    pdf = PdfReader(str(_canary(d1, ".pdf")))
    assert "Signed Contracts" in pdf.pages[0].extract_text()
    rows = list(csv.reader(io.StringIO(_canary(d2, ".csv").read_text())))
    assert rows[0][0] == "asset_tag" and len(rows) > 10
    # every canary is unique (random token), so hashes differ between folders
    assert _canary(d1, ".docx").read_bytes() != _canary(d2, ".docx").read_bytes()


def test_intact_canaries_do_not_trigger(setup):
    mgr, *_ = setup
    report = mgr.verify()
    assert not report.triggered and report.intact == report.deployed == 6


def test_redeploy_is_idempotent_and_never_overwrites(setup, tmp_path):
    mgr, d1, d2, _ = setup
    assert mgr.deploy([d1, d2]) == []
    d3 = tmp_path / "Desktop"
    d3.mkdir()
    user_file = d3 / CANARY_TEMPLATES[0][0]
    user_file.write_text("the user's own file")
    created = mgr.deploy([d3])
    assert user_file.read_text() == "the user's own file"
    assert len(created) == len(CANARY_TEMPLATES) - 1


def test_detects_deletion(setup):
    mgr, d1, *_ = setup
    _canary(d1, ".pdf").unlink()
    report = mgr.verify()
    assert report.triggered and [f.status for f in report.findings] == ["deleted"]


def test_detects_modification(setup):
    mgr, d1, *_ = setup
    with open(_canary(d1, ".csv"), "a") as fh:
        fh.write("AT-NEW-0001,Laptop,dept-1,Floor 1,2026-01-01\n")
    assert [f.status for f in mgr.verify().findings] == ["modified"]


def test_detects_in_place_encryption(setup):
    mgr, d1, *_ = setup
    target = _canary(d1, ".docx")
    target.write_bytes(os.urandom(target.stat().st_size))
    assert [f.status for f in mgr.verify().findings] == ["encrypted"]


def test_detects_partial_header_encryption(setup):
    mgr, d1, *_ = setup
    target = _canary(d1, ".pdf")
    data = bytearray(target.read_bytes())
    data[:4096] = os.urandom(4096)[:len(data[:4096])]
    target.write_bytes(bytes(data))
    assert [f.status for f in mgr.verify().findings] == ["encrypted"]


def test_detects_rename_with_ransomware_extension(setup):
    mgr, d1, *_ = setup
    src = _canary(d1, ".docx")
    src.rename(src.with_name(src.name + ".lockbit"))
    finding = mgr.verify().findings[0]
    assert finding.status == "renamed" and ".lockbit" in finding.evidence


def test_detects_ransom_note_next_to_canaries(setup):
    mgr, d1, *_ = setup
    (d1 / "HOW_TO_DECRYPT_FILES.txt").write_text("pay us")
    statuses = [f.status for f in mgr.verify().findings]
    assert statuses == ["ransom_note"]


def test_remove_cleans_up(setup):
    mgr, d1, d2, _ = setup
    assert mgr.remove() == 6
    assert mgr.entries() == []
    assert not any(p.name.startswith("!000_") for p in list(d1.iterdir()) + list(d2.iterdir()))
    assert not mgr.verify().triggered


def test_paths_are_normalised(setup):
    mgr, d1, *_ = setup
    norm = mgr.paths()
    assert os.path.normcase(os.path.abspath(str(_canary(d1, ".pdf")))) in norm


def test_windows_toast_passes_text_outside_the_script(monkeypatch):
    """A9-2: Windows alerts use a toast; title and message travel as environment
    values inserted as XML text nodes, never pasted into the PowerShell command."""
    import core.canary as C
    seen = {}

    class Done:
        returncode = 0

    def run(argv, env=None, **kw):
        seen["argv"], seen["env"] = argv, env
        return Done()
    monkeypatch.setattr(C.platform, "system", lambda: "Windows")
    monkeypatch.setattr(C, "trusted_which", lambda name: r"C:\Windows\System32\powershell.exe"
                        if name == "powershell" else None)
    monkeypatch.setattr(C.subprocess, "run", run)
    hostile = "invoice'); Remove-Item C:\\ -Recurse; ('.pdf"
    assert C.desktop_notify("Ransomware tripwire triggered", hostile) is True
    assert hostile not in " ".join(seen["argv"])
    assert seen["env"]["AEGIS_TOAST_TEXT"] == hostile
    assert seen["argv"][1:4] == ["-NoProfile", "-NonInteractive", "-Command"]
    assert "CreateTextNode($env:AEGIS_TOAST_TEXT)" in seen["argv"][-1]

    Done.returncode = 1
    assert C.desktop_notify("t", "m") is False
    monkeypatch.setattr(C, "trusted_which", lambda name: None)
    assert C.desktop_notify("t", "m") is False


def test_remove_keeps_a_file_that_is_no_longer_the_canary(setup, caplog):
    """FI-3: removal deleted whatever was at a canary's path. A file whose content
    changed since it was deployed (someone saved their own text into the decoy, or
    another file took its name) is now kept and named in the log."""
    mgr, d1, d2, _ = setup
    edited = _canary(d1, ".csv")
    edited.write_text("my own numbers, typed into the decoy\n", encoding="utf-8")
    import logging
    with caplog.at_level(logging.WARNING):
        assert mgr.remove() == 5
    assert edited.read_text(encoding="utf-8").startswith("my own numbers")
    assert any(str(edited.name) in r.getMessage() for r in caplog.records)
    assert mgr.entries() == []


def test_a_folder_reached_through_a_link_keeps_its_canaries_excluded(tmp_path, caplog):
    """Canaries are stored by their real path; the scan walk and a redeploy compared
    the unresolved one, so through a linked folder (macOS /tmp, a user's link) the
    canaries were scan targets and a redeploy warned about "non-canary" files."""
    import logging

    import RansomwareScanner as RS
    from tests.test_scanner_integration import _config
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not available")
    s = RS.RansomwareScanner(_config(tmp_path, canary_registry=str(tmp_path / "c.json")))
    assert len(s.canaries.deploy([link])) == len(CANARY_TEMPLATES)
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner.canary"):
        assert s.canaries.deploy([link]) == []
    assert "non-canary" not in caplog.text
    (real / "user.pdf").write_bytes(b"%PDF-1.4 user file")
    s.file_extensions = [".pdf", ".docx", ".csv"]
    assert [os.path.basename(p) for p in s._collect_target_files(str(link))] == ["user.pdf"]


def test_remove_names_kept_and_renamed_canaries(setup, capsys):
    """CR-15: a changed canary is kept (FI-3) and a renamed one is left in place;
    both used to show only in a log line, under "Removed N canary file(s)"."""
    mgr, d1, *_ = setup
    changed = _canary(d1, ".docx")
    changed.write_bytes(b"changed by someone")
    moved = _canary(d1, ".pdf")
    locked = moved.with_name(moved.name + ".lockbit")
    moved.rename(locked)
    out = mgr.remove_report()
    assert out.removed == 4
    assert out.kept == [str(changed)] and out.renamed == [str(locked)]
    assert changed.exists() and locked.exists()            # evidence is never deleted
    assert "Kept 1 canary file(s)" in out.summary() and str(changed) in out.summary()
    assert "1 canary file(s) were renamed" in out.summary() and str(locked) in out.summary()
    assert mgr.entries() == []


def test_remove_summary_of_a_clean_removal_names_nothing_else(setup):
    mgr, *_ = setup
    out = mgr.remove_report()
    assert out.removed == 6 and out.kept == [] and out.renamed == []
    assert out.summary() == "Removed 6 canary file(s)."
