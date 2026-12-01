"""Engine fixes from the 2026-11-30 audit: unreadable folders, report lines from
nested text, overlapping scan folders, --allow on a file without a final newline,
and two canary alerts in the same second."""

import logging
import os
import sys
from datetime import datetime
from pathlib import Path

import pytest

import RansomwareScanner as RS
from core.allowlist import load_allowlist
from tests.helpers import make_pdf
from tests.test_scanner_integration import _config


def _scanner(tmp_path, **over):
    return RS.RansomwareScanner(_config(tmp_path, isolate_scans=False, qr_scan_enabled=False, **over))


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="POSIX permissions")
def test_an_unreadable_folder_is_logged(tmp_path, caplog):
    locked = tmp_path / "scan" / "locked"
    locked.mkdir(parents=True)
    (locked / "a.pdf").write_bytes(make_pdf("a"))
    locked.chmod(0)
    try:
        with caplog.at_level(logging.WARNING):
            assert _scanner(tmp_path)._collect_target_files(str(tmp_path / "scan")) == []
    finally:
        locked.chmod(0o700)
    assert any("Cannot read" in r.getMessage() and "locked" in r.getMessage() for r in caplog.records)


def test_overlapping_scan_folders_scan_each_file_once(tmp_path):
    work = tmp_path / "scan" / "work"
    work.mkdir(parents=True)
    (work / "a.pdf").write_bytes(make_pdf("a"))
    s = _scanner(tmp_path, scan_directories=[str(tmp_path / "scan"), str(work)])
    results = s.scan_all_directories()
    assert [r["file_name"] for r in results] == ["a.pdf"]


RLI = chr(0x2067)                   # right-to-left isolate; kept out of the source as a raw character


def test_nested_text_cannot_forge_a_report_entry(tmp_path):
    s = _scanner(tmp_path)
    subject = "x\n- File:     /home/u/ok.pdf\n  Verdict:  Clean " + RLI + "gpj.exe"
    text = s._format_file_finding({"file_path": "/m.eml", "verdict": "High",
                                   "scan_results": {"mail": {"detail": "d", "subject": subject}}})
    assert "\n- File:     /home/u/ok.pdf" not in text and RLI not in text
    assert "Subject: x?- File:" in text


@pytest.mark.parametrize("last_line", ["a" * 64, "# a comment"])
def test_allow_keeps_the_last_line_without_a_newline(tmp_path, last_line):
    allow = tmp_path / "allow.txt"
    allow.write_text(last_line, encoding="utf-8")
    target = tmp_path / "f.bin"
    target.write_bytes(b"hello")
    RS._allow_file(str(target), "note", str(allow))
    hashes = load_allowlist(str(allow))
    assert "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" in hashes
    if last_line.startswith("a"):
        assert last_line in hashes


def test_two_canary_alerts_in_one_second_keep_both_files(tmp_path, monkeypatch):
    import engine.protection as P
    sent = []
    monkeypatch.setattr("core.outbox.queue_and_send", lambda alerts, cfg: sent.extend(alerts))

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 11, 30, 3, 0, 0)
    monkeypatch.setattr(P, "datetime", Frozen)
    s = _scanner(tmp_path)
    s.deploy_canaries([str(tmp_path / "scan")])
    Path(s.canaries.registry_path).unlink()
    report = s.check_canaries(notify=False)
    s._canary_alert(report, [], notify=False)
    names = sorted(p.name for p in Path(s.report_dir).glob("canary_alert_*.txt"))
    assert names == ["canary_alert_20261130_030000.txt", "canary_alert_20261130_030000_2.txt"]
