"""A1 (part 5.7): engine/scanner.py paths the other tests leave out.

The local hash database loader, directory walks that fail, and the in-process
scan loop's cancel, error and callback handling. Every input is a synthetic file
in a temporary folder; the "malicious" hash is the MD5 of an inert text file the
test writes itself. Scans run in this process (isolate_scans off) so that no
worker is started."""

import hashlib
import logging
import threading

import RansomwareScanner as RS
from tests.test_scanner_integration import _config


def _scanner(tmp_path, **overrides):
    return RS.RansomwareScanner(_config(tmp_path, isolate_scans=False, **overrides))


def _write_db(path, rows):
    path.write_text("FileName,md5Hash,Benign\n" + "".join(f"{r}\n" for r in rows),
                    encoding="utf-8")


# ----------------------------------------------------------- hash database

def test_hash_database_keeps_only_rows_flagged_not_benign(tmp_path):
    _write_db(tmp_path / "db.csv", [
        "a.exe, AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ,0",       # case and spaces normalised
        "b.exe,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,False",
        "c.exe,cccccccccccccccccccccccccccccccc, no ",
        "d.exe,dddddddddddddddddddddddddddddddd,N",
        "e.txt,eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee,1",           # benign
        "f.txt,ffffffffffffffffffffffffffffffff,true",
        "g.exe,,0",                                           # no hash: skipped
        "h.exe,99999999999999999999999999999999,",            # no flag: not malicious
    ])
    scanner = _scanner(tmp_path)
    assert scanner.hash_database == {c * 32 for c in "abcd"}


def test_hash_lookup_is_case_insensitive_and_ignores_an_empty_hash(tmp_path):
    inert = tmp_path / "scan" / "note.txt"
    inert.parent.mkdir(exist_ok=True)
    inert.write_text("an inert test file\n", encoding="utf-8")
    md5 = hashlib.md5(inert.read_bytes(), usedforsecurity=False).hexdigest()
    _write_db(tmp_path / "db.csv", [f"note.txt,{md5.upper()},0"])
    scanner = _scanner(tmp_path)
    assert scanner.calculate_hashes(str(inert))["md5"] == md5
    found, detail = scanner.check_hash_in_database(md5.upper())
    assert found and "local hash database" in detail["reason"]
    assert scanner.check_hash_in_database("") == (False, {})
    assert scanner.check_hash_in_database("0" * 32) == (False, {})


def test_an_unreadable_hash_database_loads_as_empty(tmp_path, caplog):
    (tmp_path / "db.csv").mkdir()                         # a folder: open() fails
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        scanner = _scanner(tmp_path)
    assert scanner.hash_database == set()
    assert "Error loading malware database" in caplog.text


def test_hashing_a_file_that_cannot_be_read_returns_empty_hashes(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path)
    target = tmp_path / "scan" / "x.txt"
    target.write_text("x", encoding="utf-8")

    def broken(_path):
        raise OSError("read error")
    monkeypatch.setattr("engine.scanner.open_regular", broken)
    assert scanner.calculate_hashes(str(target)) == {"md5": "", "sha256": ""}


# ------------------------------------------------------------ folder walks

def test_a_folder_that_cannot_be_listed_is_reported(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path)

    def walk(directory, onerror=None):
        onerror(PermissionError(13, "Permission denied", str(tmp_path / "scan" / "locked")))
        return iter(())
    monkeypatch.setattr("engine.scanner.os.walk", walk)
    impact = scanner._new_impact([str(tmp_path / "scan")])
    assert scanner._collect_target_files(str(tmp_path / "scan"), impact) == []
    assert impact["folders_not_read"] == [
        {"path": str(tmp_path / "scan" / "locked"), "reason": "Permission denied"}]


def test_an_error_during_the_walk_keeps_the_files_found_so_far(tmp_path, monkeypatch, caplog):
    scanner = _scanner(tmp_path, file_extensions=[".txt"])
    folder = str(tmp_path / "scan")

    def walk(directory, onerror=None):
        yield folder, [], ["first.txt"]
        raise RuntimeError("the walk broke")
    monkeypatch.setattr("engine.scanner.os.walk", walk)
    monkeypatch.setattr("engine.scanner.is_regular_file", lambda _p: True)
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        targets = scanner._collect_target_files(folder)
    assert targets == [str(tmp_path / "scan" / "first.txt")]
    assert "Error walking directory" in caplog.text


def test_a_missing_configured_folder_is_listed_as_not_read(tmp_path):
    missing = str(tmp_path / "gone")
    scanner = _scanner(tmp_path, scan_directories=[str(tmp_path / "scan"), missing],
                       file_extensions=[".txt"])
    (tmp_path / "scan" / "a.txt").write_text("plain text\n", encoding="utf-8")
    results = scanner.scan_all_directories()
    assert [r["file_path"] for r in results] == [str(tmp_path / "scan" / "a.txt")]
    assert {"path": missing, "reason": "does not exist"} in scanner.last_impact["folders_not_read"]


# ------------------------------------------------------- in-process scan loop

def _files(tmp_path, n):
    paths = []
    for i in range(n):
        p = tmp_path / "scan" / f"f{i}.txt"
        p.write_text(f"plain text {i}\n", encoding="utf-8")
        paths.append(str(p))
    return paths


def test_cancel_stops_the_in_process_loop_between_files(tmp_path):
    scanner = _scanner(tmp_path)
    paths = _files(tmp_path, 3)
    cancel = threading.Event()
    seen = []

    def progress(done, total, path, result):
        seen.append((done, total, path))
        cancel.set()                                       # stop after the first file
    results = scanner._scan_targets(paths, progress, cancel)
    assert [r["file_path"] for r in results] == paths[:1]
    assert seen == [(1, 3, paths[0])]


def test_a_file_whose_scan_raises_gets_a_failed_result(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path)
    paths = _files(tmp_path, 2)
    real = scanner.scan_file

    def scan_file(path):
        if path == paths[0]:
            raise RuntimeError("vanished")
        return real(path)
    monkeypatch.setattr(scanner, "scan_file", scan_file)
    results = scanner._scan_targets(paths)
    assert [r["file_path"] for r in results] == paths
    assert results[0]["scan_status"] == "failed"
    assert "RuntimeError: vanished" in str(results[0])
    assert results[1]["scan_status"] != "failed"


def test_quarantine_and_callback_errors_do_not_stop_the_scan(tmp_path, monkeypatch, caplog):
    scanner = _scanner(tmp_path)
    paths = _files(tmp_path, 2)

    def quarantine(_result):
        raise OSError("vault full")

    def progress(*_args):
        raise ValueError("GUI went away")
    monkeypatch.setattr(scanner, "_maybe_auto_quarantine", quarantine)
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        results = scanner._scan_targets(paths, progress)
    assert len(results) == 2
    assert caplog.text.count("Auto-quarantine failed") == 2
    assert caplog.text.count("Progress callback error") == 2


# ---------------------------------------------------------------- mailbox

def test_scan_mailbox_with_no_new_messages(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path, imap_folder="Reports")
    delivered = []

    class Run:
        results = []

    class FakeMailbox:
        def __init__(self, owner, settings):
            assert owner is scanner

        def run(self):
            return Run()
    monkeypatch.setattr("core.mailbox.MailboxScanner", FakeMailbox)
    monkeypatch.setattr("core.mailbox.ImapSettings.from_config", staticmethod(lambda cfg: None))
    monkeypatch.setattr("core.outputs.deliver", lambda results, cfg: delivered.append(results))
    report, run = scanner.scan_mailbox()
    assert report == "No new messages in Reports."
    assert isinstance(run, Run) and delivered == [[]]


def test_scan_mailbox_safely_logs_instead_of_raising(tmp_path, monkeypatch, caplog):
    scanner = _scanner(tmp_path)

    def broken():
        raise ConnectionError("IMAP server unreachable")
    monkeypatch.setattr(scanner, "scan_mailbox", broken)
    with caplog.at_level(logging.INFO, logger="RansomwareScanner"):
        scanner.scan_mailbox_safely()
    assert "Mailbox check failed: IMAP server unreachable" in caplog.text

    class Run:
        results = [{}, {}]
    monkeypatch.setattr(scanner, "scan_mailbox", lambda: ("report", Run()))
    with caplog.at_level(logging.INFO, logger="RansomwareScanner"):
        scanner.scan_mailbox_safely()
    assert "Mailbox check: 2 new message(s) scanned." in caplog.text


def test_a_missing_hash_database_is_reported_once(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="RansomwareScanner"):
        scanner = _scanner(tmp_path)
    assert scanner.hash_database == set()
    assert caplog.text.count("Malware database not found") == 1
