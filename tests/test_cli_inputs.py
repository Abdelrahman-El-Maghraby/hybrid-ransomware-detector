"""L-C1 and L-C2 (checks 13 and the --scan-file probe).

L-C1: --import-database copied the file over the working database before
checking its header, then printed "Successfully imported" and exited 0 for a
file without the required columns. Now nothing is replaced unless the header
is valid, and a failed import exits 1.

L-C2: --scan-file with a missing file printed an error and exited 0. It now
exits 1. Exit code 2 keeps its documented meanings (configuration error,
tripped canary, usage error); exit 3 is unchanged."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

import RansomwareScanner as RS
from tests.e2e_support import needs_no_env_file

ROOT = Path(__file__).resolve().parents[1]
GOOD = "FileName,md5Hash,Benign\nevil.docx,0123456789abcdef0123456789abcdef,0\n"


def test_a_bad_header_never_replaces_the_working_database(tmp_path):
    db = tmp_path / "data_file.csv"
    db.write_text(GOOD)
    bad = tmp_path / "bad.csv"
    bad.write_text("name,hash\nx,y\n")
    out = RS.import_hash_database(str(bad), str(db))
    assert out["ok"] is False and out["missing_columns"] == ["FileName", "md5Hash", "Benign"]
    assert db.read_text() == GOOD                                 # untouched


def test_a_valid_database_is_imported(tmp_path):
    src, db = tmp_path / "new.csv", tmp_path / "data_file.csv"
    src.write_text(GOOD)
    out = RS.import_hash_database(str(src), str(db))
    assert out["ok"] and out["entries"] == 1 and db.read_text() == GOOD
    assert not list(tmp_path.glob("*.tmp"))


def _cli(tmp_path, *args):
    # The CLI prints UTF-8 symbols; decode them as UTF-8 here too (Windows would
    # otherwise use its ANSI code page and lose the output).
    env = {**os.environ, "HOME": str(tmp_path / "home"), "USERPROFILE": str(tmp_path / "home"),
           "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, str(ROOT / "RansomwareScanner.py"), *args],
                          cwd=tmp_path, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)


@needs_no_env_file
def test_cli_failed_import_and_missing_scan_file_exit_1(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("name,hash\nx,y\n")
    run = _cli(tmp_path, "--import-database", str(bad))
    assert run.returncode == 1 and "Successfully" not in run.stdout, run.stdout[-500:]
    run = _cli(tmp_path, "--import-database", str(tmp_path / "missing.csv"))
    assert run.returncode == 1
    run = _cli(tmp_path, "--scan-file", str(tmp_path / "does-not-exist.pdf"))
    assert run.returncode == 1 and "file not found" in run.stdout


# CR-34 ---------------------------------------------------------------------

def test_cr34_header_only_file_keeps_the_working_database(tmp_path):
    db = tmp_path / "data_file.csv"
    db.write_text(GOOD)
    empty = tmp_path / "empty.csv"
    empty.write_text("FileName,md5Hash,Benign\n")
    out = RS.import_hash_database(str(empty), str(db))
    assert out["ok"] is False and db.read_text() == GOOD
    assert "no valid md5Hash" in out["message"]


def test_cr34_rows_without_a_hash_are_refused_and_counted(tmp_path):
    db = tmp_path / "data_file.csv"
    db.write_text(GOOD)
    junk = tmp_path / "junk.csv"
    junk.write_text("FileName,md5Hash,Benign\na,not-a-hash,0\nb,,1\n")
    out = RS.import_hash_database(str(junk), str(db))
    assert out["ok"] is False and db.read_text() == GOOD
    mixed = tmp_path / "mixed.csv"
    mixed.write_text(GOOD + "c,zz,0\n")
    out = RS.import_hash_database(str(mixed), str(db))
    assert out["ok"] is True and out["entries"] == 1 and out["refused_rows"] == 1
    assert "1 row(s) refused" in out["message"]


def _import_command(monkeypatch, db, source):
    monkeypatch.setitem(RS.CONFIG, "kaggle_database_path", str(db))
    return RS._setup_command(RS._build_parser().parse_args(["--import-database", str(source)]))


def test_cr34_cli_does_not_claim_success_for_a_refused_import(tmp_path, monkeypatch, capsys):
    """It printed "Successfully imported ... Found 0 entries" and exited 0."""
    db = tmp_path / "data_file.csv"
    db.write_text(GOOD)
    junk = tmp_path / "junk.csv"
    junk.write_text("FileName,md5Hash,Benign\na,not-a-hash,0\n")
    with pytest.raises(SystemExit) as stop:
        _import_command(monkeypatch, db, junk)
    out = capsys.readouterr().out
    assert stop.value.code == RS.EXIT_INPUT_ERROR and "Successfully" not in out, out
    assert "no valid md5Hash row (1 row(s) refused)" in out and "was kept" in out
    assert db.read_text() == GOOD


def test_cr34_cli_reports_the_rows_it_refused(tmp_path, monkeypatch, capsys):
    db, mixed = tmp_path / "data_file.csv", tmp_path / "mixed.csv"
    mixed.write_text(GOOD + "c,zz,0\n")
    assert _import_command(monkeypatch, db, mixed) is True
    out = capsys.readouterr().out
    assert "Successfully imported" in out and "Found 1 entries. 1 row(s) refused" in out


@needs_no_env_file
def test_cr34_non_numeric_resume_pid_is_a_usage_error(tmp_path):
    run = _cli(tmp_path, "--resume-pid", "abc")
    assert run.returncode == 2, run.stdout[-500:] + run.stderr[-500:]
    assert "Traceback" not in run.stderr and "--resume-pid" in (run.stdout + run.stderr)


def test_cr34_percent_in_paths_is_escaped_in_startup_entries():
    exe, script = "/opt/100%py/bin/python", "/home/u/50%off/RansomwareScanner.py"
    assert RS._systemd_exec(exe, script) == (
        'ExecStart="/opt/100%%py/bin/python" "/home/u/50%%off/RansomwareScanner.py" --background')
    assert RS._desktop_exec(exe, script) == (
        'Exec="/opt/100%%py/bin/python" "/home/u/50%%off/RansomwareScanner.py" --scan-now')
    assert RS._cron_line(exe, script).startswith(
        '@reboot "/opt/100\\%py/bin/python" "/home/u/50\\%off/RansomwareScanner.py" --background')
    assert RS._systemd_exec("/usr/bin/python3", "") == 'ExecStart="/usr/bin/python3" --background'
