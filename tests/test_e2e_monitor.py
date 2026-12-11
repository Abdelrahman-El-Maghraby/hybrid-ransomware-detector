"""A3 end-to-end: the folder monitor in the background service (Stage 2 part
2.14), through `RansomwareScanner.py --background` in a child process with a
temporary home and `WATCH_DIRS` a temporary folder. See tests/e2e_support.py for
the isolation.

One service run, steps in order: a new file is scanned once; a touch with no
change is not scanned again; a rename is scanned under its new name; a content
change is scanned again; a file written in parts is scanned once, whole; a `.tmp`
file is not scanned; SIGTERM stops the service."""

import os
import subprocess
import sys
import time

import pytest

from tests.e2e_support import SCANNER, child_env, needs_no_env_file, read_jsonl, schema_errors

pytestmark = needs_no_env_file

NOTE = ("All your files have been encrypted! Send 0.5 bitcoin to our wallet to "
        "decrypt.\n")                                  # inert text (corpus notes.txt)
SETTLE = 1                                             # WATCH_SETTLE_SECONDS
QUIET = SETTLE + 5                                     # long enough to see no scan


def _records(jsonl):
    return read_jsonl(jsonl) if jsonl.exists() else []


def _wait_for(jsonl, count, log, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        records = _records(jsonl)
        if len(records) >= count:
            return records
        time.sleep(0.5)
    pytest.fail(f"expected {count} scan record(s), got {len(_records(jsonl))}:\n"
                + log.read_text(encoding="utf-8", errors="replace")[-3000:])


def _quiet(jsonl, count):
    time.sleep(QUIET)
    records = _records(jsonl)
    assert len(records) == count, [r["file_name"] for r in records]
    return records


def test_the_background_monitor_scans_new_and_changed_files_once(tmp_path):
    watch, jsonl, log = tmp_path / "watch", tmp_path / "out.jsonl", tmp_path / "service.log"
    watch.mkdir()
    env = child_env(tmp_path / "home", WATCH_DIRS=str(watch), WATCH_SETTLE_SECONDS=str(SETTLE),
                    JSONL_PATH=str(jsonl), FILE_EXTENSIONS=".txt,.pdf", CACHE_ENABLED="false",
                    SCAN_DIRECTORIES=str(tmp_path / "no-scheduled-folder"))
    with open(log, "w", encoding="utf-8") as out:
        proc = subprocess.Popen([sys.executable, str(SCANNER), "--background"], cwd=tmp_path,
                                env=env, stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 90
        while "Monitoring 1 folder(s)" not in log.read_text(encoding="utf-8", errors="replace"):
            assert proc.poll() is None, log.read_text(encoding="utf-8", errors="replace")
            assert time.monotonic() < deadline, "the monitor did not start"
            time.sleep(0.5)

        note = watch / "note.txt"
        note.write_text(NOTE)
        (watch / "draft.tmp").write_text(NOTE)                        # not a watched type
        [first] = _wait_for(jsonl, 1, log)
        assert first["file_name"] == "note.txt" and first["verdict"] == "Medium"
        _quiet(jsonl, 1)                                              # once only

        os.utime(note)                                                # touch, no change
        _quiet(jsonl, 1)

        renamed = watch / "renamed.txt"
        note.rename(renamed)
        records = _wait_for(jsonl, 2, log)
        assert records[1]["file_name"] == "renamed.txt"

        renamed.write_text("a calm, ordinary note\n")                  # content changed
        records = _wait_for(jsonl, 3, log)
        assert records[2]["file_name"] == "renamed.txt" and records[2]["verdict"] == "Clean"

        parts = watch / "parts.txt"                                   # written in 3 parts
        with open(parts, "w", encoding="utf-8") as f:
            for _ in range(3):
                f.write(NOTE * 200)
                f.flush()
                time.sleep(SETTLE / 4)
        records = _wait_for(jsonl, 4, log)
        assert records[3]["file_name"] == "parts.txt"
        assert records[3]["file_size"] == parts.stat().st_size        # the whole file
        records = _quiet(jsonl, 4)
        assert "draft.tmp" not in {r["file_name"] for r in records}
        assert schema_errors(records) == []
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
    if os.name == "posix":                                            # CR-19: a clean stop
        assert "stopped by the service manager (SIGTERM)" in log.read_text(
            encoding="utf-8", errors="replace")
