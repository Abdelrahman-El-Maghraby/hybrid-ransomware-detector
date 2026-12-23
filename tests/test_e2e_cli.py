"""A3 end-to-end: the CLI basics and the quarantine commands (Stage 2 parts 2.1 and
2.11), through `RansomwareScanner.py` in a child process with a temporary home.
See tests/e2e_support.py for the isolation."""

import hashlib
import json
import os
import re
import shutil

import pytest

from engine.config import ENGINE_VERSION as VERSION
from tests.e2e_support import (
    app_dir,
    indicators,
    needs_no_env_file,
    output,
    read_jsonl,
    run_cli,
    schema_errors,
)
from tests.test_regression_corpus import EXPECTED, build_corpus

pytestmark = needs_no_env_file

PASSPHRASE = "e2e-test-passphrase-only"          # a test value, not a secret


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    return build_corpus(tmp_path_factory.mktemp("e2e_cli") / "corpus")


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_version_and_capabilities(tmp_path):
    home = tmp_path / "home"
    run = run_cli(tmp_path, home, "--version")
    assert run.returncode == 0 and run.stdout.strip().endswith(VERSION), output(run)
    run = run_cli(tmp_path, home, "--capabilities")
    assert run.returncode == 0, output(run)
    caps = json.loads(run.stdout)
    assert caps["engine_version"] == VERSION and caps["profile"] == "standard"
    layers = caps["layers"]
    assert len(layers) == 23
    # No key, URL or LLM is configured, so the outside services are off, each with
    # its reason; the local layers that need nothing outside are up.
    for name in ("llm", "virustotal", "sandbox"):
        assert layers[name]["state"] != "up" and layers[name]["detail"], (name, layers[name])
    for name in ("hashes", "allowlist", "yara", "integrity", "pe", "script", "shortcut", "mail", "archive"):
        assert layers[name]["state"] == "up", (name, layers[name])


@pytest.mark.parametrize("name", ["notes.txt", "setup.exe", "parcel.zip", "lure.eml"])
def test_scan_file_gives_the_corpus_result_and_a_valid_record(tmp_path, corpus, name):
    home, jsonl = tmp_path / "home", tmp_path / "out.jsonl"
    run = run_cli(tmp_path, home, "--scan-file", str(corpus / name), "--jsonl", str(jsonl))
    assert run.returncode == 0, output(run)
    [record] = read_jsonl(jsonl)
    verdict, risk, expected = EXPECTED[name]
    assert (record["verdict"], record["risk_score"], indicators(record)) == (
        verdict, risk, expected)
    assert record["file_name"] == name
    assert schema_errors([record]) == []
    assert verdict in run.stdout
    reports = list((app_dir(home) / "scan_reports").glob("*.json"))
    assert len(reports) == 1                                     # the JSON report is written


def test_scan_file_on_benign_inputs_is_clean_without_layer_errors(tmp_path):
    home, jsonl = tmp_path / "home", tmp_path / "out.jsonl"
    page = tmp_path / "page.html"
    page.write_text("<!doctype html><html><body><p>Opening hours: 9 to 5.</p></body></html>")
    run = run_cli(tmp_path, home, "--scan-file", str(page), "--jsonl", str(jsonl))
    assert run.returncode == 0, output(run)
    [record] = read_jsonl(jsonl)
    assert record["verdict"] == "Clean" and record["scan_status"] == "complete", record
    assert not record["scan_results"].get("layer_errors")
    assert schema_errors([record]) == []


def test_quarantine_list_restore_and_a_damaged_vault_file(tmp_path):
    home = tmp_path / "home"
    target = tmp_path / "note1.txt"
    target.write_text("All your files have been encrypted! (inert test text)")
    digest = _sha256(target)

    run = run_cli(tmp_path, home, "--quarantine", str(target))
    assert run.returncode == 0 and not target.exists(), output(run)
    item_id = re.search(r"--restore ([0-9a-f]+)", run.stdout).group(1)
    vault = app_dir(home) / "quarantine"
    stored = (vault / f"{item_id}.quar").read_bytes()
    assert stored.startswith(b"HRDQV1") and b"encrypted!" not in stored
    meta = json.loads((vault / f"{item_id}.json").read_text())
    assert meta["sha256"] == digest
    if os.name == "posix":
        key = app_dir(home) / "keystore" / "quarantine.key"
        for path in (key, vault / f"{item_id}.quar"):
            assert path.stat().st_mode & 0o077 == 0, path              # private files

    run = run_cli(tmp_path, home, "--list-quarantine")
    assert run.returncode == 0 and item_id in run.stdout and "note1.txt" in run.stdout

    # A new file at the original path is kept; the item is restored beside it.
    target.write_text("a newer file")
    run = run_cli(tmp_path, home, "--restore", item_id)
    assert run.returncode == 0, output(run)
    assert target.read_text() == "a newer file"
    [beside] = tmp_path.glob(f"note1.txt.restored-{item_id}*")
    assert _sha256(beside) == digest

    # A second item with one bit flipped in its vault file is refused.
    other = tmp_path / "note2.txt"
    other.write_text("second inert note")
    run = run_cli(tmp_path, home, "--quarantine", str(other))
    other_id = re.search(r"--restore ([0-9a-f]+)", run.stdout).group(1)
    quar = vault / f"{other_id}.quar"
    data = bytearray(quar.read_bytes())
    data[-1] ^= 0x01
    quar.write_bytes(bytes(data))
    run = run_cli(tmp_path, home, "--restore", other_id)
    assert run.returncode == 1 and not other.exists(), output(run)
    assert "authentication failed" in (run.stdout + run.stderr).lower()

    run = run_cli(tmp_path, home, "--restore", "0123456789ab")
    assert run.returncode == 1, output(run)


def test_a_key_backup_moves_an_item_to_another_home(tmp_path):
    home_a, home_b = tmp_path / "a", tmp_path / "b"
    target = tmp_path / "invoice.txt"
    target.write_text("inert invoice text")
    digest = _sha256(target)
    run = run_cli(tmp_path, home_a, "--quarantine", str(target))
    item_id = re.search(r"--restore ([0-9a-f]+)", run.stdout).group(1)

    backup = tmp_path / "key.backup"
    run = run_cli(tmp_path, home_a, "--export-key", str(backup), HRD_KEY_PASSPHRASE="short")
    assert run.returncode == 1 and not backup.exists(), output(run)
    run = run_cli(tmp_path, home_a, "--export-key", str(backup), HRD_KEY_PASSPHRASE=PASSPHRASE)
    assert run.returncode == 0 and backup.read_bytes().startswith(b"HRDQK1"), output(run)
    raw_key = (app_dir(home_a) / "keystore" / "quarantine.key").read_bytes()
    assert raw_key not in backup.read_bytes()
    if os.name == "posix":
        assert backup.stat().st_mode & 0o077 == 0

    # Machine B: the vault files copied over, then the key imported.
    vault_b = app_dir(home_b) / "quarantine"
    vault_b.mkdir(parents=True)
    for path in (app_dir(home_a) / "quarantine").glob(f"{item_id}.*"):
        shutil.copy2(path, vault_b / path.name)
    run = run_cli(tmp_path, home_b, "--import-key", str(backup),
                  HRD_KEY_PASSPHRASE="a-wrong-passphrase")
    assert run.returncode == 1, output(run)
    assert "wrong passphrase" in (run.stdout + run.stderr).lower()
    run = run_cli(tmp_path, home_b, "--import-key", str(backup), HRD_KEY_PASSPHRASE=PASSPHRASE)
    assert run.returncode == 0, output(run)
    out = tmp_path / "restored.txt"
    run = run_cli(tmp_path, home_b, "--restore", item_id, "--restore-to", str(out))
    assert run.returncode == 0 and _sha256(out) == digest, output(run)


def test_quarantine_of_a_missing_file_exits_1(tmp_path):
    run = run_cli(tmp_path, tmp_path / "home", "--quarantine", str(tmp_path / "missing.txt"))
    assert run.returncode == 1, output(run)
