"""A3 end-to-end: the folder scan and its outputs (Stage 2 part 2.2), through
`RansomwareScanner.py --scan-now --jsonl` in a child process with a temporary
home. See tests/e2e_support.py for the isolation."""

import hashlib
import json
import shutil

import pytest

from engine.config import SUPPORTED_EXTENSIONS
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

EXTENSIONS = ",".join(SUPPORTED_EXTENSIONS + [".exe", ".txt"])
ARABIC = "ملاحظات.txt"        # "notes" in Arabic
QUARANTINED = {n for n, (verdict, _, _) in EXPECTED.items() if verdict in ("High", "Critical")}


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    return build_corpus(tmp_path_factory.mktemp("e2e_folder") / "corpus")


def _tree(base, corpus):
    """The corpus spread over three overlapping folders (root, root/a, root/a/b),
    plus an Arabic-named copy of a corpus file and a file the extensions exclude."""
    root = base / "root"
    deep = root / "a" / "b"
    deep.mkdir(parents=True)
    for i, path in enumerate(sorted(corpus.iterdir())):
        shutil.copy2(path, (root, root / "a", deep)[i % 3] / path.name)
    shutil.copy2(corpus / "notes.txt", deep / ARABIC)
    (root / "ignored.bin").write_bytes(b"\0" * 64)
    return root, ";".join(str(d) for d in (root, root / "a", deep))


def _scan_now(tmp_path, home, dirs, **settings):
    jsonl = tmp_path / f"{home.name}.jsonl"
    run = run_cli(tmp_path, home, "--scan-now", "--jsonl", str(jsonl),
                  SCAN_DIRECTORIES=dirs, FILE_EXTENSIONS=EXTENSIONS, CACHE_ENABLED="false",
                  **settings)
    return run, (read_jsonl(jsonl) if jsonl.exists() else [])


def test_each_file_is_scanned_once_with_the_corpus_results(tmp_path, corpus):
    root, dirs = _tree(tmp_path, corpus)
    home = tmp_path / "home"
    run, records = _scan_now(tmp_path, home, dirs)
    assert run.returncode == 0, output(run)

    paths = [r["file_path"] for r in records]
    assert len(paths) == len(set(paths)), "a file was scanned twice"
    by_name = {r["file_name"]: r for r in records}
    assert set(by_name) == set(EXPECTED) | {ARABIC}                # ignored.bin not scanned
    for name, (verdict, risk, expected) in EXPECTED.items():
        r = by_name[name]
        assert (r["verdict"], r["risk_score"], indicators(r)) == (verdict, risk, expected), name
    assert by_name[ARABIC]["verdict"] == by_name["notes.txt"]["verdict"]
    assert schema_errors(records) == []

    reports = app_dir(home) / "scan_reports"
    assert list(reports.glob("*.json")) and list(reports.glob("*.txt"))
    assert not (app_dir(home) / "quarantine").exists() or not any(
        (app_dir(home) / "quarantine").glob("*.quar"))           # quarantine is off by default
    assert all(p.exists() for p in root.rglob("*"))              # nothing moved


def test_auto_quarantine_off_moves_nothing(tmp_path, corpus):
    root, dirs = _tree(tmp_path, corpus)
    before = sorted(p.relative_to(root) for p in root.rglob("*"))
    run, records = _scan_now(tmp_path, tmp_path / "home", dirs, AUTO_QUARANTINE="off")
    assert run.returncode == 0 and records, output(run)
    assert sorted(p.relative_to(root) for p in root.rglob("*")) == before
    vault = app_dir(tmp_path / "home") / "quarantine"
    assert not vault.exists() or not any(vault.glob("*.quar"))


def test_auto_quarantine_high_moves_only_high_and_critical(tmp_path, corpus):
    root, dirs = _tree(tmp_path, corpus)
    home = tmp_path / "home"
    digests = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*")
               if p.is_file()}
    run, records = _scan_now(tmp_path, home, dirs, AUTO_QUARANTINE="high")
    assert run.returncode == 0, output(run)

    left = {p.name for p in root.rglob("*") if p.is_file()}
    assert left.isdisjoint(QUARANTINED)
    assert left == (set(EXPECTED) - QUARANTINED) | {ARABIC, "ignored.bin"}
    moved = {r["file_name"]: r for r in records if r.get("quarantine")}
    assert set(moved) == QUARANTINED
    vault = app_dir(home) / "quarantine"
    metas = [json.loads(p.read_text()) for p in vault.glob("*.json")]
    assert len(metas) == len(QUARANTINED)
    assert {m["sha256"] for m in metas} == {digests[n] for n in QUARANTINED}
    assert schema_errors(records) == []
