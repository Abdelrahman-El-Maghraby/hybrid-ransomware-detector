"""A6: the evaluation tooling measures honestly - one file counts once, a file
labelled both ways is left out, a malware family never sits on both sides of the
calibration / test split or of a cross-validation fold, and incomplete scans and
errors are visible. Synthetic files only (nothing here is malware)."""

import csv
import logging
import os
import shutil
from pathlib import Path

import pytest

from tests.helpers import make_pe
from tools import splits as S


@pytest.fixture(autouse=True)
def _logging_restored():
    """I-T1 (owner-approved 2026-11-12): evaluate.main() and _init_worker() run
    in this process here and call logging.disable(CRITICAL), as a pool worker
    should. Without this, every later test in the run had logging switched off."""
    level = logging.root.manager.disable
    yield
    logging.disable(level)


@pytest.fixture(autouse=True)
def _no_memory_limit_on_the_test_process(monkeypatch):
    """_init_worker() applies the worker memory limit; run in this process on
    Linux it set RLIMIT_AS (soft and hard, so it cannot be raised again) on the
    whole test run, and later tests failed with MemoryError. The call itself is
    covered in tests/test_worker_limits.py."""
    from engine import workers
    applied = []
    monkeypatch.setattr(workers, "_limit_memory",
                        lambda megabytes, platform=None: applied.append(megabytes) or "")
    yield applied


def test_split_is_deterministic_and_keeps_families_together():
    rows = [{"sha256": f"{i:064x}", "label": "malicious"} for i in range(400)]
    families = {r["sha256"]: f"fam{i % 20}" for i, r in enumerate(rows)}
    first = {r["sha256"]: r["split"] for r in S.select([dict(r) for r in rows], "all", families)}
    again = {r["sha256"]: r["split"] for r in S.select([dict(r) for r in rows], "all", families)}
    assert first == again
    by_family = {}
    for sha, part in first.items():
        by_family.setdefault(families[sha], set()).add(part)
    assert all(len(parts) == 1 for parts in by_family.values())       # never split
    test = S.select([dict(r) for r in rows], "test", families)
    calib = S.select([dict(r) for r in rows], "calibration", families)
    assert len(test) + len(calib) == 400 and not {r["sha256"] for r in test} & {r["sha256"] for r in calib}


def test_unlabelled_files_are_their_own_group_and_the_share_is_about_right():
    groups = [S.group_of(f"{i:064x}") for i in range(3000)]
    share = sum(S.split_of(g) == "test" for g in groups) / len(groups)
    assert 0.26 < share < 0.34
    assert S.group_of("AB" * 32, "LockBit ") == "family:lockbit"
    assert S.group_of("ab" * 32) == "sha256:" + "ab" * 32


def test_dedupe_counts_once_and_drops_contradictory_labels():
    rows = [{"sha256": "a" * 64, "label": "malicious", "path": "1"},
            {"sha256": "A" * 64, "label": "malicious", "path": "copy"},
            {"sha256": "b" * 64, "label": "malicious"}, {"sha256": "b" * 64, "label": "benign"},
            {"sha256": "", "label": "benign", "path": "unreadable"}]
    keep, duplicates, conflicts = S.dedupe(rows)
    assert duplicates == 1 and conflicts == ["b" * 64]
    assert sorted(r.get("path", "") for r in keep) == ["1", "unreadable"]


def test_folds_never_split_a_group():
    groups = ["family:a"] * 5 + ["family:b"] * 7 + [f"sha256:{i}" for i in range(30)]
    folds = S.group_folds(groups, 5)
    assert len({f for g, f in zip(groups, folds) if g == "family:a"}) == 1
    assert len({f for g, f in zip(groups, folds) if g == "family:b"}) == 1


def test_calibration_cross_validation_is_grouped_by_family(monkeypatch):
    from tools import calibrate_weights as C
    rows = [{"label": "malicious", "sha256": f"{i:064x}", "indicators": {"pe_injection": 40.0}}
            for i in range(30)]
    rows += [{"label": "benign", "sha256": f"{i + 100:064x}", "indicators": {}} for i in range(30)]
    families = {r["sha256"]: ("famA" if i < 15 else "famB") for i, r in enumerate(rows[:30])}
    seen = []
    real = C.score_rows

    def spy(test_rows, weights):
        seen.append({families.get(r["sha256"]) for r in test_rows} - {None})
        return real(test_rows, weights)
    monkeypatch.setattr(C, "score_rows", spy)
    res = C.calibrate(rows, min_support=5, families=families)
    assert res["proposed_cross_validated"] is not None
    folds = seen[1:-1]                     # first: current weights; last: proposed, in sample
    for fam in ("famA", "famB"):
        assert sum(fam in s for s in folds) == 1                    # one fold per family


@pytest.fixture
def folders(tmp_path):
    mal, ben = tmp_path / "malicious", tmp_path / "benign"
    mal.mkdir()
    ben.mkdir()
    pe = make_pe(imports={"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory",
                                           "CreateRemoteThread", "ExitProcess"]})
    (mal / "a.exe").write_bytes(pe)
    (mal / "a-copy.exe").write_bytes(pe)                           # duplicate
    (mal / "both.html").write_text("<p>the same file in both folders</p>")
    shutil.copy(mal / "both.html", ben / "both.html")             # contradictory label
    for i in range(3):
        (ben / f"note{i}.html").write_text(f"<p>quarterly figures {i}</p>")
    return mal, ben


def test_evaluate_end_to_end_reports_dedupe_split_and_completeness(tmp_path, folders):
    from tools import evaluate as E
    mal, ben = folders
    out = tmp_path / "out"
    assert E.main(["--malicious", str(mal), "--benign", str(ben), "--out", str(out),
                   "--jobs", "1", "--timeout", "120"]) == 0
    summary = (out / "summary.md").read_text()
    assert "Duplicates (same SHA-256) counted once: 1" in summary
    assert "labelled both malicious and benign, left out: 1" in summary
    assert "## Scan completeness" in summary and "Split: **all**" in summary
    rows = list(csv.DictReader((out / "results.csv").read_text(encoding="utf-8").splitlines()))
    assert len(rows) == 4 and {r["label"] for r in rows} == {"malicious", "benign"}
    assert all(r["split"] in ("calibration", "test") and r["scan_status"] for r in rows)
    assert not list(out.glob("*.partial.*"))                       # renamed at the end

    only_test = tmp_path / "out-test"
    E.main(["--malicious", str(mal), "--benign", str(ben), "--out", str(only_test),
            "--jobs", "1", "--timeout", "120", "--split", "test"])
    if (only_test / "results.csv").exists():
        test_rows = list(csv.DictReader(
            (only_test / "results.csv").read_text(encoding="utf-8").splitlines()))
        assert all(r["split"] == "test" for r in test_rows)


def test_a_stopped_evaluation_keeps_the_files_it_measured(tmp_path, folders, monkeypatch):
    """results.csv was written after the last scan only, so a stopped run lost every
    row. An earlier run's results.csv stays as it was."""
    from tools import evaluate as E
    mal, ben = folders
    out = tmp_path / "out"
    out.mkdir()
    (out / "results.csv").write_text("an earlier run\n")

    def stopped(files, jobs, timeout, with_vt, with_llm, on_row):
        on_row(dict(files[0], verdict="High", risk=80, reasons="x", seconds=1,
                    scan_status="complete"))
        on_row(dict(files[1], error="timeout after 5s", seconds=5))
        raise KeyboardInterrupt
    monkeypatch.setattr(E, "_init_worker", lambda *_: None)
    monkeypatch.setattr(E, "run", stopped)
    with pytest.raises(KeyboardInterrupt):
        E.main(["--malicious", str(mal), "--benign", str(ben), "--out", str(out)])
    rows = list(csv.DictReader(
        (out / "results.partial.csv").read_text(encoding="utf-8").splitlines()))
    assert [(r["verdict"], r["error"]) for r in rows] == [("High", ""), ("Clean", "timeout after 5s")]
    assert (out / "results.csv").read_text() == "an earlier run\n"


def test_files_recognised_by_content_are_measured(tmp_path):
    """MalwareBazaar names samples <sha256>.<file_type>: .elf, .lnk or no extension
    used to be skipped as unsupported although the engine analyses them by content."""
    from engine.file_types import LNK_MAGIC
    from tools import evaluate as E
    root = tmp_path / "malicious"
    (root / "elf").mkdir(parents=True)
    (root / "elf" / f"{'a' * 64}.elf").write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 57)
    (root / "lnk").mkdir()
    (root / "lnk" / "invoice.lnk").write_bytes(LNK_MAGIC + b"\0" * 68)
    (root / "pe").mkdir()
    (root / "pe" / "no_extension").write_bytes(make_pe(imports={"kernel32.dll": ["ExitProcess"]}))
    (root / "other").mkdir()
    (root / "other" / "notes.xyz").write_text("plain text")
    (root / "other" / "doc.pdf").write_bytes(b"%PDF-1.4\n")
    files = {Path(f["path"]).name: f for f in E.collect([str(root)], "malicious", {".pdf"})}
    assert files[f"{'a' * 64}.elf"]["supported"] and files[f"{'a' * 64}.elf"]["by_content"] == "elf"
    assert files["invoice.lnk"]["by_content"] == "lnk" and files["invoice.lnk"]["supported"]
    assert files["no_extension"]["by_content"] == "exe" and files["no_extension"]["ext"] == "(none)"
    assert not files["notes.xyz"]["supported"] and files["notes.xyz"]["by_content"] == ""
    assert files["doc.pdf"]["supported"] and files["doc.pdf"]["by_content"] == ""     # by extension
    import argparse
    rows = [dict(f, verdict="High", risk=60, reasons="", seconds=0.1, scan_status="complete",
                 family="")
            for f in files.values() if f["supported"]]
    args = argparse.Namespace(alert="Medium", with_vt=False, with_llm=False, prep={})
    out = tmp_path / "out"
    out.mkdir()
    text = E.summarise(rows, [files["notes.xyz"]], out, args)
    assert "Recognised by content, extension not in the scanner's list: 3" in text
    assert ".elf (elf) 1" in text and "Unsupported extensions skipped: 1" in text


def test_both_tools_measure_the_files_a_folder_scan_takes(tmp_path, monkeypatch):
    """The weights were fitted on files the evaluation leaves out (any `.bin`, any file
    without an extension) and never on a picture, which it measures."""
    from types import SimpleNamespace

    from engine.config import SUPPORTED_EXTENSIONS
    from tools import calibrate_weights as CW
    from tools import evaluate as E
    program = make_pe(imports={"kernel32.dll": ["ExitProcess"]})
    for name, data in {"a.pdf": b"%PDF-1.4\n", "b.lnk": b"x", "photo.png": b"x", "c.bin": program,
                       ("d" * 64): program, "LICENSE": b"Text.\n", "data.bin": b"\0" * 64,
                       "notes.xyz": b"Text.\n"}.items():
        (tmp_path / name).write_bytes(data)
    taken = {"a.pdf", "b.lnk", "photo.png", "c.bin", "d" * 64}
    measured = E.collect([str(tmp_path)], "benign", SUPPORTED_EXTENSIONS)
    assert {Path(f["path"]).name for f in measured if f["supported"]} == taken
    scanned = []
    monkeypatch.setattr(CW, "_scanner", lambda: SimpleNamespace(
        file_extensions=[".pdf"], scan_one=lambda path: scanned.append(Path(path).name) or {}))
    CW.scan_folders([], [tmp_path])
    assert set(scanned) == taken


def test_errored_files_are_not_counted_as_clean(tmp_path):
    """I-x: an errored or timed-out file got verdict "Clean" for the per-verdict
    table, so a timeout on a malicious sample looked like a clean miss."""
    import argparse

    from tools import evaluate as E
    base = {"ext": ".pdf", "by_content": "", "family": "", "split": "test", "folder": "x",
            "group": "x", "supported": True}
    rows = [dict(base, label="malicious", path="/m/a.pdf", verdict="High", risk=80,
                 reasons="", seconds=1, scan_status="complete"),
            dict(base, label="malicious", path="/m/b.pdf", error="timeout after 5s", seconds=5)]
    args = argparse.Namespace(alert="Medium", with_vt=False, with_llm=False, prep={})
    out = tmp_path / "out"
    out.mkdir()
    text = E.summarise(rows, [], out, args)
    table = text[text.index("| Clean |"):].splitlines()
    assert table[0].startswith("| Clean | 0 |")
    assert any(line.startswith("| Error | 1 |") for line in text.splitlines())


def test_the_tools_never_submit_to_a_sandbox(monkeypatch):
    """L-C4: evaluate.py and calibrate_weights.py had switches for VirusTotal and
    the LLM but none for the sandbox, so a configured SANDBOX_URL received every
    evaluation sample."""
    from engine import config
    from tools import calibrate_weights as CW
    from tools import evaluate as E
    monkeypatch.setitem(config.CONFIG, "sandbox_url", "https://sandbox.example.invalid")
    monkeypatch.setitem(config.CONFIG, "sandbox_token", "t")
    for name in ("CACHE_ENABLED", "LLM_PROVIDER", "VIRUSTOTAL_API_KEY", "SANDBOX_URL"):
        monkeypatch.setenv(name, os.environ.get(name, ""))   # restored after the test
    monkeypatch.setattr(E, "_scanner", None)
    E._init_worker(False, False)                          # builds the pool worker's scanner
    assert E._scanner.sandbox is None
    assert CW._scanner().sandbox is None


def _summary_rows():
    base = {"ext": ".exe", "by_content": "", "split": "test", "group": "x",
            "supported": True, "seconds": 1, "reasons": ""}
    rows = [dict(base, label="malicious", path=f"/m/l{i}.exe", family="lockbit",
                 verdict="High", risk=80, scan_status="complete") for i in range(6)]
    rows += [dict(base, label="malicious", path="/m/c.exe", family="conti", verdict="Clean",
                  risk=0, scan_status="complete"),
             dict(base, label="malicious", path="/m/u1.exe", family="unlabelled",
                  verdict="Medium", risk=45, scan_status="partial"),
             dict(base, label="malicious", path="/m/u2.exe", family="unlabelled",
                  verdict="Clean", risk=0, scan_status="complete"),
             dict(base, label="benign", path="/b/a.exe", family="", verdict="Medium",
                  risk=40, scan_status="partial"),
             dict(base, label="benign", path="/b/b.exe", family="", verdict="Clean",
                  risk=0, scan_status="complete")]
    return rows


def test_summary_reports_rates_on_complete_scans_and_label_coverage(tmp_path):
    """Item 1 (evaluation): a partial scan's verdict can move a rate either way, an
    unlabelled malicious file is its own split group (related variants can sit on
    both sides), and one family can dominate the rate. The summary now shows all
    three instead of leaving them to be worked out from results.csv."""
    import argparse

    from tools import evaluate as E
    args = argparse.Namespace(alert="Medium", with_vt=False, with_llm=False,
                              prep={"duplicates": 0, "conflicts": [], "split": "test"})
    text = E.summarise(_summary_rows(), [], tmp_path, args)
    complete = text[text.index("## Rates on complete scans only"):]
    # malicious complete: 6 High lockbit + conti Clean + u2 Clean -> 6/8 at Medium
    assert "| Medium | 75.0% (6/8) | 0.00% (0/1) |" in complete
    assert "Incomplete scans left out here: 1 malicious, 1 benign" in complete
    labels = text[text.index("## Family labels and split leakage"):]
    assert "Malicious files without a family label: 2 of 9 (22%)" in labels
    assert "lockbit: 6 of 9 (67%)" in labels           # above the 15% guideline
    assert "conti" not in labels.split("## ")[1].split("above")[1]
