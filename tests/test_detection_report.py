"""tools/detection_report.py: the harness that measures the file layer against
simulated intermittent encryption. Everything runs on generated files in
pytest's temporary folder; the simulator only XORs copies with random bytes."""

from __future__ import annotations

import csv
import random
from pathlib import Path

import pytest

pytest.importorskip("PIL.Image")

from tools import detection_report as dr


def test_damage_keeps_the_head_and_changes_only_the_spans():
    data = bytes(range(256)) * 64
    out = dr.damage(data, dr.PATTERNS["16k_every_64k"](len(data)), random.Random(0))
    assert out[:dr.KEEP] == data[:dr.KEEP]
    assert out[dr.KEEP:dr.KEEP + 16384] != data[dr.KEEP:dr.KEEP + 16384]
    assert len(out) == len(data)


def test_patterns_stay_inside_the_file():
    for name, spans in dr.PATTERNS.items():
        for n in (5_200, 70_000, 3_000_000):
            for a, b in spans(n):
                assert 0 <= a < n and b > a, name     # damage() clips b to n
                if name != "full":
                    assert a >= dr.KEEP, name


def test_a_generated_run_writes_the_report_and_passes_its_gates(tmp_path: Path):
    out = tmp_path / "report"
    code = dr.main(["--generate", "2", "--out", str(out), "--patterns", "full,rest_after_4k",
                    "--fail-on-false-positive", "--min-rate", "rest_after_4k=1",
                    "--min-rate", "full=1"])
    assert code == 0
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "| **all** |" in summary and "0 of " in summary
    with open(out / "results.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert {r["pattern"] for r in rows} == {"untouched", "full", "rest_after_4k"}
    assert {r["format"] for r in rows} >= {"text", "office", "zip", "pdf", "png", "jpeg"}


def test_the_gates_fail_on_a_false_positive_or_a_low_rate():
    rows = [{"pattern": "untouched", "flagged": True},
            {"pattern": "rest_after_4k", "flagged": False},
            {"pattern": "rest_after_4k", "flagged": True}]
    assert dr.gate(rows, {}, fail_on_false_positive=True) == 1
    assert dr.gate(rows, {"rest_after_4k": 0.9}, fail_on_false_positive=False) == 1
    assert dr.gate(rows, {"rest_after_4k": 0.5}, fail_on_false_positive=False) == 0


def test_unknown_patterns_and_missing_sources_are_refused(tmp_path: Path):
    with pytest.raises(SystemExit):
        dr.main(["--generate", "1", "--out", str(tmp_path), "--patterns", "nope"])
    with pytest.raises(SystemExit):
        dr.main(["--out", str(tmp_path)])
    with pytest.raises(SystemExit):
        dr.main(["--generate", "1", "--out", str(tmp_path), "--patterns", "full",
                 "--min-rate", "rest_after_4k=1"])
