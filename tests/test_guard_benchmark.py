"""tools/guard_benchmark.py: a short run produces the full report, ordinary
office work trips nothing, and the encryption simulator is stopped. Throwaway
files in new temporary folders only; only the simulator may be stopped."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import guard_benchmark as B  # noqa: E402


def test_memory_reading_works_here():
    rss = B.rss_bytes()
    assert (rss["now"] or rss["peak"] or 0) > 10 * 1048576


def test_a_short_benchmark_reports_every_phase(tmp_path, capsys):
    out = tmp_path / "bench.json"
    # 300 documents: the simulator runs long enough for the best-effort source
    # to see it on a busy runner (with 80 it once finished first on Linux)
    assert B.main(["--source", "watchdog", "--files", "300", "--runs", "1",
                   "--idle-seconds", "0.5", "--load-seconds", "2", "--load-rate", "20",
                   "--json", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["idle"]["source"] == "watchdog"
    assert report["idle"]["cpu_percent_of_one_core"] is not None
    load = report["load"]
    # the workload ran; how many files fit in 2 s depends on the runner (a
    # Windows Python 3.9 runner wrote 7, most write about 40)
    assert load["files_written"] > 0 and not load["workload_error"]
    assert load["false_trips"] == 0, "ordinary office work tripped the guard"
    detect = report["detect"]
    assert detect["stopped"] == 1, detect["runs"]
    run = detect["runs"][0]
    assert run["encrypted_before_stop"] < 300
    assert 0 <= run["seconds_first_encrypted_file_to_stop"] < 30
    assert "Runtime protection benchmark (watchdog source" in capsys.readouterr().out
