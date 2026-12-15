"""A1 (part 5.7): coverage counts the code that runs inside scan workers. Workers
start with "spawn", so coverage.py measures them only with the multiprocessing
concurrency setting and parallel data files merged after the run. This stops a
later edit from quietly dropping worker code from the coverage figure."""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

if sys.version_info >= (3, 11):
    import tomllib
else:                                    # pragma: no cover - Python 3.9 and 3.10
    tomllib = None


def _coverage_run():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if tomllib is not None:
        return tomllib.loads(text)["tool"]["coverage"]["run"]
    import re
    block = re.search(r"\[tool\.coverage\.run\](.*?)\n\[", text, re.S).group(1)
    out = {}
    for line in block.splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line:
            key, value = (part.strip() for part in line.split("=", 1))
            out[key] = yaml.safe_load(value)
    return out


def test_coverage_measures_spawned_workers_and_threads():
    run = _coverage_run()
    assert "multiprocessing" in run["concurrency"]
    # coverage.py traces threads only when "thread" is listed next to another value
    assert "thread" in run["concurrency"]
    assert run["parallel"] is True
    assert run["sigterm"] is True
    assert run["source"] == ["engine", "detectors", "core", "api"]
    # with the C tracer a worker took about 12 s to start instead of 2 s, and the
    # wall-clock bounds of the worker tests failed (part 5.7)
    assert run["core"] == "sysmon"
    assert "no-sysmon" in run["disable_warnings"]


def test_ci_coverage_job_combines_worker_data_before_the_gate():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "quality.yml").read_text(encoding="utf-8"))
    steps = {s.get("name", ""): s for s in wf["jobs"]["coverage"]["steps"]}
    # the gate's percentage is in the step name and rises over time (#131: 93 %)
    tests = next(s for name, s in steps.items() if name.startswith("Tests with coverage gate"))
    assert tests["env"]["COVERAGE_FILE"] == "${{ github.workspace }}/.coverage"
    assert "--cov" in tests["run"]
    gate = steps["Combine main-process and worker coverage, report and gate (A1)"]
    assert gate["if"] == "always()"
    assert gate["env"]["COVERAGE_FILE"] == tests["env"]["COVERAGE_FILE"]
    lines = [line.strip() for line in gate["run"].splitlines() if line.strip()]
    assert "coverage combine --append" in lines[0]
    assert lines[1].startswith("python -m coverage report")
    assert lines[2] == "python -m coverage xml"
    order = [s.get("name") or s.get("with", {}).get("name") for s in wf["jobs"]["coverage"]["steps"]]
    # the uploaded XML is the combined one
    assert order.index("Combine main-process and worker coverage, report and gate (A1)") \
        < order.index("coverage-xml")


def test_ci_coverage_job_drops_damaged_worker_data_before_combining():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "quality.yml").read_text(encoding="utf-8"))
    names = [s.get("name") for s in wf["jobs"]["coverage"]["steps"]]
    drop = names.index("Drop damaged worker coverage files (A1)")
    step = wf["jobs"]["coverage"]["steps"][drop]
    assert step["if"] == "always()"
    assert step["run"].strip() == "python -m tools.drop_damaged_coverage"
    assert drop < names.index("Combine main-process and worker coverage, report and gate (A1)")


def test_drop_damaged_coverage_keeps_good_files(tmp_path):
    import pytest

    coverage = pytest.importorskip("coverage")
    from tools.drop_damaged_coverage import drop_damaged

    good = coverage.CoverageData(basename=str(tmp_path / ".coverage.host.1.good"))
    good.add_lines({str(tmp_path / "m.py"): [1, 2]})
    good.write()
    (tmp_path / ".coverage.host.2.bad").write_bytes(b"not a database" * 300)
    (tmp_path / ".coverage.host.3.empty").write_bytes(b"")
    (tmp_path / ".coverage").write_bytes(b"main data is never touched")

    dropped = drop_damaged(tmp_path)

    assert ".coverage.host.2.bad" in dropped
    assert ".coverage.host.1.good" not in dropped
    assert (tmp_path / ".coverage.host.1.good").exists()
    assert not (tmp_path / ".coverage.host.2.bad").exists()
    assert (tmp_path / ".coverage").read_bytes() == b"main data is never touched"
