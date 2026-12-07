"""The re-run of CI jobs that GitHub never started: .github/ci/rerun_unstarted.py
and .github/workflows/rerun-unstarted.yml. No network: `gh api` is replaced."""

import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("rerun_unstarted", ROOT / ".github/ci/rerun_unstarted.py")
rerun = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rerun)

# The annotation GitHub put on the unstarted macOS jobs (2026-12-07).
NOT_ACQUIRED = "The job was not acquired by Runner of type hosted even after multiple attempts"


def job(id_, name, conclusion, runner="", steps=0):
    return {"id": id_, "name": name, "conclusion": conclusion, "runner_name": runner,
            "steps": [{"name": f"step {i}"} for i in range(steps)]}


def test_a_job_no_runner_picked_up_is_re_run():
    jobs = [job(1, "macos-latest · Python 3.12", "cancelled"),
            job(2, "ubuntu-latest · Python 3.12", "success", "GitHub Actions 7", 14)]
    assert rerun.decide(jobs, {1: [NOT_ACQUIRED]}) == (
        True, "no runner picked up: macos-latest · Python 3.12")


def test_a_failure_that_ran_is_left_for_a_person():
    jobs = [job(1, "macos-latest · Python 3.9", "cancelled"),
            job(2, "windows-latest · Python 3.9", "failure", "GitHub Actions 3", 9)]
    rerun_it, reason = rerun.decide(jobs, {1: [NOT_ACQUIRED]})
    assert not rerun_it and "windows-latest · Python 3.9" in reason


def test_unstarted_jobs_without_githubs_message_are_not_re_run():
    # e.g. cancelled by a person before a runner took them
    assert rerun.decide([job(1, "macos", "cancelled")], {1: ["The operation was canceled."]})[0] is False


def test_other_unstarted_jobs_go_with_the_one_github_could_not_place():
    jobs = [job(1, "macos-latest · Python 3.9", "cancelled"), job(2, "macos-latest · Python 3.12", "cancelled")]
    rerun_it, reason = rerun.decide(jobs, {1: [NOT_ACQUIRED], 2: []})
    assert rerun_it and reason.endswith("macos-latest · Python 3.9")


def test_a_passing_run_is_left_alone():
    assert rerun.decide([job(1, "ubuntu", "success", "r", 3), job(2, "lint", "skipped")], {}) == (
        False, "no failed job")


def test_a_job_name_cannot_start_a_workflow_command():
    rerun_it, reason = rerun.decide([job(1, "x\n::add-mask::y", "cancelled")], {1: [NOT_ACQUIRED]})
    assert rerun_it and "\n" not in reason


@pytest.mark.parametrize("dry_run, attempt_now, posted", [
    (False, 1, True),    # still the attempt that failed: re-run
    (False, 2, False),   # someone re-ran it already
    (True, 1, False),    # dry run reports only
])
def test_main_re_runs_only_the_attempt_it_was_given(monkeypatch, capsys, dry_run, attempt_now, posted):
    calls = []

    def fake_api(path, method="GET"):
        calls.append((method, path))
        if path.endswith("/attempts/1/jobs?per_page=100"):
            return {"total_count": 2, "jobs": [job(7, "macos-latest · Python 3.12", "cancelled"),
                                               job(8, "ubuntu-latest · Python 3.12", "success", "r", 14)]}
        if path == "repos/o/r/check-runs/7/annotations":
            return [{"message": NOT_ACQUIRED}]
        if path.endswith("/rerun-failed-jobs"):
            return None
        assert path == "repos/o/r/actions/runs/42", path
        return {"status": "completed", "run_attempt": attempt_now}

    monkeypatch.setattr(rerun, "gh_api", fake_api)
    assert rerun.main(["o/r", "42", "1"] + (["--dry-run"] if dry_run else [])) == 0
    assert (("POST", "repos/o/r/actions/runs/42/rerun-failed-jobs") in calls) is posted
    assert "no runner picked up: macos-latest · Python 3.12" in capsys.readouterr().out
    assert ("GET", "repos/o/r/check-runs/8/annotations") not in calls   # only unstarted failures


def test_main_refuses_arguments_that_are_not_a_run():
    with pytest.raises(SystemExit):
        rerun.main(["o/r", "42; rm -rf /", "1"])


def test_the_workflow_watches_ci_never_the_release_and_runs_no_triggering_code():
    wf = yaml.safe_load((ROOT / ".github/workflows/rerun-unstarted.yml").read_text(encoding="utf-8"))
    trigger = wf[True] if True in wf else wf["on"]   # PyYAML reads the key `on:` as True
    watched = trigger["workflow_run"]["workflows"]
    names = {yaml.safe_load(p.read_text(encoding="utf-8"))["name"]
             for p in (ROOT / ".github/workflows").glob("*.yml")}
    assert set(watched) <= names, "a watched workflow was renamed"
    assert "release" not in watched
    rerun_job = wf["jobs"]["rerun"]
    assert "conclusion == 'failure'" in rerun_job["if"] and "run_attempt < 3" in rerun_job["if"]
    assert wf["permissions"] == {}
    assert rerun_job["permissions"] == {"actions": "write", "checks": "read", "contents": "read"}
    checkout = rerun_job["steps"][0]
    assert "ref" not in checkout.get("with", {})        # the default branch, never the run's head
    assert "${{" not in rerun_job["steps"][-1]["run"]   # event values arrive through env only
