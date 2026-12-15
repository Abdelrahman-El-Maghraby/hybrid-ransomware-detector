"""Part 5.5 (A6): CI jobs on Python 3.13 and 3.14, and a scheduled workflow that
proposes refreshed lock files as a pull request (findings register section 4,
"automatic lock updates")."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / ".github" / "workflows"


def _load(name):
    return yaml.safe_load((WF / name).read_text(encoding="utf-8"))


def _on(wf):
    return wf[True] if True in wf else wf["on"]          # YAML 1.1 reads `on` as True


def _steps(job):
    return {s.get("name", ""): s for s in job["steps"]}


def _run_text(job):
    return "\n".join(s.get("run", "") for s in job["steps"])


# ------------------------------------------------------------------ 3.13 and 3.14
def test_the_suite_runs_on_python_3_13_and_3_14_on_linux():
    job = _load("tests.yml")["jobs"]["pytest"]
    include = job["strategy"]["matrix"]["include"]
    assert {"os": "ubuntu-latest", "python": "3.13"} in include
    assert {"os": "ubuntu-latest", "python": "3.14"} in include
    # the supported minimum and the release runtime stay on every platform
    assert job["strategy"]["matrix"]["python"] == ["3.9", "3.12"]


def test_the_new_jobs_install_the_complete_lock():
    """Only 3.9 takes the latest-releases path (S-04); 3.13 and 3.14 install the lock."""
    install = _steps(_load("tests.yml")["jobs"]["pytest"])["Install dependencies"]["run"]
    assert 'if [ "${{ matrix.python }}" = "3.9" ]; then' in install
    assert "pip install --require-hashes -r requirements.lock" in install


def test_linux_has_what_the_source_builds_need():
    """No Linux wheel exists for python-tlsh 4.5.0 on 3.13 and 3.14 or for
    yara-python 4.5.4 on 3.14; pip builds them, yara-python against OpenSSL."""
    steps = _steps(_load("tests.yml")["jobs"]["pytest"])
    step = steps["Build headers for packages without a wheel (Linux)"]
    assert step["if"] == "runner.os == 'Linux'"
    assert "libssl-dev" in step["run"] and "build-essential" in step["run"]


def test_the_new_jobs_are_rerun_when_no_runner_started_them():
    on = _on(_load("rerun-unstarted.yml"))
    assert "tests" in on["workflow_run"]["workflows"]


# ------------------------------------------------------------------ lock refresh
def test_the_lock_refresh_runs_monthly_and_on_demand():
    wf = _load("lock-refresh.yml")
    on = _on(wf)
    assert on["schedule"][0]["cron"] and "workflow_dispatch" in on
    assert "pull_request" not in on and "push" not in on
    assert wf["permissions"] == {"contents": "read"}


def test_the_refresh_job_resolves_audits_and_tests_without_write_access():
    job = _load("lock-refresh.yml")["jobs"]["refresh"]
    assert "permissions" not in job                      # the workflow's read-only default
    run = _run_text(job)
    assert "python tools/refresh_locks.py --upgrade --out" in run
    assert "pip install --require-hashes -r requirements.lock" in run
    assert "python -m pytest" in run
    assert "upload-artifact" in " ".join(s.get("uses", "") for s in job["steps"])


def test_only_the_proposing_job_may_write_and_it_runs_no_third_party_code():
    job = _load("lock-refresh.yml")["jobs"]["propose"]
    assert job["needs"] == "refresh"
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    run = _run_text(job)
    commands = [ln.strip() for ln in run.splitlines()]
    assert not any(c.startswith(("python", "pip", "uv ", "pytest")) for c in commands)
    assert not any("setup-python" in s.get("uses", "") for s in job["steps"])
    assert "gh pr create" in run and "git push" in run
    assert "deps/lock-refresh" in run
    assert "--base main" in run


def test_the_refresh_proposes_only_the_five_locks():
    run = _run_text(_load("lock-refresh.yml")["jobs"]["propose"])
    for lock in ("requirements.lock", "requirements-server.lock", "requirements-build.lock",
                 "requirements-sbom.lock", "requirements-pip.lock"):
        assert lock in run
    assert "git add -A" not in run and "git add ." not in run


def test_lock_refresh_installs_the_same_api_test_client_as_ci():
    """The lock-refresh suite asks for httpx2 from Python 3.11, as tests.yml does
    (CR-2), so it does not run the API tests on the deprecated httpx client."""
    text = (ROOT / ".github" / "workflows" / "lock-refresh.yml").read_text(encoding="utf-8")
    assert "\"httpx2; python_version >= '3.11'\"" in text
    assert "\"httpx; python_version < '3.11'\"" in text
