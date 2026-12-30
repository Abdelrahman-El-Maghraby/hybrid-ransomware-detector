"""4.8 CI and release gates (PR-05, PR-06, S-04, PR-13): the structure the
workflows must keep. The runs themselves are the evidence; this stops a later
edit from quietly removing a gate."""

import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / ".github" / "workflows"


def _load(name):
    return yaml.safe_load((WF / name).read_text(encoding="utf-8"))


def _steps(job):
    return {s.get("name", ""): s for s in job["steps"]}


def test_no_test_has_a_name_that_windows_refuses(request):
    """pytest writes the name into the environment, where Windows takes at most 32,767 characters. Names of
    21 million characters, a file as the parameter, also kept the job printing until its time was over."""
    assert max(len(item.nodeid) for item in request.session.items) < 1000


def test_a_long_parameter_gets_a_short_name():
    from tests.conftest import pytest_make_parametrize_id as name
    assert name(None, "x" * 60, "text") is None and name(None, 5, "number") is None
    long = [name(None, value, "data") for value in ("x" * 61, b"x" * 61, b"y" * 61, "\udc80" * 99)]
    assert len(set(long[1:])) == 3 and all(each.startswith("data-") and len(each) < 40 for each in long)


def test_matrix_installs_the_lock_first_and_states_the_dependency_set():
    job = _load("tests.yml")["jobs"]["pytest"]
    assert job["strategy"]["matrix"]["python"] == ["3.9", "3.12"]
    install = _steps(job)["Install dependencies"]["run"]
    assert "pip install --require-hashes -r requirements.lock" in install    # 3.12: must install
    assert "S-04" in install and "Dependency set" in install and "pip freeze" in install
    assert "per_package requirements.lock" not in install    # no unhashed per-package path


def test_matrix_installs_the_api_and_test_extras_and_fails_on_their_skips():
    steps = _steps(_load("tests.yml")["jobs"]["pytest"])
    install = steps["Install dependencies"]["run"]
    for pkg in ("fastapi", "uvicorn", "python-multipart", "httpx", "hypothesis", "jsonschema"):
        assert pkg in install
    check = steps["No API or fuzz test skipped for a missing package (PR-05)"]["run"]
    assert "fastapi|hypothesis" in check and "exit 1" in check


def test_release_builds_and_publishes_only_after_the_gate():
    jobs = _load("release.yml")["jobs"]
    assert jobs["build"]["needs"] == "gate" and jobs["image"]["needs"] == "gate"
    assert "gate" in jobs["publish"]["needs"]
    gate = jobs["gate"]
    assert gate["permissions"] == {"actions": "read", "contents": "read"}
    script = gate["steps"][0]["run"]
    for wf in ("tests.yml", "quality.yml", "docker.yml"):
        assert wf in script
    assert "head_sha=$SHA" in script and "status=success" in script
    assert gate["steps"][0]["env"]["SHA"] == "${{ github.sha }}"


def test_every_release_install_is_hash_pinned():
    """I-B2: the SBOM tool was installed without hashes in the jobs that hold the
    artifacts before they are signed. The unhashed `pip install --upgrade pip` of
    the build job was removed too (owner-approved 2026-11-12): no exception."""
    import re
    text = (WF / "release.yml").read_text(encoding="utf-8")
    installs = [line.strip() for line in text.splitlines()
                if re.search(r"\bpip\"?\s+install\b", line)]
    assert installs
    unpinned = [line for line in installs if "--require-hashes -r requirements" not in line]
    assert unpinned == []
    root = WF.parent.parent
    lock = (root / "requirements-sbom.lock").read_text(encoding="utf-8")
    assert "cyclonedx-bom==7.5.0" in lock and "--hash=sha256:" in lock


def test_the_dependency_audit_also_runs_daily_and_reports_failures():
    """I-3 (owner-approved 2026-11-12): the push-only audit missed advisories
    published between runs. The scheduled run audits the same locks and opens
    or updates an issue when it fails; only that job may write issues."""
    wf = _load("dependency-audit.yml")
    on = wf[True] if True in wf else wf["on"]           # YAML 1.1 reads `on` as True
    assert on["schedule"][0]["cron"] and "workflow_dispatch" in on
    assert wf["permissions"] == {"contents": "read"}
    audit = _steps(wf["jobs"]["audit"])["Known vulnerabilities in the pinned dependencies"]["run"]
    quality = _steps(_load("quality.yml")["jobs"]["dependency-audit"])[
        "Known vulnerabilities in the pinned dependencies"]["run"]
    assert audit == quality and "--require-hashes" in audit
    report = wf["jobs"]["report"]
    assert report["needs"] == "audit" and report["permissions"] == {"issues": "write"}
    assert "failure()" in report["if"] and "schedule" in report["if"]
    script = report["steps"][0]["run"]
    assert "gh issue create" in script and "gh issue comment" in script


def test_bandit_gate_covers_the_deployment_tooling():
    """deploy/ holds the Docker and Kubernetes isolation checks and the manifest
    checker; the gate keeps its severity (-ll: medium and high fail) and scans them."""
    run = _steps(_load("quality.yml")["jobs"]["lint-and-types"])[
        "bandit (security linter; medium and high findings fail the job)"]["run"]
    args = run.split()
    assert args[:3] == ["bandit", "-q", "-r"] and args[-1] == "-ll"
    for target in ("engine", "detectors", "core", "api", "aegis_gui", "tools",
                   "RansomwareScanner.py", "deploy"):
        assert target in args
    assert "-x" not in args and "--skip" not in args and "-s" not in args


def test_the_api_test_client_runs_on_httpx2_where_python_allows():
    """CR-2: Starlette's TestClient warns that `httpx` is deprecated in favour of
    `httpx2`, which needs Python 3.11. The dev extras and the CI installs ask for
    httpx2 from 3.11 and keep httpx for 3.9 and 3.10."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "\"httpx2>=2.18; python_version >= '3.11'\"" in text
    assert "\"httpx>=0.27; python_version < '3.11'\"" in text
    install = _steps(_load("tests.yml")["jobs"]["pytest"])["Install dependencies"]["run"]
    assert "httpx2; python_version >= '3.11'" in install
    assert "httpx; python_version < '3.11'" in install
    if sys.version_info >= (3, 11):
        pytest.importorskip("fastapi")
        import starlette.testclient
        assert starlette.testclient.httpx.__name__ == "httpx2"


def test_the_lock_is_installed_on_macos_with_the_newest_python():
    """CR-25: yara-python 4.5.4 has no macOS wheel for Python 3.14 and its source
    build fails against Homebrew's default OpenSSL 4. A CI job installs the lock
    there with the documented build settings and checks that YARA loads; the
    README says how."""
    job = _load("quality.yml")["jobs"]["lock-install-macos-py314"]
    assert job["runs-on"].startswith("macos")
    setup = next(s for s in job["steps"] if "setup-python@" in s.get("uses", ""))
    assert setup["with"]["python-version"] == "3.14"
    run = "\n".join(s.get("run", "") for s in job["steps"])
    for part in ("ARCHFLAGS", "openssl@3", "pip install --require-hashes -r requirements.lock",
                 "import yara", "--capabilities"):
        assert part in run, part
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "ARCHFLAGS" in readme and "openssl@3" in readme
