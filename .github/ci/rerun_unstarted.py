"""Re-run a workflow run whose failed jobs never started
(.github/workflows/rerun-unstarted.yml).

    python .github/ci/rerun_unstarted.py REPO RUN_ID ATTEMPT [--dry-run]

GitHub-hosted macOS arm64 runners are sometimes short. A queued job is then
cancelled after about 15 minutes, before any step ran, with GitHub's
annotation "The job was not acquired by Runner of type hosted even after
multiple attempts" (a macOS job of `tests` on 2026-11-23, 2026-12-01 and twice
on 2026-12-07). Such a job says nothing about the code, so the run's failed
jobs are re-run. When any failed job did start, nothing is re-run: a real
failure, or a flaky test, is for a person to read.

Uses `gh api`: in the workflow with a token that may read checks and write
actions, locally with gh's own login. --dry-run only reports the decision.
"""

import json
import subprocess
import sys

NOT_ACQUIRED = "was not acquired by Runner"
FAILED = {"failure", "cancelled", "timed_out", "startup_failure"}


def gh_api(path, method="GET"):
    out = subprocess.run(["gh", "api", "-X", method, path],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out) if out.strip() else None


def printable(text):
    """A job name on one log line: no control characters, so a name can never
    put a workflow command (`::...`) at the start of a line."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def started(job):
    return bool(job.get("runner_name") or job.get("steps"))


def decide(jobs, annotations):
    """(re-run?, reason) for the jobs of one attempt. `annotations` maps the id
    of each failed job that never started to its annotation messages."""
    failed = [j for j in jobs if j.get("conclusion") in FAILED]
    if not failed:
        return False, "no failed job"
    ran = [printable(j.get("name")) for j in failed if started(j)]
    if ran:
        return False, "a failed job ran on a runner: " + ", ".join(ran)
    unacquired = [printable(j.get("name")) for j in failed
                  if any(NOT_ACQUIRED in m for m in annotations.get(j["id"], ()))]
    if not unacquired:
        return False, "no failed job carries GitHub's not-acquired annotation"
    return True, "no runner picked up: " + ", ".join(unacquired)


def main(argv):
    dry_run = "--dry-run" in argv
    args = [a for a in argv if a != "--dry-run"]
    if len(args) != 3 or "/" not in args[0] or not (args[1].isdigit() and args[2].isdigit()):
        raise SystemExit(__doc__)
    repo, run_id, attempt = args
    base = f"repos/{repo}/actions/runs/{run_id}"
    page = gh_api(f"{base}/attempts/{attempt}/jobs?per_page=100")
    jobs = page["jobs"]
    if page["total_count"] > len(jobs):
        raise SystemExit(f"run {run_id} has {page['total_count']} jobs; only {len(jobs)} were read")
    annotations = {
        j["id"]: [a.get("message", "") for a in gh_api(f"repos/{repo}/check-runs/{j['id']}/annotations")]
        for j in jobs if j.get("conclusion") in FAILED and not started(j)}
    rerun, reason = decide(jobs, annotations)
    print(f"run {run_id} attempt {attempt}: {reason}")
    if not rerun:
        return 0
    if dry_run:
        print("dry run: nothing re-run")
        return 0
    run = gh_api(base)
    if run["status"] != "completed" or run["run_attempt"] != int(attempt):
        print(f"not re-run: the run is {run['status']} at attempt {run['run_attempt']}")
        return 0
    gh_api(f"{base}/rerun-failed-jobs", method="POST")
    print("re-ran the failed jobs")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
