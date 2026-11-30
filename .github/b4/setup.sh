#!/usr/bin/env bash
# B4 guide section 6 "Setup" on a GitHub runner: build the requested revisions
# (default all three) as worktrees with their own virtual environments.
# Usage: setup.sh HEAD_SHA [base|b4only|head ...]
set -euo pipefail
HEAD_SHA=$1; shift
REVS=${*:-base b4only head}
T=$RUNNER_TEMP
mkdir -p "$T/b4-evidence" "$T/b4-inputs"
for N in $REVS; do
  D=$T/b4-$N
  case $N in
    base)   git worktree add --detach "$D" "$BASE" ;;
    b4only) git worktree add --detach "$D" "$BASE"
            # shellcheck disable=SC2086
            (cd "$D" && git -c user.name=ci -c user.email=ci@localhost cherry-pick $B4_COMMITS) ;;
    head)   git worktree add --detach "$D" "$HEAD_SHA" ;;
    *) echo "unknown revision $N" >&2; exit 2 ;;
  esac
  python3.12 -m venv "$D/.venv"
  timeout 1800 "$D/.venv/bin/python" -m pip install -q --require-hashes -r "$D/requirements.lock"
  timeout 600 "$D/.venv/bin/python" -m pip install -q pytest hypothesis
  timeout 600 "$D/.venv/bin/python" -m pip install -q --require-hashes -r "$D/fuzz/requirements-linux.txt"
  { echo "revision=$N"; git -C "$D" rev-parse HEAD; "$D/.venv/bin/python" --version
    "$D/.venv/bin/python" -m pip freeze | sha256sum; } | tee "$T/b4-evidence/setup-$N.txt"
done
{ uname -a; nproc; free -m; df -h "$T"; } | tee "$T/b4-evidence/setup-runner.txt"
