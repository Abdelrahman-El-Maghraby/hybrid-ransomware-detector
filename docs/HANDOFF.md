# Current task handoff

- Status: active, Stage 3. Parts 1.1 to 2.20 done (2.20 and the 2.17 on-screen pass run 2026-12-08); the owner asked (2026-12-08) to continue part after part without waiting.
- Active task: code review, functional checks and development of the scanner.
- Sanitised brief: [tasks/code-review-and-development-2026-12-07.md](tasks/code-review-and-development-2026-12-07.md).
- Active agent: Claude. No other agent is working on this branch.
- Branch: `review/code-review-2026-12-07`, from main `7f9a850`. Base branch:
  main. Pull request: none yet.
- Code baseline: `7f9a850` (4.9.0 released, CI on main green). No application
  code has changed on this branch.
- Approval boundary: the owner accepted the plan on 2026-12-07 on one condition:
  one part at a time (brief section 11). After each part: record, commit, push,
  report, then wait for the owner's word before the next part. Part 1.3 also
  needs decision 2 (a Python 3.12 venv made with `uv`), parts 2.8 and 2.20
  decision 3 (Tesseract, poppler, Docker Desktop), part 2.17 decision 4 (the
  on-screen GUI pass). Fixes and development items need their own approval.

## Completed

- Part 0: the plan (`e9d855e`), then split into parts at the owner's request.
- Part 1.1: ruff, mypy, bandit and pip-audit (four lock files) on the project
  venv, Python 3.14.2: all clean. Evidence: VERIFICATION_MATRIX section 39.
- Parts 1.2 to 2.20: recorded part by part in VERIFICATION_MATRIX section 39
  and the brief's progress table. Findings CR-1 to CR-36 are in section 12 of
  the brief. The owner approved fixing missed malicious inputs and wrong
  behaviour (weights included where the logic supports it) in Stage 4, each
  with a failing test first.
- Pending outside this Mac: the RAR check (part 2.7) runs on Windows.
- At the owner's request, the installed skills that help each part are listed in
  section 13 of the brief (optional; Codex does the same steps by hand).

## Checks run

Part 1.1 on macOS 27.2.1 arm64, Python 3.14.2: `ruff check .` passed;
`mypy` no issues in 70 files (4 notes, `detectors/prompt_guard.py`); `bandit -ll`
no medium or high finding; `pip-audit --disable-pip --require-hashes` no known
vulnerabilities in 77, 59, 6 and 32 packages. The test suite was not run yet
(part 1.2).

## Uncertainties

- The coverage figures in section 1 of the brief predate later tests and do not
  count code that runs inside worker processes; parts 1.2 and 1.4 replace them.

## Next steps

1. Stage 5 (decision 6: all tracks). Part 5.5 done: PR #87 from `dev/5.5-ci-new-pythons` (A6: Python 3.13 and 3.14 jobs, `lock-refresh` workflow), not merged; full suite 2,451 passed, 10 skipped (VERIFICATION_MATRIX section 39, "Part 5.5"). Part 5.4 done: PR #86 from `dev/5.4-api-token-proxy-cap` (A5 API items), not merged; full suite 2,474 passed, 10 skipped (VERIFICATION_MATRIX section 39, "Part 5.4"). Part 5.3 done: PR #85 from `dev/5.3-outbox-hardening` (A5 outbox items), not merged; full suite 2,468 passed, 10 skipped; corpus unchanged (VERIFICATION_MATRIX section 39, "Part 5.3"). Part 5.2 done: PR #84 from `dev/5.2-profile-precision` (CR-5, profiler times in ms), not merged; full suite 2,444 passed, 10 skipped (VERIFICATION_MATRIX section 39, "Part 5.2"). Part 5.1 done: PR #83 from `dev/5.1-tar-gz-unpack` (CR-4, tar and gzip unpacking), not merged, CI green (11 checks); full suite 2,464 passed, 10 skipped; corpus unchanged (VERIFICATION_MATRIX section 39, "Part 5.1"). Stage 4 done. Part 4.5 done: PR #81 from `fix/4.5-deploy-tools-tests` (CR-2, CR-3, CR-20, CR-23, CR-25, CR-31, CR-37), not merged, CI green (13 checks); full suite 2,484 passed, 11 skipped (VERIFICATION_MATRIX section 39, "Part 4.5"). Part 4.4 done: PR #80 from `fix/4.4-services-settings` (CR-11, CR-14, CR-19, CR-21, CR-22, CR-30, CR-36), not merged; full suite 2,464 passed, 10 skipped (VERIFICATION_MATRIX section 39, "Part 4.4"). Part 4.3 done: PR #79 from `fix/4.3-reporting` (CR-1, CR-13, CR-15 to CR-18; new exit code 4 and `--flush-alerts`), not merged; full suite 2,459 passed, 10 skipped (VERIFICATION_MATRIX section 39, "Part 4.3"). Part 4.2 done: PR #78, CI green, not merged. Part 4.1 done: PR #77 from `fix/4.1-missed-malicious` into the review branch, not merged; full suite 2,478 passed, 10 skipped after the CI fixes of 2026-12-08 (VERIFICATION_MATRIX section 39, "PR #77 CI"). CR-1 to CR-36 in the findings register section 7, batches in the plan's section 12.1.
2. Stage 4: the approved fixes for the CR findings.

Exact next action: record the CI results of PRs #84 and #85; then part 5.6 (A2, type-check `aegis_gui`, `tools` and the CLI) on its own branch from the review branch, after the owner says to continue. The owner then chose all Stage 5 tracks (decision 6, second answer): parts 5.3 to 5.12 in the plan's section 11, one at a time. Open PRs into the review branch: #77 to #81, #83, #84, #85, #86, #87. Owner priority: after the end merges nothing may break (merge in order, full suite after each, CI on the review branch before main). Owner decision (2026-12-09): merge the batch PRs into the review branch at the end, in the order #77, #78, #79, #80, #81, with the tests after each. Open owner questions: merge PRs #77 to #81 into the review branch (and later the review branch into main, a separate decision); delete old `hrd_test_home_*` folders; force-push to tidy commit `2e7ebfe` on PR #77 (broken alone, fixed by `4984451`). Done 2026-12-08: the PR #77 macOS and Windows hang (CR-9 read hidden HTML with the stdlib `HTMLParser`, quadratic on unclosed tags before CPython 3.12.11 and 3.9.23) fixed with a linear tag reader; the Windows memory failure that followed (CR-32 made `engine.workers` load every detector) fixed by moving `own_temp` to `engine`; `diag/4.1-ci-hang` deleted. Part 2.20 with Docker Desktop (passed) and the on-screen GUI pass (CR-37, batch 4.5) done. Part 4.2 done: PR #78 from `fix/4.2-bad-values` (CR-24, CR-26 to CR-29, CR-33, CR-34), CI green, not merged. RAR checks stay on the Windows CI. Waiting on the owner: removal of old `hrd_test_home_*` folders.

Technical task state only. Update this file on the task branch, never directly
on main. Reset it to idle as the last commit before the owner merges the task's
pull request ([AI_WORKFLOW.md](AI_WORKFLOW.md)).
