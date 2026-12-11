# Current task handoff

- Status: active, Stage 5. Stage 4, parts 5.1 to 5.6 and the AppleDouble fix (#89) are merged into main (`83ee95c`). Part 5.7 (Claude Duet test run) is done on its branch: draft PR #93 to main, not reviewed, not merged. 5.7b and 5.8 to 5.12 are not started.
- Active task: code review, functional checks and development of the scanner.
- Sanitised brief: [tasks/code-review-and-development-2026-12-07.md](tasks/code-review-and-development-2026-12-07.md).
- Active agent: Claude, part 5.7b (Claude Duet test run), started 2026-12-11 on
  `dev/5.7b-worker-coverage-rest-claude-duet`, cut from the 5.7 branch; its draft
  PR has the 5.7 branch as base. No other agent is working on these branches.
- Branch: `dev/5.7-worker-coverage-claude-duet` (Claude Duet test run), from
  the review branch `ad56573` (main `83ee95c` plus one handoff commit).
  Base branch: main. Open pull request: #93 (draft, "[Claude Duet test]",
  not reviewed; do not merge). No `claude-duet-test` label exists, so none was added.
- Conflict noted: the previous next action said to start 5.7 after
  2026-12-14 and from the review branch; the owner started it on 2026-12-11
  and asked for a branch from updated main. The review branch tip contains main
  unchanged plus this file's update, so the branch starts there.
- Code baseline: main `83ee95c`. Main before the merges: `7f9a850`; the
  review branch before them is tagged `pre-merge-2026-12-09` (`200824a`).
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

## Merge record (2026-12-09 and 2026-12-10)

At the owner's request every open PR was merged, in order, with the full suite
after each merge (ruff and mypy clean every time):

| PR | Into | Suite after the merge |
|---|---|---|
| #77, #78, #79, #80, #81 | review branch | 2,478 / 2,549 / 2,565 / 2,587 / 2,628 passed |
| #83, #84, #85, #86, #87 | review branch | 2,649 / 2,650 / 2,675 / 2,706 / 2,715 passed |
| #88 (review branch) | main `00eb6e1` | 2,715 passed, 11 skipped; CI tests, quality, docker green |
| #82 (dependabot, release action 3.0.5) | main `f35492d` | workflow tests 17 passed; SHA checked against the v3.0.5 tag |

Conflicts were only in `CHANGELOG.md` (all sections kept) and one in
`RansomwareScanner.py` at #79 (both new CLI options kept). Follow-up commit
`dd6854a`: `lock-refresh.yml` installs httpx2 from Python 3.11, as the other
workflows do since #81 (test first). A fresh clone of the review branch was
also run by hand: version, a text file and a `.tar.gz` scanned as expected.

Later the same day (owner approved): #89, the AppleDouble fix (a Mac-made
archive read Low, risk 15, or `unsupported` because of its `._name` members;
15 tests, corpus unchanged, suite 2,730 passed), merged into the review branch,
then #90 into main `5751769` (CI 14 of 14; the macOS job needed a rerun for a
runner that never started).

## Part 5.7 (Claude Duet test run, 2026-12-11)

- Done: worker coverage permanent in CI (`pyproject.toml`: concurrency
  multiprocessing and thread, parallel, sigterm, `core = "sysmon"`;
  `quality.yml`: absolute `COVERAGE_FILE`, `coverage combine --append`, report and
  XML after pytest). 67 tests for `engine/helper_processes.py`,
  `core/containment.py`, `detectors/qr_scanner.py`, `engine/fsutil.py`,
  `engine/scanner.py` and `core/http.py`. No product code changed.
- Results (Linux, Python 3.12.3): before 2,641 passed, 86 skipped, 0 failed,
  93.25% with workers; after 2,708 passed, 86 skipped, 0 failed, 94.43%.
  Details and per-module figures: VERIFICATION_MATRIX section 39, part 5.7.
- Last implementation commit: `f31381a` (the guard test); the docs commits follow.
- Checks: `ruff check .` clean, `mypy` 99 files clean, bandit `-ll` clean. Full
  suite command in VERIFICATION_MATRIX section 39, part 5.7. CI on `4deef33`: 14 of 14
  jobs green; the coverage job reports 2,802 passed, 11 skipped, 94.53%.
- Not run: the suite on macOS or Windows locally; the runaway-memory test and
  `tests/test_fuzz_parsers.py` (excluded by rule); kubectl checks (73 skips here).

## Waiting for owner

1. Review the Claude Duet test PR #93; merge or close it. It targets main, not the
   review branch.
2. The two settings that differ from the 5.7 prompt: `"thread"` kept next to
   `"multiprocessing"`, and `core = "sysmon"` (measured reasons in the matrix).
3. The prompt said to branch from updated main; the previous handoff said from the
   review branch and after 2026-12-14. The branch starts at the review branch tip,
   which is main plus one handoff commit.
4. Whether to take 5.7b (tracker): about 30 measured workers miss `_shutdown`'s
   2 s join and lose their data; tests for `macos_packages`, `container_extractor`
   and `quarantine`.

## Next steps

1. The owner reviews #93. Before it is merged, reset this file to idle as the last
   commit on the branch (AI_WORKFLOW.md).
2. Then 5.7b or 5.8 (A3), on the owner's word; 5.9 to 5.11 follow; 5.12 needs the
   owner's input.

Exact next action: wait for the owner's review of #93.

Technical task state only. Update this file on the task branch, never directly
on main. Reset it to idle as the last commit before the owner merges the task's
pull request ([AI_WORKFLOW.md](AI_WORKFLOW.md)).
