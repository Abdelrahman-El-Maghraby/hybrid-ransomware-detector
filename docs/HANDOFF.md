# Current task handoff

## Branch `dev/macos-endpoint-security-claude-duet` (Claude Duet test, stacked on the FSEvents branch)

- Built: `deploy/macos-es` (C Endpoint Security helper, system extension
  bundle, Swift host app, `build.sh`) and `core/runtime_es.py` (`EsSource`,
  `RUNTIME_GUARD_SOURCE=endpointsecurity`, `RUNTIME_ES_HELPER`). `auto` on
  macOS tries it before FSEvents. New defaults for review: the macOS
  recovery-inhibition patterns (`tmutil delete|deletelocalsnapshots|
  thinlocalsnapshots|disable`, `diskutil apfs deleteSnapshot`).
- Tested: `tests/test_runtime_es.py` (fake producer everywhere; on macOS the
  real build, ad-hoc signature, helper's clean refusal on CI (`not_privileged` exit 5, runner is not root), and the C JSON
  writer). Not tested: kernel events, activation, Full Disk Access; these need
  Apple's entitlement (docs/MACOS_ENDPOINT_SECURITY.md). Blocking: design only.

## Branch `dev/macos-fsevents-guard-claude-duet` (Claude Duet test, stacked on #110)

- Built: `core/runtime_macos.py` (`FsEventsSource`, `WriterSampler`,
  `Libproc`): FSEvents for what changed, libproc samples for who wrote it.
  `best_source` picks it on macOS for `auto` and `fsevents`; validation knows
  the value. `tools/encryption_simulator.py --walk`.
- libproc layout used (checked by `test_libproc_layout_matches_this_kernel` on
  the macOS runner): `vnode_fdinfowithpath` 1200 bytes, path at 176, open flags
  at 0 (FWRITE 2); `proc_vnodepathinfo` 2352, cwd path at 152;
  `rusage_info_v4` 296, `ri_logical_writes` at 232.
- Tests: `tests/test_runtime_macos.py` (fake libproc everywhere; on macOS the
  real layout, the simulator holding files and the fast `--walk` simulator,
  and ordinary writes that must not trip). They run in the normal macOS jobs.
- Not covered: blocking; a writer never sampled with something open in the
  folder; other users' processes without root.

## Branch `dev/windows-vss-claude-duet` (Claude Duet test, stacked on the ETW PR)

- Built: shadow-deletion trip in `core/runtime_etw.py` (process starts +
  command line), `FileEvent(kind="inhibit")` in `core/runtime_guard.py`,
  `core/shadow_copies.py` and `--recover-shadows`.
- Tests: `tests/test_shadow_copies.py` (a real shadow copy only on the Windows
  CI runner with AEGIS_VSS_TEST=1, deleting only the one it made) and the
  ETW test that stops a harmless process with a deletion-like command line.
- State 2026-12-13: #104, #109 and #110 all CI 14/14 green, drafts, not merged.
  Windows CI (admin) ran the real ETW stop of the simulator, recovery after it,
  the fake `vssadmin` stop and a real shadow copy restore.
- Lessons from the Windows runs, now in the code: ETW needs the millisecond
  flush timer (100 ms), cached fast I/O writes log no Write event (a file's
  modified time inside a process's Create..Cleanup counts instead), and the
  runner's temp folder is an 8.3 name (`RUNNER~1`) that must be matched by its
  real path.
- Not covered: deletion through the VSS COM API with no command line; a
  minifilter (blocking before the write) is design only.
- Next: owner review of #103 → #104 → #109 → #110 (stacked, merge in order).

## Branch `dev/windows-etw-guard-claude-duet` (Claude Duet test, stacked on #104)

- Built: `core/runtime_etw.py` (`EtwSource`, `EtwSession`, `FileWrites`),
  `best_source` picks ETW on Windows as administrator, `RUNTIME_GUARD_SOURCE=etw`.
- Tests: `tests/test_runtime_etw.py`; the session tests run only on Windows as
  administrator; CI step "Runtime protection with ETW" sets AEGIS_REQUIRE_ETW=1.
- Designed only: the minifilter driver (docs/RUNTIME_PROTECTION.md 3.3).
- VSS work is the next branch above (#110).

## Branch `dev/runtime-guard-claude-duet` (runtime protection, from main `83ee95c`)

- Scope: runtime protection (owner's improvement item 1). Design and status:
  `docs/RUNTIME_PROTECTION.md`. Built: tracker and guard (`core/runtime_guard.py`),
  fanotify and file-event sources (`core/runtime_sources.py`), `contain_pids` in
  `core/containment.py`, alert kind `runtime`, `RUNTIME_GUARD_*` settings and
  checks, harmless simulator `tools/encryption_simulator.py`, CI step running the
  fanotify tests as root. Designed only: Windows ETW / minifilter, macOS
  Endpoint Security, fanotify permission (blocking) mode.
- No existing weight, threshold, YARA rule or result field changed. New
  thresholds of this layer: 10 encrypted-looking files in 10 s, 3 with a note.
- Not merged; the owner reviews (draft PR #103).

## Branch `dev/file-recovery-claude-duet` (stacked on `dev/runtime-guard-claude-duet`)

- File recovery store `core/recovery.py` fed by the guard (`RECOVERY_*`),
  `--recover` / `--recover-list`, docs section 7 of `docs/RUNTIME_PROTECTION.md`.
- 2026-12-12: CI showed a race in the end-to-end recovery test: a file the
  simulator was stopped on after its first piece (only its first 2 KiB random)
  was not listed as damaged. `damaged()` now also lists such `partial` files
  (a 1 KiB block at the start random now, not random in the good copy).
- Planned next on branches from main: central console, PE trust and unpacking
  signals, small gaps.

- Status: active, Stage 5. Stage 4, parts 5.1 to 5.5 and the AppleDouble fix (#89) are merged into main (2026-12-10). Part 5.6 is PR #91, not merged; 5.7 to 5.12 are not started.
- Active task: code review, functional checks and development of the scanner.
- Sanitised brief: [tasks/code-review-and-development-2026-12-07.md](tasks/code-review-and-development-2026-12-07.md).
- Active agent: Claude. No other agent is working on this branch.
- Branch: `review/code-review-2026-12-07`, fast-forwarded to main `5751769`.
  Base branch: main. Open pull requests: #91 (part 5.6, into the review branch).
- Code baseline: main `5751769`. Main before the merges: `7f9a850`; the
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

## Next steps

1. PR #91, part 5.6 (A2): mypy covers `aegis_gui`, `tools` and
   `RansomwareScanner.py`, 99 files instead of 71; the 37 errors were type
   descriptions, not behaviour. Suite 2,716 passed. Waits for the owner's
   approval to merge.
2. Stage 5 parts 5.7 (A1), 5.8 (A3), 5.9 (D1), 5.10 (B1), 5.11 (A4); 5.12 (B2,
   C1, C2, C3) needs the owner's input.

Exact next action: the owner decides on #91; then part 5.7 on its own branch
from the review branch.

Technical task state only. Update this file on the task branch, never directly
on main. Reset it to idle as the last commit before the owner merges the task's
pull request ([AI_WORKFLOW.md](AI_WORKFLOW.md)).
