# Current task handoff

## Start here (2026-12-30)

- **Claude Code is the active agent. Codex has stopped** and will not continue.
  Only one editor.
- Branch `fix/detection-gaps`, draft #166 against `main`. The last tested code
  is `936084e` (CR-98 to CR-127, CR-130, CR-131, CR-133 to CR-136): all gates
  pass, 9,651 tests passed on Python 3.14 and 9,593 on Python 3.9 (60 and 91
  skipped), strict type count 618, no package above its line.
- Branch `fix/runtime-safety`, draft #167, stacked on #166, which it contains. The
  review added CR-120 (a decoy's writer that had forked was only reported), CR-121
  (a later helper with a used process number was neither counted nor stopped),
  CR-128 (a suspended program that another program resumed was never looked at
  again) and CR-132 (encryption shared by several processes was not reported). The
  last tested code is `abcef2d`: all gates pass, 9,811 tests passed on
  Python 3.14 and 9,753 on Python 3.9 (60 and 91 skipped), strict type count 618.
  Its detectors, rules and weights are those of `936084e`.
- **The work stopped here on 2026-12-30, on the owner's word.** Item 3 is done
  except for the results of the hosted checks of the two new heads. Item 4 is
  next: the third set has not been drawn. Measure it with `abcef2d`; no detector,
  rule or weight may change before.
- Only on this Mac, without a pull request: branch `refactor/code-structure` at
  `89f3bf9` (item 5), which contains `abcef2d`. Its whole test run and the
  comparison of scores and reports are still to be done. Three of its documents
  are uncommitted because the place for those results is still empty.
- Item 6: the guide for a Windows PC is on that branch too. Its table of expected
  results is still empty, and the harmless files for it have not been made yet.
- The evidence for CR-87 to CR-136 is in
  [section 41](VERIFICATION_MATRIX.md) and in the
  [alarm review](ALARM_REVIEW.md). Alarms on 1,002 ordinary Java packages went
  from 20 to 12, none is new.
- Not in the repository: CR-96, a lower score for a launcher that only lists a
  folder. None of the 20 packages meets it, so it stays a patch outside the
  repository.
- Hosted checks of #166 before this state: four of `0b196cc` failed. One was the
  strict type count of `engine`, corrected in `f188238`. Three failed on odd ZIP
  files on Python before 3.14, corrected in `9bb7bfb`. The whole suite now also
  runs on Python 3.9 before a push; that led to CR-127. Seven of `959b96b`
  failed. Six tests of odd TAR headers on the newest Python versions and one of a
  large disk on Windows showed real faults (CR-130, CR-131). The other failures
  came from tests that depended on the machine; they are corrected. At `6f3b542`
  the Linux and macOS jobs passed. The coverage job reached its limit of 25
  minutes at 96 % of the tests and now has 40, like the test jobs.
  On Windows with Python 3.9 no test failed, the one for CR-131 included, but that
  job reached its limit too: seven tests had a whole file as their name, up to 21
  million characters. They gave the only 14 errors, and the log ends where those
  errors were to be printed. The names are short now.
- **Open, small:** on Python 3.9 a test process had finished all its tests and did
  not end, so it was ended by hand. It happened in two whole runs on 2026-12-30
  (`0853a87` and `abcef2d`), not in the one between them (`936084e`). The stack
  shows the interpreter waiting, while it closes down, for another thread to take
  over. Likely cause, not proven: `fuzz/oom_trace.py` starts a thread that never
  ends, and `tests/test_fuzz_oom_trace.py` ran in both of those processes. A
  hosted Python 3.9 job can reach its time limit for the same reason.
- Not explained: one run of the suite at `abf91d7` had a scan helper that
  outlived its dead worker (`tests/test_helper_cleanup.py`). It did not happen
  again in 130 repeats. On `04b2b39` one Windows check failed once in
  `test_no_false_positives_on_ordinary_processes`; the correction of
  `tools/fileless_fp_check.py` on `fix/runtime-safety` fits it, but the failure
  was not reproduced.

### Work order

1. Take over. Done.
2. Java, at the cause. Done. The search for ways to hide a Java launch class
   showed the same weakness in other readers, so ZIP, RAR, 7z, tar and disc
   files (CR-98 to CR-102, CR-106, CR-109, CR-111), PDF files (CR-110) and Office
   documents and lists (CR-113 to CR-116) were corrected too. **Not tried with
   the programs themselves:** WinRAR, Windows Explorer, Java, Adobe Reader, Word
   and Excel. A trial with harmless files belongs to item 6.
3. Review the code of #166 and #167. Done: CR-117 to CR-136. **Not tried with the
   programs themselves:** odd virtual disks, cabinets, shortcuts with much filler
   and template addresses in Windows and Word. They belong to item 6.
4. Freeze the detection code, then the single measurement on the third,
   never-used file set. **It has NOT been drawn.** Report it as it is and do not
   tune on it.
5. The structure of the code (item 6 below), on a branch and draft of its own
   that is based on #166 and #167, with identical scores and reports.
6. Windows (item 7 below): prepare the repeat, write the trial on an ordinary PC.
7. Merges one at a time, each only with the owner's word, the suite after each.

### Conditions

- At least 515 of 539 attack imitations and 16 of 16 review cases keep their
  alarm and band, and so do all 80 Java controls (`tests/test_java_probes.py`).
  No new alarm on ordinary files. No allowance by name, vendor or metadata.
- Numbers to compare with, all at `8368bfa`: 7,681 ordinary files with 19 alarms
  (29 of them no longer exist on this Mac), 284 more with none, 3 of 327 ordinary
  imitations, development draws 9 of 5,382 and 5 of 4,450, 480 generated reports with none, 1,002
  Java packages with 12. Both draws count as development data, and so do 2,500
  ordinary `.xml` files that were used for CR-113.
- The scores for clearing the log (40), stopping services (65) and a backup
  program with encryption (65) stay until there is stronger evidence.
- Small commits, full gates before every push. No merges, tags, releases,
  branch deletion, downloads, manual workflows, live samples or host
  setting changes. Never start an example or signal unrelated processes.

### Later work

6. **The structure of the code.** `RansomwareScanner.py` holds the whole command line (1,595 lines); `build.py` and
   `tools/make_installer.py` each have their own `engine_version()` and write `SHA256SUMS`; `windows_open_files` is
   used by tests only; the desktop app has 208 of the 618 strict type errors; YARA takes 25 of the 33 seconds
   of a 120 MB archive of photos. Behaviour stays the same: the tests and the ordinary files show it.
7. **Windows, once more.** On GitHub's Windows machines the setup, the installed program, the desktop app and the
   live protection pass, last on 2026-12-23: `installers` at `1e8b13d`, `desktop-platforms` at `1d0d281` (that run
   counts as failed only because a macOS job never got a machine). Prepare the repeat for the final state;
   `desktop-platforms` is started by hand, with the owner's word. A trial on an ordinary Windows PC has not happened
   yet: write down its steps. This Mac cannot run x86 Windows. Inert simulators only.

### How to check

- **Per item:** a failing test first; then the correction of the cause, never of one file; then the ordinary
  files and the imitations before and after. Look at every file whose result changed. No new alarm without a
  reason, and no imitated attack may lose its alarm.
- **Tools on this Mac, not in the repository:** `~/Projects/aegis-measuring-tools`, with a README. The files that were
  used for CR-40 to CR-63 were lost with a restart; a new list was drawn on 2026-12-26. The results of
  `e46ae74` are in `results/`, the state to compare with:
  - 7,681 ordinary files: 7,375 `Clean`, 247 `Low`, 37 `Medium`, 19 `High`, 3 `Critical`. 52 of them were put in
    because they had an alarm before. Of the 7,629 others 8 have one: five false alarms (item 1) and three
    files that hold an attack or the text of one (two logs of this project's tests, `invalid.tar` of tar-fs).
  - 866 imitations at `8368bfa`: of 539 attacks 515 have an alarm (`Medium` or more), of 327 ordinary ones 3.
- **Before each push:** ruff, bandit and mypy as in [AI_WORKFLOW.md](AI_WORKFLOW.md), but mypy **2.5.0** as on GitHub
  (`mypy_ci.sh`; the `.venv` has 2.4.0); the strict count may not rise (now 618, baseline 643); the safe suite.
- **The safe suite** is every test except `tests/test_fuzz_parsers.py`,
  `tests/test_workers.py::test_memory_limit_stops_runaway_allocation` and, in `tests/test_intel_service.py`,
  `test_scanner_uses_intel_over_the_socket`, `test_wrong_token_and_unreachable_intel_are_reported` and
  `test_probe_reports_health`. `suite.py` runs exactly that in five parts. On `e46ae74`: 5,873 passed, 60 skipped, in 5 minutes.

### Rules that have cost time before

- `engine/` stays light: its small modules never import from `detectors` (`tests/test_worker_limits.py`).
- A scan and the API never load the live protection. A test module that `tests/test_scanner_integration.py` uses
  may not import it at the top either (`tests/test_privilege_separation.py`).
- Every pattern at the top of a module in `detectors/` is tried on hostile text (`tests/test_regex_guard.py`): `\A`
  for `match`, counted repeats, no tail that makes a search quadratic, no `.{0,300}` in a YARA rule.
- A new module needs a line in the README's "Project structure", a new indicator or YARA rule a row in
  [ATTACK_MAPPING.md](ATTACK_MAPPING.md), a changed weight a new version in `detectors/indicators.yaml`.
- The QR and mailbox tests need `DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib` and `.venv/bin/python` started directly.
- Nobody edits `docs/*.md` in a checkout in which the suite runs: use a second worktree for it.
- A macOS check on GitHub that is cancelled without a single step never got a machine: check the job annotations
  and report it. Do not manually trigger a rerun. Read every failure log.

### Earlier detection baseline

The runtime and service work (CR-78 to CR-86, CR-120, CR-121, CR-128 and CR-132)
has its results and limits in
[VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md), section 42. The Python
3.9 lock and memory trials have limits. Previous technical
checkpoints remain in the task branch history.

Follow [AI_WORKFLOW.md](AI_WORKFLOW.md) when starting another authorised
task on its own branch. Include technical state only, and keep private
data out of this public repository.
