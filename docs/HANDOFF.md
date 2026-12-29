# Current task handoff

## Start here (2026-12-29)

- **Claude Code is the active agent. Codex has stopped** and will not continue.
  Only one editor.
- Branch `fix/detection-gaps`, draft #166 against `main`. The last tested
  code is `196fb14` (CR-98): 7,375 tests passed, 60 skipped, strict type count
  621 (one line of `engine/zip_reader.py`; correct it with the next change).
  The separate runtime safety work through CR-86 is on
  `fix/runtime-safety`, draft #167, stacked on #166, at `5089005` (6,616 passed
  locally, 16 of 16 hosted checks).
- The evidence for CR-87 to CR-98 is in
  [section 41](VERIFICATION_MATRIX.md) and in the
  [alarm review](ALARM_REVIEW.md). No scores moved in CR-91 to CR-97: the
  Java reader explains the 20 packages that alarm, it does not clear one.
- Not in the repository: CR-96, a lower score for a launcher that only lists a
  folder. None of the 20 packages meets it, so it stays a patch outside the
  repository.
- Hosted checks of `04b2b39`: 15 of 17 passed. `macos-latest` with Python 3.9
  never got a machine. `windows-latest` with Python 3.12 had one failure:
  `test_no_false_positives_on_ordinary_processes` found nothing for the
  ordinary PowerShell process whose command line it should report. The same
  code passed there before and with Python 3.9. The cause is not known (item 3).
- Open question for item 3: one run of the suite at `abf91d7` had a scan helper
  that outlived its dead worker (`tests/test_helper_cleanup.py`). It did not
  happen again in 130 repeats and in the repeated suite. The cause is not
  proven; CR-78 on `fix/runtime-safety` changes the code in question.

### Work order

1. Take over. Done.
2. Java, at the cause. CR-97 and CR-98 (contradictory ZIP files, a general gap
   that the work on hidden launch classes showed) are finished. In progress:
   - CR-99: launch classes that a `.jar` hides from the reader (folder entry,
     version folder, repeated attribute, class in another file).
     `tests/test_java_launch.py` fails before the correction.
   - One more general gap in how archive members are read was found on the way.
     It is described together with its correction, not before.
   - Next, measured and not implemented: a `.jar` scanned as itself. The rule as
     first worded (35 points only for connected or combined actions) loses 32 of
     44 new runnable attack controls and 1 of the 80 older ones. The strict rule
     loses none of either: a runnable `.jar` stays as it is, a library gets 10
     instead of 35 unless its reading is incomplete or it names any way to start,
     load or hide code. It settles 7 of the 20 packages.
   - Then: classes that use up the member places, and connected paths in a `.jar`
     without a program member. `tests/java_patterns.py` holds the 22 new attack
     patterns.
   - What still alarms keeps its alarm, with its evidence in the
     [alarm review](ALARM_REVIEW.md).
3. Review the code of #166 and #167, which nobody but Codex has read:
   corrections that an attacker can switch off, wrong alarms, slow or dead
   code, missing tests. Repeat the main figures. Failing test first.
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
- Numbers to compare with, all at `196fb14` and unchanged since `9a8c78e`:
  7,681 ordinary files with 19 alarms, 284 more with none, 3 of 327 ordinary
  imitations, development draws 12 of 5,382 and 10 of 4,450, 480 generated
  reports with none, 10,557 Java class records read. Both draws count as
  development data.
- The scores for clearing the log (40), stopping services (65) and a backup
  program with encryption (65) stay until there is stronger evidence.
- Small commits, full gates before every push. No merges, tags, releases,
  branch deletion, downloads, manual workflows, live samples or host
  setting changes. Never start an example or signal unrelated processes.

### Later work

6. **The structure of the code.** `RansomwareScanner.py` holds the whole command line (1,595 lines); `build.py` and
   `tools/make_installer.py` each have their own `engine_version()` and write `SHA256SUMS`; `windows_open_files` is
   used by tests only; the desktop app has 208 of the 620 strict type errors; YARA takes 25 of the 33 seconds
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
  - 866 imitations: of 539 attacks 480 have an alarm (`Medium` or more) and 59 have none. 41 of these belong to
    items 2 to 4; the other 18 are mostly decisions and stated limits of earlier findings (a download that nothing
    runs, loose shortcuts without a mark, packages that show nothing). Of 327 ordinary ones 4 have an alarm:
    `convert.pdf.js` (a decision of CR-41), `backup_mail.txt` by `Ransom_Note_Language`, `Package.zip` and
    `cpu tool.zip` by `archive_executable`.
- **Before each push:** ruff, bandit and mypy as in [AI_WORKFLOW.md](AI_WORKFLOW.md), but mypy **2.5.0** as on GitHub
  (`mypy_ci.sh`; the `.venv` has 2.4.0); the strict count may not rise (now 620, baseline 643); the safe suite.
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

The detection branch records CR-64 through CR-77. The frozen code was `f9eccc7`.
See [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md), section 41, and
pull request #166 for the results and limitations. Previous technical
checkpoints remain in the task branch history.

Follow [AI_WORKFLOW.md](AI_WORKFLOW.md) when starting another authorised
task on its own branch. Include technical state only, and keep private
data out of this public repository.
