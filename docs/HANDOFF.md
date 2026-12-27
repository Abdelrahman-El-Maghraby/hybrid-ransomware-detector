# Current task handoff

## Start here (2026-12-27)

- **Agent:** Codex active on item 5. Claude Code is stopped. Only one editor.
- **Branch:** `fix/runtime-safety`, based on `fix/detection-gaps` at
  `fb8a0ce` (draft #166, verified against origin). Security draft #167 opened
  at `faeaf71` after verifying the remote tip. No unrelated changes in the starting checkout.
- **Technical brief:** this file and [section 42](VERIFICATION_MATRIX.md).
  Items 1 through 4 are complete in #166. Section 41 preserves the first
  installed-file draw (5 to 10 alarms), its development repeat (12) and
  the separate second draw (3 to 10). Both sets are now
  development data. After this security branch is complete and its
  draft is open, return to #166 before item 6. Inventory all 22 alarms
  by type, score, individual contributions and cause. Add inert Java
  probes before changing any scores. Inspect class files statically and
  keep alarms on uncertainty, limits, obfuscation or hidden calls. No
  exemptions by identity or by adding ordinary-looking traits. No loss
  of an imitation's alarm or band. Freeze the code before a third,
  content-disjoint draw of already installed ordinary files. Do not tune
  to that result. Preserve both historical comparisons.
  The retained baselines are 18 alarms across 7,681 paths, zero across
  284 additional paths, 515 of 539 attack imitations, 3 of 327 ordinary
  imitations and all 16 review cases. The source branch of #165 remains.
- **Boundary:** small reviewed commits, branch pushes and draft PRs.
  No merges, tags, releases, branch deletion, downloads, host setting
  changes or manual workflow runs. Use harmless static examples only,
  never start them. Process tests must use simulated tables or the tests'
  own children. Use the safe suite specified below before each push.
- **Policy:** keep the three S-Y1 and S-Y4 tradeoffs at 40, 65 and 65
  until stronger evidence is available. P1 through P3 are not selected.
- **CR-78:** bounded retry after a helper changes executable, with
  identity checks and error isolation. See section 42 for the initial
  failures. Focused run 98 passed, eight skipped, one deselected.
  The verification baseline is `fb8a0ce`.
- **CR-78 verified** at `f6866fe`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-79:** unresolved bursts now raise an alert without a stop
  request. Initial tests failed six of eight. The focused run passed
  148, skipped two and deselected four. At `21b5de8` the comparison
  matched, but the suite exposed an incomplete test clock and too few
  live fixture children. Corrected and checked with a simulated delay
  and the ordinary child check (152 passed, two skipped, two deselected).
  The repeat passed on the revision below.
- **CR-79 verified** at `c972fe9`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-80** after the verified push `61b237d`. The decoy change passed 133 focused tests, 16 deselected.
- **CR-80 verified** at `474586f`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-81** after the verified push `2af1689`. Memory checks passed 85 with one skipped and three deselected.
- **CR-81 verified** at `c99b6ea`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-82** after the verified push `3efd07e`. The API, intel and local example overlay checks passed 171 with three deselected.
- **CR-82 verified** at `fad1ba1`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-82 follow-up** after the verified push `194419d`.
  Observed a warning after a test summary and reproduced an open test
  service, a late idle worker insertion and an interrupted shutdown.
  The focused run passed 174 with three deselected. The earlier
  failed start remains unexplained. Check for late starts during shutdown.
- **CR-82 follow-up verified** at `803d52a`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-83** after the verified push `cc5f2b2`. 151 focused tests passed, with an exit warning recorded in section 42.
  At `503329d` the comparisons matched. The first safe suite exposed
  a flush test stub without response cleanup. The corrected fixture
  and 52 related checks passed. See the complete repeat below.
- **CR-83 verified after correcting the fixture** at `7764dcb`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-84** after the verified push `697c528`. 61 focused checks passed. The 41 DMG and package tests passed. S-04 and high-memory trials remain limited as recorded in section 42.
- **CR-84 verified** at `ca0e218`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-85** after the verified push `b6c2d11`. 72 helper and worker tests passed. The larger focused decoy and identity run passed 131. The two runs overlap.
- **CR-85 verified** at `8d9f24e`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-86** after the verified push `757e36d`. The expanded API and worker checks passed 181 with three deselected.
- **CR-86 verified** at `f729adc`. Static checks and the safe suite
  passed as detailed in section 42. Windows type diagnostics are
  tracked separately. Both ordinary lists and all five groups matched.
- **CR-84 Windows follow-up** after verified push `3a46473`.
  The earlier Windows 3.12 observer assertion failed on the native
  case-folded path. The same failure was reproduced locally by
  simulating case folding. Both observer schedules are now checked
  against the native key. The simulation and 61 focused tests passed.
  No scanner code changed. Repeat all gates and review hosted checks.
- **Next action:** finish the test-only update for #167, then
  return to #166 before starting item 6. The next finding is CR-87.
  Items 6 and 7 are described below.

### Remaining work and checks

5. **The security of the program itself.** A helper process that runs `exec` between the check and the signal
   survives, because `Descendants.stop` (`engine/helper_processes.py`) ignores the result of the signal (L-E5). A
   burst of encrypted-looking files whose writer is not known raises no alert. The decoy files' answer
   `stop_writers` stops every program that has a file open in the folder, on Windows also one that only reads
   (off by default). A memory scan that fails is only written to the debug log (`core/fileless.py`). Then the
   suspicions of the [register](FINDINGS_REGISTER.md) that nobody has reproduced or closed yet (SU-1 to SU-4,
   RV-S5, RV-S6, RV-I1, S-01, S-03, S-04, H-03, OOM-H). S-Y4 stays at the current scores.
6. **The structure of the code.** `RansomwareScanner.py` holds the whole command line (1,595 lines); `build.py` and
   `tools/make_installer.py` each have their own `engine_version()` and write `SHA256SUMS`; `windows_open_files` is
   used by tests only; the desktop app has 208 of the 621 strict type errors; YARA takes 25 of the 33 seconds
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
