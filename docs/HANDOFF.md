# Current task handoff

## Start here (2026-12-28)

- Codex is active on the item 4 follow-up. Claude Code is stopped. Only one editor.
- Branch `fix/detection-gaps`, draft #166 against `main`. Started clean at
  `fb8a0ce`, verified against origin. Previous implementation was `f9eccc7`.
  No unrelated changes. The separate runtime safety work through CR-86
  is in draft #167, verified against origin at `5089005`. Its local
  safe suite passed 6,616 with 60 skipped and four deselected. All 16 hosted
  checks passed there. Keep the three rule scores at 40, 65 and 65.
- This technical brief and [section 41](VERIFICATION_MATRIX.md) cover the
  detection task. Preserve both earlier draws (5 to 10, then 12 of
  5,382 and 3 to 10 of 4,450). Both now count as development data.
- [CR-87 inventory](ALARM_REVIEW.md) records 22 reproduced alarms,
  including two original alarms, plus six previously cleared cases.
  Scores and statuses agreed with the saved data. No scoring change.
  Last verified push to #166 was `368e166`, including the map correction.
  The repeat passed 6,482 tests with 60 skipped and four deselected.
  Strict diagnostics remained at 620, with 18 old Windows diagnostics.
- CR-88 adds inert Java cases. Inspect class
  records without loading them. Preserve uncertainty, limits, hidden
  calls and actual launch evidence. No identity exemptions or trust in
  extra package metadata. Review each changed result. At least 515 of 539 attack
  imitations and all 16 review cases must retain their alarm and band.
  Starting controls are 18 alarms across 7,681 paths, zero across 284
  extra paths and 3 across 327 ordinary imitations.
  The inventory checkpoint had identical results across all controls,
  probes and review cases. The suite found the new page absent from
  the documentation map. The link was added before the passing repeat.
  The initial 43 inert Java tests had 33 failures. Two simple launchers
  scored 35 and structured method evidence was absent. The bounded class reader now distinguishes
  resolved references from invocation instructions. A separate offline
  audit read 10,557 installed classes without executing them. The reader
  and integration passed 349 focused cases together in the working tree.
  The implementation at `81ee76a` includes the reader and archive signal. Two restricted
  launchers scored 35 before and 10 after. The 20 JAR decisions and
  method evidence are in [the alarm review](ALARM_REVIEW.md). Both
  development draws, 480 generated files and all controls and probes
  agreed with the baseline. The safe suite passed 6,542 with 60 skipped
  and four deselected. Strict count 620, Windows diagnostics unchanged.
  Verified the CR-88 push at `ef3b810`. Three macOS jobs on an earlier
  inventory revision had no runner and no test steps. No manual rerun.
- CR-89 separates link fields from commands. Tests at `fe3756a` preceded
  the fix at `86ba05b`. Only B1991 changed across both draws, from 55
  to 35. B2003 retained 100. No change on either original list, four
  probe groups, 16 review cases or 480 generated reports. The safe suite
  passed 6,607 with 60 skipped and 4 deselected. Strict count 620 with
  18 existing Windows diagnostics. Hosted checks now pass 17 of 17
  on both `368e166` and `ef3b810` after earlier runner shortages.
- Verified the CR-89 push at `c7a31f8`.
- CR-90 implementation `66a2db7` retains both standalone programs.
  A descriptor no longer supplies two supporting kinds for programs.
  Tests of display lines found three false alarms in the first fix,
  corrected before the 218 focused checks passed. No measured result
  changed from CR-89 across 7,681 paths, 284 additional files, the two
  development draws, 480 generated reports or the probes and review.
  None of the 41 earlier removals returned. The suite passed 6,633 with
  60 skipped and four deselected. The strict count was 620. Linux and
  Darwin passed, with 18 old diagnostics in the separate Windows check.
  No uncommitted implementation files or unrelated changes.
- Continue the installed-file review on this same branch. Keep the
  [inventory and evidence](ALARM_REVIEW.md) and the original measurements.
  No score reduction from metadata, an inspection limit or an unresolved
  call. Keep at least 515 of 539 attack imitations and 16 of 16 review
  cases with no lower band. Never execute a package or an imitation.
  1. Verified CR-90 push `d87413c`. CR-91 adds the independent class
     reader. Coverage tests at `7f57c94` had 15 failures. The 40 new
     inert combination controls at `351459b` all alarmed before the
     change (35 at 35 points and five at 45). Original scanner timing
     on the 20 JARs was 46.876 s, with 4,304 class records read. The
     new reader in isolation read 10,557. A larger budget added zero
     records. The focused repeat passed 299 tests. At `fe993a5` the scanner
     read all 10,557 class records. Total scan time was 50.395 s and
     peak RSS 349.6 MiB. The 22 files, both draws, 480 generated reports,
     all original and extra paths and probes held their scores and
     statuses, including the 40 new controls. The safe suite passed
     6,694 with 60 skipped and four deselected. Strict count 620, 18
     existing Windows diagnostics. Duplicate ZIP warnings were expected.
     Verified the CR-91 push at `75762bd`.
  2. CR-92 graph tests and implementation distinguish references,
     invocation instructions and reachability. The first run had 13
     failures. Two more tests exposed an inherited interface method
     and an overridden thread start. The focused repeat passed 149.
     At `71be40b`, 27,851 of 92,016 methods were on modeled paths.
     No scores or statuses moved across any of the normal comparisons
     or 40 Java controls. The safe suite passed 6,721 with 60 skipped and
     four deselected. Strict count 620. A separate 4,096-member diagnostic
     left 19 JAR alarms. B1745 dropped below Medium when the count
     penalty disappeared. A1697 gained a member format finding. Review
     the actual evidence for each. Keep the normal limits in place.
     See CR-92 for every difference. CR-91 passed 17 hosted checks.
     Verified the CR-92 push at `b9d1ad3`.
  3. CR-93 tracks values. The first 25 tests failed before implementation.
     Six more failures for branches and exceptions led to a second
     approach that resolved 145 argument sites against four initially.
     The focused repeat after the command-list changes passed 197.
     Candidate `c8ec6bd` marked 32 old return-address subroutines in
     A1772 invalid. Three tests failed. Marking both subroutine entry and
     continuation as unknown restored coverage of 1,141 records there.
     `d0fdcd1` resolved 154 argument sites. The safe suite passed 6,774
     with 60 skipped and four deselected. The 80 Java controls retained
     their points. All comparisons against `c8ec6bd` were identical.
     An updated script at index 5576 had changed from 0 to 65. All
     eight newer paths gave identical scores on `71be40b` and `c8ec6bd`
     with matching current bytes, including the script (65 on both).
     There are 19 current versus 18 historical alarms on 7,681 paths.
     Two macOS jobs on `b9d1ad3` had no runner and zero steps. The
     replacement jobs were queued on attempt 2. No manual rerun.
     Verified the CR-93 push at `6bc36d6`. The draft records that evidence.
     CR-94 connects values to file actions. The first 29 controls failed.
     Seven initial path tests led to a second approach for resource
     copy loops. There are 40 linked archive controls in addition to
     the 40 symbolic controls. The focused repeat passed 339.
     Candidate `246a33c` passed 6,911 with 60 skipped and four deselected.
     The measurements showed incomplete argument walks in A1697, A1846
     and B1728 plus a lost possible resource path in A2040. Do not
     publish that candidate alone. New failing controls exercised URL
     observation, repeated calls, recursion, multiple callers and frame
     lifetime. The revised bounded walk passed 120 focused tests.
     At `0b83618` all 10,557 class records and all 20 value passes
     completed. A1975, A2040 and A2044 have possible resource paths.
     No named member was established. The JARs took 56.092 s, peak
     349.7 MiB. The 20 JARs and both tar archives retained their scores.
     Matching bytes on three revisions verified the updated installed
     archives A543, A807 and B872 (35, 0 and 35). Use the revised
     digest lists for stability checks and exclude both histories from
     the third draw. All comparison groups retained their bands. The
     safe suite passed 6,922 with 60 skipped and four deselected.
     Strict count 620. CR-93 passed 17 hosted checks. The last two
     CR-92 cancellations had no runner or steps.
     Verified CR-94 on origin at `db676f7`.
     CR-95 separates the entry point, connected code paths, capability
     and incomplete inspection. The first 19 tests had 18 failures.
     Eight more failures covered attribution, missing source and load
     locations, address redaction and worker status. Four more failed
     for simple metadata queries. The repeat passed 578 with five
     skipped. The first comparison at `7f64662` found no score changes
     but the five-call summary omitted a possible launch in A1772.
     B2003 had a method property described as reflection. The next
     six tests failed at `9234cf4`, including a partial member report.
     Prioritize possible launches, describe metadata separately and
     distinguish an unfinished member from an unread class. Repeat all
     comparisons and gates before publication. Keep the subsequent
     read-only operation policy separate from the explanation change.
  4. Exercise the five requested combinations directly and with the
     different indirections. Match each residual alarm to an inert
     control with the same observable evidence. Record a second approach
     with numbers for every unresolved cause, including a larger safe
     budget for any limit. Save and measure each cause separately.
- Only after completing the above, freeze the implementation and draw
  one more content-disjoint sample from unused local ordinary files.
  The third draw has NOT been taken. Do not tune on it or include it
  in subsequent development runs. Then address code structure on a
  separate branch and draft PR. Prepare the Windows repeat and ordinary
  PC trial without running a workflow.
- Small commits, full gates before every push. No merges, tags, releases,
  branch deletion, downloads, manual workflows, live samples or host
  setting changes. Never start examples or signal unrelated processes.
  No owner input needed for this work.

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
