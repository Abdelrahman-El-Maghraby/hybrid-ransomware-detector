# Current task handoff

## Start here (2026-12-26): the rest of the work

- **Agent:** Codex active on item 4, archive and link inspection. Claude Code has stopped and edits nothing until the next handover.
- **Goal:** finish the improvement of the program: items 1 to 7 below, in this order. The owner asked on
  2026-12-26 for all of it to be finished: a short report after each item, then on to the next one. What is
  blocked is written down here with its reason, and the work goes on with the next point.
- **Only with the owner's word:** merging, tags and releases, deleting branches, downloading files, starting a
  workflow on GitHub by hand, real malware samples (never on this Mac).
- **Allowed already:** correcting missed attacks, false alarms and wrong behaviour, also when a weight, a
  threshold or the inspection coverage has to change for it. Each is a numbered finding (next free number:
  **CR-78**) with the results before and after. A price that a correction has is first worked on in code.
- **Base:** #165 merged as requested at the unchanged `e46ae74` after 17 successful checks.
  Merge commit `3ed128c` has the same tree. The source branch remains. The historical task
  notes below describe earlier work and do not reopen the decision on #165.
- **Branch:** `fix/detection-gaps` on `origin/main` at `3ed128c`. Draft #166. Last verified remote `346f1f7`.
  See [section 41](VERIFICATION_MATRIX.md) for commands, deltas and limitations.
  Keep this draft through item 4. Separate branches and drafts for items 5 and 6.
- **Items 1 and 2:** CR-64 to CR-68. From 59 to 18 alarms on the original
  7,681 paths, 480 to 493 of 539 inert attack imitations, four to three of 327
  ordinary imitations. The independent 16-case review exposed seven lost alarms
  and one lower score in the first attempt. All 16 original scores restored.
  Keep `run_probe.py OUT.json cases_review` as a fifth group. Two additional
  ordinary RunOnce imports alarmed in a separate 284-file check.
- **Item 3:** CR-69 and CR-70. Web delivery and text-note evidence.
  Commits `2848175` and `ae14eb7`. Text selection includes the saved default migration. No scripts, hyperlinks,
  installers or handlers started. No real samples used.
- **Item 4 started:** CR-71 covers destructive encryption commands. The first
  probe group gained three alarms. At `fdde621` the 7,681 ordinary scores
  and the two alarms on the separate 284 files matched item 3. The original
  probes reached 508 of 539 and 3 of 327. The 16 review alarms remained.
  The safe suite passed 6,102 tests, skipped 60 and deselected four.
- **CR-72:** one local RunOnce program now scores 10. The shared persistence
  signal remains 25. The two loose imports now score 10 and the archive
  scores 45 in the focused run. The ISO does not carry the referenced program.
  At `e8976f9`, only those three scores changed across 7,681 and 284 paths.
  Original alarms 18, supplementary alarms zero. No change in any of the
  866 probes or the separate 16 review cases. The safe suite passed 6,275
  tests with 60 skipped and four deselected. See section 41 for limitations.
- **CR-73:** compressed streams and ZIP packages. The added XZ, bzip2,
  compressed tar, JAR, MSIX and AppX coverage passed the 395-test focused
  run with one skip. At `bff6c3c`, 6,318 safe tests passed, 60 skipped,
  four deselected. The ordinary lists and review were unchanged. The original
  groups gained six alarms (514 of 539). The three ordinary imitations still
  alarmed. Java bytecode itself is not analysed.
- **CR-74:** CAB, ARJ, ACE records and UDF. The focused checks passed 434
  tests, three skipped. Missing readers, multi-volume and compressed ACE
  contents remain explicit gaps. At `9ed02fb`, all ordinary and imitation
  scores were unchanged. Three broken archives now show partial inspection.
  Safe suite 6,343 passed, 60 skipped and four deselected. Strict count 620.
- **CR-75:** bounded standalone VHD and VHDX inspection. The focused
  run passed 162 tests using synthetic FAT volumes. No disk attached.
  Parent disks, dirty logs and unsupported layouts stay partial.
  At `4ec058e`, the 7,681 and 284 paths were unchanged. The VHD and
  VHDX probes now report partial inspection. No imitation score changed.
  Safe suite 6,369 passed, 60 skipped and four deselected. Strict count 620.
- **CR-76:** PDF actions, external Office relationships, Word fields and
  literal spreadsheet links to downloads at numeric IP addresses score 35
  once. The final focused run passed 242 tests. No address was opened.
- **Item 4 comparison:** CR-76 at `540e9d9` changed one PDF from 0 to 35.
  On the four original groups, 515 of 539 inert attack cases and 3 of 327
  ordinary imitations reached Medium. No attack score fell. The 16 review
  scores matched the original. The retained lists stayed at 18 alarms on
  7,681 paths and zero on 284. The independent draw was fixed before its
  scan. No real sample, launched probe or remote lookup was used.
  The safe suite passed 6,431 tests in 356 seconds on macOS with Python
  3.14. It skipped 60 and deselected four. Strict count 620.
- **Independent measurement at `540e9d9`:** on 5,382 installed files,
  five alarms became ten. Four went away and nine appeared in JARs.
  Reviewed all 362 changes. The 240 new inventory reports stayed clean.
  Section 41 records the selection and its limits, including lost lists.
- **CR-76 test correction:** on `346f1f7`, two Linux runs failed seven
  PDF assertions each. Without optional OCR helpers, the blank fixture
  correctly reports partial. Reproduced locally. The 63 focused tests pass
  both with and without external OCR programs after separating the text
  page from the no-OCR case. No production change. The other five failed
  jobs had the same seven page-count failures in their logs. Two macOS
  jobs were cancelled before their first step due to runner capacity.
- **CR-77:** prioritise declared Java launchers and check ZIP content
  with a stream suffix. Reviewed all nine new JAR alarms in section 41.
  Keep all nine. A byte-identical web copy discount failed five stronger
  tests and was removed. Another matching launch class previously hidden
  by packaging evidence rose from 10 to 45. Focused tests 368 passed,
  two skipped. The independent 5-to-10 result stays frozen.
- **Verification at `f9eccc7`:** 6,482 passed, 60 skipped, four
  deselected. Strict count 620. All 7,681 + 284 recorded results and the
  four probe groups plus 16 review cases matched CR-76. No lost alarm.
  The first draw, now development data, reached 12 alarms after two
  previously hidden launch declarations at 0 and 10 reached 35 and 45.
  All 240 generated controls stayed Clean. Preserve the original 5 to 10.
- **Next action:** finish the second independent comparison and push
  item 4. Continue on the separate security branch with helper signalling
  first. Keep the existing S-Y1 and S-Y4 scores until stronger evidence.

### The work, in this order

1. **Ordinary files with an alarm.** The files are listed in `known_false_alarms.txt` beside the tools (below).
   - `svg_active_content` 40, icons of OneDrive and HP: a `foreignObject` alone counts as active content
     (`detectors/web_content.py`, `_SVG_ACTIVE`). Theirs is empty (Adobe Illustrator leaves one of 1 by 1) or
     holds a `div` for a blur. live-server's `test.svg` is different: it has a script and an `onclick`.
   - `Bitcoin_Address_With_Payment_Context` 40 (`rules/ransomware_generic.yar`), on two logs, a data file and a
     protection list of Apple, a page of ImageMagick and a script of Outlook that is gone by now: any run of 26
     to 40 letters and digits counts as an address, also the number of a Git commit. Idea, not tried: a real
     address has a checksum (Base58Check, Bech32), which code can test without missing one.
   - Apple's `EnterFullscreen.pdf`, `encrypted_content` 70 (`detectors/partial_encryption.py`): CR-62 does not cover
     every such picture.
   - botocore's descriptions of Amazon RDS, S3 and MediaConvert (`service-2.json.gz`), 65:
     `Crypto_Ransom_Extortion_Combo`, whose words lie far apart in more than a megabyte of text.
   - Found with the new list (below): `mcpProcessMain.js` of the editor Cursor, `Critical` 100, by
     `PowerShell_Download_Cradle` and the script check together: a program of 840 KB that also holds text about
     PowerShell. Microsoft's `Azure.Identity.dll`, 65, by the same rule.
   - `archive_executable` 35, `Medium` by itself: archives of PyCharm, Anghami, Homebrew, thread-stream and VMware
     with a program in them. An attack brings a program in an archive too: find what tells them apart before
     any weight changes.
   - Playwright's `reinstall_*_win.ps1` 65: they fetch an installer and run it. Probably right.
2. **Windows files that start something and read as `Clean`:** `.library-ms` and `.url` whose folder is a remote
   WebDAV share, `.settingcontent-ms`, `.scf` with an icon on a server, `.iqy`, `.csv` with a formula that starts
   a program, `.rdp`, `.reg` with a start entry, `.sct`, `.jnlp`, `.appinstaller`; the same inside an archive.
   A new type goes into `SUPPORTED_EXTENSIONS` and `_ADDED_LATER[0]` (`engine/config.py`), a group of
   `_TYPE_GROUPS` (`aegis_gui/formatting.py`) and the list in `docs/DATASET_PLAN.md`.
3. **Web pages and ransom notes.** Missed or too low: a program carried as `Uint8Array([...])`, a page that asks
   the user to paste a command into the macOS Terminal or into a file dialog, `location.replace(atob(...))`, an
   `.xhtml` page that carries a file, a password form that is sent by `fetch`. Ransom notes in `.txt`: ordinary
   English ones without the known phrases, and Spanish, Portuguese, French and German ones.
4. **Ordinary tools, archive types, links.** Encryption by a script with BitLocker or RAR
   (`detectors/script_commands.py` has the table for it). Archives that are not opened: `.tar.xz .tar.bz2 .xz .bz2
   .cab .ace .arj .vhdx`; `.jar` and `.msix` only in part; a `.vhd` even counts as completely scanned, which is
   wrong; ISO images that have only a UDF tree. Links to a program or an archive on a bare address in PDF and
   Office files.
   After item 4: a measurement with ordinary files that were never used before, reported as it is. The files of
   the last one (matrix, end of section 41) are used up once item 1 corrects something with them.
5. **The security of the program itself.** A helper process that runs `exec` between the check and the signal
   survives, because `Descendants.stop` (`engine/helper_processes.py`) ignores the result of the signal (L-E5). A
   burst of encrypted-looking files whose writer is not known raises no alert. The decoy files' answer
   `stop_writers` stops every program that has a file open in the folder, on Windows also one that only reads
   (off by default). A memory scan that fails is only written to the debug log (`core/fileless.py`). Then the
   suspicions of the [register](FINDINGS_REGISTER.md) that nobody has reproduced or closed yet (SU-1 to SU-4,
   RV-S5, RV-S6, RV-I1, S-01, S-03, S-04, H-03, OOM-H). S-Y4 (services, P1 to P3) needs the owner's choice.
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
  (`mypy_ci.sh`; the `.venv` has 2.4.0); the strict count may not rise (now 621, baseline 643); the safe suite.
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
- A macOS check on GitHub that is cancelled without a single step never got a machine: repeat it when the run has
  ended. Read the log of every other failure before calling it chance.

### Dates

- After 2 January 2027, when Pillow 13.1.0 is out: start `lock-refresh`, then remove the exception and its test
  (`tools/audit_exceptions.py`). It ends by itself on 2027-01-10, and the audit fails from then on.
- #164 (Dependabot, `softprops/action-gh-release` 3.1.0) is open. It is used only when a release is made.

## Detection accuracy (2026-12-22, part 2 of 4)

- **Goal** (owner's request of 2026-12-22; since 2026-12-26 without a stop between the parts, see
  above): improve the program in four parts: 1. the desktop app (done: #159,
  merged on 2026-12-22 as `b7bfa23` with the owner's word); **2. detection accuracy through
  code and YARA rules (in work)**; 3. the security of the program itself; 4. code
  structure. For part 2 the owner also said: add what is missing and correct any mistake.
- **Merged on 2026-12-23 with the owner's word:** #162 (`7c393c7`) and then #160 (`f4b5312`,
  CR-40 to CR-54; `main` has exactly the tree of `1e8b13d`, whose 21 checks were green), then #163
  (`548403f`, CR-55 to CR-58: false alarms on shortcuts, on software in archives, on large archives
  and links, and on macros).
- **Branch:** `fix/macro-actions`, from `548403f`, for what the owner asked for with the merge of
  #163. Its pull request, #165, is a draft; merging it needs the owner's word.
- **Method:** a failing test first; each finding has a CR number in the
  [register](FINDINGS_REGISTER.md), section 8; the runs are in the
  [verification matrix](VERIFICATION_MATRIX.md), section 41. After each item the same
  15,932 ordinary files were scanned again (that list is lost, see "How to check" above).
- **Done on this branch:** CR-59, macros that delete, copy or send something by themselves without
  asking are `Medium` again (`detectors/macro_deeds.py`), and one list of Office endings for all
  checks (`engine/office_types.py`): macros in ten old endings were never read.
- **Done on this branch:** CR-60, `Low` is no alarm in the desktop app any more, and Microsoft's 90
  Excel add-ins that were `Low` are `Clean`.
- **Done on this branch:** CR-61, the official installers of well-known programs are no attack
  (`detectors/known_installers.py`, 17 addresses). Found on the way and closed: a download that is
  run at once, written without `http://` or piped into a shell by a Node.js program.
- **Done on this branch:** CR-62, pictures in PDF files that Apple's old software wrote are not
  called encrypted, and letters in a packed picture are no action of the PDF.
- **Done on this branch:** CR-63, an encrypted file whose first two bytes happen to be those of gzip
  is called encrypted. It came from GitHub's first run for #165: six tests of
  `tests/test_recovery.py` failed on Windows with Python 3.9, because their random bytes began so.
- **Ordinary files, CR-59 to CR-62 together:** of 15,890 the ones at `Medium` or more went from 21 to 16,
  the `Low` ones from 519 to 417; none rose. Of 2,884 ordinary Windows scripts three rose from
  `Clean` to `Low`. No weight changed. The prices are in the matrix.
- **Checks of CR-59 to CR-62** (`ef1e604`, this Mac, Python 3.14): the whole safe suite 5,867 passed,
  60 skipped, 4 deselected, in five parallel parts; the tests with a real window 30 passed; ruff,
  bandit and mypy 2.5.0 clean for Linux and macOS, strict count 621 (baseline 643).
- **Checks of CR-63** (this Mac, Python 3.14): the whole safe suite 5,871 passed, 60 skipped,
  4 deselected, 2 failed, because the new test loaded a part of the live protection that a scan must
  never load. Corrected in the test; then the 131 test files that use the changed ones: 3,993 passed,
  34 skipped. ruff, bandit and mypy 2.5.0 clean; the 866 imitations gave the same results.
- **Checks of CR-55 to CR-58:** in the text of #163. All checks of its last commit (`5597228`)
  passed on GitHub, on Windows too.
- **`main` was red twice on 2026-12-23.** For `7c393c7` on Ubuntu 24.04 with Python 3.9: a mistake in
  a test, corrected in `f91b8f9`, and `test_the_demo_stops_the_encryptor_and_restores_the_files`; all
  of them passed there for `548403f`, with CR-49 and CR-50. For `548403f` on Windows with Python 3.9:
  `test_marker_in_memory_is_found`, for the second time on a Windows machine. The memory check found
  the region but not the marker in it. The cause is not known: a scan that fails is only written to
  the debug log. The test shows that log now when it fails. The repeated job passed: all checks of
  `548403f` are green.
- **CR-49 to CR-51 were not planned.** They came from two tests that failed on Windows for
  `240c6c1`, both times. The live protection without administrator rights disturbed other
  programs, blamed an editor instead of the encryptor, and never copied ordinary saves for
  recovery. Measured on GitHub's Windows and Linux machines and on this Mac with a temporary
  workflow, whose branch is deleted again; the figures are in the verification matrix.
- **Checks of CR-54:** the whole safe suite on this Mac 5,148 passed, 57 skipped, 4 deselected;
  the tests with a real window 30 passed; mypy 2.5.0 clean for Linux and macOS, strict count 631
  (baseline 643). On GitHub both Windows jobs failed first: the names of 16 tests with long
  arguments were longer than Windows allows for an environment variable, where pytest puts them.
  They have short names now; 5,021 other tests passed there.
- **CR-54 was compared with Windows itself** on GitHub's Windows Server 2022 and 2025 and
  Windows 11, with a temporary workflow, whose branch is deleted again: 615 shortcuts of these
  machines are `Clean`. `tests/test_shortcut_windows.py` repeats the comparison for the examples
  on every Windows job.
- **Two tests with a short time limit** failed on GitHub's Ubuntu with Python 3.12 for `6b5c54c`
  (`test_shared_vt_pace.py`, `test_slow_layer_deadline.py`). They were changed with CR-54.
- **CR-53 was not planned.** It came up while the pypdf advisory below was measured: a small PDF
  made a library write 47 MB of its content into the log of a server.
- **CR-52** used 2,884 ordinary Windows scripts of six public collections, downloaded with the
  owner's word on 2026-12-22 and scanned as text. They are not in the repository.
- **Dependency audit:** two findings, both dealt with in #162 (merged; issue #161 is closed).
  CVE-2026-137940 in Pillow 13.0.0 (ImageMath, which nothing here uses) has no fixed release
  yet: with the owner's word there is an exception until 2027-01-10
  (`tools/audit_exceptions.py`), after which the audit fails again by itself. When Pillow 13.1.0
  is out (planned for 2 January), start `lock-refresh` by hand and remove the entry.
  CVE-2026-150312 in pypdf 6.21.4 was published on 2026-12-22 and does reach the program (a small
  PDF that uses much memory, held by the limit of the scan process): the lock files are at
  pypdf 7.4.2, and so is the `.venv` on this Mac since 2026-12-23.
- **Not claimed:** a detection rate. That needs real samples in the isolated machine.

## Open points from the maintenance branch

`chore/maintenance-cleanup` was merged on 2026-12-22 as `bbcd6f9` (#158). Found then and
left alone, because each needs a decision or belongs to another step:

- No tool writes the manifest that `docs/DATASET_PLAN.md` part 3 asks for before
  the first scan, and none converts a MalwareBazaar export to the
  `sha256,type,family` labels file.
- `--allow` and `--fuzzy-hash` say "file not found" for a missing file but exit
  0. Another exit code would change an interface scripts may use.
- `detectors/authenticode.py` says in its docstring that no score changes. Since
  2026-12-12 a signature that does not hold leaves two PE checks on (the
  changelog describes it).
- `docs/security-overview/` is an edition for 4.8.0: its sources were edited after
  its PDF was built, and it still counts 31 YARA rules in five files (33 in six). It does
  not know the shortcut check (CR-54) either.
- `build.py` and `tools/make_installer.py` each have `engine_version()` and write
  `SHA256SUMS`. A mistake there shows only when a release is built.
- `RansomwareScanner.py` holds the whole command line (1,595 lines). A larger change
  than a clean-up.

The dataset step (M1/X1) starts only when the owner sends the dataset's details and
authorises the run in the isolated machine (`docs/DATASET_PLAN.md`, part 3).

## State on 2026-12-15

All Claude Duet pull requests, #93 to #137, are merged through one
integration branch, `integrate/claude-duet-2026-12-15`, and its pull request
into `main`. #123 was the Claude Duet integration check; its merges and
conflict fixes are the base of this branch, so it is closed as merged too.

- Restore point before the merge: tag `pre-duet-merge-2026-12-15` (`83ee95c`).
- The earlier per-branch notes (811 lines) are in git history: see this file
  at `bf94255` (head of #123).

## How the merge was done

1. Start from #123 (`bf94255`): `main` plus #93 to #120 and the #114 fix, with
   its conflicts already resolved. Its code conflict fixes were read and kept:
   `engine/validation.py` (console and runtime checks both listed),
   `core/runtime_etw.py` (`EV_FILELESS` is -4 so it does not collide with
   `EV_VSSAPI`), `core/runtime_guard.py`, `Dockerfile`, `.dockerignore` and
   `tests/test_privilege_separation.py` (all containment modules listed).
2. Merge every PR head in number order. Heads already inside #123 were
   skipped; newer commits on #93, #103, #104, #113 and #117 came in too.
3. Conflicts in `CHANGELOG.md`, `.gitignore` and `.dockerignore` kept both
   sides; `docs/HANDOFF.md` kept this branch's copy (rewritten here).
4. Code conflicts, each resolved by keeping both changes:
   - #126, `core/containment.py`: the reused-parent-ID check from #103 now
     calls `protection_reason(..., system=, runner=)` from #126.
   - #131, `Dockerfile`: the base image's pip is removed (#131) and the
     console group comment stays.
   - #132 SIEM with the console (#105/#117): `core/outbox.py` has the channels
     `webhook, email, console, siem`; `channels_for`, `senders_for` and
     `queue_and_send` handle both; `core/outputs.py` queues when either is
     set; `engine/validation.py` runs `_console` and `_siem`; both settings
     blocks in `engine/config.py` and `.env.example`.
   - #133: `CONSOLE_RULEPACK_UPDATES` sits with the console settings.
   - #134: `core/runtime_replay.py` added to the privilege-separation list;
     its docs section renumbered 4.2 (4.1 is the benchmark).
   - #135: `detectors/file_integrity.py` imports both `partial_encryption`
     and `byte_counts`.
   - #136: `detectors/scoring.py` imports both `PeSignal` and `PluginSignal`.

## Fixes for problems that appear only with the PRs together

- `core/runtime_replay.py` (#134 with #111): the synthetic OpenPGP file had a
  six-byte header, which the strict OpenPGP check rejects, so the
  benign-user-encryption trace tripped. It now has the full `gpg -c` header
  (salt, count byte, encrypted data packet tag).
- `tests/test_ci_worker_coverage.py` (#93 with #131): the coverage step is
  found by its name prefix; #131 renamed it when it raised the gate to 93 %.
- `docs/ATTACK_MAPPING.md` (#124 with #136): `detector_plugin` is listed.
- `detectors/partial_encryption.py` (#114, found by the #131 fuzzer in CI on
  #138): an OLE DIFAT sector cut short by the end of the file made
  `struct.unpack` fail; it now counts as a cut-off file, as the FAT loop
  below it already did. Regression test in `tests/test_partial_encryption.py`.
- `tools/mypy_strict_baseline.json` (#131): the strict ratchet's baseline was
  measured on #131 alone. The other PRs, written before the ratchet existed,
  add 148 strict errors (missing annotations, untyped generics; no behaviour).
  The baseline is raised to the merged count, 1,057 to 1,207 (mypy 2.4.1, the
  CI install on Python 3.12; `tools` counts 2 more there than on 3.14), so new
  code still cannot add errors. Lowering it is follow-up work.
- Coverage floor (#131 raised it to 93 % on main + #129): the merged tree
  measures 90.84 % in CI, so the floor is 90 % (`pyproject.toml`,
  `quality.yml`, README, `docs/CODE_QUALITY.md`, `docs/RELEASE_SCOPE.md`).
  Raising it back is follow-up work.
- `detectors/partial_encryption.py` (#114, second fuzz find in CI on #138): a
  DIFAT chain that names its own sector as the next one, with a huge DIFAT
  count, kept both OLE readers looping (CI timeout). Both loops now stop at a
  sector they have seen. Regression test added. A local mutation run of the
  OLE and PPT paths afterwards (about 1.8 million inputs, 5 s limit each)
  found no crash or hang.
- `.github/workflows/tests.yml`: the test job's limit is 40 minutes, not 25;
  with about 3,600 tests the Windows Python 3.9 job ran past 25 minutes while
  still passing.
- `tests/test_guard_benchmark.py` (#122): the load phase must write at least
  one file, not more than 10; a Windows Python 3.9 runner wrote 7 in 2 s.

## Checks on the integration branch (local, macOS, Python 3.14)

- ruff clean; mypy clean on 133 files; bandit (the CI command) clean; no
  bidi characters.
- Full suite before the three fixes: 3,599 passed, 48 skipped, 2 failed (the
  two tests fixed above); `main` alone: 2,731 passed, 11 skipped.
- Same results on `main` and on this branch for the 27 false-positive example
  files (`tests/fp_examples.py`, as text and as .docx): no score changed.
- CI: see the integration pull request.

## Gates restored on 2026-12-16 (#139 to #146)

The two gates relaxed for the merge are back at or past their earlier level.
main = `b09dd81`, no open pull requests.

| Gate | Before the merge | After the merge (#138) | Now |
|---|---|---|---|
| Coverage floor (`fail_under`) | 93 % | 90 % | 93 % (#144; measured locally 95.02 %) |
| mypy --strict baseline | 1,057 | 1,207 | 945 (#143, #145, #152 on mypy 2.5.0) |

- #139 to #142: tests with fakes for the ETW, Windows service, service
  installers, fileless, macOS, runtime sources, VSS, shadow copies and remote
  sessions modules. Two test fixes before merging: #139's
  ETW-unavailable test started a real session on the Windows runner (as
  administrator) and hung both Windows jobs, so it now sets the platform to
  linux; #141's fanotify decode tests reached `os.pread`, which Windows lacks,
  so they fake it.
- #143 (core) and #145 (api, detectors, engine): type annotations only. The
  baseline is counted without the optional packages, as the lint job runs it;
  `tools` stays 80, its count on CI's Python 3.12 (78 on 3.14).
- #146: #145 had moved `core/fileless.py` to import `trusted_which` from
  `core.tools`, but #141's macOS tests replace `core.containment.trusted_which`,
  so main failed on every Linux and Windows job once both were in. The import
  goes back to `core.containment`, which re-exports the name explicitly.
  Lesson: update each PR with main and let CI run again before merging, not
  only after its own run.
- Timing-sensitive tests that failed now and then on slow runners (2026-12-16; for those that use
  the best-effort source, CR-49 to CR-51 found the cause in the program on 2026-12-22):
  - `test_guard_benchmark` and `test_recovery`
    (`test_files_encrypted_before_the_stop_are_recovered`): with 80 and 60
    files the simulator sometimes finished before the best-effort watchdog
    source saw it (Linux CI). They now use 300 and 200 files, and the
    benchmark row reports `unattributed` events for the next failure.
  - `test_demo_guard` (#151): the same race with 60 files on Linux CI,
    Python 3.9 (2026-12-16); it now uses 200, the demo's default.
  - `test_tamper_service`: the test took the supervisor's first child for the
    worker; right after a restart that was once a short-lived helper. It now
    picks the child started with `--background`.
  - A real fault found the same way: on Windows, containment also stopped
    older processes whose dead parent's ID had been reused by the stopped
    process (`test_vss_guard`, fixed in #148).
  - `test_runtime_guard` (`test_watchdog_guard_stops_a_slow_encryptor`) failed
    only on Duet development branches of 2026-12-12 (later on others, too: CR-49);
    `test_partial_encryption`
    (`test_tiny_random_chunks_in_a_small_text_file_are_found`) left no failure
    log that is still kept. Unchanged; watch for them.
- mypy 2.5.0 came out on 2026-12-16 and the lint job, which installed the
  latest mypy, failed on main right after #149 with four new errors in
  `engine/layers.py` and `engine/workers.py` (no code had changed). The lint
  job now installs the mypy version in `tools/mypy_strict_baseline.json`, as
  the strict ratchet already did. Moving to a newer mypy is a separate change:
  fix its new errors and raise the version in that file together.
- #152 moves both mypy runs to 2.5.0: `data` in the sandbox layer and `cfg`
  in the scan worker are annotated `Dict[str, Any]` (mypy 2.5.0 had inferred
  the value type from the first keyword arguments). Clean on 2.4.1 and 2.5.0.
  The strict baseline is 945 (aegis_gui, api and engine one lower each under
  2.5.0); `tools` stays 80, its count on CI (78 on macOS).

## Known limits (from the Claude Duet PRs)

- #126: a disguised program inside a user-writable folder under System32 or
  SysWOW64 (Tasks, spool\drivers\color, ...) was still protected. Fixed in
  #153: a protected name counts as the system program only directly in those
  two folders. No signature check: a program in System32 itself needs
  administrator rights to put there.
- #132: SIEM export is desktop only (D22: the Docker scan service has no
  network route out) and not tried against a named SIEM product. #154 added
  `udp://` (RFC 5426; plain, and the outbox cannot know whether it arrived)
  and a SIEM section with a test send on the desktop app's Alerts & cloud page.
  That page is now fully annotated: strict baseline `aegis_gui` 461 to 417.
- The runtime protection drivers for Windows (ETW, VSS) and macOS (Endpoint
  Security) are tested on CI runners and with replayed traces, not on a
  machine under a real attack.

## Windows test on GitHub runners (2026-12-18)

The owner approved running the Windows test on GitHub-hosted runners (inert
simulators only). On main `63917ac`:

- `tests` (push run 49981065562): both Windows jobs passed, with ETW runtime
  protection, VSS, the tamper protection service, SMB remote encryption and
  the guard benchmark.
- `installers` (dispatch 50380636864): the Windows setup installed silently,
  passed the smoke test and uninstalled cleanly; deb and server passed too.
- `desktop-platforms` (dispatch 50380630860): `host-protection` (with
  Controlled Folder Access) and `windows-binary` passed. `gui` failed on all
  three systems: the 125 % and 150 % tours found no scan results. Cause: the
  tour and the smoke test wrote the user's real GUI settings file (see the
  changelog); fixed on `fix/gui-tests-use-temp-settings`. Locally (macOS,
  throwaway HOME) the smoke test and three tours pass and the real file is
  unchanged.
- On this Mac the same fault had left deleted test folders as the scan folder:
  `~/RansomwareScanner/gui_settings.json` (a local tour, 2026-12-07) and the
  checkout's `.env` (three scan lines from a GUI test, 2026-11-14; it held
  nothing else). With the owner's approval (2026-12-18) both were cleared, after
  backups in `~/Documents/AegisSentinel-backups/`; the GUI now loads
  the default scan folder (the user's Downloads), the default file types and 6
  hours.
- `test_demo_guard[speed]` on Windows, Python 3.12 (PR #155 run, 2026-12-18):
  12 files encrypted before the stop, 11 restored. Cause (CR-38): the
  best-effort source stored a half-encrypted copy with no writer pid, so the
  stop could not drop it, and recovery compared the file with that copy.
  Fixed and merged (PR #156, merge `df8136a`, 2026-12-19; all 23 checks
  passed). `test_fileless.py::test_marker_in_memory_is_found` failed once on
  Windows 3.12 in that PR (the memory scan found no marker) and passed on a
  rerun; it did not fail in the 15 runs before.
- Installed-program guard check (branch `ci/windows-installed-guard-test`,
  2026-12-19): `tools/installed_guard_check.py` starts the installed
  `hrd-scanner --background` with `RUNTIME_GUARD=1` and `RECOVERY_STORE=1` on a
  throwaway folder, waits for the baseline copy, runs the inert encryption
  simulator, expects a trip on the simulator's pid before it reaches every
  file, ends the program abruptly, then restores with the installed
  `--recover` and compares every overwritten file byte for byte. The Windows
  job of `installers.yml` runs it between the smoke test and the uninstall.
  Locally (macOS, source tree, fsevents, throwaway HOME): 16 of 60 files
  overwritten, all 16 restored.
  On the PR (#157, 2026-12-19) the Windows installer job passed: ETW source,
  the guard stopped the simulator after 14 of 90 files, the installed
  `--recover` restored all 14 byte for byte, then the clean uninstall.
  `test_demo_guard` (both cases, watchdog source) failed once on
  ubuntu-24.04 Python 3.9 in that run (the guard did not trip) and passed on a
  rerun; main at `df8136a` had passed the same job. The lookup of the best-effort
  source was rewritten with CR-49 and CR-50.
- Order agreed with the owner (2026-12-19): finish this check, then M1
  (detection rate on real samples, measured safely), then code signing.

## Next steps

- If a timing-sensitive test above fails again, read its failure log before rerunning.
- Owner's request (2026-12-17): when the known limits above are done, test the
  program on Windows (the owner's Windows PC, or the GitHub-runner workflow
  with the owner's approval; inert simulators only). This Mac cannot run x86
  Windows.
- New work starts on its own branch from `main`.

Technical task state only. Update this file on the task branch, never directly
on main ([AI_WORKFLOW.md](AI_WORKFLOW.md)).
