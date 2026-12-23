# Current task handoff

## Detection accuracy (2026-12-22, part 2 of 4)

- **Goal** (owner's request of 2026-12-22): improve the program in four parts, one at a
  time, with a report and the owner's word between them: 1. the desktop app (done: #159,
  merged on 2026-12-22 as `b7bfa23` with the owner's word); **2. detection accuracy through
  code and YARA rules (in work)**; 3. the security of the program itself; 4. code
  structure. For part 2 the owner also said: add what is missing and correct any mistake.
- **Merged on 2026-12-23 with the owner's word:** #162 (`7c393c7`) and then #160 (`f4b5312`,
  CR-40 to CR-54; `main` has exactly the tree of `1e8b13d`, whose 21 checks were green).
- **Branch:** `fix/false-alarms`, from `1e8b13d`, for the false alarms. Its pull request is a
  draft; merging it needs the owner's word. Agent: Claude Code; nobody else works on it.
- **Method:** a failing test first; each finding has a CR number in the
  [register](FINDINGS_REGISTER.md), section 8; the runs are in the
  [verification matrix](VERIFICATION_MATRIX.md), section 41. After each item the same
  15,932 ordinary files are scanned again: no new alarm may appear without a reason.
- **Done on this branch:** CR-55, the three false alarms on shortcuts that CR-54 stated as its
  price: a program in a folder for temporary files, one on a server with a public number, a
  portable program that comes with its shortcut in one archive.
- **Done on this branch:** CR-56, ordinary software in archives. Every archive with a program in
  it was `Medium` 35; now only one whose program comes alone or among documents. 390 of 867
  ordinary archives of this Mac had the finding, 5 have it now; no imitation of an attack fell.
  The price is in the verification matrix: an attack that comes as a package reads `Clean`
  unless one of its files shows something.
- **Done on this branch:** CR-57, large archives and links. An archive with more than 100 MB of
  content was called a ZIP bomb and not opened, and a link an escape. 20 of 867 ordinary archives
  fell, none rose. `detectors/container_extractor.py` has one way through the checks for all formats
  now (`_chosen`) and opens archives inside level by level. The price is in the verification
  matrix: a program filled up with random data over the limit is `Medium`, not `High`.
- **Done on this branch:** CR-58, macros in Office files. `detectors/macro_code.py` reads the source
  before olevba looks for its words, and adds signs that olevba has no word for. Microsoft's 150
  Excel add-ins are `Clean` or `Low` now instead of up to `Critical` 100; 68 of 72 imitations of
  attacks are `Critical`, 46 before. No weight changed. The price is in the verification matrix:
  a macro that copies, deletes or mails one thing is `Low` or `Clean` now, not `Critical` or `Medium`.
- **Checks of CR-58** (this Mac): the whole safe suite 5,651 passed, 60 skipped, 4 deselected, in
  four parallel parts; the tests with a real window 30 passed; ruff, bandit and mypy 2.5.0 clean for
  Linux and macOS, strict count 621 (baseline 643).
- **Checks of CR-57** (this Mac): the whole safe suite 5,413 passed, 60 skipped, 4 deselected, in
  four parallel parts; the tests with a real window 30 passed; ruff, bandit and mypy 2.5.0 clean for
  Linux and macOS, strict count 621 (baseline 643).
- **Checks of CR-56** (`3fac570`, this Mac): the whole safe suite 5,270 passed, 59 skipped, 4
  deselected, and 8 tests about shortcuts that still expected the old points; they were corrected
  and pass; the tests with a real window 30 passed; ruff, bandit and mypy 2.5.0 clean for Linux and macOS.
- **Checks of CR-55** (`f91b8f9`, this Mac): the whole safe suite 5,213 passed, 59 skipped, 4
  deselected, run in three parallel parts; the tests with a real window 30 passed; ruff, bandit
  and mypy 2.5.0 clean for Linux and macOS.
  Nothing of it has run on Windows yet: `test_what_7_zip_writes_on_windows` and the mark that a
  browser writes (`Zone.Identifier`) wait for the checks of the pull request.
- **`main` was red on 2026-12-23** for `7c393c7`, on Ubuntu 24.04 with Python 3.9 only: three
  tests. `test_a_password_protected_member_is_random_by_design` was a mistake in the test (random
  data can hold the mark that it looks for, about once in 21,000 runs), corrected here in
  `f91b8f9`. `test_the_demo_stops_the_encryptor_and_restores_the_files` failed twice with
  "the encryptor was NOT stopped"; CR-49 and CR-50 rewrote that lookup and came to `main` later,
  with #160. That this ends the failure is expected, not verified.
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
- **Next:** a report to the owner. After the owner's word, on this branch: the other false alarms
  on ordinary files. A script of the npm package `claude-mem` is `Critical`, some Apple PDF
  pictures are `Medium` or `High`, and the desktop app calls a `Low` file suspicious.
- **After that, each with the owner's word:** settings and location files; web pages; ransom
  notes in other languages; encryption with ordinary tools (BitLocker, RAR;
  `detectors/script_commands.py` has the table for it); archive types that are not opened;
  links in PDF and Office files.
- **Dependency audit:** two findings, both dealt with in #162 (merged; issue #161 is closed).
  CVE-2026-137940 in Pillow 13.0.0 (ImageMath, which nothing here uses) has no fixed release
  yet: with the owner's word there is an exception until 2027-01-10
  (`tools/audit_exceptions.py`), after which the audit fails again by itself. When Pillow 13.1.0
  is out (planned for 2 January), start `lock-refresh` by hand and remove the entry.
  CVE-2026-150312 in pypdf 6.21.4 was published on 2026-12-22 and does reach the program (a small
  PDF that uses much memory, held by the limit of the scan process): the lock files are at
  pypdf 7.4.2, and so is the `.venv` on this Mac since 2026-12-23.
- **For the part on the security of the program:** the decoy files' answer `stop_writers` stops
  every program that has a file open in the folder (on Windows also one that only reads); a burst
  of encrypted-looking files whose writer is not known raises no alert; a helper that runs `exec`
  between the check and the signal survives (L-E5).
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
