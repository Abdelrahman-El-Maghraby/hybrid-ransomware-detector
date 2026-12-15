# Current task handoff

## State on 2026-12-15 (authoritative; older sections below are history)

Read this section first. Older sections describe each branch when it was
written and may be out of date; the PR graph and git history win.

- `main` is at `83ee95c` (PR #92, part 5.6). Nothing above #92 is merged.
- 44 open draft PRs, #93 to #136, all "Claude Duet test", none merged.
- This branch (#123) merges the stacks #93 to #120 plus the #114 fix. It does
  not contain #121, #122, #124 to #136. It is a check, not a merge candidate.
- It holds #114 up to `30438fa` (its current head): on 2026-12-15 the owner
  asked to update this branch, and #114 was merged into this branch only
  (merges `d9a20bb` and, after the item 8 fix, a second clean merge; nothing
  merged into main or any other branch). The one conflict was `CHANGELOG.md`
  in the first merge (both sides added entries; both kept, #114's bullets
  under the partial-encryption entry).

### Open PRs (base, CI of the last run, merges cleanly into its base)

| PR | Purpose | Base | CI | Merges |
|---|---|---|---|---|
| #93 | 5.7 coverage inside scan workers | main | 14 ok at `3b0487a` (damaged coverage file fix) | yes |
| #94 | 5.7b worker shutdown, module tests | #93 | 14 ok | yes |
| #95 | 5.8 end-to-end tests | #94 | 14 ok | yes |
| #96 | 5.9 skip script-marker searches that cannot match | #95 | 14 ok | yes |
| #97 | 5.10 YARA rules (lures, ESXi) | #96 | 14 ok | yes |
| #98 | 5.11 no module split (docs) | #97 | 14 ok | yes |
| #99 | 5.12 C3 Linux memory cap | #98 | 14 ok | yes |
| #100 | 5.12b sandbox stall test timing | #99 | 14 ok | yes |
| #101 | 5.12c GUI tests leave no .env | #100 | 14 ok | yes |
| #102 | 5.12d Kubernetes docs | #101 | 14 ok | yes |
| #121 | older CLI tests skip with a .env | #102 | 14 ok | yes |
| #103 | runtime guard (Linux fanotify); `bc2b184` reused-ID fix | main | 14 ok | yes |
| #104 | file recovery | #103 | 14 ok | yes |
| #109 | Windows ETW guard | #104 | 14 ok | yes |
| #110 | Windows VSS watch and recovery | #109 | 14 ok | yes |
| #113 | tamper protection service | #110 | 14 ok at `6ccce79` (start-up allowance) | yes |
| #115 | VSS deletion via WMI/VSS API | #110 | 14 ok | yes |
| #116 | remote (SMB) encryption cut-off | #110 | 14 ok | yes |
| #118 | macOS FSEvents guard | #110 | 14 ok | yes |
| #119 | macOS Endpoint Security helper | #118 | 14 ok | yes |
| #120 | fileless / in-memory checks | #110 | 14 ok | yes |
| #122 | guard benchmark | #110 | 14 ok | yes |
| #125 | demo script | #110 | 14 ok | yes |
| #126 | containment: system names only in system folders | #103 | 14 ok | yes |
| #105 | central console | main | 14 ok | yes |
| #117 | console TLS/mTLS/auth | #105 | 14 ok | yes |
| #130 | console in Docker | #117 | 15 ok | yes |
| #133 | console rule packs | #130 | 15 ok (re-run: a macOS Py3.9 helper-cleanup timing flake and a Windows Py3.12 job that hit the 30-minute limit both passed) | yes |
| #106 | PE depth (Authenticode, unpacking signs) | main | 14 ok | yes |
| #107 | RAR volumes, hidden .ppt slides | main | 14 ok | yes |
| #108 | fuzzy signatures, script/boot YARA rules | main | 14 ok | yes |
| #111 | strict OpenPGP header check | main | 14 ok | yes |
| #112 | YARA masquerading rule narrowed | main | 14 ok | yes |
| #114 | partial encryption with header kept | main | 13 ok at `30438fa` (item 8); `lock-install-macos-py314` was cancelled after GitHub found no macOS arm64 runner (capacity, not a test), the one re-run was cancelled the same way, noted on the PR | yes |
| #128 | detection report with CI gate | #114 | 15 ok; merged with #114 round 2, numbers regenerated; local suite 2737 passed, 88 skipped | yes |
| #124 | MITRE ATT&CK mapping (docs) | main | 14 ok | yes |
| #127 | self-pentest report (docs) | main | 14 ok | yes |
| #129 | one-command install | main | 17 ok | yes |
| #131 | code quality (fuzz, mypy strict ratchet, coverage 93, SBOM) plus the server image fix (2026-12-15, owner approved) | main | 16 ok at `ddd4039`, `sbom-and-cve-scan` included (0 fixable, was 58); `3bfa7fe` had 3 lock-refresh test failures, fixed in `ddd4039` | yes |
| #132 | SIEM export (ECS/CEF over syslog TCP/TLS) | main | 14 ok (Windows TLS fix: drain the socket before closing) | yes |
| #134 | event-trace replay (recorded traces drive the guard in CI) | #110 | 14 ok | yes |
| #137 | runtime guard: copied MP4/WebM/MKV/Ogg/FLAC/MP3/WAV/AVI no longer count as encrypted (2026-12-15, owner approved) | #134 | 14 ok at `b39cc2b`; local full suite 2789 passed, 99 skipped | yes |
| #135 | Rust decision: no Rust; numpy byte counts for entropy and chi-square | main | 14 ok at 5fe9878 (earlier runs red on Python 3.9: last-bit entropy difference from the summing order, fixed in bf633a4 and 5fe9878; one Python 3.13 job failed at apt-get, a package-server 403, and passed on re-run) | yes |
| #136 | detector plugins (entry point group `aegis_sentinel.detectors`) | main | 14 ok | yes |
| #123 | this integration branch | main | 14 ok at `797475f` and `65bda50`; later runs failed on the JPEG test (item 5), the coverage step (item 6) and a macOS tamper test (item 7), all fixed; after the first #114 merge Ubuntu 3.14 failed on a new JPEG miss (item 8), fixed on #114 and merged again; 14 ok at `8a51996` and at `261a225` (the coverage job's first try hit a package-server 403 at apt-get and passed on its one re-run) | yes |

### Merge order from main upward

1. Stage 5: #93, #94, #95, #96, #97, #98, #99, #100, #101, #102, #121.
2. File layer: #106, #107, #108, #111, #112, #114, then #128.
3. Runtime: #103, #104, #109, #110, then #126 (on #103), then on #110:
   #113, #115, #116, #118, #119, #120, #122, #125, #134, then #137 (on #134).
4. Console: #105, #117, #130, #133.
5. Independent: #124, #127, #129, #131, #132, #135, #136.

Within a group the order is required (stacks). Between groups any order
works; the conflicts below are then text only.

### Known conflicts and how to resolve them

- `CHANGELOG.md` and `docs/HANDOFF.md`: almost every pair. Keep both entries.
- Inside #93 to #120: see the next section (fixed on this branch).
- #132 SIEM against the console chain (#105, #117, #130, #133):
  `.env.example`, `core/outbox.py`, `core/outputs.py`, `engine/config.py`,
  `engine/validation.py`. Both sides add keys, checks and an outbox channel.
  Keep both: `CHANNELS` holds `"console"` and `"siem"`; `deliver()` queues when
  any of webhook, email, intel, console or SIEM is configured.
- `.gitignore`: #129 against #130 and #133. Keep both line sets.
- #131 measures coverage (93 %) and mypy strict errors (baseline 1057) on
  main. Later merges can move both numbers; re-run
  `tools/mypy_strict_ratchet.py` and the coverage step after each merge.
- #135 against #114 (and #111, #128, #123, which contain it):
  `detectors/file_integrity.py`, one import line. Keep both:
  `from . import partial_encryption` and
  `from .entropy import byte_counts, shannon_entropy`.
- #136 against #106 (and #123): `detectors/scoring.py`, one import line.
  Keep both names:
  `from .signals import PeSignal, PluginSignal, Signals, WorstMember, as_signals`.
  #136 adds its validation check as `CHECKS = CHECKS + (_plugins,)` at the end
  of `engine/validation.py`, so it merges cleanly with #132, #133 and #123.
- #134 against #116, #118, #119 and #120 (all on #110):
  `tests/test_privilege_separation.py`, the `allowed` set of modules that may
  import containment code. Each adds its own module names. Keep every name
  in the set (checked with `git merge-tree`). The PR body of #134 says the
  same.
- #137 (on #134) against #122: `docs/RUNTIME_PROTECTION.md`. Both add a
  section; keep both and renumber. `detectors/file_integrity.py` merges
  cleanly with #111, #114, #123 and #135 (checked with `git merge-tree`).
- #131 against #130: `Dockerfile`, the server stage. #131 adds
  `apt-get upgrade` and the base-pip removal to the apt line; #130 adds the
  console user and group lines next to it. Keep both.

- #103 `bc2b184` against #126 (on #103): `core/containment.py`, the first
  `why = protection_reason(...)` line in `contain_pids()`. Keep #126's call
  (`system=system, runner=runner`) and add #103's reused-ID check under it,
  passing the same two arguments to the second call. `tests/test_containment.py`
  merges cleanly (checked with `git merge-tree`). #121 conflicts with #103 only
  in `docs/HANDOFF.md`.

### Unfinished (2026-12-15, updated after the second pass)

New on 2026-12-15 (third pass): #123's Windows Python 3.12 job failed on
`c101006` (a handoff-only commit): the ETW test's child process was left
alone as "this scanner or the program that started it". Cause: `ancestors()`
kept the IDs of parents that had already exited, Windows gave one of those IDs
to the child, and the runtime guard's `keep` set (computed once at start)
spared it. This is a product bug, not a test problem: a ransomware process
that got a dead parent's ID would be spared. Fix `bc2b184` on #103:
`ancestors()` keeps only parents still running, and `contain_pids()` drops a
kept ID whose process started after this one (Linux ticks and Windows
FILETIME compared; macOS `ps` text is not). Cherry-picked onto this branch
(`-x`). Branches stacked on #103 (#104, #109, #110 and the ones on #110) get
it when #103 is merged and they are updated in order.

Done in the second pass: #132 Windows TLS fix (green), #128 merged with
#114 round 2 and regenerated, #133 install script fix (the rule-pack key is
no longer printed), #134 event-trace replay (privilege allow-list fix),
#135 Rust decision, #136 detector plugins. #93 and #131 re-runs passed.

Done in the fourth pass (owner approved both on 2026-12-15):
#131 server image: newer `python:3.12-slim-trixie` digest (Python still
3.12.16), `apt-get upgrade` in the server stage, venv pip 25.0.1 -> 26.3.1 from
the new `requirements-pip.lock` (uv-compiled from `requirements-pip.txt`, in
the refresh tool and every audit loop), base pip removed. CI scan: 0 fixable
(was 58). #137 media containers: MP4/MOV/3GP, WebM/MKV, Ogg, FLAC, MP3 (ID3)
and WAV/AVI are known formats, so a copied video no longer counts as
encrypted; 217 real media files flagged 28 -> 0, every encryptor trace and
every encrypted copy still flagged. Known gap kept as a trace: random data
behind a forged MP4 header is not caught by this layer.

Still open:

1. (closed) #131 SBOM finding, fixed above.
2. (closed) short MP4/WebM false positive, fixed in #137.
3. The queue approved on 2026-12-14 is complete (rule packs #133, SIEM #132,
   Rust decision #135, replay #134, plugins #136). Nothing else is started.

4. Rare Linux failure, not explained yet: once (#123 at `b41dd6b`, Ubuntu,
   Python 3.12) `tests/test_tamper_service.py` found the worker started after
   the supervisor restart already gone before step 4 froze it. Passed on
   every later commit; cannot be run here (no systemd). #113 now prints the
   pids, the tamper events and the service journal when this happens (also
   cherry-picked here), so the next occurrence shows the cause.

5. #123's macOS Python 3.9 job failed at `dd63fef` in
   `tests/test_partial_encryption.py` (JPEG, random bytes after 4 KiB, not
   flagged). Random bytes formed an end-of-image marker and the check stopped
   there. This branch's #114 code is old. #114 fixed it in `459ee49` (the
   whole image is walked past such a marker), and #114's own CI is green.
   Same failure on macOS Python 3.12 at `e08e0df` and Ubuntu 3.14 at
   `732218a`. Fixed here on 2026-12-15 by merging #114 (`d9a20bb`) on the
   owner's request.

6. Fixed: #123's coverage job failed at `dd63fef` although all 3345 tests
   passed and the total was 90.71 %. The only leftover worker coverage file was
   damaged (a worker stopped while writing it), and `coverage combine` exits 1
   with "No usable data files" in that case. Fix on #93 (part 5.7, which
   added the step): `tools/drop_damaged_coverage.py` runs as its own step
   before the combine and drops an unreadable `.coverage.*` file with a
   warning annotation. First attempt `b7a3b2d` edited the combine step itself
   and broke `test_ci_coverage_job_combines_worker_data_before_the_gate`
   (Ubuntu 3.9 on #93); `3b0487a` moved it to its own step, with tests. #93
   local full suite after `3b0487a`: 2723 passed, 88 skipped; CI 14 ok.
   Both commits cherry-picked here (`-x`). No product code changed.

7. Fixed: #123's macOS Python 3.12 job failed at `598add8` in
   `tests/test_tamper.py::test_real_worker_suspended_is_resumed` (same test
   failed once on #113 at `94a9df3`). The supervisor counted a worker with no
   first heartbeat as frozen after `stall_seconds` (1 s in that test) and
   killed it 1 s later; the runner needed over 2 s to start the stand-in, so
   every attempt was killed before it beat. Fix `6ccce79` on #113:
   `Supervisor(startup_seconds=...)`, the time a new worker may take to write
   its first heartbeat, defaulting to `stall_seconds` (service behaviour
   unchanged: 60 s for both); the test uses 30 s for start-up and keeps 1 s
   for the freeze. #113 local full suite: 2756 passed, 100 skipped.
   Cherry-picked here (`-x`). No other open PR edits `core/tamper.py`.

8. Fixed: after the first #114 merge, #123's Ubuntu 3.14 job failed
   `test_a_small_chunk_anywhere_in_a_jpeg_is_found_by_the_full_walk` (about 1
   run in 500). A random `FF Cx` pair inside the random chunk was taken as a
   segment when its length landed on an `FF` byte, so the walk jumped over the
   chunk. Fix `30438fa` on #114: `_jpeg_segment_end` accepts a segment only
   when a real marker follows it. Synthetic misses 44 to 4 in 20,000; real
   JPEGs flagged 0 to 0 (1,336 files); detection counts unchanged (table in
   #114's body and `docs/PARTIAL_ENCRYPTION.md`). #114 full suite 2734
   passed, 88 skipped. Merged into this branch again (clean). #128 also
   touches these files; a test merge of #128 with `30438fa` is clean.

### Saved state

- Committed and pushed: every branch of #93 to #137, and this handoff.
- Not committed: nothing.
- Not verified: #114's `lock-install-macos-py314` never got
  a macOS arm64 runner (twice), so it has not run at `30438fa`. The #131 Docker
  image was built and scanned in CI only (no Debian mirror here).
- Verified: #123 CI 14 ok at `261a225` (full suite 3328 passed, 116 skipped);
  #131 CI 16 ok at `ddd4039`;
  #137 CI 14 ok at `b39cc2b`; #114 13 ok at `30438fa`; #113 and #93 14 ok.
- PR bodies: the GitHub tool here re-appends its own footer line to every PR
  body it edits, so the requested closing line does not stay on the PRs.
- Local full suites on 2026-12-15 (Linux, Python 3.12): #128 2737 passed;
  #132 2674 passed; #133 2710 passed; #134 2765 passed; #135 2658 passed;
  #136 2679 passed (88 to 99 skipped each); #131 at `ddd4039` 2669 passed,
  88 skipped; #137 at `b39cc2b` 2789 passed, 99 skipped.

## Branch `claude/project-thread-0mylja`: integration of all drafts #93 to #120 (Claude Duet test, do not merge)

- Purpose: prove the 28 draft PRs work together. Built from main by merging
  each stack tip in this order: #102, #106, #107, #108, #111, #112, #114,
  #113 (brings #103/#104/#109/#110), #115, #116, #119 (brings #118), #120,
  #117 (brings #105). The original
  branches were not rewritten. Merge this branch only if the owner wants one
  big merge; otherwise merge the drafts in order and use this as the check.
- Conflicts were text only (HANDOFF, CHANGELOG, README bullets, .env.example,
  Dockerfile/.dockerignore lists, privilege-separation test lists,
  engine/config.py keys, engine/validation.py checks, runtime docs) except:
  the ETW internal event id of the fileless check (#120 used -2, already
  EV_VSSAPI from #115; here EV_FILELESS = -4) and the runtime doc section
  number (#120's fileless section is 3.6 here, after #119's 3.5).
- Three fixes pushed to original PRs:
  - #114 (product code, its own new layer): a .docx whose last member is
    stored random media was flagged partly encrypted about 1 time in 70,
    because the last sampled block also reached into the small, intact
    central directory. A directory that zipfile parsed now needs 1 KiB of
    random bytes inside it (MIN_OVERLAP, as for members). Found by CI on this
    branch (`test_high_entropy_office_files_are_not_flagged`).
  - #97's B1 rule test counted 23 rules outside the B1 blocks; #108 adds a
    rule file with 4 more, so it now compares with the bundled set instead
    (commit on `dev/5.10-yara-rules-claude-duet`).
  - #104's recovery test searched random
    buffers for one that passes the PGP check; with #111's strict check none
    passes, so the search never ended. The test now uses a real gpg -c header
    (commit on `dev/file-recovery-claude-duet`).

- Status: paused for the owner's review, Stage 5. Stage 4, parts 5.1 to 5.6 and the AppleDouble fix (#89) are merged into main (`83ee95c`). Parts 5.7 (#93), 5.7b (#94), 5.8 (#95), 5.9 (#96), 5.10 (#97), 5.11 (#98) 5.12 C3 (#99) and the test fixes 5.12b (#100) and 5.12c (#101) and the docs fix 5.12d (#102) are done as Claude Duet test runs: stacked draft PRs, not reviewed, not merged. Decision 7: C1 waits on the owner's Microsoft test tenant; B2 and C2 wait for the final real-malware test. Waiting for the owner's review of #93 to #102.
## Branch `dev/pe-depth-claude-duet` (Claude Duet test, item 4 of 5)

- Base: main `83ee95c`.
- Built and tested: `detectors/authenticode.py` (digest + signer signature on
  every platform, `WinVerifyTrust` on Windows) and unpacking signs in
  `detectors/pe_analysis.py`. Tests: `tests/test_authenticode.py` (signed PEs
  built in the test with a throwaway certificate; Windows CI also checks its
  own signed `python.exe` and `kernel32.dll`'s checksum).
- Owner decisions (2026-12-12) applied: only a signature that holds
  (`PeResult.signature_vouches`) switches off the encrypted-overlay and
  unsigned-imports checks; a broken one is a finding (`signature_problem`).
  Strong unpacking signs add `pe_unpacking_corroborated` (weight 5, in
  `detectors/indicators.yaml`, pending owner approval) only with other
  evidence. Registry `2026.12.12-1`. Benign sweep: 75 PEs, 0 score changes.

## Branch `dev/rar-ppt-claude-duet` (Claude Duet test, item 5b of 5)

- Built and tested: `ContainerExtractor._rar_volume_alone` (a RAR volume read
  by itself with rarfile `part_only`) and `prompt_guard._ppt_slides` (hidden
  slides in binary `.ppt`, through the Current User stream and the persist
  directory). Tests: `tests/test_rar.py` (4 new), `tests/test_ppt_hidden.py` (6,
  one converts a deck with LibreOffice when installed).
- Not verified: multi-volume RAR 5 sets (no sample; rarfile maps the RAR 5
  split flags to the RAR 4 ones the code reads). Text in a `.ppt` that is off
  the slide or coloured to vanish is not inspected.
- No existing weight, threshold, YARA rule or result field changed.

## Branch `dev/fuzzy-yara-claude-duet` (from main, Claude Duet test, 2026-12-12)

- `tools/import_fuzzy_feed.py` fills the fuzzy database from a MalwareBazaar
  CSV export the owner downloads (the feed was blocked from the build
  environment, so the shipped database stays empty). The benign-match step of
  `tools/build_fuzzy_db.py` is now the shared `drop_benign_matches()`.
- `rules/ransomware_encryptors.yar`: 4 new rules (3 high, 1 critical), 0 matches
  on 176,023 benign files; `docs/YARA_RULES_ENCRYPTORS.md`.
- Not merged; the owner reviews. No existing rule, weight or threshold changed.

## Claude Duet test: partial encryption with the header kept (branch dev/partial-encryption-claude-duet, from main)

- New `detectors/partial_encryption.py`, called by `FileIntegrityAnalyzer`;
  sets the existing `encrypted_likely`. Doc: `docs/PARTIAL_ENCRYPTION.md`.
- Tests: `tests/test_partial_encryption.py` (simulators in tmp_path only).
- Measured: 35,391 benign files, 1 newly flagged (Pillow's deliberately
  broken PNG); simulator 364/364 for "rest after 4 KiB".
- Full suite: 2678 passed, 88 skipped, 1 failed:
  `test_7z_with_encrypted_names_and_unknown_password` (archive code, untouched
  here; passed 3/3 alone and 150/150 in a loop, so it looks like a rare flaky
  case under load, also possible on main).
- 2026-12-14, on the owner's request: the ZIP-family check was rebuilt to
  judge the container by structure (directory, local headers, per-member size
  and CRC-32; nested-archive and truncation cases), replacing the 1 KiB
  overlap rule. 0/700 + 0/700 false positives on generated documents, 0 on
  real benign files, detection 143/143 on real documents for the two main
  simulator patterns. Full suite: 2691 passed, 88 skipped.
- 2026-12-14, on the owner's request ("fix them"): every ZIP member is checked
  (not only sampled ones), bzip2 and LZMA members are decompressed with a
  zip-bomb cap (`ZIP_OUTPUT_BUDGET` 256 MiB, new), a failing member needs a
  random 1 KiB window, the directory is parsed strictly with a fallback walk;
  PNG chunks and JPEG scan data are checked in full. 1 % pattern on 143 real
  documents: 138/143 (51 before); 0 false positives kept. Numbers in
  `docs/PARTIAL_ENCRYPTION.md`.
- 2026-12-14, second commit for the same request: text and PDF are checked
  whole (text: random windows and small garbled clusters; PDF: every Flate
  stream inflated within `PDF_INFLATE_BUDGET`, syntax between streams,
  `/Length` at stream ends); ZIP local headers that no longer read as headers
  are judged where bytes are random. 1 % pattern: `.txt` 431/445, `.pdf`
  239/500; 0 false positives on 81,010 real text-like files and 599 real
  PDFs. The first commit's message said 142/143 documents; the right figure
  is 138/143.
- 2026-12-14, round 2 on the owner's request: PNG chunk CRCs checked whatever
  the bytes look like (one-bit, zeroed-sector, all-chunks-fail and cut-off
  cases excused), the whole OLE compound file checked (`_Cfb`), compressed
  ZIP members that fail count at any size. 2,770-file report: 1 % pattern
  2,126 (1,563 before), false positives 0 (1 before); PNG large-chunk
  patterns lost 17 to 26 files (tail under 1 KiB reads as cut off). Numbers
  in `docs/PARTIAL_ENCRYPTION.md` ("round 2").
- Not merged; draft PR for the owner's review.

## Branch `dev/tamper-protection-claude-duet` (Claude Duet test, stacked on #110)

- Built: `core/tamper.py` (run markers, heartbeat, supervisor, alert kind
  `tamper`), `core/service_install.py` (systemd unit, LaunchDaemon),
  `core/winservice.py` (Windows SCM with ctypes: failure actions, service
  DACL, service dispatcher), `--install-service`, `--remove-service`,
  `--service-env`, hidden `--service-run`. Design and limits:
  `docs/TAMPER_PROTECTION.md`.
- Tests: `tests/test_tamper.py` and
  `tests/test_tamper_service.py` (CI only, AEGIS_SERVICE_TEST=1: installs the
  real service on each runner, kills and freezes it, checks the webhook
  alerts, removes it).
- Design only: PPL/ELAM, a minifilter / ObRegisterCallbacks, BPF-LSM, macOS
  Endpoint Security AUTH_SIGNAL.
- Next queued items (owner's requests): partial encryption detection, SMB
  remote encryption, VSS deletion via COM/WMI, console mTLS/auth review, macOS
  Endpoint Security + FSEvents fallback, fileless / in-memory coverage.

## Claude Duet test: shadow copy deletion via WMI / VSS API (branch dev/vss-api-deletion-claude-duet, from dev/windows-vss-claude-duet)

- New `core/vss_guard.py`; `core/runtime_etw.py` adds WMI-Activity and
  Kernel-Process image loads to its session and counts shadow devices once a
  second; `inhibit_reason()` in `core/runtime_guard.py` names the route.
- Tests: `tests/test_vss_guard.py` (unit everywhere; real WMI and VSS API
  simulators on Windows CI with AEGIS_VSS_TEST=1, each deleting only its own
  shadow copy). Doc: RUNTIME_PROTECTION.md section 3.3.2.
- Not merged; draft PR for the owner.

## Claude Duet test: remote encryption over SMB (branch dev/remote-encryption-claude-duet, from dev/windows-vss-claude-duet)

- New `core/remote_sessions.py`; `make_stopper` routes a file-server writer
  to `cut_off` (end session + firewall block). Windows: second guard
  `SmbSessionSource` (`remote_guard_from_config`). `--unblock-remote`.
- Tests: `tests/test_remote_sessions.py` (unit), `tests/test_remote_samba.py`
  (real smbd + smbclient, root; CI step with AEGIS_REQUIRE_SAMBA=1),
  `tests/test_remote_smb_windows.py` (real share, AEGIS_SMB_TEST=1 in CI).
- Note for anyone running the Samba test by hand: start smbd in its own
  session (the test does); smbd signals its whole process group when it stops.
- Doc: `docs/REMOTE_ENCRYPTION.md` (NFS, macOS sharing, SMB server ETW and
  network firewalls are design only). Not merged; draft PR for the owner.
- Full suite (Linux, root, Samba test included): 2738 passed, 100 skipped
  before two test-list updates (privilege separation now lists
  core.remote_sessions; the CLI helper is `_start_runtime_guards`), both
  re-run green.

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

## Branch `dev/fileless-memory-claude-duet` (Claude Duet test, stacked on #110)

- Built: `core/fileless.py` (command-line classifier, memfd, unbacked/RWX
  regions on Linux and Windows, YARA on process memory, `FilelessWatcher`),
  `FileEvent(kind="memory", severity=...)` and the suspect rule in
  `core/runtime_guard.py`, ETW process starts classified in
  `core/runtime_etw.py`, `rules/memory/fileless_memory.yar`,
  `RUNTIME_FILELESS*` settings, `tools/fileless_simulator.py`,
  `tools/fileless_fp_check.py`, CI step in the host-protection job.
- Tests: `tests/test_fileless.py` (51 locally on Linux; real tests start only
  the simulator and their own benign processes, and the guard may stop only
  the simulator).
- New defaults for owner review: severities in docs/RUNTIME_PROTECTION.md 3.5,
  `SUSPECT_SECONDS` 300, poll 1 s, YARA timeout 15 s, `RUNTIME_FILELESS` on.
- Not covered: macOS regions and memfd; macOS memory YARA needs root and is
  untested in CI; command lines a process rewrites itself.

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

- 2026-12-14 self-pentest F3: `_relative` kept "." and ".." parts, so a
  stored path such as `/home/u/../../etc/x` would restore outside the
  destination folder. Now dropped, and `restore` refuses any target outside
  the destination. Test: `test_a_stored_path_with_dot_dot_cannot_leave_the_restore_folder`.
- File recovery store `core/recovery.py` fed by the guard (`RECOVERY_*`),
  `--recover` / `--recover-list`, docs section 7 of `docs/RUNTIME_PROTECTION.md`.
- 2026-12-12: CI showed a race in the end-to-end recovery test: a file the
  simulator was stopped on after its first piece (only its first 2 KiB random)
  was not listed as damaged. `damaged()` now also lists such `partial` files
  (a 1 KiB block at the start random now, not random in the good copy).
- Planned next on branches from main: central console, PE trust and unpacking
  signals, small gaps.


## Claude Duet test: console TLS/mTLS and auth review (branch dev/console-hardening-claude-duet, from dev/central-console-claude-duet)

- Review of #105 found: no TLS of its own (plain HTTP could be served on any
  address), no mutual TLS, one lock-out table shared by admin and agents (a
  stranger behind the proxy address could lock every agent out; agent
  successes reset the admin count), no per-agent storage cap, page framable.
- Fixed in `api/console.py` (tls_options, check_bind, two AuthGuards, per-agent
  cap, headers) and `core/console_client.py` (tls_kwargs). Tests:
  `tests/test_console_tls.py` (real uvicorn with TLS and mTLS on loopback).
- Not fixed (documented in docs/CONSOLE.md): certificate not tied to an agent
  name, no CRL/OCSP, single admin token. Not merged; draft PR for the owner.
- 2026-12-14 self-pentest fixes (docs/SELF_PENTEST.md on its own PR): F1 an
  alert or heartbeat with NaN/Infinity is refused (400), and old stored rows
  with them read as null (they made GET /v1/events and /v1/agents answer 500);
  F2 deeply nested JSON is a 400, not a 500; F4 an oversized heartbeat status
  is stored as {"status_too_large": true}, not cut into invalid JSON; F5 new
  default AEGIS_CONSOLE_MAX_MB_PER_AGENT=256 caps one agent's stored alerts.

## Branch `dev/central-console-claude-duet` (Claude Duet test, item 3 of 5)

- Base: main `83ee95c` (does not need the runtime or recovery branches).
- Built and tested: `api/console.py` (server, `aegis-console` script),
  `core/console_client.py` (agent), outbox channel `console`, settings
  `CONSOLE_*`, validation `_console`, secret `CONSOLE_TOKEN`, heartbeat job in
  the background service. Tests: `tests/test_console.py` (15). A manual run of
  `aegis-console serve` on localhost took a real agent's alert and heartbeat.
- Not done: user roles, commands back to agents, scaling past SQLite. See
  `docs/CONSOLE.md` section "Not done yet".
- New defaults for owner review are listed in `docs/CONSOLE.md` (Settings).
  No existing weight, threshold, YARA rule or result-schema field changed; the
  outbox gained a third channel in a backward-compatible way.

- Active task: code review, functional checks and development of the scanner.
- Sanitised brief: [tasks/code-review-and-development-2026-12-07.md](tasks/code-review-and-development-2026-12-07.md).
- Active agent: none. The second Claude Duet session (Claude Duet test run) finished
  5.9 to 5.11 and, on the owner's decision 7, part 5.12 C3, and released the task on
  2026-12-11; it took over that day from the first one, which stopped at a usage
  limit after pushing `34647b9`. Owner's word on 2026-12-11: "continue the remaining work" and, for
  5.10, "don't postpone". Scope: finish 5.9, then 5.10 and 5.11; 5.12 stays with
  the owner. Each part on its own `-claude-duet` branch stacked on the previous one.
  Last: 5.12d, Kubernetes docs, on `dev/5.12d-kubernetes-docs-claude-duet` (draft PR
  #102, base: the 5.12c branch). Earlier: 5.12c, GUI tests leave no `.env`, on
  `dev/5.12c-gui-test-env-cleanup-claude-duet` (#101, base: the 5.12b branch); 5.12b, a test-timing fix, on
  `dev/5.12b-sandbox-stall-timing-claude-duet` (#100, base: the 5.12 branch); 5.12 C3 on
  `dev/5.12-linux-memory-cap-claude-duet` (#99, base: the 5.11 branch); 5.11 on `dev/5.11-module-split-review-claude-duet` (#98, base:
  the 5.10 branch); 5.10 on `dev/5.10-yara-rules-claude-duet` (#97, base: the 5.9
  branch); 5.9 on `dev/5.9-layer-speed-claude-duet` (draft PR #96, base: the 5.8
  branch); 5.8 on `dev/5.8-e2e-tests-claude-duet` (#95); 5.7b on
  `dev/5.7b-worker-coverage-rest-claude-duet` (#94).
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

## Part 5.7b (Claude Duet test run, 2026-12-11)

- Done on `dev/5.7b-worker-coverage-rest-claude-duet`, draft PR #94 (base: the
  5.7 branch). Tests and docs only.
- The workers `_shutdown` kills when measured are replacement workers still
  starting (2.0 s old, not ready, not scanning): no scan code is lost.
- 80 tests: `macos_packages` 87% to 99%, `container_extractor` 88% to 91.5%,
  `quarantine` 89% to 98.7%. Full suite 2,788 passed, 86 skipped, 0 failed;
  94.43% to 95.10%. ruff, mypy (99 files), bandit clean. Details:
  VERIFICATION_MATRIX section 39, part 5.7b.
- CI on #94 (head `910a1b6`): 14/14 green; coverage job 2,882 passed,
  11 skipped, 95.21%. The macOS lock job needed a third attempt (no runner).

## Part 5.8 (Claude Duet test run, 2026-12-11)

- Done on `dev/5.8-e2e-tests-claude-duet`, draft PR #95 (base: the 5.7b
  branch). Tests and docs only.
- 19 end-to-end tests built from the Stage 2 evidence (the drivers were never
  committed): `test_e2e_cli.py` (9), `test_e2e_folder_scan.py` (3),
  `test_e2e_api.py` (6), `test_e2e_monitor.py` (1); shared set-up in
  `tests/e2e_support.py`. Each starts a real entry point in a child process with
  a temporary home; they skip in a checkout that has a `.env`.
- Full suite (worktree without `.env`): 2,807 passed, 86 skipped, 0 failed;
  coverage unchanged at 95.10% (child processes are not measured). ruff, mypy
  (99 files), bandit clean. No new CR finding. Details: VERIFICATION_MATRIX
  section 39, part 5.8.
- Last implementation commit: `0de1f4a` (the monitor test).
- CI on #95 (`0de1f4a`): 14/14 green; the end-to-end tests ran (none skipped) on
  Linux, macOS and Windows; coverage job 2,901 passed, 11 skipped, 95.21%.

## Part 5.9 (Claude Duet test run, 2026-12-11)

- Done on `dev/5.9-layer-speed-claude-duet`, draft PR #96 (base: the 5.8 branch).
- `detectors/script_analysis.py`: a marker search is skipped on ASCII text that
  holds none of the words every match needs (read from the pattern's parse tree);
  non-ASCII text is always searched. Last implementation commit: `34647b9` (short
  test ids for Windows); the product change is `1de2992`.
- Results identical on 552 files (whole scan and the script layer's own result);
  a 3.2 MB PowerShell file 1.49 s to 0.42 s. Full suite 2,828 passed, 86 skipped,
  0 failed; ruff, mypy (99 files), bandit clean. Details: VERIFICATION_MATRIX
  section 39, part 5.9.
- CI on #96 (`34647b9`): 14/14 green on the first attempt; coverage job 2,922
  passed, 11 skipped, 95.25%.

## Part 5.10 (Claude Duet test run, 2026-12-11)

- Done on `dev/5.10-yara-rules-claude-duet`, draft PR #97 (base: the 5.9 branch).
  Rules and tests: `e61f277`.
- Six new public YARA rules (B1), appended under a `B1 (part 5.10` header to
  `rules/delivery_techniques.yar` and `rules/ransomware_behaviour.yar`: ClickFix
  paste-and-run pages, `.url` shortcuts to a remote share or program download,
  `search-ms:` WebDAV links, `.msc` consoles that run a script, ESXi VM shutdown
  before encryption (all high), data-theft extortion notes (medium). 29 public and
  2 private rules in five files. No weight, threshold, indicator or layer changed.
- Inert synthetic examples only (`tests/b1_examples.py`); 70 tests in
  `tests/test_yara_b1_rules.py`. 552 files before and after: only the 14 B1
  harmful examples changed (12 Clean to High 65, 2 Clean to Medium 40, 1 High 65
  to 73); no new false positive. Raw sweep over 174,376 benign files: 0 matches.
- Full suite 2,898 passed, 86 skipped, 0 failed (19 end-to-end tests rerun after
  removing a `.env` that a GUI test had left, see Waiting for owner); coverage
  95.14%; ruff, mypy, bandit clean. Details: VERIFICATION_MATRIX section 39, part 5.10.
- **Not measured on real samples.** That waits on RELEASE_READINESS M1 in the
  isolated VM; the rules are a starting point to tune.
- CI on #97 (`2608bf7`): 14/14 green on the first attempt; Linux 3.12 to 3.14
  2,986 passed, 13 skipped; coverage job 2,992 passed, 11 skipped, 95.25%.

## Part 5.11 (Claude Duet test run, 2026-12-11)

- Done on `dev/5.11-module-split-review-claude-duet`, draft PR #98 (base: the 5.10
  branch). Documentation only: **no split**.
- Stage 3 (parts 3.8 to 3.11) read the four largest modules and recorded only
  CR-33, CR-34 and CR-35 (fixed in Stage 4 as local changes), no size or
  complexity cost, so the tracker's A4 criterion is not met. No function passes the
  CI complexity limit (19). Measurements and where a split would start if a later
  review records a cost: VERIFICATION_MATRIX section 39, part 5.11.

- CI on #98 (`705505d`): 14/14 green.

## Part 5.12, C3 (Claude Duet test run, 2026-12-11)

- Decision 7 (owner's word, 2026-12-11): fix C3 (PR-M1 option C); C1: the owner
  creates the Microsoft 365 test tenant and app registration himself, nothing built;
  B2 (P1 to P3) and C2 (isolated VM, M1): deferred to the final real-malware test.
- Done on `dev/5.12-linux-memory-cap-claude-duet`, draft PR #99 (base: the 5.11
  branch). `engine/workers.py`: on Linux the parent reads the resident memory of each
  busy worker's process group from `/proc` four times a second and stops the group
  when it is over the limit on two reads in a row (a just-forked helper counts the
  worker's pages twice for a moment); RLIMIT_AS stays. macOS and Windows unchanged.
- Real Linux checks: worker 256 MB + helper 768 MB under a 1024 MB limit is now
  stopped (`MemoryError`), helper gone; a 1 GB worker starting short helpers is not.
  Full suite 2,909 passed, 86 skipped, 0 failed; coverage 95.15%; ruff, mypy, bandit
  clean; regression corpus unchanged. CI first run on #99 (`79bea17`): 12/14, both
  Windows jobs failed on the fake-`/proc` test (`os.sysconf`); test fixed in a follow-up
  commit. Second run (`a9392cb`): 14/14 after one re-run of macOS 3.9, whose first try
  failed the sandbox stall test's time bound by 0.25 s (fixed in 5.12b). Details:
  VERIFICATION_MATRIX section 39, part 5.12.

## Part 5.12b, sandbox stall test timing (Claude Duet test run, 2026-12-12)

- Owner's word (2026-12-12): fix it. `tests/test_sandbox_provisional.py::
  test_a_stall_the_worker_cannot_bound_keeps_the_static_verdict` failed once on macOS
  3.9 (#99): 10.25 s against `4 + 6`. That wall-clock time also counts starting and
  shutting down a worker process (2.8 s here), not only the stop.
- Done on `dev/5.12b-sandbox-stall-timing-claude-duet`, draft PR #100 (base: the 5.12
  branch). The test now checks the result's own `scan_duration_ms` (hand-off to stop)
  under 6 s (measured 4.03 s), stricter than before for the bound it is about, and the
  whole call under 14 s. Test-only; no product code changed. CI on #100 (`442e76b`):
  14/14 green.

## Part 5.12c, GUI tests leave no .env (Claude Duet test run, 2026-12-12)

- Owner's word (2026-12-12): make the GUI smoke test clean up after itself (waiting
  item 10 of 5.10). Done on `dev/5.12c-gui-test-env-cleanup-claude-duet`, draft PR
  #101 (base: the 5.12b branch). Test and CI-tool only; no product code changed.
- Cause: the app saves its scan settings to `ENV_FILE` (M28); `tests/test_gui_smoke.py`
  and `.github/desktop/gui_tour.py` (run by `tests/test_gui_tour.py` and the desktop
  workflow) built the app without redirecting it, so a `.env` appeared next to the code.
- Fix: both point every GUI module's `ENV_FILE` at their own temporary folder (the tour
  restores it at the end). Both tests now fail if the `.env` next to the code is
  created, changed or deleted; each check failed before its fix.
- Full suite with GUI tests on, checking for a `.env` after every test: 2,927 passed,
  86 skipped, 0 failed; no `.env` left. Details: VERIFICATION_MATRIX section 39, 5.12c.
  CI on #101 (`d5a2a31`): 14/14 green.

## Part 5.12d, Kubernetes docs (Claude Duet test run, 2026-12-12)

- Owner's word (2026-12-12): fix the docs that still said the Kubernetes deployment
  was never run on a cluster. Done on `dev/5.12d-kubernetes-docs-claude-duet`, draft
  PR #102 (base: the 5.12c branch). Docs only.
- FINDINGS_REGISTER (the Kubernetes limits bullet; RV-11, K8S-1, K8S-R3),
  VERIFICATION_MATRIX section 2 (Kubernetes rows), DEPLOYMENT, README and
  architecture/README now match KUBERNETES "Status" and sections 32 to 36. Still
  unverified: managed clusters (EKS, GKE, AKS), other plugins and CSI drivers, and the
  image's `find` on its own (the start command goes on if `find` fails). Release notes
  for past versions (CHANGELOG 4.x, RELEASING) are left as they were.

## Waiting for owner

1. Review the Claude Duet test PR #93; merge or close it. It targets main, not the
   review branch.
2. The two settings that differ from the 5.7 prompt: `"thread"` kept next to
   `"multiprocessing"`, and `core = "sysmon"` (measured reasons in the matrix).
3. The prompt said to branch from updated main; the previous handoff said from the
   review branch and after 2026-12-14. The branch starts at the review branch tip,
   which is main plus one handoff commit.
4. 5.7b is done (PR #94, into the 5.7 branch). Review it with or after #93.
5. Product question from 5.7b (not changed): `_replace` in `engine/workers.py`
   starts a replacement worker after a stop even when no file is pending; the
   pool then kills it at shutdown. Skipping the replacement when nothing is
   pending would save a worker start per stopped worker. A product change: needs
   your word and its own part.
6. 5.8 is done (PR #95, into the 5.7b branch). Review it after #94.
   5.9 is done (PR #96, into the 5.8 branch). Review it after #95.
   5.10 is done (PR #97, into the 5.9 branch). Review it after #96.
   5.11 is done (PR #98, into the 5.10 branch, docs only). Review it after #97.
   5.12 C3 is done (PR #99, into the 5.11 branch). Review it after #98.
   5.12b is done (PR #100, into the 5.12 branch, test only). Review it after #99.
   5.12c is done (PR #101, into the 5.12b branch, tests only). Review it after #100.
   5.12d is done (PR #102, into the 5.12c branch, docs only). Review it after #101.
7. The GitHub tooling of these cloud sessions appends a "Generated by" line to
   every PR description it sends (#93 to #102), against AGENTS.md; removing it
   through the API did not stick. Delete it by hand if wanted.
8. Parts 5.7 and 5.7b ran the full suite in a checkout with a `.env`; existing
   tests such as `test_cli_inputs.py` start the CLI from it. The file was not
   rewritten (its modification time predates the runs). Giving those older tests
   the same `.env` guard as the 5.8 tests is test-only work for a later part, if
   you want it.
9. From 5.10 (not changed): `.url` and `.msc` are not in `SUPPORTED_EXTENSIONS`,
   so a folder scan skips them and the new shortcut and console rules reach them
   only through a single-file scan, the API, archive members and mail
   attachments. Adding them widens inspection coverage: your call.
10. Fixed in 5.12c (#101). From 5.10: with `RUN_GUI_TESTS=1`,
   `tests/test_gui_smoke.py::test_full_gui_flow` followed by any other test in that
   file writes a `.env` (scan folders, file types, interval) next to the code; the
   `app` fixture does not redirect `ENV_FILE`. Later runs from that checkout then
   skip the end-to-end tests. Delete a stray `.env` in a worktree before a run; a
   fixture fix can be a later part.

## Next steps

1. The owner reviews #93 to #102 in order (each targets the previous
   part's branch; #93 targets main). Before the work reaches main, reset this file to
   idle as the last commit (AI_WORKFLOW.md).
2. The rest of 5.12 (decision 7): C1 once the owner has the Microsoft test tenant and
   app registration (design first); B2 and C2 with the final real-malware test (M1).

Exact next action: none for an agent. The owner reviews #93 to #102 and answers the
questions above.

Technical task state only. Update this file on the task branch, never directly
on main. Reset it to idle as the last commit before the owner merges the task's
pull request ([AI_WORKFLOW.md](AI_WORKFLOW.md)).
