# Current task handoff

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
- 2026-12-14, third commit: a JPEG end-of-image marker that random bytes formed
  no longer stops the walk (found by the detection report).
- 2026-12-14, round 2 on the owner's request: PNG chunk CRCs checked whatever
  the bytes look like (one-bit, zeroed-sector, all-chunks-fail and cut-off
  cases excused), the whole OLE compound file checked (`_Cfb`), compressed
  ZIP members that fail count at any size. 2,770-file report: 1 % pattern
  2,126 (1,563 before), false positives 0 (1 before); PNG large-chunk
  patterns lost 17 to 26 files (tail under 1 KiB reads as cut off). Numbers
  in `docs/PARTIAL_ENCRYPTION.md` ("round 2").
- Detection report (branch `dev/detection-report-claude-duet`, stacked on
  #114): `tools/detection_report.py`, its tests, a `detection-report` CI job
  in `quality.yml`, and `docs/DETECTION_REPORT.md` with real-file numbers.
- Not merged; draft PR for the owner's review.

- Status (2026-12-15): main is at `83ee95c` (#92, part 5.6, merged). Parts 5.7 to 5.12 and all later work are open draft PRs #93 to #133; the true state of each is in the HANDOFF on branch `claude/project-thread-0mylja` (#123).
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
