# Current task handoff

- Status: local checkpoint; awaiting owner review before any push. No upstream
  is configured for this branch.
- Goal: keep literal Arabic-script characters out of project-controlled source,
  tests and documentation while preserving Arabic password-label recognition
  and Unicode test coverage through escaped code points.
- Brief and evidence: [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md), section
  22 records the post-merge CI result for PR #49. The current branch also
  clarifies that the Windows 3.12 timeout's precise cause is unconfirmed.
- Active agent: Codex. The previous review pass is complete.
- Branch: `docs/main-ci-rerun-2026-11-28`, based on `main` at `501feab`.
  There is no upstream branch or PR. The last commit before this checkpoint
  was `bc4a5b3`.
- Scope: `detectors/mail_analyzer.py`, five test files, this handoff and
  `docs/VERIFICATION_MATRIX.md`. The detector's regex and behavior are
  preserved; the six Arabic-containing source/test literals now use Unicode
  escapes. The companion Arabic guide and `.arena/` were removed from the
  workspace with recoverable copies kept outside the repository.
- Approval boundary: local commit only. No push, PR, GitHub change, release,
  tag, branch deletion, B4 VM run or fuzz campaign is authorized by this
  checkpoint. B4 validation remains isolated-VM-only; PR-M1 remains an owner
  decision.

## Verification

- Reported full safe suite, run before the final comment-spacing-only edit:
  `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -q -p no:cacheprovider -rs tests`
  — 2,374 passed, 8 skipped, exit 0.
- Reported targeted tests after the final spacing edit: 61 passed across the
  five changed test files. The edit changed only comment spacing.
- Reported `ruff check --no-cache .`: passed; mypy: no issues in 70 files.
- Reported Bandit: one low B105 finding on the password-label list, present
  before this change and considered a false positive.
- Reported `ruff format --check` would reformat the six changed source/test
  files; the same files failed at the base commit, 270 files fail repo-wide,
  and CI does not run this formatter.
- The previous audit reported no literal Arabic script in tracked filenames or
  text files. Local third-party environments/build outputs and prior Git
  history can still contain Arabic; they are not part of the working-tree
  changes. Test runs must set `PYTHONDONTWRITEBYTECODE=1` to avoid creating
  bytecode caches containing decoded strings.
- Windows and Linux CI were not rerun for these local changes. The full suite
  was reported on macOS arm64, Python 3.14.2.

## Working tree and next step

- The seven previously modified files plus this handoff are included in the
  local checkpoint. `.arena/` is absent; no unrelated untracked files remain.
- Next: owner review of the local commit and decision whether to publish it.
  Do not push until explicitly authorized.

Technical task state only. Update this file on the task branch, never on main.
