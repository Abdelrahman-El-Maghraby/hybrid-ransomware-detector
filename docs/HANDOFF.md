# Current task handoff

- Status: pull request open to `main`; awaiting owner review. Not merged.
- Goal: repository readiness before publishing. Keep literal Arabic-script
  characters out of project-controlled files while Arabic password-label
  recognition and Unicode test coverage keep working through escaped code
  points; review code, tests, docs, links and diagrams; record the checks.
- Brief and evidence: [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md),
  section 22 (CI on `main` after PR #49 and the Windows rerun) and section 23
  (this review: commands, results, skips and limits).
- Active agent: Claude. The previous agent (Codex) is stopped.
- Branch: `codex/repo-readiness-2026-11-28`, created from
  `docs/main-ci-rerun-2026-11-28` at `8b5c12d` and pushed; base `main` at
  `501feab`. The older branch is kept locally, unchanged and unpushed.
- Last implementation commit: `8b5c12d` (escapes in
  `detectors/mail_analyzer.py` and five test files). Later commits on this
  branch are documentation: README project tree, matrix section 23 and this
  handoff.
- Unchanged by rule: detection weights, thresholds, inspection coverage and
  the result schema. Diagrams were checked against the code and rebuilt to
  identical output, so no diagram asset changed.

## Publication boundary

- Authorised: push this branch and open or update one pull request to `main`.
- Not authorised: merge, tag, release, deleting any branch, closing other pull
  requests, rebasing Dependabot pull requests, changing GitHub settings.
- B4 validation stays isolated-VM-only and is pending. PR-M1 (helper programs
  against the worker memory limit) stays an owner decision.
- Before the owner merges, this file must be reset to idle as the final commit
  of the branch (docs/AI_WORKFLOW.md, handoff lifecycle); if the merge comes
  first, the reset goes in a follow-up maintenance pull request.

## Verification (local, macOS arm64, Python 3.14.2)

- Safe suite with coverage at `8b5c12d`: 2,374 passed, 8 skipped, exit 0,
  coverage 92.73 %. `test_smoke.py` passed. ruff, mypy (70 files) and bandit
  with the CI arguments: clean.
- Arabic-script scan of the pushed tree, PDF text and branch commit messages:
  no hits. Bidi/format-character scan: none. Markdown links and anchors:
  0 broken.
- Linux and Windows results come from the pull request CI, not from this host.

## Working tree and next step

- No uncommitted task files. Ignored local files (`.venv/`, build outputs,
  caches) are not part of the upload and were not changed.
- Next: owner review of the pull request; then the idle reset of this file
  before the merge.

Technical task state only. Update this file on the task branch, never on main.
