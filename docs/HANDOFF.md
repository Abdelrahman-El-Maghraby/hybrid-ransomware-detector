# Current task handoff

- Status: active (overnight, owner away).
- Active agent: Claude. Previous agent: none running.
- Base branch: main.
- Task briefs: the owner-approved plan for 2026-11-30 (B4 guide fix, fuzz
  out-of-memory attribution, PR-M1 options A + B, B4 validation on a
  GitHub-hosted runner, a whole-repo quality audit).

Completed and merged by the owner: B4 guide setup fix (#53), fuzz out-of-memory
attribution (#54).

Branches of this session, each its own pull request; none is merged by an agent:

1. `fix/pr-m1-helper-memory-2026-11-30`: PR-M1 options A and B, tests and docs
   (verification matrix section 25). Local suite green. Waiting for CI and owner
   review.
2. `ci/b4-validation-runner-2026-11-30` (draft): B4 guide steps 6.1 to 6.6 as a
   manual workflow on a GitHub-hosted runner. Must not be dispatched without the
   owner's approval (changes the 2026-11-23 manual-only fuzz decision).
3. `fix/audit-2026-11-30`: small verified fixes from a ponytail-audit of api,
   core, engine and detectors. Each finding is checked in code before a fix.

Next action: finish branches 2 and 3, open their pull requests, then reset this
file to idle as the last commit before the owner merges.

Not run, by rule: fuzz campaigns, memory-exhaustion runs, real samples on this
Mac. Technical task state only.
