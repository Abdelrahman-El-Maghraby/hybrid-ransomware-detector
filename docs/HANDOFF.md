# Current task handoff

- Status: active, Stage 0 (plan written, awaiting the owner's approval).
- Active task: code review, functional checks and development of the scanner.
- Sanitised brief: [tasks/code-review-and-development-2026-12-07.md](tasks/code-review-and-development-2026-12-07.md).
- Active agent: Claude. No other agent is working on this branch.
- Branch: `review/code-review-2026-12-07`, from main `7f9a850`. Base branch:
  main. Pull request: none yet.
- Code baseline: `7f9a850` (4.9.0 released, CI on main green). No application
  code has changed on this branch.
- Approval boundary: nothing past Stage 0 is authorised. Stage 1 (baseline)
  starts only after the owner approves the plan and the decisions in section 10
  of the brief (a Python 3.12 venv made with `uv`; optional Tesseract, poppler and
  Docker Desktop; the on-screen GUI pass). Each later stage needs its own
  approval.

## Completed

- Read the repository instructions, the register, RELEASE_READINESS, the
  architecture overview, the CI workflows and the earlier review briefs.
- Wrote the plan: stages 0 to 6, rules, host safety for running the entry
  points on this Mac, the 15 parts to run (F1 to F15), the review order (R1 to
  R5), the fix rules and the development tracks (A to D).

## Checks run

Documentation only: application tests were not run for this checkpoint.
Read-only facts gathered for the plan on macOS arm64: `pytest --collect-only`
collected 2,452 tests (Python 3.14.2); the 2026-12-02 coverage data file was read
as it is (90 % total, not regenerated); `gh` showed no open pull request and
green runs on main at `7f9a850`.

## Uncertainties

- The coverage figures in section 1 of the brief predate later tests and do not
  count code that runs inside worker processes; Stage 1 replaces them.

## Next steps

1. The owner reviews the brief and answers the decisions in its section 10.
2. On approval: Stage 1 (baseline), recorded as VERIFICATION_MATRIX section 39.

Exact next action: wait for the owner's approval of the plan.

Technical task state only. Update this file on the task branch, never directly
on main. Reset it to idle as the last commit before the owner merges the task's
pull request ([AI_WORKFLOW.md](AI_WORKFLOW.md)).
