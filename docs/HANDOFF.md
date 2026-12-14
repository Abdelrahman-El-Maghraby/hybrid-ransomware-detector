# Current task handoff

## Claude Duet test: signed rule packs through the console (branch dev/console-rulepacks-claude-duet, from dev/console-docker-claude-duet)

- Built: console table `rulepacks` and endpoints POST/GET `/v1/rulepacks`,
  `/v1/rulepacks/latest`, `/v1/rulepacks/VERSION`; CLI `publish-rulepack`,
  `list-rulepacks`; `install-console.sh --rulepack-key` / `--publish-rulepack`;
  agent `core.console_client.update_rulepack` (opt-in
  `CONSOLE_RULEPACK_UPDATES`, run with the heartbeat job); heartbeat field
  `rulepack` and a new `agents.rulepack` column (added to old databases).
- Tested locally: `tests/test_console_rulepacks.py` (publish, refusals,
  keep-newest, body limit per path, old database, CLI, agent install once,
  agent's own-key check, hash mismatch, off/no key, unreachable console),
  plus a real `aegis-console serve` over HTTP with the agent installing the
  pack and the heartbeat reporting it.
- Docker part runs only in CI (`console-docker.yml`). Not merged; for review:
  the new defaults `CONSOLE_RULEPACK_UPDATES=false`,
  `AEGIS_CONSOLE_RULEPACKS_KEEP=5`, the 50 MiB upload limit on that one path.

## Claude Duet test: console in Docker (branch dev/console-docker-claude-duet, from dev/console-hardening-claude-duet)

- Built: `docker-compose.console.yml`, `deploy/install-console.sh`, the console
  user (uid 10004) in the Dockerfile's server stage,
  `admin_token_from_env()` in `api/console.py` (AEGIS_CONSOLE_ADMIN_TOKEN_FILE).
- Tested locally: `tests/test_console_docker.py` (compose and Dockerfile
  checks, the install script with --no-start, the token-file reader); the
  script's self-signed certificate served by `aegis-console serve` was
  accepted by curl and by Python 3.13's strict default context.
- Docker itself runs only in CI (`console-docker.yml`); there is no Docker
  daemon where this was written. Not merged; draft PR for the owner.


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

- Status: active, Stage 5. Stage 4, parts 5.1 to 5.5 and the AppleDouble fix (#89) are merged into main (2026-12-10). Part 5.6 is PR #91, not merged; 5.7 to 5.12 are not started.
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
