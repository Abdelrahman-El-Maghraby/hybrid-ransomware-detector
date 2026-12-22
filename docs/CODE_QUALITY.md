# Code-quality gates (2026-12-14, Claude Duet test)

Additions next to the existing gates in `quality.yml` (ruff, mypy,
bandit, coverage) and `dependency-audit.yml` (pip-audit on every lock).

| Gate | Where | What fails it | Status |
|---|---|---|---|
| Coverage floor raised from 85 % to **93 %** | `pyproject.toml` (`fail_under`), `quality.yml` coverage job | total coverage of engine, detectors, core and api under 93 % | baseline measured in CI on main + #129: 93.11 % (15,789 statements, 1,088 missed) |
| Coverage floor set to **90 %** after all Claude Duet PRs were merged (#138) | `pyproject.toml` (`fail_under`), `quality.yml` coverage job | total coverage under 90 % | 93 % was measured on main + #129; the merged tree measured 90.84 % in CI (22,738 statements, 2,082 missed). Raising it back is follow-up work |
| Coverage floor raised back to **93 %** (#139 to #142, then this gate PR) | `pyproject.toml` (`fail_under`), `quality.yml` coverage job | total coverage under 93 % | tests with fakes for the Windows, macOS and runtime modules; measured locally on main plus the four PRs: 95.02 % (22,744 statements, 1,133 missed). CI figure: see the gate PR |
| `mypy --strict` ratchet | `tools/mypy_strict_ratchet.py`, `tools/mypy_strict_baseline.json`, `quality.yml` lint-and-types | any package with more `--strict` errors than its baseline | built and tested |
| Bodies of functions without annotations are type-checked | `pyproject.toml` (`check_untyped_defs`), `quality.yml` lint-and-types | a type error inside a function that has no annotations (mypy skipped these before) | on since 2026-12-22: 4 findings in 134 files, none in the engine, detectors, core or API; fixed |
| SBOM + CVE scan | `tools/sbom_scan.py`, `sbom.yml` | a known vulnerability with a fixed version in the server image (Debian and Python packages) or the desktop lock | built and unit-tested; the real look-up runs only in CI |
| Exceptions to the dependency audit | `tools/audit_exceptions.py`, used by `quality.yml`, `dependency-audit.yml` and `tools/refresh_locks.py` | an advisory passed over after its last day | each needs the owner's word and a reason. Now one: CVE-2026-137940 in Pillow 13.0.0 (`ImageMath`, not used here), until 2027-01-10; Pillow 13.1.0 with the correction is planned for 2027-01-02 |
| PE / RAR / OLE fuzzing on pull requests | `fuzz/fuzz_pe_rar_ole.py`, `fuzz-smoke.yml` | an exception escaping a parser, a 30 s hang or 2 GB of memory for one input | built; a local 4-minute run found nothing |

## mypy --strict

The plain `mypy` run (pyproject.toml) stays the gate for type errors. Under
`--strict`, mypy 2.4.1 reports **1,057 errors in 79 files** on main `83ee95c`:

| Package | Errors |
|---|---|
| aegis_gui | 462 |
| engine | 204 |
| detectors | 157 |
| core | 99 |
| tools | 59 |
| api | 49 |
| RansomwareScanner.py | 27 |

By kind: 346 functions without annotations, 336 bare generics (`Dict` for
`Dict[str, Any]`), 219 calls to unannotated functions, 81 names used through a
module that does not re-export them, 42 `Any` returns, 22 unused ignores, 11
other. Almost all are missing annotations, not wrong types. The ratchet fails
a pull request that adds errors to a package; when a package improves, run
`python tools/mypy_strict_ratchet.py --update` to lower its baseline. CI
installs the mypy version written in the baseline, because the counts change
between mypy versions. They also depend on the system, so the tool counts for
Linux everywhere, and on the installed packages: install `requirements.lock`
first, as the CI job does.

Until 2026-12-22 the baseline (901) had been counted without those packages,
while CI counted 854 with them, so 47 new errors could have passed unseen, 26 of
them in `api`. The baseline is now CI's own count, with mypy 2.5.0: 848 then, and 643
since the desktop app's pages were rewritten with annotations (`aegis_gui` 414 to 209).

## SBOM and CVE scan

`sbom.yml` builds the server image and writes three CycloneDX SBOMs: the
image's Debian packages (`tools/sbom_scan.py deb-sbom`, keyed by source
package as Debian's advisories are), the image's Python packages and the
desktop lock (`cyclonedx-py`, pinned in `requirements-sbom.lock`). `sbom_scan.py
scan` looks each name and version up in OSV's batch API (only public package
names and versions are sent), reads each vulnerability once for its fixed
versions, writes a Markdown report to the job summary and fails on any
vulnerability that has a fix (`--fail-on fixable`; `any` and `none` exist).
It runs on pull requests that change the Dockerfile, a lock or the tool, and
every Monday. The SBOMs and report are kept 30 days. The release workflow's
SBOMs are unchanged.

Not covered: the Caddy proxy image (Alpine), and Debian vulnerabilities with no
fix, which are listed but do not fail the job.

First run (2026-12-14) found 58 fixable advisories: 46 in Debian packages
(apt, glibc, libzstd, openssl, shadow, zlib) and 12 in the venv's pip 25.0.1,
which `python -m venv` seeds from the base image's Python. Fix (2026-12-15,
owner's decision): the base digest moved to the newest `python:3.12-slim-trixie`
(same Python 3.12.16); the server stage runs `apt-get upgrade`, because the
Debian fixes are newer than any published base image; the venv's pip is upgraded
from `requirements-pip.lock` (hash-pinned, audited with the other locks and
refreshed by the monthly `lock-refresh` run); and the base image's own pip is removed from the server stage.
Trade-off: with `apt-get upgrade`, two builds of the same commit on different
days can carry different Debian patch versions. The SBOM of each build records
what it shipped.

## Fuzzing

See [fuzz/README.md](../fuzz/README.md). The hour-long campaigns stay manual
(owner decision 2026-11-23); the five-minute PE/RAR/OLE job runs only on pull
requests that change those parsers.
