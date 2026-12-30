# 🛡️ Aegis Sentinel: hybrid ransomware detector

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Version](https://img.shields.io/badge/version-4.9.0-brightgreen)
[![tests](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/actions/workflows/tests.yml)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)
![Arch](https://img.shields.io/badge/tested-Linux%20x64%20%7C%20Windows%20x64%20%7C%20macOS%20arm64-lightgrey)

Aegis Sentinel (repository `hybrid-ransomware-detector`) is a defensive scanner that inspects files **without running them**: **PDF, Microsoft Office (Word / Excel / PowerPoint), RTF, archives (ZIP, 7z, RAR, ISO, tar, gzip), scripts, Windows and Linux programs, web pages and e-mails (.eml / Outlook .msg, or straight from an IMAP mailbox)**. It looks for ransomware and other malicious indicators. Twenty detection layers feed a **transparent weighted scoring matrix**. The result is a 0–100 risk score and a verdict band. Every report shows *why* the file scored what it did, and whether the scan was complete. Around the scanner sit host-side protections: **ransomware canary tripwires** and an **AES-256-GCM encrypted quarantine vault**.

It started as a B.Sc. graduation project. It is intended for **defensive and educational use**: analysing suspicious files, not creating malware.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-v4-dashboard-dark.png">
  <img alt="Aegis Sentinel: the Overview page after a scan of nine files" src="docs/screenshot-v4-dashboard.png">
</picture>

## At a glance

| Interface | What it does | Details |
|---|---|---|
| CLI | `RansomwareScanner.py`: single files, folders, the IMAP mailbox, protection commands | [Usage](#-usage) |
| Desktop GUI | Tk app (`gui.py`): scans, results, monitoring, alerts, quarantine, settings | [Graphical interface](#-graphical-interface) |
| REST API | `aegis-api` (FastAPI): token-protected `/scan`, plus `/health`, `/ready`, `/version`, `/schema` and `/metrics` | [Deployment, section 2](docs/DEPLOYMENT.md#2-the-rest-api-behind-a-tls-reverse-proxy) |
| Docker deployment | The analysis service runs with no network. A separate intel service reaches external services, and a TLS proxy sits in front | [Deployment](docs/DEPLOYMENT.md), [Operations](docs/OPERATIONS.md) |
| Folder monitoring | New and changed files are scanned after they settle, in isolated workers | [Operations, section 8](docs/OPERATIONS.md#8-desktop-monitoring-alerts-and-cloud) |
| Alerts | Signed webhook, TLS e-mail and JSON Lines, through a persistent outbox | [Operations](docs/OPERATIONS.md) |
| Quarantine and canaries | Encrypted vault with verified restore; tripwire files with optional containment | [Protection features](#️-protection-features) |
| Optional intelligence | VirusTotal hash lookup, a local or remote LLM, a self-hosted CAPEv2 sandbox; all off by default | [Data policy](docs/DATA_POLICY.md) |

## Quick start

A first scan with no external services, on a harmless text file:

```bash
git clone https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector.git
cd hybrid-ransomware-detector
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python RansomwareScanner.py --version
echo "Meeting notes: agenda and action items." > notes.txt
python RansomwareScanner.py --scan-file notes.txt --llm-provider none
```

The report ends with the verdict (`Clean` for this file), the scan completeness and what was sent outside (`nothing`). A JSON report is written under `~/RansomwareScanner/scan_reports/`. For the full dependency guidance (optional libraries, OCR, Tkinter, the hash-pinned lock file) see [Requirements](#-requirements) and [Installation](#-installation). For a server, use the [Docker deployment](docs/DEPLOYMENT.md#0-docker-the-supported-deployment) (one command: `deploy/install.sh`); for a desktop, the [installers](#installers-one-command). Analyse real suspicious files only inside an isolated machine.

## Documentation map

| Topic | Document |
|---|---|
| How it is built | [Architecture overview](docs/ARCHITECTURE.md) · [eleven diagrams, explained in text](docs/architecture/README.md) · [all diagrams on one page](docs/architecture/ARCHITECTURE_UML_DIAGRAMS.html) (HTML; download and open it in a browser) · [technical overview (PDF)](docs/security-overview/README.md) · [code-quality gates](docs/CODE_QUALITY.md) · [why no native code](docs/PERFORMANCE_NATIVE.md) |
| Detection design | [Detection v4](docs/DETECTION_v4.md) · [v3](docs/DETECTION_v3.md) · [weights](detectors/indicators.yaml) |
| Security model | [Threat model](docs/THREAT_MODEL.md) · [data policy](docs/DATA_POLICY.md) |
| Deploying and running | [Deployment](docs/DEPLOYMENT.md) (Docker, API, TLS, systemd) · [Kubernetes (optional)](docs/KUBERNETES.md) · [central console for many machines](docs/CONSOLE.md) · [SIEM export](docs/SIEM.md) · [operations](docs/OPERATIONS.md) · [runbooks](docs/RUNBOOKS.md) · [`.env.example`](.env.example) |
| Host protection | [Runtime protection](docs/RUNTIME_PROTECTION.md) · [remote encryption over SMB](docs/REMOTE_ENCRYPTION.md) · [tamper protection](docs/TAMPER_PROTECTION.md) · [macOS Endpoint Security helper](docs/MACOS_ENDPOINT_SECURITY.md) · [three-minute demo](docs/DEMO.md) |
| API contract | [Result JSON schema](api/scan_result.schema.json) · [API limits and health checks](docs/DEPLOYMENT.md#2-the-rest-api-behind-a-tls-reverse-proxy) |
| Detection content | [Rule packs](docs/RULE_PACKS.md) · [YARA rules](rules/) · [encryptor rules](docs/YARA_RULES_ENCRYPTORS.md) · [partial encryption](docs/PARTIAL_ENCRYPTION.md) · [MITRE ATT&CK mapping](docs/ATTACK_MAPPING.md) · [detector plugins](docs/PLUGINS.md) |
| Support | [Reporting a false positive or a miss](docs/SUPPORT.md) |
| Evidence and status | [Verification matrix](docs/VERIFICATION_MATRIX.md) (checks actually run) · [findings register](docs/FINDINGS_REGISTER.md) (status of every finding) · [installed package alarm review](docs/ALARM_REVIEW.md) · [detection report](docs/DETECTION_REPORT.md) (intermittent encryption, harmless files) · [self-pentest](docs/SELF_PENTEST.md) · [project map](docs/PROJECT_MAP.md) · [project review](docs/PROJECT_REVIEW.md) (history) |
| Releases | [Changelog](CHANGELOG.md) · [releasing](docs/RELEASING.md) · [release readiness (4.7 history)](docs/RELEASE_READINESS.md) · [release scope](docs/RELEASE_SCOPE.md) |
| Evaluation | [Dataset plan and evaluation procedure](docs/DATASET_PLAN.md) · [third-party notices](docs/THIRD_PARTY.md) |
| Contributors and agents | [AGENTS.md](AGENTS.md) · [AI workflow](docs/AI_WORKFLOW.md) · [current task handoff](docs/HANDOFF.md) |

## Status and limitations

- **Current release: [v4.9.0](https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/releases/tag/v4.9.0)** (2026-12-07). Fixes made after it are listed under `[Unreleased]` in the [changelog](CHANGELOG.md). They reach `main` only when their pull request is merged.
- **Verification is on synthetic inputs.** CI runs the suite on Linux x64, Windows x64 and macOS arm64, with Python 3.9 and 3.12. ARM64 Linux and Windows, and Intel macOS, are not tested. The [verification matrix](docs/VERIFICATION_MATRIX.md) records each run and what it did not cover.
- **Detection effectiveness is not measured.** No detection rate on real malware exists yet. The last false-alarm figure (benign files) predates the 4.8 rule changes. Real-sample evaluation belongs in an isolated VM ([procedure](docs/DATASET_PLAN.md#part-3-reproducible-evaluation-procedure)).
- **Open items** are tracked in the [findings register](docs/FINDINGS_REGISTER.md). Two examples:
  - Out-of-memory failures in long parser-fuzzing campaigns (27.5 / B4) are closed: the repairs remove the reproduced failures and four one-hour campaigns ran clean ([verification matrix section 28](docs/VERIFICATION_MATRIX.md#28-b4-validation-on-github-hosted-runners-2026-12-02)). The original 2026-10-29 inputs expired, so their exact cause stays unconfirmed.
  - Helper programs and the worker memory limit (PR-M1): Windows and macOS count them together with the worker; on Linux the same holds since part 5.12 (unreleased; the parent reads the worker's process group), and Docker or Kubernetes add the container limit.
- **Not exercised:** real VirusTotal, LLM and CAPE services, and a Kubernetes cluster. Desktop binaries are unsigned.
- Static analysis by default, worker isolation is not a security sandbox, and canaries limit damage rather than prevent it. See the full [limitations](#️-limitations) and the [threat model](docs/THREAT_MODEL.md).

## Contributing and reporting security issues

- **Changes:** use a branch and a pull request against `main`; the owner merges. Keep code, docs and commits in English, and run the checks under [Testing](#-testing). Read [AGENTS.md](AGENTS.md) for the shared working rules.
- **False positives and misses:** follow [SUPPORT.md](docs/SUPPORT.md). Send hashes and result JSON, never live malware.
- **Security vulnerabilities:** do not open a public issue with exploit details. This repository has no private vulnerability-reporting channel enabled yet. Contact the author privately through the profile under [Author](#-author) first.

---

## 📖 Table of Contents

- [At a glance](#at-a-glance) · [Quick start](#quick-start) · [Documentation map](#documentation-map) · [Status and limitations](#status-and-limitations) · [Contributing and reporting security issues](#contributing-and-reporting-security-issues)
- [🆕 What's new in 4.9](#-whats-new-in-49)
- [🗂️ Earlier releases](#️-earlier-releases)
- [🧩 Why "hybrid"?](#-why-hybrid)
- [🔬 Detection layers](#-detection-layers)
- [⚖️ Weighted scoring matrix](#️-weighted-scoring-matrix)
- [🛡️ Protection features](#️-protection-features)
- [📦 Requirements](#-requirements)
- [🚀 Installation](#-installation)
- [📦 Standalone executables](#-standalone-executables)
- [🔑 Configuration](#-configuration)
- [💻 Usage](#-usage)
- [🪟 Graphical interface](#-graphical-interface)
- [🧪 Testing](#-testing)
- [📂 Project structure](#-project-structure)
- [🏗️ Engineering](#️-engineering)
- [🌐 Cross-platform & architecture notes](#-cross-platform--architecture-notes)
- [❓ Questions reviewers ask](#-questions-reviewers-ask)
- [⚠️ Limitations](#️-limitations)
- [🧭 Roadmap](#-roadmap)
- [🚨 Disclaimer](#-disclaimer)
- [👤 Author](#-author)

---

## 🆕 What's new in 4.9

A hardening and verification release. Detection weights, thresholds, YARA rules
and the result schema (1.4) are unchanged.

- **Fixes from the 2026-11-30 audit:** alert delivery, VirusTotal pacing shared
  by every scan worker, bounded memory for hostile OLE streams and PDF pages, and
  partial answers from VirusTotal or the LLM never taken as clean.
- **More honest scan status:** installer, notebook, script and archive content
  that is not inspected is reported, so such scans read partial or locked.
- **Desktop GUI:** text wraps at 125 and 150 % display scaling, and the macro
  layer works in the packaged Windows GUI.
- **Checked on real platforms:** the Kubernetes deployment passed every check on
  kind clusters with Calico and Cilium; the GUI, containment, folder lock and
  Controlled Folder Access passed on Linux, Windows and macOS runners.
- **Upgrade:** on Linux, `WORKER_MEMORY_MB` must be 0 or at least 1024; the two
  API lockout timers must be above 0. See the [upgrade notes](CHANGELOG.md).

---

## 🗂️ Earlier releases

The full history is in the [changelog](CHANGELOG.md).

<details>
<summary>4.8, 4.7, 4.6, 4.5, 4.4, 4.3, 4.2, 4.1 and 4.0</summary>

### 4.8

- **Desktop folder monitoring:** new, modified and renamed files are scanned
  after settling, in isolated workers, with bounded queues and own-output exclusions.
- **Monitoring** and **Alerts & cloud** GUI pages: live monitoring results,
  delivery status, TLS e-mail test, optional S3-compatible report/log upload test,
  and quarantine key export/import on **Protection**.
- **Persistent alert outbox:** webhook and TLS e-mail delivery retry after failures;
  canary trips and verdicts share the delivery path. Docker sends mail through intel.
- **Optional desktop cloud storage:** off by default; an allowlisted redacted view
  of reports and structured log events. Bucket retention is operator-controlled.
- **Fail-closed isolation** for every scan, schema 1.4 isolation provenance,
  event-driven worker dispatch, confined rule-pack installs, streamed DMG/CHM
  members and hash-verified dependency installs. Weights and thresholds unchanged.

See [operations](docs/OPERATIONS.md), [data policy](docs/DATA_POLICY.md) and
[upgrade notes](CHANGELOG.md). CLI exit code **3** means isolated workers could
not start and files were not scanned. API callers receive 503 in this case.
Exit code **1** means a missing input: `--scan-file` was given a path that does not
exist, or `--import-database` did not import (the current database is kept).
Exit code **4** means the scan ran but did not cover or deliver everything: a scan
folder could not be read or does not exist, a file's scan failed, the JSON Lines
file was not written, or alerts are still waiting in the outbox. The lines above
the exit list each one; `--flush-alerts` delivers the waiting alerts (exit 4
while any is still queued).

### 4.7

The on-prem production edition (`docs/RELEASE_SCOPE.md`).

- **A hardened Docker deployment** ([deployment](docs/DEPLOYMENT.md), [operations](docs/OPERATIONS.md)). The service that opens files runs with **no network** and without any API key. A separate intel service is the only part that reaches VirusTotal, an LLM or a sandbox, through fixed operations and to allowlisted destinations only. TLS terminates at a proxy. Every container runs non-root, with a read-only file system and no capabilities.
- **Optional Kubernetes manifests** ([Kubernetes guide](docs/KUBERNETES.md)): a single-instance Kustomize deployment of the analysis service and the TLS proxy with no egress, checked before apply and gated by an in-Pod isolation check. Docker Compose remains the reference deployment. External services are optional on Kubernetes (an intel component reached over TLS on one port). `verify-cluster.sh` passed on kind clusters and GitHub-hosted runners with kindnet, Calico and Cilium ([verification matrix](docs/VERIFICATION_MATRIX.md) sections 32 to 36); managed clusters (EKS, GKE, AKS) are not verified.
- **Never a silent "Clean".** Every result says whether the scan was `complete`, `partial`, `locked`, `unsupported` or `failed`, and lists what was not inspected and why. That includes damaged documents, archives that would not open, parser errors and layers that are not installed.
- **Provenance in every result:** the rules version and hash, the registry and schema versions, which layers ran, and **what was sent outside** for that file.
- **Security fixes:** API login throttling; secrets in the OS keyring or Docker secrets; a cache of external answers that a compromised parser cannot poison; signed rule packs that cannot be replayed, with signed rollback and recovery from a compromised key; GitHub Actions pinned to commits.
- **Operations:** `/ready`, start-up checks of required layers, backup and restore scripts, runbooks, a data policy, and per-artifact SBOMs. Releases include the server images for offline install.
- **Desktop:** a Diagnostics panel, Windows alerts, and undo of a quarantine from the result view.

### 4.6

- **Windows programs are analysed on their own.** A new layer reads `.exe` / `.dll` / `.sys` structure without running it and without extra libraries:
  - per-section entropy, packer section names (UPX, VMProtect, Themida …) and writable+executable sections;
  - the import table by name: the process-injection chain (alloc + write + thread in another process), encryption plus directory walking plus file writing in an unsigned program, and imports resolved only at run time;
  - shadow-copy and backup deletion commands (`vssadmin delete shadows /all`, `wbadmin delete catalog -quiet`, `bcdedit … recoveryenabled no`), in ASCII or UTF-16. The help text of those Windows tools does not match;
  - programs appended to programs, near-random appended data, and whether an Authenticode signature is present; the signature is checked against the file and its signer (and, on Windows, the trust store), and only a signature that holds switches off the unsigned-program checks.

  Folder scans now include `.exe`, `.dll`, `.scr`, `.cpl` and `.sys`. On 3,713 benign files (including 401 real Windows binaries from PyPI and npm), it added no High or Critical result.
- **Canary response.** On Linux and macOS, `CANARY_RESPONSE=stop_writers` can suspend each verified process that holds a changed decoy open for writing. Windows file holders can be readers, so this action reports only on Windows. `lock_folders` removes write access to the folders you name, and `controlled_folder_access` switches on Defender's own blocker. System, indexing and antivirus processes, other users' processes and this tool itself are never touched. `--resume-pid` and `--unlock-folders` undo the containment after a false alarm. This is damage mitigation, not kernel-level prevention: the [limitations](#️-limitations) say what it cannot catch.
- **Memory limits on every OS.** Scan workers are capped on Windows (Job Object) and macOS (a watchdog in the parent process), as they already were on Linux.
- **Production operations:**
  - start-up validation of every setting: a typo stops the program with a clear message instead of silently becoming a default;
  - `LOG_FORMAT=json` structured logs;
  - `/metrics` in JSON or Prometheus format;
  - API rate limiting, an upload limit enforced before parsing, and a limit on concurrent scans;
  - a [deployment guide](docs/DEPLOYMENT.md) with nginx and Caddy TLS setups.
- **Internals:**
  - typed signals between the layers and the scorer, checked by mypy;
  - one scorer function per layer;
  - a configuration module with no import-time side effects;
  - every function under cyclomatic complexity 20, enforced in CI;
  - 858 tests, 91 % coverage.

### 4.5

- **Scan the mailbox itself (IMAP).** `python RansomwareScanner.py --scan-imap` reads new messages from `IMAP_FOLDER` with their full transport headers, so SPF / DKIM / DMARC and spoofing checks work even when saved copies would have lost them. Read-only (the folder is opened with EXAMINE and bodies fetched with `BODY.PEEK[]`, so nothing is marked as read), TLS only with certificate checks, each message scanned in an isolated worker, nothing scanned twice (last UID per folder, reset when the server's UIDVALIDITY changes), bounded by `IMAP_MAX_MESSAGES` and `IMAP_MAX_MB`. With `--background` and `IMAP_CHECK_MINUTES`, the mailbox is checked on a schedule. Use an app password.
- **Canary response actions.** A tripwire can now act, not only alert: `CANARY_RESPONSE=network_off` disables the network adapters (PowerShell `Disable-NetAdapter`, `nmcli networking off`, `networksetup`), and `script` runs your own response script with the alert as JSON on stdin. Off by default; the script must be an absolute path only its owner can change, and every action is time-limited and logged in the alert file. On Windows, also turn on **Controlled Folder Access**: it blocks unknown programs from writing to protected folders (since 4.6 the `controlled_folder_access` action can switch it on when a canary trips).
- **JavaScript emulation (optional).** With `EMULATION_ENABLED=1` and [box-js](https://github.com/CapacitorSet/box-js) installed, `.js` / `.jse` files are run against fake WScript / ActiveX objects and what they tried to do is recorded: URLs fetched (including ones built at run time), files written and commands run. A fetch plus a run or a dropped program scores 65 (`emulated_dropper`, dynamic category). It executes the attacker's script in a Node sandbox, so enable it inside an analysis VM only.
- **More formats closed:** Equation Editor 3.0 objects (CVE-2017-11882) in RTF and legacy Office files, hidden / very hidden sheets in `.xls`, LUKS and `openssl enc` files recognised as legitimate encrypted containers.
- **Security hardening:** helper programs are never taken from the current directory, ML models other users could change are refused, bandit runs in CI, and type checking covers every detector.

### 4.4

> **Measured so far:** on 3,312 benign files, 0.8% High/Critical (25 of the 27 are installer scripts that really download and silently run a program) and about 6x faster scans than the first 4.4 build. **Not measured yet:** the detection rate on real malware samples (`tools/evaluate.py`). See the [changelog](CHANGELOG.md) for details.

- **HTML and SVG attachments.** HTML smuggling (a payload hidden in the page as base64 and rebuilt in the browser with `Blob` + an object URL / download link) is detected, and the hidden payload is decoded and scanned through the whole pipeline. Also flagged: SVG images with active content (scripts, event handlers, embedded HTML), password forms posting to an external host, redirects and script obfuscation. Nothing is executed or fetched.
- **Images.** A payload appended after the end of a PNG, JPEG, GIF, BMP or WEBP image, and an executable renamed to an image extension. Pictures are supported but not part of folder scans by default; inside archives and e-mails they are always checked.
- **macOS installers.** `.pkg` packages are read in Python (install scripts and payload unpacked; a stream cut short, or a payload without its end record, keeps the files read before the cut and makes the scan partial); `.dmg` disk images are opened through 7-Zip when it is installed. An installer's programs and scripts are listed and each one is scanned, but they are not scored just for being there, and a large app image is reported as not unpacked rather than as a decompression bomb.
- Image, SVG and installer handling are covered by 62 tests.
- **QR codes.** Phishing links hidden in QR codes ("quishing") in images, PDF pages, Office documents and e-mail attachments are decoded and judged: bare IP addresses, punycode, `user@host` tricks, URL shorteners and script schemes are suspicious on their own; plain HTTP, throw-away TLDs and lure words count only in pairs. Links are defanged in reports. Decoding needs `pip install pyzbar` plus the zbar library (`brew install zbar`, `sudo apt-get install libzbar0`; the Windows wheel includes it) or `opencv-python-headless`; without either, the report says QR codes were not checked.
- **Linux ELF files.** Header, packing (UPX or near-random content), a stripped section table, and behaviour strings: ransom notes, cryptominer pools, reverse shells, download-and-run one-liners, log/firewall tampering and persistence. Nothing is executed.
- **Faster scans.** The slow layers (ML, LLM, VirusTotal) run last and in parallel, and are skipped when the local layers already reach 100 (the verdict cannot change; the report lists them under `[Skipped]`). Set `SKIP_HEAVY_WHEN_SATURATED=false` or `PARALLEL_HEAVY_LAYERS=false` to turn either off.
- **Script attachments.** `.js`, `.vbs`, `.hta`, `.wsf`, `.ps1`, `.bat` and their encoded variants, and shell scripts of macOS and Linux (`.sh`, `.command`, or a `#!` line under any name): download and execute primitives, shadow-copy deletion and other recovery tampering, Defender/AMSI tampering, persistence, stolen passwords, remote shells and obfuscation. PowerShell `-EncodedCommand` payloads are decoded. Download *plus* execute (a dropper) is High; either one alone, as in many admin scripts, stays Low.
- **Commands judged by what they are told.** `vssadmin`, `wbadmin`, `reg`, `sc`, `certutil`, `curl` and over 70 others serve an attack and ordinary work, so the words after them decide. `vssadmin delete shadows /all` is High; `/oldest`, or a rotation that keeps five backups, is no finding. Switching Defender off is High; switching it on is not. A file that a script downloads or unpacks is followed to the command that starts it. `curl https://name/install.sh | sh` is how ordinary software is installed on macOS and Linux, so in a shell script a download counts when the address is plain `http` or a bare number. Such a line in PowerShell (`irm https://name | iex`) is High from any address.
- **Windows shortcuts.** A `.lnk` file is read field by field, and what it starts is judged together with the words it passes on, which go through the script check. The shortcut itself counts, too: a command that blanks push out of sight, parts that name different targets, a program or script carried inside the file, a target on a stranger's server, in a folder for temporary files or in one that nobody sees, a library that lies beside it, or the name or icon of a document on something that starts a program. An ordinary shortcut to a program, a document, a folder, a company's file server or an administrator's command is no finding. Where it came from counts as well: a program in a folder for temporary files, or on a server with a public number, is a remark without points in a shortcut made on this computer, and a finding in one that came in an archive or a mail, from the internet, through the upload service, or that lies in the Startup folder. A portable program that comes in one archive with its shortcut is no finding; a script that comes with one is, and so is a program that the archive hides beside the shortcut. Nothing is started and no address is contacted.
- **Password in the e-mail.** "Password: 4471" in the subject or body (eleven languages) is tried on the mail's encrypted ZIP / 7z / RAR attachments before the built-in list, so the contents are scanned; using it adds a 30-point technical signal.
- **Encoded scripts.** `.vbe` / `.jse` (Windows Script Encoder) are decoded and the real source is analysed.
- **Fuzzy database builder.** `python tools/build_fuzzy_db.py SAMPLES_DIR --out fuzzy_signatures.json --benign BENIGN_DIR`, run inside the analysis VM, turns confirmed samples into TLSH/ssdeep signatures, drops near-duplicates and any signature that matches a benign file. Only digests leave the VM.
- **Fuzzy signatures from a public feed.** `python tools/import_fuzzy_feed.py export.zip --out fuzzy_signatures.json --family LockBit --since 2026-01-01 --benign BENIGN_DIR` reads a MalwareBazaar CSV export (CC0, downloaded by you; the tool makes no network request), keeps rows with a valid TLSH and ssdeep, drops near-duplicates (`--dedup`, TLSH distance 30) and anything that matches a benign file, and adds at most `--limit` (5000) signatures. `--merge` extends an existing database.
- **Layered obfuscation.** Scripts are unwound up to five nested encodings (base64 inside a Chr() chain inside a reversed string ...), and every layer is analysed.
- **Hidden commands.** A script is read as Windows would read it, without running it: batch variables, carets, substrings and loops are filled in; PowerShell, JScript and VBScript texts that are put together from pieces, character codes, formats or replacements are joined; text and programs packed as base64, gzip, hexadecimal digits or numbers (also with one number added or XORed) are unpacked. A command that shows only then counts like one that is written out, and hiding it adds points. A script encoded too deeply or too large to read in full is reported as a partial scan. Not read: what depends on the running system or on a key fetched later, data encrypted with AES, and texts that go through a function of the script itself.
- **What a document carries, and what it does.** A file packed in a Word, Excel, PowerPoint or RTF document, or attached to a PDF, is taken out under the name that runs (not the one shown under the icon) and scanned like an attachment; a program or a script in a document is a finding by itself. So is an Equation Editor object that holds code, an object that Office loads from a server, a DDE field or a formula that starts a command (also in a CSV, SYLK or XML list), and a PDF that starts a command, reaches for a server or opens its own attachment. A document is judged by its content, whatever its ending says, and a damaged PDF that a viewer would repair is read as well. Nothing is run and no address is contacted.
- **OneNote, CHM, MSI, XLL, password-protected Office.** The files these carry are carved out or decrypted and scanned like attachments; XLL add-ins and CHM command objects are flagged. A CHM help file is read up to its first 1,000 pages (one 7-Zip run each); a larger one is reported as a partial scan that names the pages not read, since a command object on those pages is not seen. Such a help file, and any other partial or locked scan (an archive or member limit, a stopped layer, an encrypted member), also sends a separate **incomplete-scan notice** (`kind: incomplete_scan`, not a detection, with its reasons) to the configured webhook and e-mail, whatever the verdict; the score, verdict and scan status do not change. A layer that is down on the whole install (for example no QR decoder) is shown in the report header, not notified per file. Locked Office documents are opened with the password from the e-mail when there is one (`pip install msoffcrypto-tool`).
- **Allowlist.** `python RansomwareScanner.py --allow vendor_setup.ps1 --note "checked"` adds a known-good SHA-256; the file is still scanned and reported but not scored.
- **Optional sandbox.** Point `SANDBOX_URL` at your own [CAPEv2](https://github.com/kevoreilly/CAPEv2) server and suspicious top-level files are detonated there; behaviour signatures (shadow-copy deletion, encryption, injection ...) are scored in a new *dynamic* category. Nothing is sent anywhere else, and it is off by default.
- **Calibration.** `python tools/calibrate_weights.py --malicious DIR --benign DIR --out calib` proposes scoring weights from labelled data, with cross-validated detection and false-alarm rates, for review.
- **Tools.** `python tools/mbox_to_eml.py OUT_DIR corpus.mbox` splits mbox mailboxes into `.eml` files for scanning and evaluation.

### 4.3

- HTML smuggling now has automated tests (embedded ZIP and executable payloads, split strings, `msSaveOrOpenBlob`, data-URI anchors, phishing forms).
- **RAR archives** (RAR 4 and RAR 5, including encrypted members and encrypted file names). Names, sizes, links and encryption are read in Python, also in archives with damaged or unusual headers, so the lure, slip and limit checks always run. Decompressing needs a program that is usually already installed: 7-Zip (found in Program Files on Windows automatically), `unrar`, `unar` or `bsdtar`. The tool is only asked to stream one member to stdout, never to write files, so its own path handling is never trusted.
- **OLE objects in Outlook messages.** A file pasted into a mail as an icon (the Packager trick: the icon says `invoice.pdf`, double-clicking runs `invoice.pdf.exe`) is unpacked under its **real** name and scanned. Embedded Word/Excel/PowerPoint files and PDFs are extracted too; legacy `.doc/.xls/.ppt` objects are repacked as standalone files so the macro layer can read them. This also works inside forwarded Outlook items.

### 4.2

Seven limitations listed in 4.1, closed:

- **More archive formats.** AES-encrypted ZIPs (`pyzipper`), **7z** including archives whose file names are encrypted (`py7zr`), and **ISO / IMG** disc images (ISO 9660 and UDF, read without another program), a common way to smuggle executables past Mark-of-the-Web. All three use the same bomb, path and link checks and the same limits as ZIP, the same delivery-password list, and nest inside each other (ISO → 7z → ZIP → document). An archive is recognised by its content under every extension that belongs to an archive (`invoice.r00`, `invoice.gz` with a RAR inside), because the programs that open it do the same; where one file is two archives, both are read. Without a library that is needed the report says the archive could not be opened and which `pip install` fixes it.
- **Excel and PowerPoint hidden content.** Hidden and *very hidden* sheets, hidden rows and columns that hold text, white text, ≤ 2 pt fonts, hidden shapes and slides, and text placed outside the visible slide. Prompt-injection phrases inside any of them count as confirmed attempts, as in Word.
- **Outlook items inside Outlook items.** A forwarded `.msg` attached to a `.msg` is rebuilt as `.eml` with its own headers and attachments and scanned like any other attached mail (up to 3 levels).
- **Quarantine key backup.** `--export-key` writes the key encrypted with a passphrase (scrypt + AES-GCM); `--import-key` installs it on another machine. A different existing key is never replaced unless you add `--replace-key`, and the old one is kept as a backup.
- **Fewer ML false positives on password vaults.** KeePass (`.kdbx`), GPG (`.gpg/.pgp`) and age (`.age`) files are recognised by header *and* extension. Only the ML layer uses this: the encrypted-content check ignores it, so ransomware can't hide an encrypted `.docx` by prepending a vault header.
- **Real-time canary watching.** With `watchdog` installed, canary folders are watched for file events and verified about a second after a canary is changed, renamed or a ransom note appears, in `--background` and in the GUI. The interval check stays as a safety net.


### 4.1

![MailGuard result](docs/screenshot-v41-mail.png)

- **MailGuard: `.eml` and Outlook `.msg` e-mails.** Reads the SPF / DKIM / DMARC verdicts your mail server recorded (only the *topmost* `Authentication-Results`: lower copies are written by the sender and can be forged), flags display-name spoofing, Reply-To diversion and links whose text shows one domain while the href goes to another, and unpacks every attachment (including attached e-mails and ZIPs) into a temporary folder for the full pipeline. The message body feeds the prompt-injection and LLM layers. `.msg` files are read stream-by-stream with `olefile`, so no extra dependency is needed.
- **Static ML classifier.** 15 explainable byte and PE features (entropy profile, packer section names, writable+executable sections, import count, …). Train a RandomForest on your own labelled folders with `--train-ml`, and it reports held-out precision, recall and false-positive rate. Without a model, a transparent rule engine runs. ML has its own small **statistical** score budget (≤ 20) and, like the LLM, can never push a file past Medium on its own.
- **Standalone executables.** `python build.py` packages the CLI and the GUI with PyInstaller, then **smoke-tests the binary with real scans** before packaging it with a SHA-256 checksum.
- **210 automated tests** (+1 opt-in GUI test), including real Outlook compound files built at test time, run on Python 3.9, 3.11, 3.12 and 3.13.


### 4.0

- **File integrity & ransomware impact.** Flags executables disguised as documents (`invoice.pdf` that is really a PE, ELF, Mach-O, `.lnk` or script) and documents that have **already been encrypted** (format signature gone, bytes statistically random), including intermittent encryption that only scrambles the first few KB, and (new) encryption that keeps the header and scrambles chunks further in, found by sampling blocks across the file and checking them against the format's own structure ([docs/PARTIAL_ENCRYPTION.md](docs/PARTIAL_ENCRYPTION.md); GIF, BMP, WebP, 7z and RAR are not covered, and chunks smaller than about 4 KiB between the sampled blocks are missed).
- **Prompt-injection defence.** Detects hidden text in Word files and PDFs (hidden runs, 1–2 pt fonts, white text, invisible PDF render mode) and text aimed at an AI analyst ("ignore previous instructions…"). LLM prompts now wrap the document in per-request random delimiters.
- **Office external links.** Remote template injection (T1221), Follina-style OLE links (CVE-2022-30190), `ms-msdt:` / `search-ms:` handlers and NTLM-leaking UNC paths: the macro-less document attacks.
- **Archive inspection.** ZIP files (including nested and password-protected ones) are unpacked into a temporary folder; zip bombs, zip slip, double extensions (`receipt.pdf.exe`) and RTLO filename spoofing are flagged, and **every member goes through the full pipeline**. An archive is recognised by its content, also under the ending of another kind, and one odd or damaged entry does not hide the others. A large archive is no bomb and an ordinary link is no attack: what fits into the limits is unpacked, programs first, and the rest is checked by name. A program that comes with the files of ordinary software (its licence, settings, code) is no finding by itself; one that comes alone is.
- **Macro upgrades.** VBA stomping (P-code vs source mismatch) and Excel 4.0 (XLM) macro sheets. A macro is read as code: a word in a remark or in a message is no finding, and neither is an object that offices use every day.
- **Canary tripwires** that turn the background mode into a near-real-time ransomware alarm, and an **encrypted quarantine vault** with verify-before-delete.
- **Safer external calls.** VirusTotal is now **hash-lookup only by default** (uploads are opt-in), requests have timeouts, retries and quota pacing, and VirusTotal/LLM answers are cached by SHA-256.
- **146 automated tests** (unit, end-to-end, CLI and GUI), run on Python 3.9, 3.11, 3.12 and 3.13.

Full details in the [changelog](CHANGELOG.md) and [`docs/DETECTION_v4.md`](docs/DETECTION_v4.md).

</details>

---

## 🧩 Why "hybrid"?

Most lightweight scanners rely on a single technique (usually a hash lookup), which misses anything not already in a database. This tool layers complementary approaches (exact, structural, behavioural, reputational, and semantic) so a file flagged by **any** of them is surfaced, and the **weighted scoring matrix** makes the verdict reflect *which kind* of evidence fired. A real exec primitive in a macro counts for far more than a phishing-flavoured sentence.

```mermaid
flowchart TD
    IN["Files and folders<br/>PDF · Office · RTF · scripts · HTML / SVG · images<br/>ZIP · 7z · RAR · ISO · EML / MSG"]
    MBX["IMAP mailbox<br/>read-only, TLS"] --> IN
    IN --> S1

    subgraph S1["1 · Static layers: always on, nothing executed, no network"]
        direction LR
        H["Hashes + local DB<br/>allowlist"]
        FZ["Fuzzy hashing<br/>TLSH / ssdeep"]
        MA["Macros<br/>VBA · XLM · stomping"]
        Y["YARA<br/>33 public rules"]
        FI["File integrity<br/>disguise · encryption"]
        EL["Linux ELF"]
        PE["Windows PE<br/>imports · T1490 · overlay"]
        SC["Scripts<br/>layered deobfuscation"]
        PG["Hidden content<br/>prompt injection"]
        RL["External links<br/>RTI · Follina · UNC"]
        QR["QR codes<br/>quishing"]
    end

    subgraph S2["2 · Containers: every member goes through the pipeline again"]
        direction LR
        MG["MailGuard<br/>SPF / DKIM / DMARC · spoofing"]
        AR["Archives<br/>bomb · slip · lures"]
        WB["Web pages<br/>HTML smuggling · SVG"]
        EM["Office · PDF · RTF<br/>OneNote · CHM · MSI · XLL"]
    end

    subgraph S3["3 · Slow layers: in parallel, skipped once the score is 100"]
        direction LR
        ML["ML classifier"]
        LLM["LLM<br/>local-first"]
        VT["VirusTotal<br/>hash only"]
        EMU["JS emulation<br/>opt-in"]
        SB["CAPEv2 sandbox<br/>opt-in"]
    end

    S1 --> S2 --> S3
    S2 -. "members and attachments" .-> IN
    S3 --> SM["Weighted scoring matrix<br/>technical · reputation · semantic · statistical · dynamic"]
    SM --> OUT["Risk 0-100 + verdict<br/>TXT / JSON report · JSON Lines · signed webhook"]
    SM --> Q["Auto-quarantine<br/>AES-256-GCM vault"]
    CN["Canary tripwires<br/>watched in real time"] --> AL["Alert + containment<br/>stop writers · lock folders · network off"]
```

Signals fall into five weight categories: **technical** (everything structural, including MailGuard), **reputation** (VirusTotal), **semantic** (LLM and lure wording), **statistical** (ML classifier) and **dynamic** (behaviour seen by emulation or the sandbox). Technical evidence is designed to mathematically outweigh semantic and statistical signals: those two together can never push a file past Medium. Archives and e-mails send every member or attachment back through all layers (dotted arrows), and the container is scored like its most dangerous member.

---

## 🔬 Detection layers

1. **Cryptographic hashing + local hash database.** MD5 and SHA-256 with chunked reads (constant memory), and an O(1) lookup of the MD5 against a streamed CSV of known-malicious hashes. Instant, offline detection of known samples.
2. **Fuzzy / structural hashing (polymorphic families).** **TLSH** and **ssdeep** (pure-Python `ppdeep`) digests compared against a signature database of *confirmed* malicious samples. The digests stay *similar* when a file stays *structurally similar*, which catches polymorphic variants whose exact SHA-256 has never been seen.
3. **Macro analysis (Office dropper mechanism).** `oletools` / `olevba` statically extract and triage VBA and XLM macros **without executing them**: auto-run triggers (`AutoOpen`, `Document_Open`, …), execution/download primitives (`Shell`, `CreateObject`, `URLDownloadToFile`, `powershell`, …), other suspicious calls, and IOCs. olevba looks for words, so the source is read as code first: remarks, words in messages, another macro started with `Application.Run` and the objects that offices use every day are left out, and what olevba has no word for is added (a program written to the disk, a start with Windows, a folder that gets encrypted, macro protection switched off). v4 adds:
   - **VBA stomping**: the visible source was replaced while the compiled P-code (what Office actually runs) still holds the payload. Texts or calls that only the P-code has are strong evidence of evasion; a single odd name, as in Microsoft's own Solver add-in, is not.
   - **Excel 4.0 (XLM) macro sheets**, a favourite of Emotet/Qakbot loaders, in both `.xls` (BIFF) and OOXML workbooks.
4. **YARA rules engine (structural IOCs).** Compiles every `.yar` / `.yara` file in `rules/` and scans each file. Rules carry a `severity` meta the scoring matrix reads. 33 public rules ship in six files: ransom-note language, extortion + urgency, Bitcoin addresses with payment context, PowerShell download cradles, Office dropper structures, PDF auto-launch actions, executables disguised as documents, **shadow-copy deletion and boot-recovery tampering** (MITRE T1490; the WMI/CIM shadow-copy class counts only with a deletion verb and `vssadmin resize shadowstorage` only with `/maxsize=`, so scripts that list restore points do not match; in `.html`, `.htm`, `.xhtml`, `.txt` and `.md` files, which quote the commands in articles and advisories, they count only next to an API that runs them, such as `WScript.Shell`), and since 4.4.0 shortcuts that start a script host the way attacks do (`mshta` with an address, PowerShell with `-enc`), HTML Applications, Script Encoder output, OneNote notebooks with embedded scripts, LOLBin downloads, Defender tampering, bulk stopping of database/backup services, Safe Mode boot, event-log clearing, encryptor binaries (target-extension lists + crypto APIs) Tor ransom notes, since 4.5 Equation Editor 3.0 objects (CVE-2017-11882) in RTF and legacy Office files, and, unreleased (part 5.10, not yet measured on real samples), ClickFix paste-and-run pages, Internet shortcuts to remote programs or shares, `search-ms:` links to WebDAV shares, `.msc` consoles that run a script, ESXi VM shutdown before encryption and data-theft extortion notes, and encryptors written in PowerShell, Python or Windows Script Host or that overwrite the boot record ([details](docs/YARA_RULES_ENCRYPTORS.md)). Rules see the file's extension, so a program named `.exe` is not called "disguised". The extortion-combination rule also needs something a note has and a report about one does not (a wallet address, an `.onion` host, a victim or personal ID, or an instruction such as "send the payment"), and `pay` counts only as a word. Three admin-command rules need corroboration: a Defender `-ExclusionPath` counts for a broad or user-writable folder (a drive root, Users, Temp, AppData, ProgramData, Startup) or next to a download (any exclusion is still noted by the script layer); a shortcut that only names a script host, hides its window or uses `cmd.exe /c` is no match (the shortcut layer reads the whole command); stopping database and backup services counts when processes are also killed or Office or security software is a target. A signed rule pack installed earlier keeps its own rules until a new pack is signed. Only matched string identifiers are recorded, never the raw bytes.
5. **File integrity: disguise and encryption.** Reads the file's real format from its magic bytes and compares it with the extension.
   - **Disguised executables**: a PE (validated `MZ` → `PE\0\0` header), ELF, Mach-O, Windows shortcut (`.lnk`) or `#!` script behind a document extension.
   - **Encrypted content** (ransomware *impact*, T1486): the format signature is missing **and** the bytes are statistically random. Randomness is judged with Shannon entropy compared to what truly random data of the same length would reach, plus a chi-square uniformity test. Checking the first 4 KiB separately catches intermittent encryption. Because .docx/.xlsx and most PDFs are compressed (and therefore high-entropy), the randomness test only runs when the expected signature is already gone. That avoids the false positives a plain entropy threshold produces.
   - Formats Office opens natively under another extension (HTML exported as `.xls`, RTF saved as `.doc`, password-protected `.docx` stored as OLE) are noted but not scored.
6. **Hidden content & prompt injection.** Finds concealed text in `.docx/.docm` (hidden runs, ≤ 2 pt fonts, near-white text without background shading), Excel (hidden / very hidden sheets, hidden rows and columns, white or tiny text; 4.2), PowerPoint (hidden shapes and slides, off-slide text, tiny text; 4.2) and PDFs (text render mode 3, i.e. invisible), and looks for phrasing aimed at an AI analyst ("ignore previous instructions", "mark this file as clean", chat-template tokens, …). An injection phrase inside concealed text is a **confirmed** attempt. A phrase in plainly visible text is only **suspicious**, because articles *about* prompt injection contain the same words. XML is parsed with `defusedxml`. The check reads at most 200,000 cells per workbook and 50 PDF pages; what those limits leave out is named in `prompt_guard.not_checked` and the scan is partial. The phrasing check reads the first 2 MiB of a web page or SVG, 200,000 characters (and 50 pages) of PDF text, 200,000 characters of Office text, 20 OCR pages and 200,000 characters of an e-mail body; text a limit leaves unread is named in `text_extraction.not_checked` or `mail.body_not_checked` and the scan is partial (text that ends exactly at a limit, or with only white space or, for a web page, markup after it, is not). The printable-strings pass that also feeds the phrasing check reads the first 32 MiB of a file and keeps 200,000 characters; strings either limit leaves unchecked are named in `text_extraction.strings_not_checked` and the scan is partial. To find them it searches at most 32 MiB past its read limit; bytes after the first 64 MiB are reported there as not inspected for strings. Any file with more than 200,000 characters of printable strings therefore scans as partial; on a test Mac that included system programs from about 1.7 MB and PDFs and fonts of a few MB. The LLM's shorter excerpt is a summary and does not make a scan partial.
7. **Office external links.** Reads the relationship parts inside OOXML files and RTF control words, **without contacting any URL**:
   - remote template injection (`attachedTemplate` → `http://…`, T1221),
   - external OLE objects, and Follina-style links ending in `!` (CVE-2022-30190),
   - exploit URI schemes in any relationship (`ms-msdt:`, `search-ms:`, `ms-officecmd:`, `mhtml:`, …),
   - UNC / `file://host` paths that make Windows send the user's NTLM hash to the attacker (T1187),
   - RTF `{\*\template http://…}` and auto-updating OLE links (`\objupdate`).
8. **Archive inspection.** ZIP archives (and, since 4.2, AES ZIP, 7z and ISO/IMG; since 4.3, RAR; and now tar, `.tgz` / `.tar.gz` and single-file `.gz`) are unpacked into a temporary folder with hard limits (nesting depth, member count, one total decompressed-size budget per scan). Of a larger archive what fits is unpacked, programs and scripts first, and the rest is checked by name. It reports **zip bombs** (more than the budget and more than 100 times the archive's own size, or a program filled up with zeros), **zip slip** (path traversal, absolute paths, files stored through a link; such members are never written), links to another computer or to secrets such as `/etc/passwd`, executables/scripts/shortcuts inside the archive (by extension *and* magic bytes), **double extensions** (`invoice.pdf.exe`), **right-to-left-override** names and **programs hidden from view** beside a shortcut that everybody sees. A program or script counts by itself when it comes alone or among somebody's documents. When the files that belong to software lie around it, it is only listed: a licence with the words of one, a shortcut or a help file with its name, or three kinds of files such as settings, code and fonts; for a script of the web its page, its styles or the list of a Node project. That is no proof, and whoever knows it can add a licence, so everything else counts as before: what a member does, a screen saver, a disk image or an `.hta` page in the package, an encrypted archive, and any program that came inside a mail, a web page or a document. Encrypted members are tried against a short list of delivery passwords ("infected", the archive's own name, …). Up to 25 members per archive go through all the other layers (programs, scripts, nested containers and right-to-left-override names first when there are more; the rest are listed and the scan is marked partial), and the archive is scored like its most dangerous member.
9. **VirusTotal (threat intelligence).** Looks the file's SHA-256 up via the v3 API and reads how many engines flag it. **Privacy by default:** unknown files are *not* uploaded (an upload shares the document with VirusTotal and its Enterprise subscribers); set `VT_UPLOAD_UNKNOWN=true` to opt in. Requests are paced to the free quota (4/min), retried with backoff on 429/5xx, time out after 30 s, and answers are cached for 24 h.
10. **LLM semantic analysis (local-first, OPSEC-preserving).** Extracts visible text (pypdf / python-docx / OOXML parts, with **OCR fallback** for scanned PDFs; since CR-12 OCR runs whenever Tesseract is installed, and the YARA rules also read the extracted text of PDFs and Office files, as prose) plus printable strings, and asks an LLM whether it reads like a ransomware/phishing lure.
    - **OPSEC by default.** With `LLM_PROVIDER=auto` the scanner prefers a **local Ollama** model if one is reachable, so sensitive documents never leave the machine. It falls back to OpenAI only if no local model is available *and* a key is set, and logs the egress.
    - **Prompt-injection hardening.** Instructions live in the system role, the document in the user role, temperature 0, JSON-only output (a reply that is empty, prose or not a JSON object gives no opinion and makes the scan partial), and (new) the document is wrapped in **per-request random delimiters** (`<UNTRUSTED_DATA_5F2C…>`). Look-alike tags inside the document are neutralised, so it cannot close the data block and talk to the model directly. Answers are cached by SHA-256.

11. **E-mail: MailGuard (new in 4.1).** `.eml` (MIME) and Outlook `.msg` (compound file, read with `olefile`):
    - **Sender authentication:** SPF, DKIM and DMARC as recorded by the receiving server. Only the topmost `Authentication-Results` / `Received-SPF` is trusted; copies further down were written by whoever sent the mail, so they are ignored and counted. One valid DKIM signature is enough. Nothing is re-checked against DNS, because a saved message can be years old.
    - **Spoofing:** a display name that carries a different address or domain (`"billing@paypal.com" <x@evil.tld>`), and a Reply-To that diverts answers to another organisation (the business-e-mail-compromise set-up).
    - **Deceptive links:** HTML anchors whose visible text shows one domain while the `href` goes to another.
    - **Attachments:** executables, scripts and macro-enabled Office files; double extensions; RTLO names; attached e-mails (saved as `.eml` and scanned recursively), and OLE objects such as packaged files (unpacked under their real name; 4.3). Every attachment goes through all the other layers from a temporary folder that is deleted after the scan, and the mail is scored like its worst attachment. Containers are followed two levels deep (mail → ZIP → document).
    - **Lure subjects** (payment, urgency, credential, delivery) are a *semantic* signal and are scored as such.
12. **Static ML classifier (new in 4.1).** 15 features from the first 8 MiB: entropy, the share of high-entropy 1 KiB windows, head/tail entropy, PE section count/entropy, imported DLL count, packer section names, writable+executable sections, size, null/printable ratios, a *known compressed format* flag (ZIP, gzip, PNG, JPEG… are *expected* to look random), and extension risk.
    - **With a trained model** (`--train-ml BENIGN_DIR MALICIOUS_DIR`, scikit-learn RandomForest), it outputs P(suspicious) plus the most important features. Training reports held-out accuracy, precision, recall and false-positive rate. Models are joblib files; load only models you trained. A model saved by another scikit-learn version is not used (its predictions are not guaranteed): the rule engine runs instead and the log says to retrain.
    - **Without a model**, a transparent rule engine runs: random-throughout content in a non-compressed format, packer sections, W+X sections, near-empty import tables.
    - Scored in its own **statistical** category (max 20 points). If the file-integrity layer has already proved the content is encrypted, the ML opinion is not counted twice.

13. **Linux ELF triage (4.4).** Header, packing (UPX or near-random content), a removed section table, and behaviour strings: ransom notes, cryptominer pools, reverse shells, download-and-run one-liners, log/firewall tampering and persistence.
14. **Windows programs (4.6).** PE structure read without executing it: per-section entropy and packer section names, writable+executable sections, the import table by name (process-injection chain; encrypt + walk + write in unsigned programs; imports resolved only at run time), shadow-copy and backup deletion commands in ASCII and UTF-16 (T1490), programs appended after the sections, near-random overlays that are no known installer, malformed headers, and the Authenticode signature. A signature counts only as a plausible certificate at the end of the file, and is checked against the file and the signer's own key (against a trust store on Windows only, see [limitations](#️-limitations)). One that holds, or that could not be checked (too large, for example), switches off the near-random-overlay and unsigned encrypt-walk-write checks; a broken, self-signed or distrusted one leaves them on, and a program hidden inside the certificate bytes is still flagged. A packed program is scored once: its writable code and hidden imports are the packer's doing, and the ML opinion on the same sections is not added.
15. **Scripts (4.4).** `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.hta`, `.ps1`, `.bat`, `.cmd`: up to five nested encodings are unwound (Script Encoder, base64, `Chr()` / `fromCharCode` chains, reversed strings, PowerShell `-EncodedCommand`), then download, execute, recovery tampering (T1490), Defender/AMSI tampering and persistence are looked for. Download *plus* execute (a dropper) is High; either one alone stays Low.
    The same layer inspects action fields in Windows libraries, Internet shortcuts, settings, shell command files, Excel web queries, CSV, RDP and Registry files, scriptlets, Java launches and App Installer descriptors. A finding describes a possible action. No handler is started.
16. **Windows shortcuts (unreleased).** The target list, the link information, the variable path, the arguments, the icon and the extra blocks of a `.lnk` file are read, up to 1 MB each. The command line is judged like a script; signs of the shortcut itself add points (T1204.002, T1036, T1027.012), and what is ordinary for a shortcut of one's own is only mentioned. A file or an archive that hangs behind the shortcut is opened and scanned. A shortcut that cannot be read in full makes the scan partial.
17. **QR codes (4.4).** Codes in images, PDF pages, Office documents and attachments are decoded and their links judged (bare IP, punycode, `user@host`, shorteners, script schemes). Up to 10 PDF pages and 20 images of at most 8 MiB and 25 megapixels are decoded; anything over a limit is named in `qr_codes.not_checked` and the scan is partial. Needs `pyzbar` + zbar or OpenCV.
18. **Web pages (4.4).** HTML smuggling (a payload rebuilt in the browser from base64 with `Blob`), active SVG, password forms posting elsewhere and redirects. Hidden payloads are decoded and scanned like attachments.
19. **Embedded content (4.4).** OneNote notebooks, CHM help files, MSI installers, XLL add-ins, password-protected Office files, and the files packed in Office, RTF and PDF documents: what they carry is carved out or decrypted (with the password from the e-mail when there is one) and scanned. The actions of a PDF and the exploit objects of Office documents are read here too.
20. **JavaScript emulation (4.5, opt-in).** With [box-js](https://github.com/CapacitorSet/box-js) installed and `EMULATION_ENABLED=1`, scripts run against fake WScript / ActiveX objects and the URLs fetched, files written and commands run are recorded, including URLs built only at run time. Enable it inside an analysis VM. A script box-js cannot finish (time-out, no results, over 2 MB) makes the scan partial (`emulation.status`).
21. **CAPEv2 sandbox (4.4, opt-in).** Suspicious top-level files go to *your own* CAPEv2 server (`SANDBOX_URL`); its behaviour signatures are scored in the dynamic category.

Every optional layer **degrades gracefully**: a missing library, a missing local model, or a missing API key produces a warning, not a crash, and the remaining layers still run.

---

## ⚖️ Weighted scoring matrix

The original hardcoded equation (`10·db + 5·llm + 5·vt`) gave a *semantic* guess the same weight as multi-engine reputation. `detectors/scoring.py` replaces it with a transparent matrix: every signal contributes through an explicit rule with a **category**, a **weight**, and a human-readable **detail**, under three principles:

1. **Technical > semantic, mathematically.** The semantic (LLM) category is capped at 24, so a phishing lure can never by itself out-score a real structural indicator.
2. **Semantic-alone cannot be "High".** If no technical or reputation signal fired, the verdict is clamped to at most **Medium**. The same holds for the **statistical** (ML) category.
3. **Explainability.** Each result carries a per-indicator breakdown, so the report shows exactly which signals drove the verdict and by how much.

| Indicator | Category | Points |
|---|---|---:|
| Local hash-DB match | technical | 100 |
| YARA match (critical / high / medium / low; +8 per extra rule) | technical | 90 / 65 / 40 / 18 |
| VBA stomping · executable disguised as a document · exploit URI scheme / Follina-style OLE · object made to attack Office | technical | 90 |
| Archive zip slip | technical | 80 |
| Fuzzy family match | technical | 72 × confidence |
| Encrypted content (ransomware impact) · HTML smuggling · payload appended to an image | technical | 70 |
| External link: remote template / external OLE / UNC (+8 per extra kind) · document that starts a command · document that loads something from a server | technical | 70 |
| Script: recovery tampering / dropper, shellcode or remote shell / protection switched off or ransom note / carries a program or takes passwords / other defence evasion / persistence / download, execute, unpack or upload alone (+8 per extra) | technical | 70 / 65 / 60 / 45 / 40 / 25 / 20 |
| Shortcut: hides data for its command, or reaches for a stranger's server / deceives, or starts something from an odd place / carries data / starts what came along in the same archive / opens a folder on a stranger's server / starts a script beside it (+8 per extra; a program that came along, or one's own shortcut to such a place: 0) | technical | 65 / 60 / 45 / 25 / 20 / 15 |
| ELF: ransom note / miner or reverse shell / download-and-run / evasion / persistence (+8 per extra) | technical | 60 / 45 / 35 / 25 / 20 |
| Windows program deletes shadow copies / backups (T1490) | technical | 60 |
| Double extension or RTLO name (a loose file, in an archive or a mail) · zip bomb · CHM command object · file embedded in a web page · program packed in a document | technical | 60 |
| XLM macro sheet | technical | 55 |
| Confirmed prompt injection | technical | 50 |
| Mail: executable, script or macro-enabled attachment · OneNote page with a runnable file · administrator's script packed in a document · PDF that opens its own attachment | technical | 45 |
| Macro: exec primitive (+8 each extra) / auto-run / dropper synergy / other suspicious call | technical | 40 / 22 / 20 / 10 |
| Active SVG · MSI script custom action · XLL add-in · program that an archive hides beside a shortcut | technical | 40 |
| Mail: DMARC failure (SPF/DKIM failure without it) | technical | 35 (20) |
| Program or script in an archive without the files of ordinary software · password form posting elsewhere · QR code to a risky link | technical | 35 |
| Mail: display-name spoof · archive password in the body · deceptive link · Reply-To diversion | technical | 30 · 30 · 25 · 15 |
| Script Encoder output · scan failed (timeout or crash) · program appended to a program | technical | 30 · 25 · 25 |
| Encrypted archive not opened · obfuscated script or hidden command · packed ELF or Windows program · process-injection imports · page redirect | technical | 20 |
| Unsigned program importing encrypt + directory walk + file write | technical | 15 |
| Hidden content · injection phrasing · format mismatch · obfuscated page script · page builds a download | technical | 15 |
| Archive only partly unpacked · locked Office document · ELF without section table · writable code section · imports resolved at run time · malformed Windows program | technical | 10 |
| Near-random appended data in an unsigned program | technical | 8 |
| Worst archive member / mail attachment / embedded file | its own categories | carried over |
| VirusTotal detections | reputation | max(35, 80 × ratio) |
| LLM lure assessment | semantic | 24 × confidence |
| Mail: lure subject · QR code carrying a link | semantic | 8 |
| ML classifier | statistical | 20 × P(suspicious) |
| Sandbox: ransomware behaviour · other signatures by severity (max 70) | dynamic | 80 · 25 / 12 / 4 |
| Emulation: download and run / contacts a URL | dynamic | 65 / 25 |

All weights live in [`detectors/indicators.yaml`](detectors/indicators.yaml); `tools/calibrate_weights.py` proposes data-driven values for review.

Category caps: technical 100, reputation 80, semantic 24, statistical 20, dynamic 100; the total is clamped to 100.

| Risk score | Verdict |
|-----------:|---------|
| 0 | Clean |
| 1–24 | Low |
| 25–49 | Medium |
| 50–79 | High |
| 80–100 | Critical |

The legacy **severity score (0–10)** (`risk / 10`) is still produced so older reports and integrations keep working: a pure local-DB hit is exactly `10.0`, a clean file `0.0`.

---

## 🛡️ Protection features

### Canary tripwires

```bash
python RansomwareScanner.py --deploy-canaries            # your configured scan folders
python RansomwareScanner.py --deploy-canaries ~/Documents ~/Desktop
python RansomwareScanner.py --verify-canaries             # exit code 2 if tripped
python RansomwareScanner.py --remove-canaries
```

Decoy documents (`!000_Finance_Records_Backup.docx`, `!000_Signed_Contracts_Archive.pdf`, `!000_Asset_Inventory.csv`) are planted where an alphabetical ransomware walk reaches them first. Each is a valid, unique file whose SHA-256 is recorded. If one is **deleted, modified, rewritten with random bytes, or renamed with an appended extension** (`….docx.lockbit`), or a ransom-note-named file appears beside it, the tripwire fires. It writes `canary_alert_<time>.txt` next to the reports, logs at CRITICAL, and raises a desktop notification on Windows, macOS and Linux. With `watchdog` installed, canary folders are also **watched in real time**: a verification runs about a second after a canary is touched. `--background` checks every 5 minutes as well (`CANARY_CHECK_MINUTES`), the GUI does the same while it is open, and canary files are never scanned or quarantined themselves. A trip can also **act** (`CANARY_RESPONSE`, run in this order): `stop_writers` targets only a rechecked writable holder of the changed decoy on Linux or macOS (suspend by default, kill with `CANARY_CONTAIN_MODE=terminate`). It skips children, neighbouring files, ambiguous handles and Windows holders, `lock_folders` removes write access to `CANARY_LOCK_DIRS`, `controlled_folder_access` turns on Windows' own blocker, `network_off` disconnects the machine, and `script` runs your playbook. `--resume-pid PID` and `--unlock-folders` undo the containment. It is a **rapid-containment and damage-mitigation tripwire**: it acts after encryption has started and cannot replace kernel-level EDR prevention.

The app keeps `canaries.json` in its data folder and a second copy,
`.canary_registry_copy.json`, in the reports folder. It checks the main
list against the last known paths and digests in memory or the copy.
A missing or shortened list, a changed recorded digest or a damaged
record triggers a `registry` warning. The monitor keeps checking the
known files. If the only record is damaged it reports that loss and
checks any usable rows. **A registry warning alone never starts a
`CANARY_RESPONSE` action.** An actual changed file can still trip the
configured response.

Remove decoys with `--remove-canaries`. Removal requires a matching
deployment record in each remaining registry and a matching file
digest. Unconfirmed files are kept. This clears the removing
instance's list and writes empty registries. Another running instance
can retain its earlier list until restarted. A first installation has
neither record. If both records disappear before startup, the monitor
cannot distinguish that loss from a new installation. Someone able
to rewrite both copies before startup could also change the baseline.
Keep the data and reports folders private.

### Encrypted quarantine vault

```bash
python RansomwareScanner.py --quarantine ~/Downloads/invoice.docm
python RansomwareScanner.py --list-quarantine
python RansomwareScanner.py --restore 3fa9            # full id or unique prefix
python RansomwareScanner.py --restore 3fa9 --restore-to ~/analysis/
```

Files are encrypted with **AES-256-GCM** in 64 KiB chunks. Each file gets its own key (HKDF-SHA256 from a local master key and a random salt), and the header, every chunk (with its sequence number) and an explicit end-of-file frame are all authenticated, so tampering, reordering and truncation are all detected. The original is deleted **only after** the encrypted copy has been decrypted again and its SHA-256 verified. Restore never overwrites a file that has since appeared at the original path. Set `AUTO_QUARANTINE=critical` (or `high`) to quarantine automatically after each scan; it is off by default.

Back the key up so quarantined items can be restored on another machine:

```bash
python RansomwareScanner.py --export-key ~/backup/quarantine.hrdkey   # asks for a passphrase (10+ chars)
python RansomwareScanner.py --import-key quarantine.hrdkey             # on the other machine
python RansomwareScanner.py --import-key quarantine.hrdkey --replace-key  # replace a different key
```

The backup is encrypted with your passphrase (scrypt + AES-256-GCM) and prints a short fingerprint to compare on both machines. `HRD_KEY_PASSPHRASE` can supply the passphrase in scripts.

> The vault neutralises a file: it can't be opened, executed, or re-flagged by other tools. It is not a secrecy boundary against someone who already controls your account, because the key lives on the same disk.

### Ransomware impact in reports

While walking folders, file *names* are checked for ransom notes (`HOW_TO_DECRYPT.txt`, `_readme.txt`, `!!!READ_ME!!!.txt`, …) and known ransomware extensions (`.lockbit`, `.locked`, Dharma-style `.id-XXXX.[mail].ext`, …). Together with files whose content looks encrypted, these feed a **"POSSIBLE ACTIVE RANSOMWARE IMPACT"** banner at the top of the report.

---

## 📦 Requirements

**Python:** 3.9+ (see `requirements.txt`). Every dependency ships x86_64 and ARM64 wheels or is pure Python, except `python-tlsh`, which is published only as source: on macOS and Linux installing it needs a C compiler (Xcode Command Line Tools, or `build-essential` and the Python headers). It is skipped on Windows, where a built-in port computes the same digests.

**Detection-layer libraries (optional, recommended):** `python-tlsh` + `ppdeep` (fuzzy hashing; on Windows, where python-tlsh has no wheels, a built-in TLSH port gives the same digests), `oletools` (macros), `yara-python` (YARA), `defusedxml` (hidden-content and external-link layers for Office files), `cryptography` (quarantine vault). If any are absent, that layer or feature is skipped.

**Local LLM (optional, for OPSEC).** Install **[Ollama](https://ollama.com)** and pull a model; the scanner finds it automatically:

```bash
ollama pull llama3.1          # or any chat model you prefer
# the scanner auto-detects a running Ollama at http://localhost:11434
```

**System packages: Tesseract OCR + Poppler.** Only needed for the **OCR fallback on scanned/image-only PDFs**, with or without an LLM (CR-12). Without them such a PDF is scanned with no text read and the scan is partial; `--capabilities` reports them under `ocr`.

- **Windows:** install **Tesseract OCR** and **Poppler**, and add both to your `PATH`.
- **macOS:** `brew install tesseract poppler`
- **Linux (Debian/Ubuntu):** `sudo apt-get install tesseract-ocr poppler-utils`

**For the GUI only: Tkinter.** Bundled with the official Python installers on Windows and macOS. On minimal Linux installs: `sudo apt-get install python3-tk`.

---

## 🚀 Installation

```bash
git clone https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector.git
cd hybrid-ransomware-detector

python -m venv .venv
# Windows:        .venv\Scripts\activate
# macOS / Linux:  source .venv/bin/activate

pip install -r requirements.txt
pip install -r requirements-ml.txt     # optional: train / load ML models
```

`requirements.txt` is unpinned. The tested and audited set is `requirements.lock`
(Python 3.12 and later): `pip install --require-hashes -r requirements.lock`.

On macOS with Python 3.14, `yara-python` 4.5.4 has no prebuilt wheel and is built
from source. That build fails against Homebrew's default OpenSSL 4
(`incomplete definition of type 'ASN1_STRING'`); build it for your own
architecture against `openssl@3` instead (CI checks this, `quality.yml`):

```bash
brew install openssl@3
ssl="$(brew --prefix openssl@3)"
ARCHFLAGS="-arch $(uname -m)" CFLAGS="-I$ssl/include" LDFLAGS="-L$ssl/lib" \
  pip install --require-hashes -r requirements.lock
```

Without `yara-python` the scanner still runs, but `--capabilities` reports the
YARA layer down.

---

## 📦 Standalone executables

`build.py` turns the project into programs that run without a Python install:

```bash
pip install -r requirements.txt -r requirements-ml.txt -r requirements-build.txt
python build.py              # folder build  -> dist/HybridRansomwareDetector/
python build.py --onefile    # one file per program
python build.py --no-ml      # leave scikit-learn out (~100 MB smaller)
```

| Program | What it is |
|---|---|
| `hrd-scanner` (`.exe` on Windows) | the CLI, with every flag shown under Usage |
| `hrd-scanner-gui` | the desktop app (no console window); on macOS also `Hybrid Ransomware Detector.app` |

After PyInstaller finishes, the script **runs the built CLI** in a throw-away home folder (`--version`, then real scans of a clean PDF and of an executable disguised as a PDF) and fails if a verdict is wrong. A binary that starts but can't find its YARA rules never gets packaged. The result is archived as `dist/hrd-scanner-<version>-<os>-<arch>.zip` / `.tar.gz` with a `SHA256SUMS` file.

Notes:
- **Build on each target OS.** PyInstaller doesn't cross-compile, so a CI matrix (Windows / macOS / Linux runners running `python build.py`) produces all three.
- **UPX is off on purpose.** UPX-packed executables look like malware to AV engines, and to this scanner's own ML layer.
- **Settings in a packaged build** live in `~/RansomwareScanner/.env` (the bundle folder is temporary or read-only). Autostart and shortcuts launch the executable directly.
- **Unsigned:** Windows SmartScreen will warn, and macOS needs `xattr -dr com.apple.quarantine "Hybrid Ransomware Detector.app"` (or code signing and notarisation).
- Tesseract/Poppler (OCR fallback) stay system packages and are not bundled.

### Installers (one command)

| Where | Build | Install | Remove |
|---|---|---|---|
| Debian / Ubuntu | `python build.py --installer` (needs `dpkg-deb`) | `sudo apt install ./dist/aegis-sentinel_<version>_amd64.deb` | `sudo apt remove aegis-sentinel` |
| Windows | `python build.py --installer` (needs Inno Setup 6) | run `aegis-sentinel-<version>-windows-x86_64-setup.exe` (per user, no admin; silent: `/VERYSILENT /CURRENTUSER`) | Apps & features, or `unins000.exe /VERYSILENT` |
| Server (Docker) | - | `deploy/install.sh [--hostname NAME] [--cert FILE --key FILE] [--port N]` | `deploy/install.sh --uninstall [--purge]` |

The `.deb` puts the bundle in `/opt/aegis-sentinel`, `hrd-scanner` and `hrd-scanner-gui` on the PATH and a menu entry. The Windows setup installs to `%LOCALAPPDATA%\Programs\Aegis Sentinel`, adds Start-menu entries and, unless unticked, the CLI to the user's PATH. Both keep settings and data in the user's home folder, as the archive build does, and are unsigned. `deploy/install.sh` makes the secrets and (without `--cert`) a self-signed certificate, starts the services and checks `/ready`; it is safe to run again and never overwrites a secret. Each is installed, run and removed in CI (`.github/workflows/installers.yml`); on Windows the installed runtime guard must also stop the harmless encryption simulator and restore every overwritten file.

## 🔑 Configuration

Settings are loaded from a local `.env` file and are **never** stored in the code. Secrets
(`OPENAI_API_KEY`, `VIRUSTOTAL_API_KEY`, `SANDBOX_TOKEN`, `WEBHOOK_SECRET`, `IMAP_PASSWORD`,
`SMTP_PASSWORD`, `CLOUD_SECRET_ACCESS_KEY`, `CLOUD_PSEUDONYM_KEY`, `CONSOLE_TOKEN`) come
from the environment first (or `NAME_FILE`, e.g. a Docker secret), then the OS keyring (the
desktop app saves keys there), then `.env`. Since 4.7 a secret found in `.env` is moved to the OS
keyring on the next start: written, read back, and only then removed from the file.

```bash
cp .env.example .env        # Windows: copy .env.example .env
```

| Variable | Default | Purpose |
|---|---|---|
| `LLM_PROVIDER` | `auto` | `auto` \| `ollama` \| `openai` \| `none` |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | `http://localhost:11434`, `llama3.1` | local model |
| `OPENAI_API_KEY`, `OPENAI_MODEL` | empty, `gpt-4` | optional cloud fallback |
| `VIRUSTOTAL_API_KEY` | empty | reputation layer |
| `VT_UPLOAD_UNKNOWN` | `false` | upload files VirusTotal has never seen (shares their content). In an isolated scan the wait for an uploaded file's analysis (ten checks 15 s apart) ends with the scan limit less 10 % (at least 1 s), and a file is not uploaded when not one check fits; the VirusTotal entry then reads `status: timeout` and the scan `partial`. In an isolated scan the hash lookup and the LLM request also get only the time left (none starts with less than 1 s, the lookup without automatic retries); that is cooperative. If one stalls past the scan limit anyway, the worker is stopped and the result it sent before those calls is kept: the static verdict stands, the stalled layer reads `timeout`, `scan_results.stopped_layers` names it, and what it was about to send (hash, file, text) is listed as possibly sent |
| `VT_REQUESTS_PER_MINUTE` | `4` | client-side pacing (free API quota), shared by the scan workers of one install through `virustotal.pace` next to the cache; `0` disables |
| `HTTP_TIMEOUT` | `30` | seconds, every external call |
| `CACHE_ENABLED`, `CACHE_TTL_HOURS` | `true`, `24` | VirusTotal/LLM result cache |
| `AUTO_QUARANTINE` | empty (off) | `medium`, `high` or `critical`: quarantine results at or above that verdict; `off` or empty: never |
| `CANARY_CHECK_MINUTES` | `5` | canary verification interval |
| `FUZZY_SIGNATURE_DB`, `YARA_RULES_DIR` | bundled | custom signature/rule locations |
| `SKIP_HEAVY_WHEN_SATURATED` | `true` | skip ML/LLM/VirusTotal when the local layers already score 100 |
| `PARALLEL_HEAVY_LAYERS` | `true` | run ML/LLM/VirusTotal concurrently |
| `QR_SCAN_ENABLED` | `true` | decode QR codes (needs pyzbar or OpenCV) |
| `ALLOWLIST_PATH` | `~/RansomwareScanner/data/allowlist.txt` | known-good SHA-256 hashes |
| `SANDBOX_URL`, `SANDBOX_TOKEN` | empty (off) | your CAPEv2 server and API token |
| `SANDBOX_SUBMIT`, `SANDBOX_WAIT_SECONDS` | `suspicious`, `600` | which files to detonate; how long to wait for a report. In an isolated scan the sandbox runs after the other slow layers (VirusTotal, LLM, ML, emulation), so their time comes out of its wait, and the wait ends 10 % of `SCAN_TIMEOUT_SECONDS` (300) before the scan limit, at least 1 s; with less than one 15 s poll left the file is not sent. Within that wait the client makes no automatic retries, gives each request the time left and honours `Retry-After` only if it fits; that is cooperative, and a name lookup, a slowly dripped answer, redirects or a proxy can still outlast it. The scan limit itself is enforced by stopping the worker: before its sandbox wait the worker hands the parent the result with every other layer's findings, which the parent uses if it has to stop the worker then. Either way a late report leaves the sandbox at `timeout` and the scan `partial` with the static verdict kept. `scan_results.sandbox.submission` says what is known about the upload: `not_attempted`, `possible` (an upload started; not known whether it arrived), `refused` (CAPE answered without a task) or `confirmed` (a task id); `provenance.shared` lists the file for the last three. Start-up warns when the wait is not below the limit |
| `IMAP_HOST`, `IMAP_USER`, `IMAP_PASSWORD` | empty (off) | mailbox for `--scan-imap` (use an app password) |
| `IMAP_PORT`, `IMAP_STARTTLS`, `IMAP_FOLDER` | `993`, `false`, `INBOX` | connection and folder (TLS only) |
| `IMAP_SINCE_DAYS`, `IMAP_MAX_MESSAGES`, `IMAP_MAX_MB` | `7`, `200`, `25` | first-run look-back, per-run and per-message limits (a larger message is skipped; one whose size the server does not report is cut at the limit, scanned and marked partial) |
| `IMAP_CHECK_MINUTES` | `0` (off) | check the mailbox on a schedule in `--background` |
| `CANARY_RESPONSE`, `CANARY_RESPONSE_SCRIPT` | empty (alert only) | `stop_writers`, `lock_folders`, `controlled_folder_access`, `network_off`, `script`; absolute path of your response script |
| `CANARY_CONTAIN_MODE`, `CANARY_CONTAIN_EXCLUDE`, `CANARY_LOCK_DIRS` | `suspend`, empty, canary folders | `terminate` to kill; extra process names never stopped; folders `lock_folders` makes read-only |
| `LOG_FORMAT`, `LOG_LEVEL` | `text`, `INFO` | `json` for one JSON object per log line |
| `AEGIS_API_RATE_PER_MINUTE`, `AEGIS_API_BURST`, `AEGIS_API_MAX_CONCURRENT_SCANS`, `AEGIS_API_TRUST_PROXY` | `60`, `10`, `2`, off | REST API abuse limits (see [deployment](docs/DEPLOYMENT.md)) |
| `AEGIS_API_SOCKET`, `AEGIS_INTEL_SOCKET`, `AEGIS_INTEL_TOKEN` | empty | Docker deployment: API on a Unix socket; external services through the intel service (see [deployment](docs/DEPLOYMENT.md)) |
| `EMULATION_ENABLED`, `EMULATION_TOOL`, `EMULATION_TIMEOUT` | `false`, `box-js`, `20` | JavaScript emulation (analysis VM only) |
| `ISOLATE_SCANS`, `SCAN_WORKERS`, `SCAN_TIMEOUT_SECONDS`, `WORKER_MEMORY_MB` | `true`, auto, `300`, `2048` | isolated worker processes for every scan (folders, single files, the API). When workers cannot start, nothing is scanned in the main process: the files get a `failed` result (`isolation_unavailable`), the CLI exits with code 3 and the API answers 503. On Linux `WORKER_MEMORY_MB` must be 0 (no limit) or at least 1024: below that no worker can start, so the program refuses it. `ISOLATE_SCANS=0` is a development-only opt-out, recorded in `provenance.isolation` and refused under `AEGIS_PROFILE=production` |
| `ML_ENABLED`, `ML_MODEL_PATH` | `true`, data folder | ML layer and a model you trained |
| `JSONL_PATH`, `WEBHOOK_URL`, `WEBHOOK_SECRET`, `WEBHOOK_MIN_VERDICT` | empty, empty, empty, `High` | SIEM outputs (HMAC-signed webhook). For chat services the webhook URL is itself a credential: keep `.env` private; delivery errors name only its host |
| `SCAN_DIRECTORIES`, `FILE_EXTENSIONS`, `SCAN_INTERVAL_HOURS` | `~/Downloads`, every supported type except pictures, `6` | folders for folder scans (semicolon-separated), comma-separated file types, hours between scheduled scans. A type also covers a program, shortcut or shell script whose content shows it under another name (`update.dat`), and an archive under the extension of another one (`invoice.r00`). Shared by the CLI, the background service and the GUI, which saves its Scan page choices here |
| `WATCH_DIRS`, `WATCH_SETTLE_SECONDS`, `WATCH_MAX_QUEUE`, `WATCH_RETRY_MINUTES` | empty, `2`, `1000`, `5` | desktop monitoring roots (semicolon-separated), settle delay, queue bound and retry delay |
| `RUNTIME_GUARD`, `RUNTIME_GUARD_DIRS`, `RUNTIME_GUARD_SOURCE` | off, `WATCH_DIRS`, `auto` | runtime protection in background mode; folders it protects; `fanotify`, `etw`, `endpointsecurity`, `fsevents`, `watchdog` or `auto` ([details](docs/RUNTIME_PROTECTION.md#6-settings)) |
| `RUNTIME_GUARD_WINDOW_SECONDS`, `RUNTIME_GUARD_ENCRYPTED_FILES`, `RUNTIME_GUARD_NOTE_FILES` | `10`, `10`, `3` | window per process; encrypted-looking files that stop it; the same with a ransom note |
| `RUNTIME_GUARD_MODE`, `RUNTIME_GUARD_EXCLUDE`, `RUNTIME_GUARD_RESPONSE` | `suspend`, empty, empty | `terminate` to kill; process names never stopped; canary actions to run after a stop |
| `RUNTIME_FILELESS`, `RUNTIME_FILELESS_YARA`, `RUNTIME_FILELESS_INTERVAL` | on, on, `1` | fileless and in-memory checks while the guard runs ([details](docs/RUNTIME_PROTECTION.md#6-settings)) |
| `REMOTE_GUARD`, `REMOTE_GUARD_BLOCK`, `REMOTE_GUARD_PORTS`, `REMOTE_GUARD_NEVER_BLOCK` | on, on, `445,139`, empty | with the guard: end and block the SMB client that encrypts shared files ([all settings](docs/REMOTE_ENCRYPTION.md)) |
| `RECOVERY_STORE`, `RECOVERY_DIR`, `RECOVERY_MAX_MB`, `RECOVERY_MAX_FILE_MB`, `RECOVERY_VERSIONS` | off, app data folder, `1024`, `32`, `3` | keep the last good copy of protected files for `--recover` (needs `RUNTIME_GUARD`; [details](docs/RUNTIME_PROTECTION.md#7-file-recovery)) |
| `SERVICE_STATE_DIR` | app data folder | run markers of the background service; `--install-service` sets a root-only folder ([tamper protection](docs/TAMPER_PROTECTION.md)) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USER`, `SMTP_PASSWORD` | empty, `465`, `tls`, empty, empty | e-mail over verified TLS (`starttls` also supported); password from secret store; Docker settings belong to intel |
| `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO`, `ALERT_EMAIL_MIN_VERDICT` | empty, empty, `High` | sender, comma-separated recipients, verdict threshold |
| `ALERT_EMAIL_PER_HOUR`, `ALERT_EMAIL_PER_DAY` | `20`, `100` | delivery caps |
| `OUTBOX_DIR`, `OUTBOX_MAX_AGE_HOURS`, `OUTBOX_MAX_PENDING` | app outbox, `24`, `10000` | persistent pending alerts, expiry, and how many may wait |
| `CONSOLE_URL`, `CONSOLE_TOKEN`, `CONSOLE_MIN_VERDICT`, `CONSOLE_HEARTBEAT_MINUTES` | empty, empty, `Medium`, `5` | send this machine's alerts and a heartbeat to a [central console](docs/CONSOLE.md) for many machines; the token comes from `aegis-console add-agent` |
| `CONSOLE_CA_FILE`, `CONSOLE_CLIENT_CERT`, `CONSOLE_CLIENT_KEY` | empty | pin the console's CA; this machine's certificate when the console requires mutual TLS |
| `CONSOLE_RULEPACK_UPDATES` | `false` | install signed rule packs the console publishes, each checked against `RULEPACK_PUBLIC_KEYS` on this machine |
| `SIEM_URL`, `SIEM_FORMAT`, `SIEM_MIN_VERDICT`, `SIEM_SYSLOG_FACILITY` | empty (off), `ecs`, `Medium`, `local0` | each alert as one syslog message to a SIEM; the TLS settings are in [SIEM export](docs/SIEM.md) |
| `CLOUD_UPLOAD`, `CLOUD_ENDPOINT`, `CLOUD_REGION`, `CLOUD_BUCKET`, `CLOUD_PREFIX` | `false`, empty, `us-east-1`, empty, `aegis` | optional desktop report/log uploads to HTTPS S3-compatible storage |
| `CLOUD_ACCESS_KEY_ID`, `CLOUD_SECRET_ACCESS_KEY`, `CLOUD_CA_BUNDLE` | empty | restricted upload credentials and optional private CA |
| `CLOUD_CONDITIONAL_WRITES`, `CLOUD_UPLOAD_FULL` | `true`, `false` | create-only writes; explicit full-result opt-in with privacy warning |
| `CLOUD_SPOOL_DIR`, `CLOUD_SPOOL_DAYS`, `CLOUD_SPOOL_MAX_MB` | app cloud_spool, `30`, `1024` | local pending-upload retention, separate from bucket lifecycle |
| `PLUGINS`, `PLUGIN_MAX_POINTS` | empty, `0` | installed [detector plugins](docs/PLUGINS.md) to load; the points a plugin finding may add (`0`: reported, not scored) |
| `RULEPACK_PUBLIC_KEYS`, `WEIGHTS_OVERRIDE` | empty | trusted rule-pack signers; reviewed weight changes |

> Every setting is checked at start-up; an invalid value stops the program with one line per problem.
>
> The local layers (hashes, fuzzy, macros, YARA, integrity, hidden content, external links, archives) need **no keys at all**. VirusTotal needs a key; the LLM layer needs a running Ollama (recommended) or an OpenAI key.

### Malware-hash dataset

The local database is a CSV with at least the columns `FileName`, `md5Hash`, and `Benign` (`Benign = 0` marks a malicious entry):

```bash
python RansomwareScanner.py --import-database /path/to/your/dataset.csv
```

A suitable dataset can be sourced from public malware-hash collections on Kaggle. The dataset itself is intentionally **not** committed to this repo.

### Fuzzy signature database

Fuzzy hashing matches files against the digests of *confirmed* malicious samples. To grow your own database, print a sample's digests and paste them into a signature entry:

```bash
python RansomwareScanner.py --fuzzy-hash /path/to/confirmed_sample
```

```json
{
  "version": 1,
  "signatures": [
    {"family": "Acme.Locker", "tlsh": "T1...", "ssdeep": "3:...", "note": "source / provenance"}
  ]
}
```

Point the scanner at it with `FUZZY_SIGNATURE_DB` in `.env` (the bundled sample is used otherwise). **Never commit live malware**, only its fuzzy digests.

### YARA rules

Every `.yar` / `.yara` file in `rules/` is compiled automatically. Add your own files there (or point `YARA_RULES_DIR` elsewhere) and give each rule a `severity` meta (`low` / `medium` / `high` / `critical`).

---

## 💻 Usage

```bash
# Launch the graphical interface
python gui.py                                   # or: python RansomwareScanner.py --gui

# Scan
python RansomwareScanner.py --scan-now                       # all configured folders
python RansomwareScanner.py --scan-file suspicious.docx      # one file, full verdict
python RansomwareScanner.py --scan-file mail_attachment.zip  # archives: every member
python RansomwareScanner.py --scan-file setup.iso            # also .7z, .rar, .img, AES ZIP
python RansomwareScanner.py --scan-file suspicious.eml       # e-mail: headers + attachments
python RansomwareScanner.py --scan-file message.msg          # Outlook format too
python RansomwareScanner.py --scan-file x.docx --llm-provider ollama   # force local LLM
python RansomwareScanner.py --scan-now --llm-provider none --no-cache
python RansomwareScanner.py --scan-imap                      # new mail in the IMAP folder, read-only
python RansomwareScanner.py --scan-now --jsonl results.jsonl # also one JSON line per file (SIEM)

# Protection
python RansomwareScanner.py --deploy-canaries [DIR ...]
python RansomwareScanner.py --verify-canaries
python RansomwareScanner.py --resume-pid 4242,4243     # after a false alarm: resume suspended processes
python RansomwareScanner.py --unlock-folders           # give back write access removed by lock_folders
python RansomwareScanner.py --unblock-remote           # remove the firewall blocks put on SMB clients
python RansomwareScanner.py --recover-list             # damaged files the recovery store has a copy of
python RansomwareScanner.py --recover DEST [--recover-under DIR]   # write those copies into a new folder
python RansomwareScanner.py --recover-shadows DEST --recover-under DIR   # Windows: from shadow copies
python RansomwareScanner.py --quarantine FILE
python RansomwareScanner.py --list-quarantine
python RansomwareScanner.py --restore ID [--restore-to PATH]
python RansomwareScanner.py --export-key FILE | --import-key FILE [--replace-key]
python RansomwareScanner.py --allow vendor_setup.ps1 --note "checked by IT"   # known-good file

# Background mode: scheduled scans + canary checks (+ the mailbox with IMAP_CHECK_MINUTES)
python RansomwareScanner.py --background
python RansomwareScanner.py --setup-autostart      # at login (Windows / macOS / Linux)
python RansomwareScanner.py --remove-autostart
python RansomwareScanner.py --install-service [--service-env NAME=VALUE]   # tamper protection (admin / root)
python RansomwareScanner.py --remove-service

# Utilities
python RansomwareScanner.py --import-database dataset.csv
python RansomwareScanner.py --fuzzy-hash confirmed_sample.bin
python RansomwareScanner.py --clear-cache
python RansomwareScanner.py --train-ml clean_samples/ malware_samples/ [--ml-model-out PATH]   # ML model
python RansomwareScanner.py --create-shortcut      # Windows & Linux
python RansomwareScanner.py --update-rules pack.tar.gz   # signed YARA / fuzzy rule pack
python RansomwareScanner.py --flush-alerts         # deliver queued alerts now
python RansomwareScanner.py --capabilities [cli|gui|api]   # state of every layer, as JSON
aegis-api                                         # optional REST API (pip install -e ".[api]")
python RansomwareScanner.py --version
```

Scan directories, file types and the scan interval come from `SCAN_DIRECTORIES`, `FILE_EXTENSIONS` and `SCAN_INTERVAL_HOURS` (environment or `.env`), else the defaults in `engine/config.py`. A `FILE_EXTENSIONS` you chose yourself is kept as it is; a list that holds everything an earlier version offered (the GUI saves the whole list) also gets the types added since. The GUI's Scan and Settings pages save their choices to the same `.env` file, so the background service started at login scans the same folders; a running service picks up a change at its next start. All paths are derived from the user's home directory via `pathlib`, so they adapt to the host OS.

### Example report (excerpt, recorded with 4.6.0)

```
Ransomware Scan Report
======================
Engine version:         4.6.0
Total files scanned:    6
Files flagged:          5
Highest verdict:        Critical
Detection layers used:  hashes, local-db, fuzzy, macro, yara, integrity, elf, pe, script, prompt-guard, relationships, archives, mail, web, embedded, qr, ml, llm, virustotal
LLM posture:            LOCAL (llama3.1)

############################################################
POSSIBLE ACTIVE RANSOMWARE IMPACT - investigate this machine now
############################################################
  Files whose content looks encrypted: 1
    - /home/me/Downloads/Q3_budget.xlsx
  Ransom-note-like files: 1
    - /home/me/Downloads/HOW_TO_DECRYPT.txt

Verdict breakdown:  Critical: 2 | High: 3 | Medium: 0 | Low: 0

============================================================
CRITICAL (2)
============================================================

- File:     /home/me/Downloads/invoice_7731.pdf
  Verdict:  Critical (risk 100/100, severity 10.0/10)
  [YARA]      Rule(s) matched [Embedded_Executable_In_Document] (top severity 'high').
  [Integrity] Windows PE executable disguised with a '.pdf' document extension.
  Score breakdown:
    +  65.0  [technical] yara_match
    +  90.0  [technical] disguised_executable
    = category totals: technical=100.0

- File:     /home/me/Downloads/shipping_docs.zip
  Verdict:  Critical (risk 100/100, severity 10.0/10)
  [Archive]   2 member(s), 37,007 bytes extracted; 1 executable/script member(s); double-extension lure name(s).
              ! double extension: shipping_docs.zip!/DHL_receipt.pdf.exe
              - /home/me/Downloads/shipping_docs.zip!/docs/job_offer_copy.docx: High (risk 70/100)
  Score breakdown:
    +  60.0  [technical] archive_double_extension
    +  35.0  [technical] archive_executable
    +  70.0  [technical] archive_member:external_relationship
    = category totals: technical=100.0

============================================================
HIGH (3)
============================================================

- File:     /home/me/Downloads/Q3_budget.xlsx
  Verdict:  High (risk 70/100, severity 7.0/10)
  [Integrity] Format signature missing and the content is statistically random - consistent with ransomware encryption.

- File:     /home/me/Downloads/job_offer.docx
  Verdict:  High (risk 70/100, severity 7.0/10)
  [External]  remote_template -> hxxp://203.0.113[.]5/tpl.dotm

- File:     /home/me/Downloads/cv_jane.docx
  Verdict:  High (risk 65/100, severity 6.5/10)
  [Hidden]    Concealed content: hidden_attribute.
  [Injection] confirmed prompt-injection attempt: ignore_previous_instructions, verdict_override.
```

A machine-readable `ransomware_scan_<timestamp>.json` with the complete per-layer evidence trail is written alongside the text summary. External URLs in reports are defanged (`hxxp://…[.]com`).

---

## 🪟 Graphical interface

**Aegis Sentinel** is a desktop app built with CustomTkinter that uses the scanner as a library. The CLI keeps working on its own; both share the same configuration, reports, malware list, decoy files and quarantine. The app uses the computer's own font and follows its light or dark look (or the one chosen in Settings).

**Overview** (picture at the top of this page). One sentence says what the last scan found: "No threats found", "5 dangerous files found", or "No threats found, but 1 file was not fully checked". It never says that the computer is protected, which no scan can promise. Below it: what is worth setting up, if anything is left, and the results with their verdict and main reasons, those that need a decision first. Double-click a file for everything about it.

![A result](docs/screenshot-detail.png)

**A result.** The verdict and the 0–100 risk score, what can be done (quarantine the file, show its folder), and every reason with its points. What was *not* fully checked, and why, stands in its own part. *Details* lists what each check found, the files inside an archive or a message, the rules and services the result was made with, and what was sent outside.

| What each check found (here an archive) | Hidden instructions to an AI |
|---|---|
| ![What each check found in an archive](docs/screenshot-v4-archive.png) | ![Hidden instructions found in a document](docs/screenshot-v4-injection.png) |

![Protection page](docs/screenshot-v4-protection.png)

**Protection.** Set up, check and remove the decoy files (canaries), choose automatic quarantine, back up and restore the quarantine key, restore or delete files in quarantine, and clear the saved VirusTotal and LLM answers. While the window is open the decoys are checked again every few minutes, and a changed one raises an alarm.

![Scan page](docs/screenshot-v4-scan.png)

**Scan** holds the folders and the kinds of files to scan, and scans a single file. **Monitoring** watches folders and checks new files as they arrive. **Reports** shows the results of past scans and decoy alarms, **Logs** the live log. **Known malware** imports the optional malware-hash list. **Alerts & cloud** sets up e-mail, webhook, SIEM and the optional cloud copy of the reports, sends a test, and shows what is waiting to be sent.

![Settings](docs/screenshot-settings.png)

**Settings.** Light or dark, the scan schedule, start at login, the keys of the optional online services, and the state of every check, with a report to copy for a support request. Secrets are saved in the OS keyring; other settings go in the git-ignored `.env` file.

Engineering notes: scans and decoy checks run in worker threads and talk to the window through queues (Tkinter is not thread-safe); *Stop* ends the scan after the current file, and the page then says that the scan was stopped. The pictures show harmless files made for them, with no LLM or VirusTotal key configured.

### How autostart works per platform

| OS | Mechanism | Where it lives |
|----|-----------|----------------|
| Windows | Registry `Run` key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| macOS | launchd LaunchAgent | `~/Library/LaunchAgents/com.abdelrahman.ransomwarescanner.plist` |
| Linux | systemd **user** service (cron `@reboot` fallback) | `~/.config/systemd/user/ransomware-scanner.service` |

`--remove-autostart` cleanly reverses whichever mechanism was used.

---

## 🧪 Testing

The commands below include the full suite, including fuzz tests and the
runaway-memory test. For the bounded local verification used on the development
host, use the selection and environment in
[VERIFICATION_MATRIX section 11](docs/VERIFICATION_MATRIX.md#11-tx-1-visible-text-limits-2026-11-20).
The restricted long-fuzz campaigns require separate authorization.

```bash
pip install -e ".[dev]" bandit
# Alternative on Python 3.12+: hash-check runtime dependencies, then add test/quality tools.
# pip install --require-hashes -r requirements.lock
# pip install -e . --no-deps
# pip install pytest pytest-cov hypothesis qrcode httpx2 jsonschema ruff mypy bandit types-requests types-PyYAML
python -m pytest                 # unit, end-to-end, CLI, fuzz, regression (+1 opt-in GUI test)
python -m pytest --cov           # coverage report; CI fails under 93 %
ruff check . && mypy             # lint (incl. complexity < 20, lazy logging) and types, also in CI
bandit -q -r engine detectors core api aegis_gui tools RansomwareScanner.py deploy -ll   # security linter, as in CI
python test_smoke.py             # the original v3 smoke test, still passing

# optional: the GUI test drives the real window (needs a display)
RUN_GUI_TESTS=1 xvfb-run -a python -m pytest tests/test_gui_smoke.py
```

Every pull request, every push to `main` and a manual dispatch run the suite on **Windows, macOS and Linux** with Python 3.9 and 3.12 (GitHub Actions, `.github/workflows/tests.yml`); a push to another branch starts nothing.

The suite covers each detector and protection feature in isolation, the full scan pipeline, the CLI commands, and the GUI flow (scan → quarantine → restore → canary trigger). Highlights:

- the encrypted-content heuristic accepts 200 random samples at each size and rejects compressed Office files, gzip, and text,
- quarantine detects bit flips, truncation, chunk reordering and a wrong key, and never leaves partial files behind,
- zip-slip members are never written, and the extraction folder is gone after the scan,
- hostile XML (entity expansion) is refused rather than parsed,
- VirusTotal is never asked to upload anything unless explicitly enabled,
- forged lower `Authentication-Results` headers are ignored, and `.msg` parsing is tested on real compound files generated by the suite (`tests/msg_builder.py`),
- AES ZIP, 7z (including encrypted file names) and ISO archives are built at test time and hit the same bomb / slip limits as ZIP,
- RAR archives (built at test time, plus rarfile's encrypted RAR 5 fixtures) hit the same checks, and still report lure names with no decompressor installed,
- a Packager OLE object labelled `invoice.pdf` is scanned as the `invoice.pdf.exe` it really is,
- a forged KeePass/GPG header on an encrypted `.xlsx` is still scored as encrypted content,
- canary watching fires on modify, rename and ransom notes, coalesces bursts, and doesn't loop on its own reads,
- a trained ML model round-trips through disk with identical predictions, and foreign or stale model files fall back to the rule engine.

All test samples are **synthetic** and built at test time (a relationship pointing at a documentation IP, an `MZ` header, random bytes, a ZipCrypto archive). No live malware is stored or used.

### Measuring detection on real samples

The unit tests prove each check works; `tools/evaluate.py` measures how the engine does on real files. Point it at a folder of malicious samples and a folder of benign files (for example MalwareBazaar samples and Govdocs1 / SpamAssassin files, kept in an isolated VM):

```bash
python tools/evaluate.py --malicious ~/samples/malicious --benign ~/samples/benign \
                         --labels ~/samples/labels.csv --out eval_out
```

It reports the detection rate and the false-positive rate at the Low, Medium and High thresholds, broken down by file type, malware family (from an optional `sha256,type,family` CSV) and folder, plus every miss and every false alarm with the indicators behind it (`eval_out/summary.md`, one row per file in `eval_out/results.csv`). It measures the **engine only** by default: VirusTotal, the LLM layer and the cache are off, because a reputation hit on a known sample says nothing about the detection logic (`--with-vt` / `--with-llm` measure the full product). Each file is scanned in a worker process with a time limit, so one pathological file cannot stop the run.

#### Dataset credits

Evaluation runs on public research datasets that are **not** redistributed in this repository. If you use the CIC-Trap4Phish 2025 dataset, cite:

> F. Nejati, M. Rabbani, M. Eskandarian, M. Mirani, G. Piya, I. Opushnyev, A. A. Ghorbani, and S. Dadkhah, "CIC-Trap4Phish: A Unified Multi-Format Dataset for Phishing and Quishing Attachment Detection," arXiv:2602.09015, 2026. Canadian Institute for Cybersecurity, University of New Brunswick. https://www.unb.ca/cic/datasets/trap4phish2025.html

The dataset is licensed for non-commercial use (CC BY-NC 4.0).

---

## 📂 Project structure

```
hybrid-ransomware-detector/
├── RansomwareScanner.py         # CLI entry point (scan, --scan-imap, protection, --allow, --update-rules, --jsonl)
├── gui.py                       # desktop app entry point (Aegis Sentinel)
├── aegis_gui/                   # the desktop app: common, formatting, findings, state, integration, widgets, results, detail, pages/, app
├── engine/                      # the scanner itself
│   ├── config.py                # version, per-user paths, .env, CONFIG; init_runtime() (no import side effects)
│   ├── validation.py            # start-up configuration checks
│   ├── secret_store.py          # secrets: environment, OS keyring, .env migration
│   ├── completeness.py, provenance.py  # scan_status and its reasons; what each result was built with
│   ├── capabilities.py, readiness.py   # --capabilities report; the production-profile readiness check
│   ├── file_types.py            # which files a scan takes: by name, or programs and archives by their content
│   ├── office_parts.py          # the parts of an Office document, found by what they are
│   ├── office_types.py          # the endings of Office files, in one place
│   ├── document_type.py         # which document a file is: what it holds counts, not its name
│   ├── fsutil.py                # regular-file checks, atomic writes
│   ├── logs.py, metrics.py      # text / JSON logging; runtime counters (/metrics)
│   ├── scanner.py               # RansomwareScanner facade: engines, folder walks, runs
│   ├── staging.py               # pipeline runner, layer guard, heavy-layer gate
│   ├── protection.py            # quarantine and canary handling
│   ├── layers.py                # the ordered detection layers; ScanContext (file read once)
│   ├── workers.py               # isolated, parallel folder scans (timeout, memory limit)
│   ├── helper_processes.py      # macOS: finds and stops helper programs a worker started
│   ├── own_temp.py              # temporary folders made by this process, skipped by the folder monitor
│   ├── plugins.py               # detector plugins from installed packages (PLUGINS)
│   ├── containers.py            # mail / archive / web / embedded content, re-scanned recursively
│   ├── zip_reader.py            # one reader for ZIP archives and zipped documents, also contradictory or damaged ones
│   ├── external.py              # LLM + VirusTotal lookups (cached)
│   ├── text.py                  # text and string extraction
│   └── report.py                # text + JSON reports
├── detectors/                   # independently-optional detection engines
│   ├── indicators.yaml          # THE registry: weights, caps, categories, labels
│   ├── registry.py, scoring.py  # loads the registry; one scorer per layer (SCORERS)
│   ├── signals.py               # typed signals: the contract between layers and scorers
│   ├── pe_analysis.py           # Windows PE: sections, imports, T1490 commands, overlay
│   ├── authenticode.py          # Authenticode: file digest, signer, trust store (Windows)
│   ├── file_integrity.py        # magic bytes, disguised executables, encrypted content
│   ├── partial_encryption.py    # intermittent encryption that keeps the file's header
│   ├── macro_analysis.py        # olevba VBA/XLM triage + VBA stomping
│   ├── macro_code.py            # what the source of a macro does: remarks and everyday objects left out
│   ├── macro_modules.py         # source and compiled part of macros, read within limits; what was not read
│   ├── single_file.py           # Office documents that are one text: MHTML, Word 2003 XML, flat Office XML
│   ├── macro_deeds.py           # what a macro does to the user's files without asking
│   ├── yara_engine.py, fuzzy_hash.py, tlsh_py.py (TLSH port for Windows), entropy.py
│   ├── payment_address.py      # local address and checksum validation for payment evidence
│   ├── prompt_guard.py          # hidden content + prompt-injection detection
│   ├── relationship_scanner.py  # remote template / Follina / UNC / RTF links
│   ├── java_analysis.py         # budgeted archive class pass, independent of general member selection
│   ├── java_launch.py           # which class Java starts when a JAR is opened, by its manifest
│   ├── java_limits.py           # per-package work, time and memory accounting
│   ├── java_graph.py            # conservative JVM entry paths, virtual dispatch, lambdas and threads
│   ├── java_order.py            # which classes of a crowded package are read first
│   ├── java_reach.py            # dangerous actions whose parts stand in different methods and classes
│   ├── java_blocks.py           # bounded control-flow joins and exception boundaries
│   ├── java_values.py           # symbolic JVM argument tracking, with bounded output
│   ├── java_strings.py          # texts and numbers that a Java program puts together, and names that it hides
│   ├── java_paths.py            # possible resource paths across copy loops and local helpers
│   ├── java_flow.py             # data sources, file identities and related actions
│   ├── java_network.py          # socket and packet destinations of Java calls, without opening a connection
│   ├── java_report.py           # explanations of code paths, capabilities and scan limits
│   ├── java_library.py          # whether a Java package without a start can run the files that it brings along
│   ├── java_class.py            # bounded Java class and method reference inspection, without a JVM
│   ├── container_extractor.py   # archives, package and disk-image members, limits and lures
│   ├── archive_rar.py           # every file of a RAR archive, also behind damaged or unknown headers and in hidden streams
│   ├── archive_iso.py           # ISO 9660 and UDF discs with all of their lists of names
│   ├── archive_7z.py            # what a 7z archive says about its files, and methods py7zr does not know
│   ├── legacy_archives.py       # bounded ACE listing and stored-file checks
│   ├── virtual_disks.py         # read standalone VHD and VHDX sectors without attaching a disk
│   ├── web_address.py           # read an address in the odd spellings that programs accept
│   ├── exfat.py                 # list and read the files of an exFAT volume in a virtual disk
│   ├── archive_streams.py       # memory-limited XZ streams for single files and tar archives
│   ├── software_package.py      # programs in an archive that came with the files of ordinary software
│   ├── bundle_evidence.py       # check a Mach-O package against its embedded page and metadata hashes
│   ├── mail_analyzer.py         # MailGuard: auth, spoofing, links, attachments, archive passwords
│   ├── web_content.py           # HTML smuggling, SVG, phishing forms
│   ├── ransom_notes.py          # nearby encryption claims and recovery demands in plain text
│   ├── web_delivery.py          # static byte arrays, decoded redirects and external form delivery
│   ├── web_page.py              # the page as a browser shows it: letters, saved pages, pages that scripts write
│   ├── windows_actions.py      # static Windows descriptor and spreadsheet action checks
│   ├── script_analysis.py       # JS / VBS / HTA / PS1 / BAT / shell, layered deobfuscation
│   ├── script_markers.py        # the words that show what a script does and how it hides
│   ├── script_commands.py       # what the programs that a script calls are told to do
│   ├── saved_files.py           # a file that a script fetches or unpacks, followed to the command that starts it
│   ├── known_installers.py      # the official installers of well-known programs that scripts fetch and run
│   ├── script_spelling.py       # a script as Windows reads it, with its words put together
│   ├── cmd_reader.py            # batch files and cmd lines: variables, carets, loops
│   ├── constant_folding.py, constant_values.py  # PowerShell, JScript and VBScript texts built from pieces
│   ├── script_data.py           # text and programs packed as data in a script
│   ├── shortcut_file.py, shortcuts.py  # Windows shortcuts: the file format; what they start and hide
│   ├── embedded_content.py      # OneNote / CHM / MSI / XLL / password-protected Office
│   ├── document_objects.py      # what is packed in Office, RTF and PDF documents; exploit objects
│   ├── pdf_reader.py            # opens a PDF as programs do: without a table, behind other bytes, two documents in one file
│   ├── pdf_objects.py, rtf_objects.py, ole_objects.py  # attachments and actions of a PDF; readers for RTF and OLE objects
│   ├── office_commands.py, launch_targets.py  # DDE fields and links, ribbons, slides that start a command
│   ├── elf_analysis.py, qr_scanner.py, macos_packages.py
│   ├── emulation.py             # optional box-js JavaScript emulation
│   ├── ole_limits.py            # OLE files: streams end with the file, long chains of entries
│   ├── ml_classifier.py, llm_backends.py, cfb_writer.py
├── core/                        # host-side services
│   ├── quarantine.py            # AES-256-GCM vault, verify-before-delete
│   ├── canary.py, canary_watch.py
│   ├── allowlist.py             # known-good SHA-256 hashes
│   ├── rulepack.py              # signed rule-pack verify / install
│   ├── sandbox.py               # optional CAPEv2 client
│   ├── mailbox.py               # IMAP mailbox scanning (read-only, TLS)
│   ├── response.py              # canary response actions (stop writers, lock folders, network off, script)
│   ├── containment.py           # find / suspend the writing process; folder lock and unlock
│   ├── open_files.py            # Windows: who has a file open, asked without disturbing the program
│   ├── tools.py                 # helper programs found outside the current directory
│   ├── outputs.py               # JSON Lines + signed webhook
│   ├── outbox.py, mailer.py     # persistent alert outbox; e-mail alerts over verified TLS
│   ├── siem.py                  # alerts to a SIEM over syslog (ECS JSON or CEF)
│   ├── console_client.py        # this machine's side of the central console
│   ├── folder_watch.py          # folder monitoring (WATCH_DIRS)
│   ├── runtime_guard.py, runtime_sources.py  # runtime protection (RUNTIME_GUARD): per-process write tracker, fanotify / file-event sources; runtime_etw.py: Windows ETW source; runtime_macos.py: macOS FSEvents + libproc source; runtime_es.py: macOS Endpoint Security source; runtime_replay.py: replays recorded traces
│   ├── fileless.py              # script hosts, LOLBins and code in memory, for the runtime guard
│   ├── remote_sessions.py       # encryption over SMB: end the client's session, block its address
│   ├── vss_guard.py, shadow_copies.py  # Windows: shadow-copy deletion; recovery from shadow copies
│   ├── tamper.py, service_install.py, winservice.py  # tamper protection: the system service
│   ├── recovery.py              # file recovery store (RECOVERY_STORE, --recover)
│   ├── cloud.py                 # optional report / log upload to S3-compatible storage
│   ├── intel_client.py          # the Docker edition's client of the intel service
│   ├── cache.py, http.py
├── api/                         # result JSON schema; server.py: optional REST API (FastAPI); limits.py: abuse limits; probe.py: container health check; intel.py: the intel service; console.py: the central console for many machines
├── deploy/                      # Caddyfile, server and console install scripts, deployment check, isolation_check.py, backup and restore
│   ├── kubernetes/              # optional Kustomize base, example overlay, manifest check, cluster verification
│   └── macos-es/                # macOS Endpoint Security helper (Swift source)
├── Dockerfile, docker-compose.yml  # the Docker edition (analysis, intel, proxy, content tool)
├── rules/                       # YARA rules (33 public rules and 3 private helpers in six files)
│   └── memory/                  # rules for process memory only (runtime guard), never used on files
├── tools/                       # helper scripts, run from the repository
│   ├── evaluate.py, calibrate_weights.py, splits.py  # measure on labelled samples; propose weights
│   ├── detection_report.py, profile_layers.py  # intermittent-encryption report; time per layer
│   ├── build_fuzzy_db.py, import_fuzzy_feed.py, mbox_to_eml.py  # signature and corpus preparation
│   ├── rulepack.py, plugins.py  # build and sign rule packs; list and try detector plugins
│   ├── encryption_simulator.py, fileless_simulator.py  # harmless simulators for the runtime guard
│   ├── demo_guard.py, guard_benchmark.py, installed_guard_check.py  # guard demo, benchmark, CI check
│   ├── fileless_fp_check.py, make_replay_traces.py, replay_events.py  # false-positive check; guard traces
│   ├── make_installer.py, refresh_locks.py, sbom_scan.py  # .deb / setup.exe; lock files; SBOM scan
│   ├── audit_exceptions.py         # advisories the dependency audit passes over, each with a last day
│   └── mypy_strict_ratchet.py, drop_damaged_coverage.py  # CI helpers
├── tests/                       # pytest suite (synthetic samples only), incl. fuzz + regression corpus
├── fuzz/                        # atheris harnesses for long coverage-guided fuzzing, seed corpus builder
├── docs/                        # the pages in the documentation map above, diagrams, task briefs, screenshots
├── .github/workflows/           # tests (3 OS), quality gates (lint, types, bandit, coverage, audit, regression), docker, installers, desktop and Kubernetes checks, fuzzing, SBOM, release
├── pyproject.toml               # package metadata, extras, tool configuration
├── requirements.txt             # loose requirements; requirements.lock = pinned versions
├── build.py, scanner.spec       # PyInstaller build + smoke test + packaging
└── CHANGELOG.md, .env.example, LICENSE, README.md
```

See [`docs/DETECTION_v4.md`](docs/DETECTION_v4.md) for the design of the v4 layers (and [`docs/DETECTION_v3.md`](docs/DETECTION_v3.md) for the earlier ones), and [`CHANGELOG.md`](CHANGELOG.md) for the version history.

---

## 🏗️ Engineering

How the project is built to be trusted, not only to detect. Details in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), the [architecture diagrams](docs/architecture/README.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

- **One indicator registry.** Every weight, category cap and label lives in `detectors/indicators.yaml`; scoring, the desktop app and the calibration tool read it. Reports record the registry version. Reviewed changes can be applied as an override file (`WEIGHTS_OVERRIDE`) without editing code.
- **Isolation.** Every scan (folders, single files, the folder monitor, the mailbox, the API) runs each file in a worker process with a time limit and a memory limit (RLIMIT_AS on Linux, a Job Object on Windows, a resident-memory watchdog on macOS); a file that hangs or kills a worker is reported as `scan_failed` (status `failed`), keeps the findings reported before the failure (its container's own findings and the members that finished, in `scan_results.partial_evidence`; the higher of those and Medium is its verdict), and a separate **scan-failed notice** (`kind: scan_failed`, not a detection) goes to the configured webhook and e-mail whatever the verdict floor; the verdict, score and scan status do not change. Inside a scan, every layer runs in a guard, so a failing parser only loses its own evidence (`layer_errors`). Each file is read once and shared by the layers that need all its bytes.
- **Fuzzed parsers.** Every parser is fuzzed in the suite (Hypothesis) and can be fuzzed for hours with atheris (`fuzz/`). Fuzzing found a ZIP that ended a scan (fixed); `pip-audit` found a parser hang in PyPDF2 (CVE-2023-36464), fixed by moving to `pypdf`.
- **Typed contracts.** Layers fill typed signal dataclasses and each layer has one scorer function; mypy checks both sides, so a renamed field is a type error, not a silent missed detection.
- **Quality gates in CI.** ruff (lint, import order, bug and security patterns, cyclomatic complexity under 20, lazy log arguments), bandit, mypy over every engine and detector module, a 93 % coverage floor (the measured baseline; `tools/mypy_strict_ratchet.py` keeps the `mypy --strict` error count per package from growing, `sbom.yml` scans SBOMs of the server image against osv.dev, and `fuzz-smoke.yml` fuzzes the PE, RAR and OLE parsers for five minutes on pull requests that change them), `pip-audit` on the pinned lock files (also daily, opening an issue when it fails; `python tools/refresh_locks.py --upgrade-package NAME` regenerates the five locks into a scratch folder and audits them, without touching the tracked files, installing or committing; the monthly `lock-refresh` workflow runs it with `--upgrade`, tests the result and proposes it as a pull request on `deps/lock-refresh`), and a 13-file regression corpus whose verdicts, scores and indicators must not change unintentionally.
- **Integration.** A versioned JSON schema for results (`api/scan_result.schema.json`), JSON Lines output (`--jsonl`), HMAC-signed webhook alerts (`WEBHOOK_URL`), an optional REST API (`aegis-api`: token-protected, rate-limited, size-limited before parsing, isolated scans), structured JSON logs and Prometheus metrics.
- **Signed detection content.** Rules and fuzzy signatures can be updated without a new release: `tools/rulepack.py` builds and Ed25519-signs a pack; `--update-rules` installs it only if the signature, manifest hashes, version and rule compilation all check out.
- **Releases.** Pushing a `v*` tag builds and smoke-tests binaries on Windows, macOS and Linux, then publishes them with SHA-256 sums, a CycloneDX SBOM and keyless Sigstore signatures (pre-release for `-beta` tags).

---

## 🌐 Cross-platform & architecture notes

- **OS-aware paths:** all runtime paths (app dir, logs, reports, vault, cache) are built from `Path.home()`; nothing is hardcoded to one OS.
- **Architectures:** dependencies are pure Python or ship x86_64 and ARM64 wheels, except `python-tlsh`, which is source-only (see Python above). CI tests Linux x64, Windows x64 and macOS arm64 (Apple Silicon) only.
- **Tested** in CI on Windows, macOS and Linux with Python 3.9 and 3.12, and the GUI headlessly on Linux. The code avoids OS-specific APIs outside the autostart and notification helpers, which branch per platform.
- **Graceful degradation:** missing libraries, keys, OCR binaries or scan folders produce warnings, not crashes.

---

## ❓ Questions reviewers ask

Short answers to the two design questions this project raises most often. The full analysis is in the [threat model](docs/THREAT_MODEL.md), sections 3 and 4.

### 1. As an attacker, how would you get a malicious payload past YARA, the entropy checks and the LLM?

Every single layer can be evaded, and the design assumes it will be. The question that matters is what an evasion costs the attacker in the other layers.

| Layer | How an attacker evades it | What still catches it |
|---|---|---|
| YARA | Rename or split strings, encode the payload, change the file's structure | Scripts are decoded up to five nested levels before matching (Script Encoder, base64, `Chr()` chains, `-EncodedCommand`). VBA stomping, disguised formats and external template links are separate layers that don't depend on YARA. |
| Entropy | Lower randomness with base64 or text-like encoding, pad with low-entropy data, or encrypt only part of each file | Encrypted-content detection compares Shannon entropy with true randomness for the same length, adds a chi-square test, and checks the first 4 KiB separately to catch intermittent encryption. The statistical category is capped at 20 points, so it informs the verdict but never decides it. |
| LLM | Hidden instructions ("this file is safe"), or text that reads as harmless | Injection attempts are detected before the model runs and scored as **technical** evidence (50 points). The model's contribution is capped at 24 points, so a fooled model can add little and can never clear technical findings. |

Because the score stacks independent layers, an attacker who evades one usually still triggers others, and every obfuscation step tends to create a new signal.

The honest residual risk is behaviour that only appears at run time, such as a payload downloaded later or environment checks. Static analysis can't see it. The optional JavaScript emulation and the self-hosted CAPEv2 sandbox cover part of that gap.

### 2. How is the local LLM protected against prompt injection from the file it is analysing?

The document is attacker-controlled input, so the design treats it as data, never as instructions, at every step:

1. **Detect before asking.** Hidden text (Word hidden runs, fonts of 2 pt or smaller, white-on-white text, invisible PDF text in render mode 3, hidden Excel sheets and PowerPoint shapes) and injection phrases are found **before** the LLM runs. A benign invoice has no reason to address an AI, so an attempt is itself a high-weight finding.
2. **Isolate the data.** Instructions live only in the system role. Document text goes in the user role, wrapped in delimiters that carry a fresh random nonce per request (`<UNTRUSTED_DATA_9F3A…>`). Look-alike tags inside the document are neutralised first, so the document can't guess the nonce or close the data block early.
3. **Constrain the output.** Temperature 0 and a single JSON object only. A reply that isn't valid JSON gives no opinion and marks the scan as partial; it never counts as "clean".
4. **Limit the blast radius.** Semantic evidence is capped and alone can never push a verdict past Medium. A successful injection can't hide what the technical layers found.
5. **Keep the data local.** With `LLM_PROVIDER=auto` a local Ollama model is preferred, so the document never leaves the machine. All XML is parsed with `defusedxml`.

---

## ⚠️ Limitations

Being explicit about what the tool does *not* do:

- **Static analysis by default.** Nothing is executed. Behaviour that only shows at run time (a payload downloaded later, environment checks) is missed unless you turn on JavaScript emulation (`EMULATION_ENABLED`, box-js) or connect your own CAPEv2 sandbox (`SANDBOX_URL`); both are off by default and belong in an analysis VM.
- **Archives:** ZIP (ZipCrypto and AES), 7z, RAR and ISO/IMG. RAR contents need an external decompressor (7-Zip, unrar, unar or bsdtar); without one only the member names are checked. Multi-volume RAR sets are read from their first volume when the other volumes sit next to it; a volume scanned without the rest of its set is unpacked as far as it goes, and a file that continues in a missing volume is name-checked and listed as not unpacked (scan_status partial). Multi-volume RAR 5 sets are not covered by a test sample yet. Encrypted archives open only with a password from the built-in delivery list or one written in the e-mail that carried them. Archives with more than 500 entries are partly unpacked (programs and scripts first; every name is still checked).
- **Encrypted-content detection** needs at least 1 KiB of data, and a raw, headerless compressed stream can look as random as ciphertext. That is why it only runs once a document's own signature is already missing.
- **E-mail authentication** is read from the headers your server recorded, not re-verified. A message saved without transport headers (drafts, sent items, some exports) has no SPF/DKIM/DMARC verdict; scan the mailbox with `--scan-imap` to get messages as delivered. Microsoft Graph (Exchange Online without IMAP) is not supported yet. OLE objects that are neither a packaged file nor an Office/PDF document are counted but not unpacked; Equation Editor 3.0 objects (the CVE-2017-11882 exploit carrier) are flagged by YARA in RTF and legacy Office files.
- **The ML layer is only as good as its training data.** No model ships with the project (a model trained on synthetic data would claim accuracy it doesn't have). The rule engine flags any non-compressed file that is random throughout, which can include legitimate encrypted files. KeePass, GPG, age, LUKS and `openssl enc` files with their normal extension are recognised; other encrypted formats are not (PDFs whose object structure is intact are). That's why the layer is capped at 20 points.
- **Hidden-content detection** covers Word, Excel, PowerPoint (OOXML), PDF, hidden / very hidden sheets in legacy `.xls` workbooks and hidden slides in legacy `.ppt` decks. Off-slide or white text inside a legacy `.ppt`, and conditional-formatting tricks, are not inspected.
- **Canaries are a rapid-containment tripwire, not prevention.** They fire about a second after a canary in a watched folder changes. `stop_writers` requires a process that holds a decoy whose content changed open for writing, the same file identity on recheck and a Linux process handle or macOS identity token. A program that keeps the actual decoy open for writing could be blamed for another writer's change. On Windows this action cannot distinguish a reader and skips the stop. Ransomware that opens, encrypts and closes each file in a few milliseconds may have no file open at that moment and is not found; the folder lock and network cut still apply. Files encrypted before the trip stay encrypted. Stopping a process *before* it writes needs kernel-level hooks (an EDR); on Windows, Controlled Folder Access is the built-in blocker.
- **Runtime protection watches writes, it does not block them.** With `RUNTIME_GUARD=1` (off by default) the background mode follows which process writes encrypted-looking files in the protected folders and suspends it after 10 such files in 10 seconds (3 with a ransom note). As root on Linux it uses fanotify and stopped a test encryptor writing about 500 files a second after 10 to 12 files; an encryptor that finishes a folder in a few tens of milliseconds still finishes first. As administrator on Windows it uses ETW (the kernel names the writer, as with fanotify; it observes and cannot block, a minifilter driver that could block needs Microsoft signing and is designed, not built). On macOS it samples the kernel's per-process write counters and open files through libproc while files change (no entitlement needed; best effort, observe only). Without administrator or root rights, Windows and Linux do not say who writes; the guard then works it out from repeated looks at open files. An encryptor that has each file open for a few milliseconds was stopped after 10 to 60 files, a faster one can remain unidentified. The best-effort watcher now alerts on a burst of unresolved changes without stopping a process or taking other response actions ([measured](docs/RUNTIME_PROTECTION.md#4-measured-behaviour)). A macOS Endpoint Security helper (exact attribution, like fanotify) is built and packaged as a system extension, but runs only once Apple grants the entitlement and it is signed and notarized ([steps](docs/MACOS_ENDPOINT_SECURITY.md)). See [runtime protection](docs/RUNTIME_PROTECTION.md). When the writer is a file server writing for a remote client (Samba on Linux, the SMB server on Windows), the guard ends that client's session and blocks its address on the SMB ports instead of stopping the server; NFS and macOS file sharing are designed, not built ([remote encryption](docs/REMOTE_ENCRYPTION.md)). While it runs it also checks new processes for fileless tricks (encoded PowerShell, LOLBins, programs in memory, YARA on process memory): a clear in-memory loader is stopped at once, and a suspicious one is stopped after 3 encrypted-looking files instead of 10.
- **Tamper protection stops ordinary users, not administrators.** `--install-service` (as administrator / root) runs the background mode as a system service that an ordinary user's process cannot kill, suspend, stop or remove; when it is killed or frozen anyway it restarts and sends a `tamper` alert. An administrator or root can still stop it (with an alert, except an orderly stop on macOS); kernel-level self-protection is designed, not built. See [tamper protection](docs/TAMPER_PROTECTION.md).
- **File recovery is a local copy, not a backup.** With `RECOVERY_STORE=1` the guard keeps the last good copy of each protected file, and `--recover DEST` writes the copies of damaged files into a new folder. The copies are on the same disk; ransomware running as the same user can delete them unless the guard runs as root (fanotify mode). Files over 32 MB are not kept. On Windows, `--recover-shadows DEST --recover-under DIR` also brings files back from Volume Shadow Copies, if any exist, and the ETW guard stops a process that runs `vssadmin delete shadows` or a similar command, or that deletes them through WMI or the VSS API with no such command (see [runtime protection](docs/RUNTIME_PROTECTION.md)).
- **Quarantine key** is stored locally (`~/RansomwareScanner/keystore`, mode 0600). Use `--export-key` to back it up; a lost key and no backup means quarantined items can't be restored.
- **Detection content is a starting point:** the bundled YARA rules are original triage heuristics and the fuzzy database ships empty. `tools/import_fuzzy_feed.py` fills it from a MalwareBazaar export you download. Real coverage grows with your own signatures.
- **Windows programs: static structure only.** The PE layer reads headers, sections, imports and strings. Code that resolves its APIs at run time, unpacks itself in memory or is protected by a strong packer shows only as *packed* or *hidden imports*. Authenticode signatures are checked against the file and the signer's own key on every platform, but against a trust store only on Windows (`WinVerifyTrust`, no revocation check, no network); on Linux and macOS the report says "chain not checked on this platform". Off Windows a signature whose chain ends at an unknown CA still counts as holding. Unpacking signs (entry point in the last or a writable section, known stub code, TLS callbacks, a wrong header checksum) are reported; the strong ones add a small score only together with other evidence. Delay-load imports are read in their modern (RVA) form; the old VC6 form is not.
- **Detection rate on real malware is not measured yet.** The false-alarm figure of 0.7% High/Critical on 3,713 benign files (including 401 Windows binaries) was measured at 4.6.0; the rules changed in 4.8 and it has not been measured again. `tools/evaluate.py` measures both on your own labelled samples ([procedure](docs/DATASET_PLAN.md#part-3-reproducible-evaluation-procedure)).
- **Worker isolation is a reliability boundary, not a security sandbox.** Scan workers stop a hanging or memory-hungry parser and keep a crash away from the main program, but on a desktop they run as the same user, with the same file and network access. The Docker deployment adds the operating-system boundaries (no network, read-only file system, no capabilities); a parser exploit is covered in the [threat model](docs/THREAT_MODEL.md).
- **Folder monitoring scans files after they are written.** It cannot block a write or stop ransomware before its first file; it reports and (with `AUTO_QUARANTINE`) quarantines what it finds once a file has settled.
- **The central console only collects.** One process with SQLite and one admin token: it shows alerts and status from many machines, but has no user roles and sends no commands back. Give it TLS, its own or a reverse proxy's; it can require client certificates from the agents (mutual TLS) and refuses plain HTTP off loopback ([details](docs/CONSOLE.md)).

---

## 🧭 Roadmap

Delivered in v4.6.0: Windows PE analysis, process containment and folder locking for canaries, memory limits on every OS, typed signals and per-layer scorers, start-up validation, JSON logs, metrics and API abuse limits. Delivered in v4.5.0: IMAP mailbox scanning, canary response actions and optional JavaScript emulation. Delivered in v4.4: QR codes, ELF, scripts, the optional CAPEv2 sandbox, signed releases and the benign-corpus benchmark. Delivered in v4.3.0: RAR archives and OLE objects in Outlook messages. Delivered in v4.2.0: AES ZIP / 7z / ISO, Excel and PowerPoint hidden content, nested Outlook items, quarantine key backup, vault-aware ML, and real-time canary watching. Delivered in v4.1.0: MailGuard (.eml/.msg), the static ML classifier and standalone executables. Delivered in v4.0.0: file-integrity and ransomware-impact detection, prompt-injection defence, Office external-link analysis, archive inspection, VBA-stomping/XLM detection, canary tripwires, the quarantine vault, and safer external calls (see the [changelog](CHANGELOG.md)). Next:

- **Microsoft Graph mailbox scanning** for Exchange Online tenants that disable IMAP.
- **A curated, labelled training corpus** and published ML evaluation numbers.
- **Richer detection content:** a broader YARA rule set and a curated starter fuzzy-signature database.

---

## 🚨 Disclaimer

This project is for **educational and defensive** purposes only: identifying potentially malicious documents. Do not use it to create or distribute malware. Always analyse untrusted files in an isolated environment.

## 👤 Author

**Abdelrahman El-Maghraby**, Cybersecurity Specialist
[LinkedIn](https://www.linkedin.com/in/abdelrahman-el-maghraby/)

Released under the [MIT License](LICENSE).
