# Runbooks

For Docker and desktop operation (`docs/OPERATIONS.md`). Each runbook: how you notice,
how to confirm, what to do. Commands assume the folder with `docker-compose.yml`
and `TOKEN=$(cat deploy/secrets/api_token)`; `API=https://<host>:8443`.

Signals used throughout:

* `GET /ready` (with the token): `ready`, one check per area (`rules`, `registry`,
  `storage`, `workers`, `layers`), every layer `up` / `down` / `disabled` with the
  reason, and `problems`.
* Results: `scan_status` (`complete`, `partial`, `locked`, `unsupported`, `failed`)
  and `incomplete_reasons` - what was not inspected, and why.
* Metrics (`GET /metrics?format=prometheus`): `aegis_files_scanned_total`,
  `aegis_scan_failures_total`, `aegis_layer_errors_total`,
  `aegis_requests_rejected_total{reason=...}`, `aegis_verdicts_total`.
* Log events (with `LOG_FORMAT=json`, field `event`): `not_ready`, `layer_error`,
  `scan_completed`, `content_reloaded`, `rulepack_untrusted`, `auth_lockout`,
  `intel_auth_failed`, `external_share`.

## 1. A detection layer is down

**Notice.** `/ready` answers 503 with `layers: <name>: down (needs ...)` (production
profile), results turn `partial` with `layer unavailable (needs ...)`, or the start-up
log line `Detection layers -> ... <name>:down(needs ...)`.

**Confirm.** `curl -s -H "Authorization: Bearer $TOKEN" $API/ready | python3 -m json.tool`
and `docker compose run --rm --entrypoint python content RansomwareScanner.py --capabilities api`.

**Act.**
* `needs <package>` or a host tool (zbar, a RAR decompressor) inside the image: the image
  is broken or was built differently - reload or rebuild the release image; do not
  install into a running container (its root file system is read-only by design).
* `rules: ...` (no YARA rules / they do not compile): see runbook 4.
* External layers (`virustotal`, `llm`, `sandbox`) `down (needs intel service)`: intel is
  not running or not healthy - `docker compose ps intel`, `docker compose logs intel`;
  a bad intel setting stops it at start with one line per problem.
* `down` is never silent: every affected result says `partial` and names the layer, so
  re-scan those files (`scan_status != complete`) once the layer is back.

## 2. Scans fail (worker timeout, crash, memory)

**Notice.** `aegis_scan_failures_total` rises; results have `scan_status: failed`,
verdict at least Medium (`scan_failed`), or higher when findings reported before the
failure are kept (`scan_results.partial_evidence`), and the reason `timed out after Ns`,
`the worker process died (exit code N)`, `MemoryError: the worker used N MB`, or
`the worker sent an invalid reply (...)` (a malformed or oversized message; nothing in it is used).
With a webhook or e-mail configured, each such file also sends a scan-failed notice
(`kind: scan_failed`, `detection: false`, not a detection) whatever the verdict floor.
`/ready` shows `workers: warm-up scan failed: ...` when workers cannot start at all.

**Confirm.** Is it one file or every file? One file is the design working: a file that
hangs or exhausts a parser is reported, not allowed to stop the service. Every file
means the worker machinery is broken.

**Act.**
* One file: treat it as suspicious (the verdict already does); send the hash for analysis
  (`docs/SUPPORT.md`). If it is a legitimate large file, raise `SCAN_TIMEOUT_SECONDS` or
  `WORKER_MEMORY_MB` and keep `AEGIS_ANALYSIS_MEMORY` above
  `AEGIS_API_MAX_CONCURRENT_SCANS x WORKER_MEMORY_MB` plus about 200 MB per
  `AEGIS_API_SPARE_WORKERS` (an idle spare) plus about 1 GB (`docs/DEPLOYMENT.md`).
* Every file: `docker compose logs analysis` for the start-up error; check that the
  container is not at its memory limit (`docker stats`) or `pids_limit`; restart with
  `docker compose restart analysis`.

## 3. Disk or memory pressure

**Notice.** `/ready` answers `storage: <folder>: No space left on device`; scans fail or
turn partial with extraction errors; `docker stats` shows analysis near its limit.

**Where space goes.**
* `/tmp` in analysis is a tmpfs of `AEGIS_TMP_SIZE` (default 2 GB) counted against the
  container's memory. Unpacked members live there only during a scan; a killed worker's
  folder is removed by the parent, and a restart empties the tmpfs.
* The `analysis-state` volume: reports and the log file. The log rotates at
  `LOG_MAX_MB` (20) keeping `LOG_BACKUPS` (5) old files; reports are only written by CLI
  folder scans, not by `/scan`.
* The `intel-state` volume: the cache of external answers (expires after
  `CACHE_TTL_HOURS`, default 24 h).
* Docker's own container logs: capped by compose (`max-size: 10m`, `max-file: 5`).

**Act.** Free host disk (`docker system df`, old images: `docker image prune`); delete
old reports in the `analysis-state` volume; lower `AEGIS_API_MAX_CONCURRENT_SCANS` or
raise `AEGIS_ANALYSIS_MEMORY` when the tmpfs and workers together exceed the memory
limit. Never set `read_only: false` or remove the tmpfs size to "make room".

## 4. Detection content is outdated or wrong

**Notice.** Results show an old `provenance.rules.version` (and rules SHA-256); `/ready`
`rules: no YARA rules`; a vendor advisory names a newer pack; or a new pack produces
obvious false alarms.

**Confirm.** `curl -s -H "Authorization: Bearer $TOKEN" $API/version` (rules source,
version, SHA-256).

**Act.**
* Install the newer signed pack:
  `docker compose run --rm -v "$PWD/packs:/import:ro" content --update-rules /import/<pack>.tar.gz`
  (the `.sig` next to it). The running service reloads it before the next scan
  (`content_reloaded` in the log); `/version` shows the new version.
* A defective pack: ask the publisher for a signed rollback (a newer version with the
  previous rules) and install it the same way. Older packs are refused by design
  (`docs/RULE_PACKS.md`).
* `rulepack_untrusted` in the log: the active pack's signing key was removed from
  `RULEPACK_PUBLIC_KEYS`; the bundled rules are in use until a pack signed by a trusted
  key is installed.
* `rulepack_no_key` in the log: a pack is installed but `RULEPACK_PUBLIC_KEYS` is
  empty, so the bundled rules are in use (M27). Set the key that signed the pack
  (in Docker, in the `.env` next to `docker-compose.yml`) and restart.

## 5. An update failed

**Rule pack rejected** (`Rule pack rejected: <reason>`): nothing was changed; the
previous pack stays active. `signature does not match any trusted key` - wrong pack or
missing key in `RULEPACK_PUBLIC_KEYS`; `not newer than installed` - it is old (a
rollback must be a newer signed pack); `rules do not compile` - report it to the
publisher.

**Image upgrade failed** (the new version does not become healthy, or `/ready` stays
503):

1. `docker compose logs analysis intel proxy` - a configuration error is one line per
   problem; fix `.env` and `docker compose up -d --wait` again.
2. Otherwise roll back: set `AEGIS_VERSION` to the previous version in `.env`,
   `docker compose up -d --wait`.
3. If volumes were changed by the new version and the old one misbehaves:
   `deploy/restore.sh <backup taken before the upgrade>`.
4. Keep the failing version's logs for support (`docs/SUPPORT.md`).

## 6. Isolated workers cannot start

**Notice.** `isolation_unavailable` in a failed result, CLI exit 3, a GUI retry
dialog, or monitoring paused. API `/scan` and live `/ready` return 503. This
startup failure does not add the `scan_failed` detection indicator or trigger
quarantine merely because the worker could not start.

**Confirm.** Inspect the worker-start error in the log and the workers readiness
check. Check available memory, process limits, executable permissions and the
installed runtime. Distinguish this from a parser timeout (runbook 2).

**Act.** Correct the runtime/resource problem and retry; monitoring retries after
`WATCH_RETRY_MINUTES`. Re-scan the files reported unscanned. Do not disable
isolation to restore service; production rejects that development-only setting.

## 7. Alerts not delivered

**Notice.** `alert_retry`, `alert_expired`, `aegis_alerts_total`, or pending/expired
items on **Alerts & cloud → Waiting to be sent**.

**Confirm.** Check the failing channel, SMTP host/port and TLS mode, certificate
trust, credentials, recipient configuration and hourly/daily caps. In Docker,
inspect intel logs and the SMTP secret mount; analysis has no SMTP connection.

**Act.** Correct the configuration, send a test e-mail, and leave the background
service running for retries. Expired alerts (default 24 hours) will not retry;
review local results and notify through the established incident procedure.
Do not remove sent markers just to force delivery: a lost acknowledgement may
already have delivered the message. Receivers should deduplicate alert ids.

## 8. Cloud spool grows or expires (desktop)

**Notice.** `cloud_upload_retry`, `cloud_spool_expired` or delivery status showing
pending bytes and expired-without-upload counts.

**Confirm.** Check network access, HTTPS certificate trust, bucket/region/prefix,
create permission and conditional-write/checksum support. Check free disk and
`CLOUD_SPOOL_DAYS` / `CLOUD_SPOOL_MAX_MB`. Never paste secret keys into logs.

**Act.** Correct connectivity or permissions and use **Test upload**; pending
items drain on retry. Expired items are lost from the spool; local reports have
separate retention. Turning uploads off does not delete remote data. The bucket
administrator must investigate lifecycle, versioning and remote deletion.

## 9. Monitoring queue full or paused (desktop)

**Notice.** `monitor_queue_full`, `monitor_paused`, or pending/dropped counts and
a pause reason on **Monitoring**.

**Confirm.** Check watched roots, permissions, file arrival rate and worker errors.
A file continually being written waits until it settles. Links and own output
folders are deliberately excluded.

**Act.** For a pause, use runbook 6, then retry. For overflow, reduce arrival load
or narrow watched roots and manually scan missed files after the backlog drains.
Dropped events are not automatically recovered unless the files change again.
Increasing the queue trades more memory for a longer backlog; it does not make
scanning faster. A slow parser should time out in its worker while the watcher
and GUI remain responsive.
