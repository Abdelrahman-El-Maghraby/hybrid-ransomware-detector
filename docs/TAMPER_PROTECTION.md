# Tamper protection

Owner's request (2026-12-13): an ordinary process must not be able to stop or
delete Aegis Sentinel's protection, and if the service is stopped anyway it
must come back and raise an alert. Ransomware operators stop security agents
before they encrypt, so a stopped agent is itself an alarm.

Status (Claude Duet test branch `dev/tamper-protection-claude-duet`):
built and tested, except the kernel-level items in section 5, which are design
only.

## 1. What changes

Before: `--setup-autostart` runs the background mode as the logged-in user
(HKCU Run key, a LaunchAgent, a systemd *user* unit). Any process of that user,
which is what ransomware usually is, can kill it, and nothing noticed.

Now: `--install-service` (as administrator / root) installs a **system
service** that runs `--service-run`:

| | Linux | macOS | Windows |
|---|---|---|---|
| Service | `/etc/systemd/system/aegis-sentinel.service` | `/Library/LaunchDaemons/com.abdelrahman.aegis-sentinel.plist` | `AegisSentinel` in the Service Control Manager |
| Runs as | root | root | LocalSystem |
| Restart when killed | `Restart=always`, `RestartSec=1`, no start limit | `KeepAlive`, `ThrottleInterval` 5 s | failure actions: restart after 1 s, 1 s, 5 s (also on non-crash failures) |
| Who can stop or remove it | root (`systemctl`) | root (`launchctl`) | SYSTEM and Administrators only: the service's security descriptor gives everyone else query rights only |
| Run markers | `/var/lib/aegis-sentinel` (0700) | `/Library/Application Support/AegisSentinel` (0700) | `%ProgramData%\AegisSentinel` (SYSTEM, Administrators; Users read) |

An ordinary user's process cannot send a signal to a root process, cannot
open a LocalSystem process to terminate or suspend it, and cannot stop,
reconfigure or delete the service.

`--remove-service` stops and removes it (administrator / root).
`--service-env NAME=VALUE` (repeatable) gives the service its settings, for
example `--service-env RUNTIME_GUARD=1 --service-env RUNTIME_GUARD_DIRS=/srv/share`.
They are stored in the unit (`Environment=`), the plist (`EnvironmentVariables`)
or the service's `Environment` registry value. A `.env` next to the program is
still read, as before.

## 2. The supervisor (`core/tamper.py`)

`--service-run` is a small supervisor. It starts the background worker
(`--background`), and:

- **Worker exits** (killed, crashed): restarted after 1, 2, 5, 10, then every
  30 s; the delay goes back to 1 s once a worker ran 5 minutes. Alert
  `worker_exited` with its exit code.
- **Worker frozen** (heartbeat older than 60 s, for example suspended with
  SIGSTOP or NtSuspendProcess): resumed and alert `worker_frozen`; still frozen
  60 s later: killed and restarted (`worker_exited` follows).
- **Supervisor killed**: the service manager restarts it; the new supervisor
  finds the previous run marker without its "clean" flag and raises
  `service_unclean_stop`. The old worker notices within 2 s that its supervisor
  is gone and stops, so the service always restarts as one unit.
- **Service stopped by an administrator** (`systemctl stop`, Services console,
  `sc stop`): alert `service_stopped`. Not raised at system shutdown (Linux:
  `systemctl is-system-running` says `stopping`; Windows: the shutdown control).
  macOS cannot tell a `launchctl bootout` from a shutdown, so there an orderly
  stop raises no alert; a kill still does.
- **Program files changed**: `--install-service` stores a SHA-256 fingerprint
  of the program's own code and rule files in the state folder; a supervisor
  start that finds any file changed, missing or added raises
  `integrity_changed`. Checked at every service start, not continuously.

The background worker also keeps its own run marker. When it runs without the
supervisor (the old per-user autostart) and finds its previous run ended
uncleanly, it raises `service_unclean_stop` itself, so even the user-level
autostart now reports being killed, at its next start.

## 3. Alerts

New alert kind `tamper` (additive: the scan result schema is unchanged; the
mail and webhook payloads gain one allowed `kind` value). It goes to every
configured channel, like a canary trip, with verdict `High`, risk band
`70-100`, reason code `tamper_<event>`. The webhook body carries `event`,
`detail` (pids, exit code, heartbeat age; no file content) and `host`.
Alerts that cannot be delivered wait in the outbox, as every alert does.

## 4. New thresholds (this layer's own defaults; for review)

| Constant (core/tamper.py) | Default | Meaning |
|---|---|---|
| `HEARTBEAT_SECONDS` | 5 | how often supervisor and worker write their heartbeat |
| `STALL_SECONDS` | 60 | worker heartbeat age that counts as frozen; also the wait before a frozen worker is killed |
| `BACKOFF_SECONDS` | 1, 2, 5, 10, 30 | restart delays, the last repeats |
| `STABLE_SECONDS` | 300 | a worker that ran this long resets the backoff |
| `STOP_GRACE_SECONDS` | 15 | orderly stop: how long the worker gets before it is killed |
| Windows failure actions | 1 s, 1 s, 5 s, reset after 1 day | Service Control Manager restarts |
| systemd `RestartSec` | 1 s | |
| launchd `ThrottleInterval` | 5 s | |

No existing detection weight, threshold, YARA rule or result field changed.
New setting: `SERVICE_STATE_DIR` (where run markers live; the system service
sets it to the folder in the table above).

## 5. What it does not do (design only, not built)

**An administrator or root can always stop it.** That is a property of every
user-mode agent. Closing that gap needs kernel help, which is design only:

- **Windows**: a Protected Process Light service (needs an Early Launch
  Anti-Malware driver signed by Microsoft) so even administrators cannot
  terminate or inject into it; a minifilter / `ObRegisterCallbacks` driver
  that strips terminate rights from handles to the agent and blocks writes to
  its files and registry key. Both need Microsoft driver signing.
- **Linux**: a BPF-LSM program (kernel 5.7+, `lsm=bpf`) that denies
  `task_kill` and file writes against the agent's processes and files even for
  root, loaded and pinned at boot.
- **macOS**: an Endpoint Security client subscribing to
  `ES_EVENT_TYPE_AUTH_SIGNAL` and `AUTH_UNLINK` / `AUTH_RENAME` on its own
  files (needs Apple's Endpoint Security entitlement; see the macOS work).

Other limits of what is built:

- The program's code is only as safe as its folder. Run from a source
  checkout owned by a normal user, that user can edit the code the root
  service runs. `--install-service` warns when the program files or folders are
  not root-owned or are group/other writable (POSIX), or outside Program Files
  (Windows). Install the packaged program, or a root-owned copy, for real use.
- Windows: a virtual environment's `python.exe` is a launcher that starts a
  second process, which the Service Control Manager cannot run as a service;
  `--install-service` refuses it and asks for the packaged program or a Python
  outside a venv.
- The integrity check runs at service start, not continuously; it reports a
  change, it does not undo it.
- A frozen worker is found by its heartbeat thread; a worker whose main loop
  hangs while the heartbeat thread still runs is not detected.
- Running both the per-user autostart and the system service runs two copies;
  remove the autostart (`--remove-autostart`) after `--install-service`.
- On Linux the service reads the `.env` next to the program like any run. When
  that `.env` holds secrets, the first root run moves them to root's keyring,
  as the program already does for any user.

## 6. Tests

- `tests/test_tamper.py` (every platform and Python in the tests CI job): run markers, the supervisor with fake children and clocks, the alert
  shapes, the service definitions, the Windows security descriptor check,
  the worker glue, and two real-process tests that start a tiny worker
  stand-in of their own and kill it (restart and alert) or SIGSTOP it
  (resumed, not replaced).
- `tests/test_tamper_service.py` (CI runners only, `AEGIS_SERVICE_TEST=1`;
  Linux, macOS and Windows, the Python 3.12 jobs of the tests workflow): installs the real system service with a webhook
  receiver on 127.0.0.1 and an empty scan folder (runtime protection, canaries
  and the mailbox off), then checks: an ordinary user cannot signal its
  processes or stop it (Linux, macOS; the runner user is not root); on
  Windows, where the runner is an administrator, the installed security
  descriptor gives no non-admin group a stop, change or delete right. Then, as
  administrator: kill the worker (new worker, `worker_exited` delivered), kill
  the supervisor (service manager restarts it, `service_unclean_stop`
  delivered), freeze the worker (`worker_frozen` delivered). Finally removes
  the service. It touches only the service it installed.
