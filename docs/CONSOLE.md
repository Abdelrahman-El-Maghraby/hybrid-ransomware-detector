# Central console

One server that collects the alerts and the status of many Aegis Sentinel
machines, so a team sees every machine in one place instead of reading each
machine's log.

Status: built and tested (`tests/test_console.py`, plus a manual run of
`aegis-console serve` with a real agent posting to it on localhost). It is a
first version: one process, SQLite, no user accounts beyond one admin token.

## How it fits

```
machine A ─┐   alert outbox, channel "console"     ┌──────────────────────┐
machine B ─┼── POST /v1/events   (agent token) ───▶│ aegis-console        │
machine C ─┘   POST /v1/heartbeat                  │ FastAPI + SQLite     │
                                                   │ GET /v1/agents       │◀── admin token
                                                   │ GET /v1/events       │
                                                   │ GET /  (HTML)        │
                                                   └──────────────────────┘
```

* The agents reuse the durable alert outbox (`core/outbox.py`). The console is
  a third channel beside the webhook and e-mail, so a console outage loses
  nothing: alerts wait on disk and are retried like any other channel.
* The payload is the existing webhook payload (path, hash, verdict, score,
  reason codes). File content is never sent.
* The server reuses the scan API's abuse limits (`api/limits.py`): body limit
  before parsing, per-IP rate limit before authentication, lock-out after
  repeated wrong tokens, and a per-token quota.

## Running it

```
pip install -e ".[api]"            # fastapi + uvicorn, the existing [api] extra
export AEGIS_CONSOLE_ADMIN_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))")
aegis-console add-agent laptop-01  # prints CONSOLE_TOKEN=agt_... once
aegis-console list-agents
aegis-console revoke-agent laptop-01
aegis-console serve                # 127.0.0.1:8766
```

Put a TLS reverse proxy in front of it before other machines reach it. Set
`AEGIS_CONSOLE_TRUST_PROXY=1` only when that proxy sets `X-Forwarded-For`.

On each machine, in its `.env` (or the OS keyring: `CONSOLE_TOKEN` is a secret
like `WEBHOOK_SECRET`):

```
CONSOLE_URL=https://console.example.org
CONSOLE_TOKEN=agt_...
```

## What the agents send

| Alert | Sent to the console |
|---|---|
| Scan verdict | at or above `CONSOLE_MIN_VERDICT` (default `Medium`) |
| Canary trip | always |
| Incomplete or failed scan notice | always |
| Runtime-protection stop (once that layer is merged) | always |
| Heartbeat | every `CONSOLE_HEARTBEAT_MINUTES` (default 5) from the background service |

The heartbeat carries the host name, platform, engine version and which
protections are switched on. The overview marks a machine "silent" when no
heartbeat or alert came from it for 15 minutes.

## Endpoints

| Method and path | Token | What it does |
|---|---|---|
| `GET /health` | none | liveness |
| `POST /v1/events` | agent | store one alert (JSON object with `alert_id`, at most 256 KiB); a repeat of the same `alert_id` from the same agent is accepted and not stored twice |
| `POST /v1/heartbeat` | agent | the machine's status |
| `GET /v1/agents` | admin | every agent, last seen, alert counts |
| `GET /v1/events` | admin | alerts, newest first; `?agent=`, `kind=`, `min_verdict=`, `limit=` (at most 1000) |
| `GET /` | admin | HTML overview; HTTP Basic with any user name and the admin token as the password, or a bearer token |

## Security

* Two kinds of token. The admin token reads everything; the server refuses to
  start without one of at least 16 characters. Each agent has its own token,
  stored only as a SHA-256 hash, which can only write that agent's alerts and
  heartbeat. `revoke-agent` cuts it off at once.
* The agent refuses a plain-`http` console address other than localhost, and
  the delivery errors it logs name the console's host, never the token.
* The HTML page escapes every value an agent sent and is served with
  `Content-Security-Policy: default-src 'none'`, so a compromised machine
  cannot script the admin's browser through a crafted file name.
* Alerts older than `AEGIS_CONSOLE_KEEP_DAYS` days are deleted.
* The Docker scan service does not send to the console (its alerts come from
  the API caller); validation reports `CONSOLE_URL` there as an error.

## Settings

New defaults, all documented here and in `.env.example`:

| Setting | Default | Where |
|---|---|---|
| `CONSOLE_URL`, `CONSOLE_TOKEN` | empty (off) | agent |
| `CONSOLE_MIN_VERDICT` | `Medium` | agent |
| `CONSOLE_HEARTBEAT_MINUTES` | `5` (1 to 1440) | agent |
| `AEGIS_CONSOLE_ADMIN_TOKEN` | none, required | server |
| `AEGIS_CONSOLE_DB` | `<app dir>/console/console.sqlite3` | server |
| `AEGIS_CONSOLE_HOST`, `AEGIS_CONSOLE_PORT` | `127.0.0.1`, `8766` | server |
| `AEGIS_CONSOLE_KEEP_DAYS` | `90` | server |
| `AEGIS_CONSOLE_AUTH_FAILURES`, `_AUTH_WINDOW_SECONDS`, `_AUTH_LOCKOUT_SECONDS` | `5`, `300`, `900` | server |
| `AEGIS_CONSOLE_RATE_PER_MINUTE`, `AEGIS_CONSOLE_BURST` (per token) | `300`, `60` | server |
| `AEGIS_CONSOLE_IP_RATE_PER_MINUTE`, `AEGIS_CONSOLE_IP_BURST` (per address) | `600`, `100` | server |
| `AEGIS_CONSOLE_TRUST_PROXY` | off | server |

## Not done yet

* No user accounts or roles beyond the one admin token, and no SSO.
* One process with SQLite: fine for tens of machines, not thousands.
* The console only collects. It does not send commands back (no remote scan,
  no remote containment); that would need its own threat model first.
* No TLS of its own: it expects a reverse proxy.
