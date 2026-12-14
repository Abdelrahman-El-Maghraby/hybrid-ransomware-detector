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

Before other machines reach it, give it TLS: either a reverse proxy in front
(keep it on 127.0.0.1; set `AEGIS_CONSOLE_TRUST_PROXY=1` only when that proxy
sets `X-Forwarded-For`), or its own certificate:

```
export AEGIS_CONSOLE_TLS_CERT=/etc/aegis/console.crt
export AEGIS_CONSOLE_TLS_KEY=/etc/aegis/console.key
export AEGIS_CONSOLE_TLS_CLIENT_CA=/etc/aegis/agents-ca.crt   # optional: mutual TLS
aegis-console serve --host 0.0.0.0
```

The server refuses to serve plain HTTP on any address but loopback; set
`AEGIS_CONSOLE_ALLOW_PLAIN_HTTP=1` only when a TLS proxy reaches it over a
private link.

### In Docker (one command)

On a host with Docker Engine and Compose v2, from a checkout or an unpacked
release:

```
deploy/install-console.sh --hostname console.example.org          # self-signed certificate
deploy/install-console.sh --hostname console.example.org --cert c.crt --key c.key
deploy/install-console.sh --client-ca agents-ca.crt               # turn on mutual TLS
deploy/install-console.sh --add-agent laptop-01                    # prints CONSOLE_TOKEN once
deploy/install-console.sh --uninstall [--purge]                    # --purge: database, token, certificate
```

It writes the admin token to `deploy/console-secrets/admin_token` (made once,
never printed; the folder is 0700), the certificate to `deploy/console-tls/`
and the settings to `deploy/console.env` (port, host name, folders, mutual
TLS), then runs `docker compose -f docker-compose.console.yml --env-file
deploy/console.env up -d --build --wait` and checks `GET /health` through TLS
(skipped under mutual TLS, which needs a client certificate). A second run
keeps the token, the certificate and the database. Nothing is written to a
`.env` in the checkout.

The container (`docker-compose.console.yml`) reuses the server image, runs as
its own user (uid 10004), with a read-only root, no capabilities and
no-new-privileges, keeps SQLite in the `console-data` volume, reads the admin
token from a Docker secret file (`AEGIS_CONSOLE_ADMIN_TOKEN_FILE`, so it is
not in the container's environment) and always serves TLS. The certificate
folder is mounted read-only and has to be readable by uid 10004, so its files
are 0644: keep the console on a host where only its admins have shell access,
or put your own certificate there with tighter group permissions.

The self-signed certificate is for evaluation. Agents then trust it with
`CONSOLE_CA_FILE` set to a copy of `deploy/console-tls/cert.pem`.

### Mutual TLS

With `AEGIS_CONSOLE_TLS_CLIENT_CA` set, the TLS handshake itself refuses any
client without a certificate signed by that CA, before a token is read. Each
agent then has two things to lose instead of one: its certificate and its
token. The token still says which agent it is (the certificate is not mapped
to an agent name). The admin's browser or script needs a client certificate
too, or uses the console from the machine itself through an SSH tunnel.

On each agent:

```
CONSOLE_CA_FILE=/etc/aegis/console-ca.crt      # trust only the console's CA
CONSOLE_CLIENT_CERT=/etc/aegis/laptop-01.crt   # mutual TLS
CONSOLE_CLIENT_KEY=/etc/aegis/laptop-01.key
```

`CONSOLE_CA_FILE` also lets an agent trust a private CA or a self-signed
console certificate without adding it to the system's store.

One way to make the files (OpenSSL 3; any private CA works). Python 3.13 and
later check certificates strictly, so the CA needs a key usage and each
certificate its key identifiers; the commands below set them:

```
openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=Aegis agents CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout agents-ca.key -out agents-ca.crt
openssl req -newkey rsa:3072 -nodes -subj "/CN=laptop-01" \
  -keyout laptop-01.key -out laptop-01.csr
printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
  "extendedKeyUsage=clientAuth" "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" \
  > agent.ext
openssl x509 -req -in laptop-01.csr -CA agents-ca.crt -CAkey agents-ca.key \
  -CAcreateserial -days 825 -extfile agent.ext -out laptop-01.crt
openssl verify -x509_strict -CAfile agents-ca.crt laptop-01.crt   # should print OK
```

The console's own certificate is made the same way, with
`extendedKeyUsage=serverAuth` and a `subjectAltName` naming its host.

Revoking a certificate means replacing the CA (there is no CRL check);
`revoke-agent` cuts the token off at once and is the quick way.

On each machine, in its `.env` (or the OS keyring: `CONSOLE_TOKEN` is a secret
like `WEBHOOK_SECRET`):

```
CONSOLE_URL=https://console.example.org
CONSOLE_TOKEN=agt_...
```

## Signed rule packs through the console

The console can hand out the signed rule packs of
[RULE_PACKS.md](RULE_PACKS.md), so machines get new YARA rules and fuzzy
signatures without someone copying a file to each one. It is off on both sides
until it is switched on.

1. On the console, trust the publisher's public key:
   `AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS=<base64 key>` (in Docker:
   `deploy/install-console.sh --rulepack-key <base64 key>`).
2. Publish a signed pack, as an admin:
   ```bash
   deploy/install-console.sh --publish-rulepack aegis-rules-2026.12.14.tar.gz   # Docker; the .sig beside it
   aegis-console publish-rulepack aegis-rules-2026.12.14.tar.gz                  # without Docker
   curl --cacert console.pem -H "Authorization: Bearer $ADMIN" \
        -H "X-Rulepack-Signature: $(cat aegis-rules-2026.12.14.tar.gz.sig)" \
        --data-binary @aegis-rules-2026.12.14.tar.gz https://console.example.org/v1/rulepacks
   ```
   The console refuses a pack whose signature does not match one of its keys,
   a tampered pack, and a version that is not newer than the newest it holds
   (a replay of older rules; publish a signed rollback instead). It keeps the
   newest `AEGIS_CONSOLE_RULEPACKS_KEEP` (5).
3. On each machine: `CONSOLE_RULEPACK_UPDATES=true` and
   `RULEPACK_PUBLIC_KEYS=<the same publisher key>`. At every heartbeat the
   background service asks for the newest pack and installs it only if it is
   newer than the one in use.

The machine checks the pack again with its **own** keys, the SHA-256 the
console announced, every file's hash and the version order, exactly as
`--update-rules` does. So a console that trusts an extra key, or someone who
stole the admin token, cannot push rules a machine does not trust. A running
scanner uses the new rules from its next scan. The heartbeat reports the pack
in use, and the overview shows it per machine.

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
| `POST /v1/rulepacks` | admin | publish a signed rule pack: the archive as the body (at most 50 MiB), the base64 signature in `X-Rulepack-Signature`; 503 when no publisher key is set, 409 when not newer |
| `GET /v1/rulepacks` | admin | the packs the console holds, newest first |
| `GET /v1/rulepacks/latest` | agent | version, SHA-256 and size of the newest pack; 404 when none |
| `GET /v1/rulepacks/VERSION` | agent | that pack; signature in `X-Rulepack-Signature` |
| `GET /v1/agents` | admin | every agent, last seen, alert counts, rule pack in use |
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
* Alerts older than `AEGIS_CONSOLE_KEEP_DAYS` days are deleted, and each agent
  keeps at most `AEGIS_CONSOLE_MAX_EVENTS_PER_AGENT` alerts and
  `AEGIS_CONSOLE_MAX_MB_PER_AGENT` MiB of them (its oldest go first), so one compromised machine cannot fill the console's disk or push
  out other machines' alerts.
* Two lock-out tables: wrong admin tokens lock the address out of the admin
  endpoints; wrong agent tokens lock it out for unknown tokens only. A valid
  agent token (256 random bits) is still served from a locked address, so a
  client behind the same proxy address cannot cut every agent off, and an
  agent's success never resets the admin's failure count.
* The admin page also refuses to be framed (`frame-ancestors 'none'`,
  `X-Frame-Options: DENY`).
* Transport: native TLS and mutual TLS (above), or a TLS proxy. Plain HTTP is
  refused off loopback unless explicitly allowed.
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
| `AEGIS_CONSOLE_ADMIN_TOKEN_FILE` | empty; a file whose first line is the admin token (not with the one above) | server |
| `AEGIS_CONSOLE_DB` | `<app dir>/console/console.sqlite3` | server |
| `AEGIS_CONSOLE_HOST`, `AEGIS_CONSOLE_PORT` | `127.0.0.1`, `8766` | server |
| `AEGIS_CONSOLE_KEEP_DAYS` | `90` | server |
| `AEGIS_CONSOLE_AUTH_FAILURES`, `_AUTH_WINDOW_SECONDS`, `_AUTH_LOCKOUT_SECONDS` | `5`, `300`, `900` | server |
| `AEGIS_CONSOLE_RATE_PER_MINUTE`, `AEGIS_CONSOLE_BURST` (per token) | `300`, `60` | server |
| `AEGIS_CONSOLE_IP_RATE_PER_MINUTE`, `AEGIS_CONSOLE_IP_BURST` (per address) | `600`, `100` | server |
| `AEGIS_CONSOLE_TRUST_PROXY` | off | server |
| `AEGIS_CONSOLE_TLS_CERT`, `AEGIS_CONSOLE_TLS_KEY` | empty (no TLS of its own) | server |
| `AEGIS_CONSOLE_TLS_CLIENT_CA` | empty (no mutual TLS) | server |
| `AEGIS_CONSOLE_ALLOW_PLAIN_HTTP` | off | server |
| `AEGIS_CONSOLE_MAX_EVENTS_PER_AGENT` | `50000` | server |
| `AEGIS_CONSOLE_MAX_MB_PER_AGENT` | `256` | server (new default, self-pentest F5) |
| `CONSOLE_CA_FILE` | empty (system CAs) | agent |
| `CONSOLE_CLIENT_CERT`, `CONSOLE_CLIENT_KEY` | empty | agent |
| `CONSOLE_RULEPACK_UPDATES` | off; needs `RULEPACK_PUBLIC_KEYS` | agent (new default, for review) |
| `AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS` | empty (rule packs off) | server |
| `AEGIS_CONSOLE_RULEPACKS_KEEP` | `5` | server (new default, for review) |

## Not done yet

* No user accounts or roles beyond the one admin token, and no SSO.
* One process with SQLite: fine for tens of machines, not thousands.
* Apart from signed rule packs, which each machine checks with its own keys,
  the console does not send anything back (no remote scan, no remote
  containment); that would need its own threat model first.
* A pack goes to every machine that has updates on: no groups or staged
  rollout yet.
* A client certificate is not tied to an agent name, and there is no CRL or
  OCSP check: revoke the token, or replace the CA.
* The admin token is one shared secret (no per-person admin accounts).
