# SIEM export

Aegis Sentinel can send each alert to a SIEM as one syslog message: RFC 5424,
framed by octet counting (RFC 5425), over TLS or plain TCP, or one message per
datagram over plain UDP (RFC 5426). The message body is
either an Elastic Common Schema (ECS) JSON document or a CEF:0 line. It is a
third outbox channel beside the webhook and e-mail, so a SIEM that is down
gets the alert later (`core/outbox.py` retries until `OUTBOX_MAX_AGE_HOURS`).

Code: `core/siem.py`. Tests: `tests/test_siem.py` (real TCP, TLS and UDP
collectors on 127.0.0.1, mutual TLS included).

## Settings (desktop)

| Setting | Default | Meaning |
|---|---|---|
| `SIEM_URL` | empty (off) | `tls://host:port` (6514 is the usual port), `tcp://host:port` or `udp://host:port` (514) |
| `SIEM_FORMAT` | `ecs` | `ecs` (JSON) or `cef` |
| `SIEM_MIN_VERDICT` | `Medium` | lowest verdict sent; canary trips and scan notices (failed or incomplete scans) always go |
| `SIEM_SYSLOG_FACILITY` | `local0` | `local0`..`local7`, `user`, `daemon`, `auth`, `security` |
| `SIEM_CA_FILE` | empty | the collector's CA when it is not a public one |
| `SIEM_CLIENT_CERT` / `SIEM_CLIENT_KEY` | empty | this machine's certificate, for mutual TLS |

TLS checks the collector's certificate and name and needs TLS 1.2 or newer.
The configuration check at start-up stops the program on a bad URL, missing files or a key without a
certificate, and logs a warning for plain `tcp://` or `udp://` to a remote host
(paths, hashes and verdicts would travel unencrypted) and for any `udp://`.

UDP is for collectors that accept nothing else. Nothing confirms a datagram
arrived, so the outbox counts an alert as delivered once it is sent: an alert
lost on the network is not sent again. An alert larger than one datagram
(65,507 bytes) is an error; use TLS or TCP for those. Prefer `tls://`.

The settings are also on the **Alerts & cloud** page of the desktop app.

New thresholds for the owner's review: `SIEM_MIN_VERDICT=Medium` (the webhook
default is `High`; a SIEM usually wants more), `SIEM_FORMAT=ecs`,
`SIEM_SYSLOG_FACILITY=local0`.

## What is sent

The same metadata as the webhook: no file contents. Path, SHA-256, verdict,
risk score, reason codes, alert id, engine version, scan time, and for a canary
trip the changed canary files.

Syslog severity follows the verdict: Critical 2, High 3, Medium 4, Low 5,
Clean 6. `APP-NAME` is `aegis-sentinel`, `MSGID` is `alert`.

### ECS (8.11)

| Field | Value |
|---|---|
| `@timestamp` | scan time (or canary check time) |
| `event.kind` | `alert` for a detection, `event` for a notice |
| `event.category` | `malware` or `file` |
| `event.action` | `verdict`, `canary`, `scan_failed`, `incomplete_scan` |
| `event.dataset` / `event.module` | `aegis_sentinel.alert` / `aegis_sentinel` |
| `event.id` | the alert id, the same as in the webhook copy |
| `event.severity` / `event.risk_score` | 99, 73, 47, 21, 0 by verdict / the engine's score |
| `file.path`, `file.name`, `file.hash.sha256` | the scanned file |
| `host.hostname`, `observer.*` | this machine, Aegis Sentinel and its version |
| `aegis.verdict`, `aegis.reason_codes`, `aegis.canary`, `aegis.gaps`, `aegis.quarantine_id` | product fields |

### CEF

`CEF:0|Aegis Sentinel|Aegis Sentinel|<version>|aegis-<kind>|<kind>: <verdict>|<severity>|...`
with severity 10, 8, 5, 3, 0 by verdict and the extensions `rt`, `dvchost`,
`externalId`, `act`, `cs1` (verdict), `cs2` (reason codes), `cn1` (risk
score), `filePath`, `fname`, `fileHash`, `msg`. Header fields escape `\` and
`|`; extension values escape `\`, `=` and line breaks.

## Limits

- Desktop only. The Docker scan service has no network route out, and the
  intel service does not relay SIEM messages yet; the configuration check refuses
  `SIEM_URL` there.
- UDP gives no delivery confirmation (see above). No RFC 3164.
- One connection per alert; fine for alert volumes, not a log shipper.
- Tested against local collectors only, not against a named SIEM product.
