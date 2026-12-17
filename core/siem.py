"""
SIEM export: alerts as ECS JSON or CEF, over syslog on TLS, TCP or UDP.

A third channel of the alert outbox (core/outbox.py, channel "siem"), so a SIEM
outage loses nothing: an alert waits and is retried like a webhook. Each alert
is one RFC 5424 syslog message, framed by octet counting (RFC 5425 / RFC 6587
section 3.4.1: "LENGTH SP MESSAGE"), whose MSG part is either

  * ECS JSON (Elastic Common Schema 8.x; SIEM_FORMAT=ecs, the default): the
    fields Elastic, OpenSearch and most SIEM parsers map without a custom
    pipeline, plus `aegis.*` for what ECS has no field for, or
  * CEF (ArcSight Common Event Format 0; SIEM_FORMAT=cef), which QRadar,
    ArcSight, Sentinel's CEF connector and others parse.

SIEM_URL is tls://host:port (verified against the system CAs or SIEM_CA_FILE,
optional client certificate SIEM_CLIENT_CERT / SIEM_CLIENT_KEY), tcp://host:port
(plain: for a collector on the same machine or a trusted segment) or
udp://host:port (RFC 5426: one message per datagram, no octet count; plain, and
nothing confirms the collector received it, so the outbox counts a datagram
sent as delivered). The payload
is the webhook's metadata (verdict, score, SHA-256, reason codes, path), never
file content and never a secret.
"""

from __future__ import annotations

import json
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

TIMEOUT_SECONDS = 10.0
DRAIN_SECONDS = 2.0        # wait for the collector to close after an alert
ECS_VERSION = "8.11.0"
FORMATS = ("ecs", "cef")
MAX_MESSAGE_BYTES = 64 * 1024        # one alert; larger ones are cut at the field level
MAX_DATAGRAM_BYTES = 65507           # the largest UDP payload over IPv4
SCHEMES = ("tls", "tcp", "udp")
APP_NAME = "aegis-sentinel"
# RFC 5424 facility codes accepted in SIEM_SYSLOG_FACILITY
FACILITIES = {f"local{i}": 16 + i for i in range(8)}
FACILITIES.update({"user": 1, "daemon": 3, "auth": 4, "security": 13})
# verdict -> (syslog severity, CEF severity 0-10, ECS event.severity)
SEVERITY = {"Critical": (2, 10, 99), "High": (3, 8, 73), "Medium": (4, 5, 47),
            "Low": (5, 3, 21), "Clean": (6, 0, 0)}


class SiemError(RuntimeError):
    pass


def siem_configured(config: Mapping[str, Any]) -> bool:
    return bool(str(config.get("siem_url") or "").strip())


def parse_url(url: str) -> Tuple[str, str, int]:
    """(scheme, host, port) of SIEM_URL; SiemError when it is not tls://, tcp://
    or udp://."""
    parts = urlsplit(str(url or "").strip())
    scheme = parts.scheme.lower()
    if scheme not in SCHEMES:
        raise SiemError("SIEM_URL must be tls://host:port, tcp://host:port or udp://host:port")
    try:
        port = parts.port
    except ValueError:
        port = None
    if not parts.hostname or not port or parts.path not in ("", "/") or parts.query \
            or parts.username or parts.password:
        raise SiemError("SIEM_URL must be tls://host:port, tcp://host:port or "
                        "udp://host:port (no path, user or query)")
    return scheme, parts.hostname, port


# ------------------------------------------------------------------ formats
def _when(payload: Mapping[str, Any]) -> datetime:
    """The alert's time (scan_time or checked_at, local time as the scanner
    writes it), else now; always timezone-aware."""
    raw = str(payload.get("scan_time") or payload.get("checked_at") or "").strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw[:26], fmt).astimezone()
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(raw)
        return parsed if parsed.tzinfo else parsed.astimezone()
    except ValueError:
        return datetime.now(timezone.utc)


def _codes(payload: Mapping[str, Any]) -> List[str]:
    out: List[str] = []
    for c in payload.get("indicators") or payload.get("reason_codes") or []:
        code = c.get("indicator") if isinstance(c, Mapping) else c
        if code:
            out.append(str(code)[:80])
    return out[:20]


def _summary(payload: Mapping[str, Any]) -> str:
    kind = str(payload.get("kind") or "verdict")
    verdict = str(payload.get("verdict") or "")
    target = str(payload.get("file_path") or "")
    if kind == "canary":
        return f"Canary files changed: {payload.get('summary') or ''}".strip()[:500]
    if kind in ("incomplete_scan", "scan_failed"):
        return f"Aegis Sentinel {kind.replace('_', ' ')}: {target}"[:500]
    return f"Aegis Sentinel {verdict}: {target}"[:500]


def to_ecs(payload: Mapping[str, Any], host: str = "") -> Dict[str, Any]:
    """The alert as an ECS document (one JSON object)."""
    kind = str(payload.get("kind") or "verdict")
    verdict = str(payload.get("verdict") or "Clean")
    sev = SEVERITY.get(verdict, SEVERITY["Clean"])
    detection = kind in ("verdict", "canary", "runtime") and verdict not in ("Clean", "")
    doc: Dict[str, Any] = {
        "@timestamp": _when(payload).isoformat(timespec="milliseconds"),
        "ecs": {"version": ECS_VERSION},
        "message": _summary(payload),
        "event": {"kind": "alert" if detection else "event",
                  "category": ["malware"] if detection else ["file"],
                  "type": ["info"], "action": kind,
                  "dataset": "aegis_sentinel.alert", "module": "aegis_sentinel",
                  "provider": APP_NAME, "id": str(payload.get("alert_id") or ""),
                  "severity": sev[2]},
        "observer": {"vendor": "Aegis Sentinel", "product": "Aegis Sentinel",
                     "type": "ransomware-detector",
                     "version": str(payload.get("engine_version") or "")},
        "host": {"hostname": host or socket.gethostname()[:128]},
        "aegis": {"verdict": verdict, "kind": kind, "reason_codes": _codes(payload),
                  "detection": bool(payload.get("detection", detection))},
    }
    if payload.get("risk_score") is not None:
        doc["event"]["risk_score"] = payload.get("risk_score")
    path = str(payload.get("file_path") or "")
    sha = str(payload.get("sha256") or payload.get("sha256_hash") or "")
    if path or sha:
        f: Dict[str, Any] = {}
        if path:
            f["path"] = path
            f["name"] = path.replace("\\", "/").rsplit("/", 1)[-1]
        if len(sha) == 64:
            f["hash"] = {"sha256": sha}
        doc["file"] = f
    if kind == "canary":
        doc["aegis"]["canary"] = [{"path": str(x.get("path", "")), "status": str(x.get("status", ""))}
                                  for x in (payload.get("findings") or [])[:50]
                                  if isinstance(x, Mapping)]
    if payload.get("gaps"):
        doc["aegis"]["gaps"] = [dict(g) for g in payload["gaps"][:10] if isinstance(g, Mapping)]
    if (payload.get("quarantine") or {}).get("id"):
        doc["aegis"]["quarantine_id"] = str(payload["quarantine"]["id"])
    return doc


def _cef_header(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_ext(value: Any) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r"))


def to_cef(payload: Mapping[str, Any], host: str = "") -> str:
    """The alert as one CEF:0 line (header fields and extension values escaped)."""
    kind = str(payload.get("kind") or "verdict")
    verdict = str(payload.get("verdict") or "Clean")
    sev = SEVERITY.get(verdict, SEVERITY["Clean"])
    when = _when(payload)
    ext = [("rt", int(when.timestamp() * 1000)),
           ("dvchost", host or socket.gethostname()[:128]),
           ("externalId", payload.get("alert_id") or ""),
           ("act", kind), ("cs1Label", "verdict"), ("cs1", verdict),
           ("cs2Label", "reasonCodes"), ("cs2", ",".join(_codes(payload)))]
    if payload.get("risk_score") is not None:
        ext += [("cn1Label", "riskScore"), ("cn1", payload.get("risk_score"))]
    path = str(payload.get("file_path") or "")
    if path:
        ext += [("filePath", path), ("fname", path.replace("\\", "/").rsplit("/", 1)[-1])]
    sha = str(payload.get("sha256") or payload.get("sha256_hash") or "")
    if len(sha) == 64:
        ext.append(("fileHash", sha))
    ext.append(("msg", _summary(payload)))
    header = "|".join(_cef_header(v) for v in (
        "CEF:0", "Aegis Sentinel", "Aegis Sentinel", payload.get("engine_version") or "-",
        f"aegis-{kind}", f"{kind.replace('_', ' ')}: {verdict}", sev[1]))
    return header + "|" + " ".join(f"{k}={_cef_ext(v)}" for k, v in ext)


def syslog_frame(message: str, verdict: str, facility: int, host: str,
                 now: Optional[float] = None, octet_counted: bool = True) -> bytes:
    """One RFC 5424 message, framed by octet counting (RFC 5425) for TCP and TLS,
    or bare for UDP (RFC 5426, octet_counted=False)."""
    sev = SEVERITY.get(verdict, SEVERITY["Clean"])[0]
    stamp = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc)
    hostname = "".join(ch for ch in (host or "-") if 33 <= ord(ch) <= 126)[:255] or "-"
    line = (f"<{facility * 8 + sev}>1 {stamp.isoformat(timespec='milliseconds')} "
            f"{hostname} {APP_NAME} - alert - ").encode() + b"\xef\xbb\xbf" \
        + message.encode("utf-8")
    if len(line) > MAX_MESSAGE_BYTES:
        raise SiemError("alert too large for one syslog message")
    if not octet_counted:
        return line
    return str(len(line)).encode("ascii") + b" " + line


def format_alert(payload: Mapping[str, Any], config: Mapping[str, Any],
                 host: Optional[str] = None) -> bytes:
    host = host if host is not None else socket.gethostname()[:128]
    fmt = str(config.get("siem_format") or "ecs").lower()
    if fmt not in FORMATS:
        raise SiemError(f"SIEM_FORMAT must be one of {', '.join(FORMATS)}")
    if fmt == "cef":
        message = to_cef(payload, host)
    else:
        message = json.dumps(to_ecs(payload, host), ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False, default=str)
    facility = FACILITIES.get(str(config.get("siem_syslog_facility") or "local0").lower(), 16)
    udp = str(config.get("siem_url") or "").strip().lower().startswith("udp:")
    return syslog_frame(message, str(payload.get("verdict") or "Clean"), facility, host,
                        octet_counted=not udp)


# ------------------------------------------------------------------ transport
def tls_context(config: Mapping[str, Any]) -> ssl.SSLContext:
    ca = str(config.get("siem_ca_file") or "").strip()
    ctx = ssl.create_default_context(cafile=ca or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    cert = str(config.get("siem_client_cert") or "").strip()
    if cert:
        ctx.load_cert_chain(cert, str(config.get("siem_client_key") or "").strip() or None)
    return ctx


def _finish(sock: socket.socket) -> None:
    """Close the sending side and read what the collector still sends (TLS 1.3
    session tickets) before closing. Closing with unread data makes Windows
    reset the connection, and the collector can then lose the alert it was
    about to read."""
    try:
        sock.settimeout(DRAIN_SECONDS)
        sock.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + DRAIN_SECONDS
        while time.monotonic() < deadline and sock.recv(4096):
            pass
    except (OSError, ssl.SSLError):
        pass


def send(frame: bytes, config: Mapping[str, Any],
         connect: Callable[..., socket.socket] = socket.create_connection) -> None:
    """Deliver one framed message. SiemError names the host, never a secret."""
    scheme, host, port = parse_url(str(config.get("siem_url") or ""))
    if scheme == "udp":
        _send_datagram(frame, host, port)
        return
    try:
        with connect((host, port), timeout=TIMEOUT_SECONDS) as raw:
            if scheme == "tls":
                with tls_context(config).wrap_socket(raw, server_hostname=host) as tls:
                    tls.sendall(frame)
                    _finish(tls)
            else:
                raw.sendall(frame)
                _finish(raw)
    except (OSError, ssl.SSLError) as e:
        raise SiemError(f"SIEM {host}:{port} unreachable ({type(e).__name__})") from None


def _send_datagram(message: bytes, host: str, port: int) -> None:
    """One syslog message in one UDP datagram (RFC 5426). Nothing comes back:
    an error here means the message could not be sent, not that it was lost."""
    if len(message) > MAX_DATAGRAM_BYTES:
        raise SiemError("alert too large for one UDP datagram; use tls:// or tcp://")
    try:
        family, kind, proto, _, addr = socket.getaddrinfo(
            host, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(TIMEOUT_SECONDS)
            sock.sendto(message, addr)
    except OSError as e:
        raise SiemError(f"SIEM {host}:{port} unreachable ({type(e).__name__})") from None


def sender(config: Mapping[str, Any],
           connect: Callable[..., socket.socket] = socket.create_connection
           ) -> Callable[[Dict[str, Any]], None]:
    """The outbox sender for the "siem" channel."""
    settings = dict(config)

    def deliver(payload: Dict[str, Any]) -> None:
        send(format_alert(payload, settings), settings, connect)
    return deliver
