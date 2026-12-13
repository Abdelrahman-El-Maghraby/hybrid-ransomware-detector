"""
Agent side of the central console (api/console.py).

With CONSOLE_URL and CONSOLE_TOKEN set, this machine's alerts go to the console
as a third channel of the alert outbox (core/outbox.py, channel "console"), so a
console outage loses nothing, and the background service sends a heartbeat
every CONSOLE_HEARTBEAT_MINUTES. Both carry metadata only (the webhook payload,
the host name, the engine version, which protections are on), never file
content and never a secret of this machine.
"""

from __future__ import annotations

import json
import logging
import platform
import socket
from typing import Any, Dict, Mapping, Optional

logger = logging.getLogger("RansomwareScanner")

TIMEOUT_SECONDS = 10.0


class ConsoleError(RuntimeError):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def console_configured(config: Mapping[str, Any]) -> bool:
    return bool(config.get("console_url") and config.get("console_token"))


def _endpoint(config: Mapping[str, Any], path: str) -> str:
    return str(config.get("console_url") or "").rstrip("/") + path


def tls_kwargs(config: Mapping[str, Any]) -> Dict[str, Any]:
    """requests' TLS arguments: CONSOLE_CA_FILE pins the console's own CA (a
    private CA, or the console's self-signed certificate) instead of the system
    store; CONSOLE_CLIENT_CERT / CONSOLE_CLIENT_KEY present this machine's
    certificate when the console requires mutual TLS."""
    out: Dict[str, Any] = {}
    ca = str(config.get("console_ca_file") or "").strip()
    cert = str(config.get("console_client_cert") or "").strip()
    key = str(config.get("console_client_key") or "").strip()
    if ca:
        out["verify"] = ca
    if cert:
        out["cert"] = (cert, key) if key else cert
    return out


def _post(url: str, token: str, body: Dict[str, Any], session=None,
          tls: Optional[Mapping[str, Any]] = None) -> None:
    import requests
    http = session or requests
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
    if body.get("alert_id"):
        headers["Idempotency-Key"] = str(body["alert_id"])
    host = url.split("://", 1)[-1].split("/", 1)[0]
    try:
        resp = http.post(url, data=data, headers=headers, timeout=TIMEOUT_SECONDS,
                         allow_redirects=False, **dict(tls or {}))
    except Exception as e:
        # the message names the host only: the token never reaches a log
        raise ConsoleError(f"console {host} unreachable ({type(e).__name__})") from None
    status = int(getattr(resp, "status_code", 0) or 0)
    if not 200 <= status < 300:
        raise ConsoleError(f"console {host} answered HTTP {status}", status=status)


def sender(config: Mapping[str, Any], session=None):
    """The outbox sender for the "console" channel."""
    url = _endpoint(config, "/v1/events")
    token = str(config.get("console_token") or "")
    tls = tls_kwargs(config)
    return lambda payload: _post(url, token, payload, session, tls)


def heartbeat_body(config: Mapping[str, Any]) -> Dict[str, Any]:
    from engine.config import ENGINE_VERSION
    status = {
        "runtime_guard": bool(config.get("runtime_guard")),
        "recovery_store": bool(config.get("recovery_store")),
        "canary_response": bool(str(config.get("canary_response") or "").strip()),
        "folder_monitoring": bool(str(config.get("watch_dirs") or "").strip()),
        "auto_quarantine": bool(config.get("auto_quarantine")),
    }
    return {"host": socket.gethostname()[:128], "platform":
            f"{platform.system()} {platform.machine()}"[:64],
            "engine_version": ENGINE_VERSION, "status": status}


def send_heartbeat(config: Mapping[str, Any], session=None) -> bool:
    """One heartbeat. Never raises; False when it was not accepted."""
    if not console_configured(config):
        return False
    try:
        _post(_endpoint(config, "/v1/heartbeat"), str(config["console_token"]),
              heartbeat_body(config), session, tls_kwargs(config))
        return True
    except ConsoleError as e:
        logger.warning("Console heartbeat not delivered: %s", e,
                       extra={"event": "console_heartbeat_failed"})
        return False
