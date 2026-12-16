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
from typing import TYPE_CHECKING, Any, Callable, Dict, Mapping, Optional

if TYPE_CHECKING:
    import requests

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


def _post(url: str, token: str, body: Dict[str, Any], session: Optional[requests.Session] = None,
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


def sender(config: Mapping[str, Any], session: Optional[requests.Session] = None
           ) -> Callable[[Dict[str, Any]], None]:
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
            "engine_version": ENGINE_VERSION, "status": status,
            "rulepack": _active_rulepack_version(config)}


def _active_rulepack_version(config: Mapping[str, Any]) -> str:
    """The signed rule pack in use ("" = the bundled rules)."""
    try:
        from core.rulepack import active_pack
        from engine.config import DATA_DIR
        info = active_pack(config.get("data_dir") or DATA_DIR,
                           config.get("rulepack_public_keys") or [])
        return str(info["version"]) if info else ""
    except Exception:                                      # a status field, never an error
        return ""


def send_heartbeat(config: Mapping[str, Any], session: Optional[requests.Session] = None) -> bool:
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


# ------------------------------------------------------------------ rule packs
def _get(url: str, token: str, session: Optional[requests.Session] = None,
         tls: Optional[Mapping[str, Any]] = None, stream: bool = False) -> requests.Response:
    import requests
    http = session or requests
    host = url.split("://", 1)[-1].split("/", 1)[0]
    try:
        resp = http.get(url, headers={"Authorization": f"Bearer {token}"},
                        timeout=TIMEOUT_SECONDS, allow_redirects=False, stream=stream,
                        **dict(tls or {}))
    except Exception as e:
        raise ConsoleError(f"console {host} unreachable ({type(e).__name__})") from None
    status = int(getattr(resp, "status_code", 0) or 0)
    if not 200 <= status < 300:
        raise ConsoleError(f"console {host} answered HTTP {status}", status=status)
    return resp


def _download(resp: requests.Response, limit: int) -> bytes:
    """The body, refused once it passes `limit` bytes (never held whole if larger)."""
    out = bytearray()
    for chunk in resp.iter_content(chunk_size=64 * 1024):
        out += chunk
        if len(out) > limit:
            raise ConsoleError("rule pack from the console is larger than the limit")
    return bytes(out)


def update_rulepack(config: Mapping[str, Any], session: Optional[requests.Session] = None
                    ) -> Optional[Dict[str, Any]]:
    """With CONSOLE_RULEPACK_UPDATES on: install the console's newest signed rule
    pack if it is newer than the one in use. The console checked the signature,
    but this machine checks it again against its own RULEPACK_PUBLIC_KEYS (a
    console, or a stolen admin token, cannot push rules this machine does not
    trust), together with the SHA-256 the console announced, the size limit,
    every file's hash and the version order (core/rulepack.install_pack). A
    running scanner picks the new rules up at its next scan. Never raises;
    returns the install record, or None when nothing was installed."""
    if not (console_configured(config) and config.get("console_rulepack_updates")):
        return None
    import hashlib
    import tempfile
    from pathlib import Path

    from core.rulepack import (
        MAX_PACK_BYTES,
        RulePackError,
        _version_key,
        check_version,
        install_pack,
    )
    from engine.config import DATA_DIR, ENGINE_VERSION
    keys = [k for k in (config.get("rulepack_public_keys") or []) if str(k).strip()]
    if not keys:
        logger.warning("Console rule pack updates are on but RULEPACK_PUBLIC_KEYS is empty: "
                       "nothing is installed", extra={"event": "rulepack_no_key"})
        return None
    token, tls = str(config["console_token"]), tls_kwargs(config)
    data_dir = config.get("data_dir") or DATA_DIR
    try:
        try:
            latest = _get(_endpoint(config, "/v1/rulepacks/latest"), token, session, tls).json()
        except ConsoleError as e:
            if e.status == 404:                              # nothing published yet
                return None
            raise
        version = check_version(latest.get("version"))
        sha = str(latest.get("sha256") or "").lower()
        current = _active_rulepack_version(config)
        if current and _version_key(version) <= _version_key(current):
            return None
        resp = _get(_endpoint(config, f"/v1/rulepacks/{version}"), token, session, tls,
                    stream=True)
        data = _download(resp, MAX_PACK_BYTES)
        if hashlib.sha256(data).hexdigest() != sha:
            raise RulePackError("the pack does not match the SHA-256 the console announced")
        signature = str(resp.headers.get("X-Rulepack-Signature") or "").strip()
        if not signature:
            raise RulePackError("the console sent no signature")
        with tempfile.TemporaryDirectory(prefix="aegis-rulepack-") as tmp:
            pack = Path(tmp) / f"{version}.tar.gz"
            pack.write_bytes(data)
            (Path(tmp) / f"{version}.tar.gz.sig").write_text(signature + "\n")
            info = install_pack(pack, data_dir, keys, ENGINE_VERSION)
    except (ConsoleError, RulePackError, OSError, ValueError) as e:
        logger.warning("Rule pack from the console not installed: %s", e,
                       extra={"event": "console_rulepack_failed"})
        return None
    logger.warning("Rule pack %s from the console installed (signed by %s); used from the "
                   "next scan.", info["version"], info.get("signer"),
                   extra={"event": "console_rulepack_installed", "version": info["version"]})
    return info
