"""
Central console: one server that collects the alerts and the status of many
Aegis Sentinel installations, so a team sees every machine in one place.

    pip install -e ".[api]"
    export AEGIS_CONSOLE_ADMIN_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))")
    aegis-console add-agent laptop-01        # prints the agent's token once
    aegis-console serve                       # 127.0.0.1:8766; put a TLS proxy in front

On each machine (its .env):

    CONSOLE_URL=https://console.example.org
    CONSOLE_TOKEN=<the token add-agent printed>

What the agents send
--------------------
Every alert the machine already sends to a webhook (verdicts at or above
CONSOLE_MIN_VERDICT, canary trips, runtime-protection stops, scan notices) goes
through the same durable alert outbox (core/outbox.py, channel "console"), so a
console outage loses nothing: alerts wait and are retried. The payload is the
webhook payload: metadata (path, hash, verdict, score, reasons), never file
content. Every few minutes the background service also sends a heartbeat (host
name, platform, engine version, which protections run).

Endpoints
---------
    GET  /health              liveness (no token)
    POST /v1/events           agent token: one alert (JSON, at most 256 KiB)
    POST /v1/heartbeat        agent token: the machine's status
    GET  /v1/agents           admin token: every agent and when it was last seen
    GET  /v1/events           admin token: alerts, newest first
                              (?agent=NAME&kind=KIND&min_verdict=High&limit=100)
    GET  /                    admin: an HTML overview (HTTP Basic, any user name,
                              the admin token as the password; or a bearer token)

Security
--------
* Two kinds of token. The admin token (AEGIS_CONSOLE_ADMIN_TOKEN, at least 16
  characters; the server refuses to start without one) reads everything. Each
  agent has its own token, created with `add-agent` and stored only as a
  SHA-256 hash; an agent token can only write its own alerts and heartbeat, and
  `revoke-agent` cuts it off at once.
* The abuse limits of the scan API (api/limits.py): a body limit before
  parsing, a per-IP rate limit before authentication, lock-out after repeated
  wrong tokens, and a per-token quota.
* Binds to 127.0.0.1; expose it only behind a TLS reverse proxy. Agents refuse
  a plain-http console address other than localhost (engine/validation.py).
* The HTML page escapes every value an agent sent and is served with a strict
  Content-Security-Policy, so a hostile agent cannot script the admin's browser.
* Alerts older than AEGIS_CONSOLE_KEEP_DAYS (90) are deleted.
"""

# No `from __future__ import annotations` here: FastAPI reads the route
# annotations at run time, and fastapi is imported inside create_app().
import argparse
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("RansomwareScanner.console")

MAX_EVENT_BYTES = 256 * 1024
RANK = {"Clean": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
TEXT_LIMITS = {"name": 64, "host": 128, "platform": 64, "version": 32, "kind": 32,
               "verdict": 16, "alert_id": 64}
AGENT_TOKEN_PREFIX = "agt_"  # noqa: S105 - a marker, not a secret


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _text(value: Any, field: str) -> str:
    out = "".join(ch for ch in str(value or "") if ch.isprintable())
    return out[:TEXT_LIMITS.get(field, 200)]


def default_db() -> Path:
    from engine.config import APP_DIR
    return Path(os.getenv("AEGIS_CONSOLE_DB") or (APP_DIR / "console" / "console.sqlite3"))


class ConsoleStore:
    """The console's SQLite database. One lock; every query is parameterised."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS agents (
                id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
                token_hash TEXT UNIQUE NOT NULL, created REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0, last_seen REAL NOT NULL DEFAULT 0,
                host TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL DEFAULT '',
                version TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '{}');
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, agent_id INTEGER NOT NULL, alert_id TEXT NOT NULL,
                kind TEXT NOT NULL, verdict TEXT NOT NULL, received REAL NOT NULL,
                payload TEXT NOT NULL, UNIQUE (agent_id, alert_id));
            CREATE INDEX IF NOT EXISTS events_received ON events (received);
        """)
        self._db.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------ agents
    def add_agent(self, name: str) -> str:
        name = _text(name, "name").strip()
        if not name:
            raise ValueError("an agent needs a name")
        token = AGENT_TOKEN_PREFIX + secrets.token_urlsafe(32)
        with self._lock:
            try:
                self._db.execute("INSERT INTO agents (name, token_hash, created) VALUES (?, ?, ?)",
                                 (name, _hash(token), time.time()))
            except sqlite3.IntegrityError:
                raise ValueError(f"an agent named {name!r} already exists") from None
            self._db.commit()
        return token

    def revoke_agent(self, name: str) -> bool:
        with self._lock:
            cur = self._db.execute("UPDATE agents SET revoked=1 WHERE name=?", (name,))
            self._db.commit()
        return cur.rowcount > 0

    def agent_for(self, token: str) -> Optional[Tuple[int, str]]:
        """(id, name) of the active agent with this token, else None."""
        if not token.startswith(AGENT_TOKEN_PREFIX):
            return None
        with self._lock:
            row = self._db.execute("SELECT id, name, token_hash FROM agents "
                                   "WHERE token_hash=? AND revoked=0", (_hash(token),)).fetchone()
        if row is None or not hmac.compare_digest(row[2], _hash(token)):
            return None
        return int(row[0]), str(row[1])

    def heartbeat(self, agent_id: int, body: Dict[str, Any]) -> None:
        status = body.get("status") if isinstance(body.get("status"), dict) else {}
        status_json = json.dumps(status, ensure_ascii=False)[:4000]
        with self._lock:
            self._db.execute("UPDATE agents SET last_seen=?, host=?, platform=?, version=?, "
                             "status=? WHERE id=?",
                             (time.time(), _text(body.get("host"), "host"),
                              _text(body.get("platform"), "platform"),
                              _text(body.get("engine_version"), "version"), status_json,
                              agent_id))
            self._db.commit()

    def agents(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT a.name, a.revoked, a.created, a.last_seen, a.host, a.platform, "
                "a.version, a.status, (SELECT COUNT(*) FROM events e WHERE e.agent_id=a.id), "
                "(SELECT COUNT(*) FROM events e WHERE e.agent_id=a.id "
                " AND e.verdict IN ('High', 'Critical')) FROM agents a ORDER BY a.name"
            ).fetchall()
        out = []
        for r in rows:
            try:
                status = json.loads(r[7])
            except ValueError:
                status = {}
            out.append({"name": r[0], "revoked": bool(r[1]), "created": r[2],
                        "last_seen": r[3] or None, "host": r[4], "platform": r[5],
                        "engine_version": r[6], "status": status, "alerts": r[8],
                        "high_alerts": r[9]})
        return out

    # ------------------------------------------------------------ events
    def add_event(self, agent_id: int, payload: Dict[str, Any]) -> bool:
        """Store one alert. False when this agent already sent it (a retry)."""
        alert_id = _text(payload.get("alert_id"), "alert_id")
        if not alert_id:
            raise ValueError("the alert has no alert_id")
        kind = _text(payload.get("kind") or "verdict", "kind")
        verdict = _text(payload.get("verdict") or "", "verdict")
        verdict = verdict if verdict in RANK else ""
        with self._lock:
            try:
                self._db.execute("INSERT INTO events (agent_id, alert_id, kind, verdict, "
                                 "received, payload) VALUES (?, ?, ?, ?, ?, ?)",
                                 (agent_id, alert_id, kind, verdict, time.time(),
                                  json.dumps(payload, ensure_ascii=False)))
            except sqlite3.IntegrityError:
                return False
            self._db.execute("UPDATE agents SET last_seen=? WHERE id=?", (time.time(), agent_id))
            self._db.commit()
        return True

    def events(self, agent: str = "", kind: str = "", min_verdict: str = "",
               limit: int = 100) -> List[Dict[str, Any]]:
        sql = ("SELECT e.id, a.name, e.kind, e.verdict, e.received, e.payload FROM events e "
               "JOIN agents a ON a.id=e.agent_id WHERE 1=1")
        args: List[Any] = []
        if agent:
            sql += " AND a.name=?"
            args.append(agent)
        if kind:
            sql += " AND e.kind=?"
            args.append(kind)
        if min_verdict in RANK:
            wanted = [v for v, r in RANK.items() if r >= RANK[min_verdict]]
            sql += " AND (e.verdict IN (?, ?, ?, ?, ?) OR e.kind != 'verdict')"
            args.extend((wanted + ["-"] * 5)[:5])
        sql += " ORDER BY e.id DESC LIMIT ?"
        args.append(max(1, min(1000, int(limit))))
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        return [{"id": r[0], "agent": r[1], "kind": r[2], "verdict": r[3], "received": r[4],
                 "alert": json.loads(r[5])} for r in rows]

    def prune(self, keep_days: float) -> int:
        with self._lock:
            cur = self._db.execute("DELETE FROM events WHERE received < ?",
                                   (time.time() - keep_days * 86400,))
            self._db.commit()
        return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self._db.close()


# ---------------------------------------------------------------- the server
def _basic_password(authorization: str) -> str:
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "basic":
        return ""
    try:
        return base64.b64decode(value, validate=True).decode("utf-8").partition(":")[2]
    except (ValueError, UnicodeDecodeError):
        return ""


def _bearer(authorization: str) -> str:
    scheme, _, value = authorization.partition(" ")
    return value.strip() if scheme.lower() == "bearer" else ""


class _ConsoleAuth:
    """Admin and agent tokens with the scan API's failed-attempt policy
    (api/limits.py): a locked address is refused before any compare, a wrong
    token counts against the address, a valid one then has its own quota."""

    def __init__(self, store: ConsoleStore, admin_token: str, trust_proxy: bool):
        from api.limits import AuthGuard, TokenBuckets, env_number
        self.store, self.admin_token, self.trust_proxy = store, admin_token, trust_proxy
        self.guard = AuthGuard(int(env_number("AEGIS_CONSOLE_AUTH_FAILURES", 5)),
                               env_number("AEGIS_CONSOLE_AUTH_WINDOW_SECONDS", 300, positive=True),
                               env_number("AEGIS_CONSOLE_AUTH_LOCKOUT_SECONDS", 900, positive=True))
        self.quota = TokenBuckets(env_number("AEGIS_CONSOLE_RATE_PER_MINUTE", 300),
                                  int(env_number("AEGIS_CONSOLE_BURST", 60)))

    def _ip(self, request: Any) -> str:
        from api.limits import client_ip
        return client_ip(request.scope, self.trust_proxy)

    @staticmethod
    def _wait(status: int, detail: str, wait: float):
        from fastapi import HTTPException
        return HTTPException(status_code=status, detail=detail,
                             headers={"Retry-After": str(max(1, int(wait + 0.999)))})

    def _locked(self, request: Any) -> None:
        wait = self.guard.locked_for(self._ip(request))
        if wait > 0:
            raise self._wait(429, "too many failed authentication attempts", wait)

    def _refuse(self, request: Any, basic: bool):
        from fastapi import HTTPException
        ip = self._ip(request)
        if self.guard.failure(ip):
            logger.warning("Console: %s locked out after repeated wrong tokens", ip,
                           extra={"event": "auth_lockout", "client": ip})
        headers = {"WWW-Authenticate": 'Basic realm="Aegis console"' if basic else "Bearer"}
        return HTTPException(status_code=401, detail="missing or wrong token", headers=headers)

    def _pass(self, request: Any, key: str) -> None:
        self.guard.success(self._ip(request))
        wait = self.quota.take(key)
        if wait > 0:
            raise self._wait(429, "too many requests", wait)

    def admin(self, request: Any, authorization: str, basic: bool = False) -> None:
        self._locked(request)
        given = _bearer(authorization) or _basic_password(authorization)
        if not (given and hmac.compare_digest(given.encode(), self.admin_token.encode())):
            raise self._refuse(request, basic)
        self._pass(request, "admin")

    def agent(self, request: Any, authorization: str) -> Tuple[int, str]:
        self._locked(request)
        agent = self.store.agent_for(_bearer(authorization))
        if agent is None:
            raise self._refuse(request, False)
        self._pass(request, f"agent:{agent[0]}")
        return agent


def create_app(store: ConsoleStore, admin_token: str, keep_days: float = 90.0):
    from fastapi import FastAPI, Header, HTTPException, Request
    from fastapi.responses import HTMLResponse

    from api.limits import BodyLimit, RateLimit, TokenBuckets, check_token_characters, env_number
    if not admin_token or len(admin_token) < 16:
        raise RuntimeError("Set AEGIS_CONSOLE_ADMIN_TOKEN to a random value of at least "
                           "16 characters.")
    check_token_characters("AEGIS_CONSOLE_ADMIN_TOKEN", admin_token)
    trust_proxy = os.getenv("AEGIS_CONSOLE_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    app = FastAPI(title="Aegis Sentinel console", docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.state.store = store
    app.add_middleware(BodyLimit, max_bytes=MAX_EVENT_BYTES)
    app.add_middleware(RateLimit, buckets=TokenBuckets(
        env_number("AEGIS_CONSOLE_IP_RATE_PER_MINUTE", 600),
        int(env_number("AEGIS_CONSOLE_IP_BURST", 100))), trust_proxy=trust_proxy)
    auth = _ConsoleAuth(store, admin_token, trust_proxy)
    require_admin, require_agent = auth.admin, auth.agent
    last_prune = [0.0]

    async def json_body(request: Request) -> Dict[str, Any]:
        raw = await request.body()
        if len(raw) > MAX_EVENT_BYTES:
            raise HTTPException(status_code=413, detail="too large")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="the body is not JSON") from None
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="the body must be a JSON object")
        return body

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"ok": True}

    @app.post("/v1/events", status_code=201)
    async def post_event(request: Request, authorization: str = Header(default="")):
        agent_id, name = require_agent(request, authorization)
        body = await json_body(request)
        try:
            new = store.add_event(agent_id, body)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e)) from None
        if new and body.get("kind") in ("canary", "runtime"):
            logger.critical("Console: %s alert from %s", body.get("kind"), name,
                            extra={"event": "console_alert", "agent": name})
        if time.time() - last_prune[0] > 3600:
            last_prune[0] = time.time()
            store.prune(keep_days)
        return {"stored": new, "duplicate": not new}

    @app.post("/v1/heartbeat")
    async def post_heartbeat(request: Request, authorization: str = Header(default="")):
        agent_id, _name = require_agent(request, authorization)
        store.heartbeat(agent_id, await json_body(request))
        return {"ok": True}

    @app.get("/v1/agents")
    def get_agents(request: Request, authorization: str = Header(default="")):
        require_admin(request, authorization)
        return {"agents": store.agents()}

    @app.get("/v1/events")
    def get_events(request: Request, authorization: str = Header(default=""), agent: str = "",
                   kind: str = "", min_verdict: str = "", limit: int = 100):
        require_admin(request, authorization)
        return {"events": store.events(agent, kind, min_verdict, limit)}

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request, authorization: str = Header(default="")):
        require_admin(request, authorization, basic=True)
        return HTMLResponse(render_overview(store.agents(), store.events(limit=100)),
                            headers={"Content-Security-Policy":
                                     "default-src 'none'; style-src 'unsafe-inline'",
                                     "X-Content-Type-Options": "nosniff",
                                     "Cache-Control": "no-store",
                                     "Referrer-Policy": "no-referrer"})

    return app


def _when(ts: Optional[float]) -> str:
    if not ts:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def render_overview(agents: List[Dict[str, Any]], events: List[Dict[str, Any]]) -> str:
    """The admin page. Every value is escaped; nothing in it runs script."""
    e = html.escape
    now = time.time()
    rows = []
    for a in agents:
        stale = not a["last_seen"] or now - a["last_seen"] > 900
        state = "revoked" if a["revoked"] else ("silent" if stale else "online")
        protections = ", ".join(sorted(k for k, v in (a["status"] or {}).items() if v is True))
        rows.append(f"<tr class='{state}'><td>{e(a['name'])}</td><td>{e(state)}</td>"
                    f"<td>{e(a['host'])}</td><td>{e(a['platform'])}</td>"
                    f"<td>{e(a['engine_version'])}</td><td>{e(_when(a['last_seen']))}</td>"
                    f"<td>{a['high_alerts']}</td><td>{a['alerts']}</td>"
                    f"<td>{e(protections)}</td></tr>")
    ev = []
    for x in events:
        alert = x["alert"] if isinstance(x["alert"], dict) else {}
        what = alert.get("file_path") or alert.get("process") or alert.get("summary") or ""
        ev.append(f"<tr class='v-{e(x['verdict'] or x['kind'])}'><td>{e(_when(x['received']))}</td>"
                  f"<td>{e(x['agent'])}</td><td>{e(x['kind'])}</td><td>{e(x['verdict'])}</td>"
                  f"<td>{e(str(alert.get('risk_score', '')))}</td><td>{e(str(what)[:200])}</td></tr>")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Aegis Sentinel console</title>
<style>
body{{font:14px system-ui,sans-serif;margin:24px;color:#1b1f24}}
table{{border-collapse:collapse;width:100%;margin-bottom:28px}}
th,td{{border-bottom:1px solid #d8dee4;padding:6px 8px;text-align:left}}
th{{background:#f3f5f7}} .silent td:nth-child(2){{color:#9a6700}}
.revoked td{{color:#8c959f}} .v-High td,.v-Critical td,.v-canary td,.v-runtime td{{background:#fff1f0}}
</style></head><body>
<h1>Aegis Sentinel console</h1>
<h2>Machines ({len(agents)})</h2>
<table><tr><th>Name</th><th>State</th><th>Host</th><th>Platform</th><th>Version</th>
<th>Last seen</th><th>High/Critical</th><th>Alerts</th><th>Protections on</th></tr>
{''.join(rows) or '<tr><td colspan=9>No agent yet: aegis-console add-agent NAME</td></tr>'}
</table>
<h2>Latest alerts</h2>
<table><tr><th>Received</th><th>Machine</th><th>Kind</th><th>Verdict</th><th>Score</th>
<th>File or process</th></tr>
{''.join(ev) or '<tr><td colspan=6>No alert yet.</td></tr>'}
</table></body></html>"""


# ---------------------------------------------------------------- command line
def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis-console",
                                     description="Central console for Aegis Sentinel agents")
    parser.add_argument("--db", default="", help="database file (AEGIS_CONSOLE_DB)")
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add-agent", help="create an agent and print its token once")
    add.add_argument("name")
    rev = sub.add_parser("revoke-agent", help="cut an agent off")
    rev.add_argument("name")
    sub.add_parser("list-agents", help="list agents and when they were last seen")
    serve = sub.add_parser("serve", help="run the console (127.0.0.1:8766 by default)")
    serve.add_argument("--host", default=os.getenv("AEGIS_CONSOLE_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.getenv("AEGIS_CONSOLE_PORT", "8766")))
    args = parser.parse_args(argv)
    store = ConsoleStore(Path(args.db) if args.db else default_db())
    try:
        if args.command == "add-agent":
            try:
                token = store.add_agent(args.name)
            except ValueError as e:
                print(f"error: {e}", file=sys.stderr)
                return 1
            print(f"Agent {args.name!r} created. Put this in that machine's .env "
                  "(it is shown only once):")
            print(f"CONSOLE_TOKEN={token}")
            return 0
        if args.command == "revoke-agent":
            ok = store.revoke_agent(args.name)
            print(f"Agent {args.name!r} revoked." if ok else f"No agent named {args.name!r}.")
            return 0 if ok else 1
        if args.command == "list-agents":
            for a in store.agents():
                print(f"{a['name']:<24} {'revoked' if a['revoked'] else 'active':<8} "
                      f"last seen {_when(a['last_seen'])}  alerts {a['alerts']}")
            return 0
        import uvicorn

        from api.limits import env_number
        app = create_app(store, os.getenv("AEGIS_CONSOLE_ADMIN_TOKEN", ""),
                         env_number("AEGIS_CONSOLE_KEEP_DAYS", 90, positive=True))
        uvicorn.run(app, host=args.host, port=args.port, workers=1)
        return 0
    except RuntimeError as e:
        print(f"aegis-console: {e}", file=sys.stderr)
        return 2
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
