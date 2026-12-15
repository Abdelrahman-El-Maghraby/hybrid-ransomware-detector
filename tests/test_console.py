"""api/console.py and core/console_client.py: the central console and its agents.

The server is exercised in-process with FastAPI's TestClient; the agent side is
tested with a fake HTTP session, and once end to end: the outbox delivers an
alert through the agent sender into a real console app."""

import base64
import json
import time

import pytest

from api.console import AGENT_TOKEN_PREFIX, ConsoleStore, render_overview
from core import console_client as C

ADMIN = "admin-" + "x" * 30


def make_client(tmp_path, monkeypatch, **env):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from api.console import create_app
    for k, v in env.items():
        monkeypatch.setenv(k, str(v))
    store = ConsoleStore(tmp_path / "console.sqlite3")
    return TestClient(create_app(store, ADMIN)), store


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def alert(alert_id="a1", kind="verdict", verdict="High", **extra):
    return dict({"alert_id": alert_id, "kind": kind, "verdict": verdict,
                 "risk_score": 77, "file_path": "/home/u/Downloads/x.docm",
                 "source": "aegis-sentinel"}, **extra)


# ------------------------------------------------------------------ store
def test_agent_tokens_are_hashed_and_revocable(tmp_path):
    s = ConsoleStore(tmp_path / "c.sqlite3")
    token = s.add_agent("laptop-01")
    assert token.startswith(AGENT_TOKEN_PREFIX) and len(token) > 40
    assert token.encode() not in (tmp_path / "c.sqlite3").read_bytes()
    assert s.agent_for(token)[1] == "laptop-01"
    assert s.agent_for("agt_wrong") is None and s.agent_for("") is None
    with pytest.raises(ValueError):
        s.add_agent("laptop-01")
    assert s.revoke_agent("laptop-01") and s.agent_for(token) is None
    assert not s.revoke_agent("nobody")


def test_events_dedup_filter_and_prune(tmp_path):
    s = ConsoleStore(tmp_path / "c.sqlite3")
    a = s.agent_for(s.add_agent("a"))[0]
    b = s.agent_for(s.add_agent("b"))[0]
    assert s.add_event(a, alert("1", verdict="Low"))
    assert not s.add_event(a, alert("1", verdict="Low"))           # a retry
    assert s.add_event(b, alert("1", verdict="Critical"))          # same id, other agent
    assert s.add_event(a, alert("2", kind="canary", verdict=""))
    with pytest.raises(ValueError):
        s.add_event(a, {"kind": "verdict"})
    assert len(s.events()) == 3
    assert [e["agent"] for e in s.events(agent="b")] == ["b"]
    high = s.events(min_verdict="High")
    assert {e["kind"] for e in high} == {"verdict", "canary"} and len(high) == 2
    assert [e["kind"] for e in s.events(kind="canary")] == ["canary"]
    assert s.prune(keep_days=0) == 3


# ------------------------------------------------------------------ server
def test_agent_posts_and_admin_reads(tmp_path, monkeypatch):
    client, store = make_client(tmp_path, monkeypatch)
    token = store.add_agent("laptop-01")
    assert client.get("/health").json() == {"ok": True}
    r = client.post("/v1/events", json=alert(), headers=bearer(token))
    assert r.status_code == 201 and r.json() == {"stored": True, "duplicate": False}
    assert client.post("/v1/events", json=alert(), headers=bearer(token)).json()["duplicate"]
    r = client.post("/v1/heartbeat", headers=bearer(token),
                    json={"host": "lap\x00top", "platform": "Linux x86_64",
                          "engine_version": "4.9.0", "status": {"runtime_guard": True}})
    assert r.status_code == 200
    agents = client.get("/v1/agents", headers=bearer(ADMIN)).json()["agents"]
    assert agents[0]["host"] == "laptop" and agents[0]["high_alerts"] == 1
    events = client.get("/v1/events?min_verdict=High", headers=bearer(ADMIN)).json()["events"]
    assert events[0]["alert"]["file_path"].endswith("x.docm")


def test_tokens_are_kept_apart(tmp_path, monkeypatch):
    client, store = make_client(tmp_path, monkeypatch)
    token = store.add_agent("a")
    assert client.get("/v1/events", headers=bearer(token)).status_code == 401   # agent can't read
    assert client.post("/v1/events", json=alert(), headers=bearer(ADMIN)).status_code == 401
    assert client.post("/v1/events", json=alert()).status_code == 401
    store.revoke_agent("a")
    assert client.post("/v1/events", json=alert("z"), headers=bearer(token)).status_code == 401


def test_bad_bodies(tmp_path, monkeypatch):
    client, store = make_client(tmp_path, monkeypatch)
    h = dict(bearer(store.add_agent("a")), **{"Content-Type": "application/json"})
    assert client.post("/v1/events", content=b"not json", headers=h).status_code == 400
    assert client.post("/v1/events", content=b"[1]", headers=h).status_code == 400
    assert client.post("/v1/events", json={"kind": "x"}, headers=h).status_code == 422
    big = json.dumps(alert(blob="x" * 300_000)).encode()
    assert client.post("/v1/events", content=big, headers=h).status_code == 413


def test_wrong_tokens_lock_the_address_out(tmp_path, monkeypatch):
    client, _store = make_client(tmp_path, monkeypatch, AEGIS_CONSOLE_AUTH_FAILURES=3)
    for _ in range(3):
        assert client.get("/v1/agents", headers=bearer("wrong" * 4)).status_code == 401
    r = client.get("/v1/agents", headers=bearer(ADMIN))            # even the right one now
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_html_overview_needs_admin_and_escapes(tmp_path, monkeypatch):
    client, store = make_client(tmp_path, monkeypatch)
    token = store.add_agent("<b>evil</b>")
    client.post("/v1/events", headers=bearer(token),
                json=alert(file_path="<script>alert(1)</script>"))
    r = client.get("/")
    assert r.status_code == 401 and r.headers["WWW-Authenticate"].startswith("Basic")
    basic = base64.b64encode(f"any:{ADMIN}".encode()).decode()
    r = client.get("/", headers={"Authorization": f"Basic {basic}"})
    assert r.status_code == 200
    assert "<script>" not in r.text and "&lt;script&gt;" in r.text
    assert "&lt;b&gt;evil" in r.text
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]


def test_server_refuses_a_weak_admin_token(tmp_path):
    pytest.importorskip("fastapi")
    from api.console import create_app
    with pytest.raises(RuntimeError):
        create_app(ConsoleStore(tmp_path / "c.sqlite3"), "short")


def test_render_overview_states():
    now = time.time()
    page = render_overview([
        {"name": "on", "revoked": False, "last_seen": now, "host": "h", "platform": "p",
         "engine_version": "v", "status": {"runtime_guard": True}, "alerts": 1, "high_alerts": 0},
        {"name": "off", "revoked": False, "last_seen": now - 3600, "host": "", "platform": "",
         "engine_version": "", "status": {}, "alerts": 0, "high_alerts": 0}], [])
    assert "online" in page and "silent" in page and "runtime_guard" in page


def test_cli_add_list_revoke(tmp_path, capsys):
    from api.console import main
    db = str(tmp_path / "c.sqlite3")
    assert main(["--db", db, "add-agent", "pc1"]) == 0
    out = capsys.readouterr().out
    assert "CONSOLE_TOKEN=agt_" in out
    assert main(["--db", db, "add-agent", "pc1"]) == 1
    assert main(["--db", db, "list-agents"]) == 0 and "pc1" in capsys.readouterr().out
    assert main(["--db", db, "revoke-agent", "pc1"]) == 0
    assert main(["--db", db, "revoke-agent", "pc9"]) == 1


# ------------------------------------------------------------------ agent side
class FakeHTTP:
    def __init__(self, status=201):
        self.status, self.calls = status, []

    def post(self, url, data, headers, timeout, allow_redirects):
        self.calls.append((url, json.loads(data), headers))
        return type("R", (), {"status_code": self.status})()


CFG = {"console_url": "https://console.example.org/", "console_token": "agt_" + "t" * 40}


def test_agent_sender_and_heartbeat():
    http = FakeHTTP()
    C.sender(CFG, session=http)(alert())
    url, body, headers = http.calls[0]
    assert url == "https://console.example.org/v1/events"
    assert headers["Authorization"] == "Bearer " + CFG["console_token"]
    assert headers["Idempotency-Key"] == "a1" and body["alert_id"] == "a1"
    assert C.send_heartbeat(CFG, session=http)
    url, body, _h = http.calls[1]
    assert url.endswith("/v1/heartbeat") and body["engine_version"] and "status" in body
    assert not C.send_heartbeat({}, session=http)
    assert not C.send_heartbeat(CFG, session=FakeHTTP(500))


def test_agent_errors_never_carry_the_token():
    class Boom:
        def post(self, *a, **k):
            raise ConnectionError("tcp to console.example.org failed, token " + CFG["console_token"])
    with pytest.raises(C.ConsoleError) as e:
        C.sender(CFG, session=Boom())(alert())
    assert CFG["console_token"] not in str(e.value)
    with pytest.raises(C.ConsoleError) as e:
        C.sender(CFG, session=FakeHTTP(422))(alert())
    assert e.value.status == 422


def test_outbox_routes_to_the_console():
    from core.outbox import channels_for
    cfg = dict(CFG, console_min_verdict="Medium")
    v = {"kind": "verdict", "verdict": "Medium", "webhook": {"alert_id": "1"}}
    assert channels_for(v, cfg, False) == ["console"]
    assert channels_for(dict(v, verdict="Low"), cfg, False) == []
    assert channels_for({"kind": "canary", "verdict": "Clean", "webhook": {"a": 1}}, cfg,
                        False) == ["console"]
    assert channels_for(v, {}, False) == []


def test_outbox_delivers_into_a_real_console(tmp_path, monkeypatch):
    """End to end: a verdict alert goes through the outbox and the agent sender
    into the console app, once, even when queued twice."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from api.console import create_app
    from core import outbox
    store = ConsoleStore(tmp_path / "c.sqlite3")
    token = store.add_agent("pc1")
    client = TestClient(create_app(store, ADMIN))

    class Bridge:
        def post(self, url, data, headers, timeout, allow_redirects):
            return client.post(url.replace("https://console.example.org", ""), content=data,
                               headers=headers)
    real = C.sender
    monkeypatch.setattr(C, "sender", lambda config, session=None: real(config, Bridge()))
    cfg = {"console_url": "https://console.example.org", "console_token": token,
           "outbox_dir": str(tmp_path / "outbox")}
    result = {"file_path": "/tmp/x.docm", "file_name": "x.docm", "sha256_hash": "a" * 64,
              "scan_time": "2026-12-12T10:00:00", "verdict": "High", "risk_score": 80,
              "score_breakdown": {"contributions": []}}
    alerts = outbox.results_alerts([result])
    counts = outbox.queue_and_send(alerts, cfg)
    assert counts["sent"] >= 1
    outbox.queue_and_send(outbox.results_alerts([result]), cfg)
    events = store.events()
    assert len(events) == 1 and events[0]["agent"] == "pc1"
    assert events[0]["alert"]["file_path"] == "/tmp/x.docm"


def test_validation():
    from engine.validation import validate_config
    errors, _ = validate_config({"console_url": "https://c.example.org"})
    assert any("go together" in e for e in errors)
    errors, _ = validate_config(dict(CFG, console_url="http://c.example.org"))
    assert any("plain http" in e for e in errors)
    errors, _ = validate_config(dict(CFG, console_url="http://127.0.0.1:8766"))
    assert not any("CONSOLE" in e for e in errors)
    errors, _ = validate_config(dict(CFG, console_min_verdict="Loud"))
    assert any("CONSOLE_MIN_VERDICT" in e for e in errors)


# ------------------------------------------------------ self-pentest findings
def test_nan_or_infinity_in_an_alert_is_refused_and_cannot_break_the_api(tmp_path, monkeypatch):
    """F1: one alert with NaN made every later GET /v1/events answer 500."""
    client, store = make_client(tmp_path, monkeypatch)
    token = store.add_agent("laptop-01")
    for bad in (b'{"alert_id":"n1","risk_score":NaN}', b'{"alert_id":"n2","x":-Infinity}',
                b'{"status":{"runtime_guard":Infinity}}'):
        url = "/v1/heartbeat" if b"status" in bad else "/v1/events"
        assert client.post(url, content=bad, headers=bearer(token)).status_code == 400
    assert client.post("/v1/events", json=alert("ok"), headers=bearer(token)).status_code == 201
    assert client.get("/v1/events", headers=bearer(ADMIN)).status_code == 200
    assert client.get("/v1/agents", headers=bearer(ADMIN)).status_code == 200


def test_rows_stored_with_nan_by_an_older_version_still_read(tmp_path):
    s = ConsoleStore(tmp_path / "c.sqlite3")
    a = s.agent_for(s.add_agent("a"))[0]
    s._db.execute("INSERT INTO events (agent_id, alert_id, kind, verdict, received, payload) "
                  "VALUES (?, 'old', 'verdict', 'High', ?, ?)",
                  (a, time.time(), '{"risk_score": NaN}'))
    s._db.execute("UPDATE agents SET status=? WHERE id=?", ('{"runtime_guard": Infinity}', a))
    s._db.commit()
    assert s.events()[0]["alert"] == {"risk_score": None}
    assert s.agents()[0]["status"] == {"runtime_guard": None}
    json.dumps(s.events(), allow_nan=False)


def test_deeply_nested_json_is_a_400_not_a_server_error(tmp_path, monkeypatch):
    """F2: a 100 KB body of nested arrays raised RecursionError (HTTP 500)."""
    client, store = make_client(tmp_path, monkeypatch)
    token = store.add_agent("laptop-01")
    deep = b'{"a":' + b"[" * 50_000 + b"]" * 50_000 + b"}"
    for url in ("/v1/events", "/v1/heartbeat"):
        r = client.post(url, content=deep, headers=bearer(token))
        assert r.status_code == 400, (url, r.status_code)


def test_an_oversized_status_is_marked_not_silently_emptied(tmp_path):
    """F4: the status JSON was cut at 4,000 characters, which is invalid JSON,
    so the console showed no protections at all."""
    s = ConsoleStore(tmp_path / "c.sqlite3")
    a = s.agent_for(s.add_agent("a"))[0]
    s.heartbeat(a, {"status": {f"k{i}": True for i in range(1000)}})
    assert s.agents()[0]["status"] == {"status_too_large": True}
    s.heartbeat(a, {"status": {"runtime_guard": True}})
    assert s.agents()[0]["status"] == {"runtime_guard": True}


def test_one_agent_cannot_store_more_than_its_byte_budget(tmp_path):
    """F5: 50,000 alerts of 256 KiB would be 12.5 GiB from one stolen token."""
    s = ConsoleStore(tmp_path / "c.sqlite3", max_bytes_per_agent=1_000_000)
    a = s.agent_for(s.add_agent("a"))[0]
    b = s.agent_for(s.add_agent("b"))[0]
    s.add_event(b, alert("keep"))
    for i in range(40):
        assert s.add_event(a, alert(str(i), pad="x" * 100_000))
    used = s._db.execute("SELECT SUM(LENGTH(payload)) FROM events WHERE agent_id=?",
                         (a,)).fetchone()[0]
    assert used <= 1_000_000
    ids = [e["alert"]["alert_id"] for e in s.events(agent="a", limit=1000)]
    assert ids[0] == "39" and "0" not in ids                  # oldest went first
    assert [e["alert"]["alert_id"] for e in s.events(agent="b")] == ["keep"]
    s.add_event(a, alert("huge", pad="y" * 2_000_000))        # alone over budget: kept
    assert [e["alert"]["alert_id"] for e in s.events(agent="a")] == ["huge"]


def test_nesting_is_limited_before_parsing_and_strings_do_not_count(tmp_path, monkeypatch):
    """F2 on Python 3.14: json.loads parses 50,000 levels there, so the depth
    limit is the console's own, the same on every Python version."""
    from api.console import MAX_JSON_DEPTH, _too_deep
    assert _too_deep("[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1))
    assert not _too_deep("[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH)
    assert not _too_deep(json.dumps({"a": "[" * 1000, "b": '\\"[[[' * 100}))
    client, store = make_client(tmp_path, monkeypatch)
    token = store.add_agent("laptop-01")
    deep = '{"kind":"scan","a":' + "[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH + "}"
    r = client.post("/v1/events", content=deep.encode(), headers=bearer(token))
    assert r.status_code == 400 and "deeply" in r.json()["detail"]
