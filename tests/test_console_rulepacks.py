"""Signed rule packs through the console (api/console.py, core/console_client.py).

An admin publishes a signed pack; the console checks it against its own trusted
keys and keeps the newest few; agents with CONSOLE_RULEPACK_UPDATES on fetch
the newest one and install it only after checking it again against their own
RULEPACK_PUBLIC_KEYS. Everything runs in-process: the console with FastAPI's
TestClient, the agent with a session that forwards to it."""

import base64
import sqlite3

import pytest

from api.console import ConsoleStore, render_overview
from api.console import main as console_cli
from core import console_client as C
from core.rulepack import RulePackError, active_pack, generate_keypair
from tests.test_rulepack import make_pack

ADMIN = "admin-" + "x" * 30
URL = "https://console.example.org"


@pytest.fixture
def keys(tmp_path):
    return generate_keypair(tmp_path / "keys")


def sig_text(pack):
    return (pack.parent / (pack.name + ".sig")).read_text().strip()


def client_for(store, monkeypatch, keys_env):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from api.console import create_app
    if keys_env is None:
        monkeypatch.delenv("AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS", raising=False)
    else:
        monkeypatch.setenv("AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS", keys_env)
    monkeypatch.setenv("AEGIS_CONSOLE_RULEPACKS_KEEP", "2")
    return TestClient(create_app(store, ADMIN))


def admin():
    return {"Authorization": f"Bearer {ADMIN}"}


def publish(client, pack, signature=None, headers=None):
    h = dict(headers if headers is not None else admin())
    h["X-Rulepack-Signature"] = sig_text(pack) if signature is None else signature
    return client.post("/v1/rulepacks", content=pack.read_bytes(), headers=h)


class Bridge:
    """A requests-like session that forwards the agent's calls to the TestClient."""

    def __init__(self, client):
        self.client, self.calls = client, []

    def _path(self, url):
        assert url.startswith(URL)
        return url[len(URL):]

    def post(self, url, data, headers, timeout, allow_redirects, **tls):
        self.calls.append(("POST", self._path(url)))
        return self.client.post(self._path(url), content=data, headers=headers)

    def get(self, url, headers, timeout, allow_redirects, stream=False, **tls):
        self.calls.append(("GET", self._path(url)))
        r = self.client.get(self._path(url), headers=headers)

        class Resp:
            status_code, headers = r.status_code, r.headers

            @staticmethod
            def json():
                return r.json()

            @staticmethod
            def iter_content(chunk_size):
                body = r.content
                for i in range(0, len(body), chunk_size):
                    yield body[i:i + chunk_size]
        return Resp()


def agent_config(tmp_path, token, pub, **extra):
    return dict({"console_url": URL, "console_token": token, "console_rulepack_updates": True,
                 "rulepack_public_keys": [pub], "data_dir": str(tmp_path / "agent-data")},
                **extra)


# ------------------------------------------------------------------ console
def test_publish_list_latest_and_download(tmp_path, keys, monkeypatch):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    token = store.add_agent("pc1")
    client = client_for(store, monkeypatch, keys[1])
    pack = make_pack(tmp_path, keys, "2026.12.01")
    r = publish(client, pack)
    assert r.status_code == 201, r.text
    assert r.json()["version"] == "2026.12.01" and r.json()["files"] == 1
    listed = client.get("/v1/rulepacks", headers=admin()).json()["rulepacks"]
    assert [p["version"] for p in listed] == ["2026.12.01"]
    agent = {"Authorization": f"Bearer {token}"}
    latest = client.get("/v1/rulepacks/latest", headers=agent).json()
    assert latest["version"] == "2026.12.01" and latest["size"] == pack.stat().st_size
    got = client.get("/v1/rulepacks/2026.12.01", headers=agent)
    assert got.status_code == 200 and got.content == pack.read_bytes()
    assert got.headers["X-Rulepack-Signature"] == sig_text(pack)
    assert got.headers["X-Rulepack-SHA256"] == latest["sha256"]


def test_publish_refuses_untrusted_unsigned_old_and_bad_input(tmp_path, keys, monkeypatch):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    client = client_for(store, monkeypatch, keys[1])
    pack = make_pack(tmp_path, keys, "2026.12.02")
    other = generate_keypair(tmp_path / "other")
    (tmp_path / "f").mkdir()
    foreign = make_pack(tmp_path / "f", other, "2026.12.03")
    assert publish(client, pack, headers={}).status_code == 401          # admin only
    assert publish(client, pack, signature="").status_code == 400        # unsigned
    assert publish(client, foreign).status_code == 422                   # untrusted signer
    assert publish(client, pack, signature="not base64!").status_code == 422
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(b"not a tar")
    assert publish(client, bad, signature=base64.b64encode(b"x" * 64).decode()).status_code == 422
    assert publish(client, pack).status_code == 201
    assert publish(client, pack).status_code == 409                      # same version again
    older = make_pack(tmp_path, keys, "2026.11.30")
    assert publish(client, older).status_code == 409                     # a replay of older rules
    token = store.add_agent("pc1")
    agent = {"Authorization": f"Bearer {token}"}
    assert publish(client, pack, headers=agent).status_code == 401       # agents cannot publish
    assert client.get("/v1/rulepacks", headers=agent).status_code == 401
    assert client.get("/v1/rulepacks/latest").status_code == 401
    assert client.get("/v1/rulepacks/..%2Fx", headers=agent).status_code == 404
    assert client.get("/v1/rulepacks/9.9", headers=agent).status_code == 404


def test_off_without_console_keys(tmp_path, keys, monkeypatch):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    client = client_for(store, monkeypatch, None)
    r = publish(client, make_pack(tmp_path, keys, "2026.12.04"))
    assert r.status_code == 503 and "AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS" in r.json()["detail"]
    token = store.add_agent("pc1")
    assert client.get("/v1/rulepacks/latest",
                      headers={"Authorization": f"Bearer {token}"}).status_code == 404


def test_only_the_newest_packs_are_kept(tmp_path, keys):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    for v in ("2026.12.01", "2026.12.02", "2026.12.10"):
        pack = make_pack(tmp_path, keys, v)
        store.add_rulepack(pack.read_bytes(), sig_text(pack), [keys[1]], keep=2)
    assert [p["version"] for p in store.rulepacks()] == ["2026.12.10", "2026.12.02"]
    assert store.rulepack("2026.12.01") is None
    with pytest.raises(RulePackError):
        store.add_rulepack(b"x" * 10, "", [keys[1]])


def test_upload_body_limit_is_raised_only_for_the_pack_path(tmp_path, keys, monkeypatch):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    client = client_for(store, monkeypatch, keys[1])
    big = b"x" * (300 * 1024)                               # over the 256 KiB event limit
    token = store.add_agent("pc1")
    r = client.post("/v1/events", content=big,
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 413
    r = client.post("/v1/rulepacks", content=big,
                    headers=dict(admin(), **{"X-Rulepack-Signature": "AAAA"}))
    assert r.status_code == 422                             # read, then refused as no pack


def test_old_database_gets_the_rulepack_column(tmp_path):
    db = tmp_path / "old.sqlite3"
    con = sqlite3.connect(db)
    con.executescript("""CREATE TABLE agents (
        id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, token_hash TEXT UNIQUE NOT NULL,
        created REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
        last_seen REAL NOT NULL DEFAULT 0, host TEXT NOT NULL DEFAULT '',
        platform TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT '{}');
        INSERT INTO agents (name, token_hash, created) VALUES ('old', 'h', 1);""")
    con.commit()
    con.close()
    s = ConsoleStore(db)
    assert s.agents()[0]["rulepack"] == ""
    s.heartbeat(1, {"host": "h", "rulepack": "2026.12.01"})
    assert s.agents()[0]["rulepack"] == "2026.12.01"
    assert "2026.12.01" in render_overview(s.agents(), [])


def test_cli_publish_and_list(tmp_path, keys, monkeypatch, capsys):
    db = tmp_path / "c.sqlite3"
    pack = make_pack(tmp_path, keys, "2026.12.05")
    monkeypatch.delenv("AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS", raising=False)
    assert console_cli(["--db", str(db), "publish-rulepack", str(pack)]) == 1
    monkeypatch.setenv("AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS", keys[1])
    assert console_cli(["--db", str(db), "publish-rulepack", str(pack)]) == 0
    assert console_cli(["--db", str(db), "publish-rulepack", str(pack)]) == 1    # not newer
    assert console_cli(["--db", str(db), "list-rulepacks"]) == 0
    assert "2026.12.05" in capsys.readouterr().out


# ------------------------------------------------------------------ agent
def test_agent_installs_the_newest_pack_once(tmp_path, keys, monkeypatch):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    token = store.add_agent("pc1")
    client = client_for(store, monkeypatch, keys[1])
    http = Bridge(client)
    cfg = agent_config(tmp_path, token, keys[1])
    assert C.update_rulepack(cfg, session=http) is None                  # nothing published
    assert publish(client, make_pack(tmp_path, keys, "2026.12.06")).status_code == 201
    info = C.update_rulepack(cfg, session=http)
    assert info and info["version"] == "2026.12.06"
    assert active_pack(cfg["data_dir"], [keys[1]])["version"] == "2026.12.06"
    http.calls.clear()
    assert C.update_rulepack(cfg, session=http) is None                  # already in use
    assert http.calls == [("GET", "/v1/rulepacks/latest")]               # no second download
    assert C.send_heartbeat(cfg, session=http)
    assert store.agents()[0]["rulepack"] == "2026.12.06"


def test_agent_checks_with_its_own_keys(tmp_path, keys, monkeypatch):
    """A console that trusts a key this machine does not (or a stolen admin
    token on a console with an extra key) cannot push rules here."""
    other = generate_keypair(tmp_path / "other")
    store = ConsoleStore(tmp_path / "c.sqlite3")
    token = store.add_agent("pc1")
    client = client_for(store, monkeypatch, f"{keys[1]},{other[1]}")
    src = tmp_path / "o"
    src.mkdir()
    assert publish(client, make_pack(src, other, "2026.12.07")).status_code == 201
    cfg = agent_config(tmp_path, token, keys[1])
    assert C.update_rulepack(cfg, session=Bridge(client)) is None
    assert active_pack(cfg["data_dir"], [keys[1]]) is None


def test_agent_refuses_a_pack_that_differs_from_the_announced_hash(tmp_path, keys, monkeypatch):
    store = ConsoleStore(tmp_path / "c.sqlite3")
    token = store.add_agent("pc1")
    client = client_for(store, monkeypatch, keys[1])
    assert publish(client, make_pack(tmp_path, keys, "2026.12.08")).status_code == 201
    store._db.execute("UPDATE rulepacks SET sha256=?", ("0" * 64,))
    store._db.commit()
    cfg = agent_config(tmp_path, token, keys[1])
    assert C.update_rulepack(cfg, session=Bridge(client)) is None
    assert active_pack(cfg["data_dir"], [keys[1]]) is None


def test_agent_does_nothing_when_off_or_without_keys(tmp_path, keys):
    class NoCalls:
        def get(self, *a, **k):
            raise AssertionError("no request expected")
    cfg = agent_config(tmp_path, "agt_x", keys[1], console_rulepack_updates=False)
    assert C.update_rulepack(cfg, session=NoCalls()) is None
    cfg = agent_config(tmp_path, "agt_x", keys[1], rulepack_public_keys=[])
    assert C.update_rulepack(cfg, session=NoCalls()) is None
    assert C.update_rulepack({}, session=NoCalls()) is None


def test_agent_survives_an_unreachable_or_oversized_console(tmp_path, keys, monkeypatch):
    class Down:
        def get(self, *a, **k):
            raise ConnectionError("refused")
    cfg = agent_config(tmp_path, "agt_x", keys[1])
    assert C.update_rulepack(cfg, session=Down()) is None
    store = ConsoleStore(tmp_path / "c.sqlite3")
    token = store.add_agent("pc1")
    client = client_for(store, monkeypatch, keys[1])
    pack = make_pack(tmp_path, keys, "2026.12.09")
    store.add_rulepack(pack.read_bytes(), sig_text(pack), [keys[1]])
    monkeypatch.setattr("core.rulepack.MAX_PACK_BYTES", 10)        # the agent's download cap
    cfg = agent_config(tmp_path, token, keys[1])
    assert C.update_rulepack(cfg, session=Bridge(client)) is None


def test_validation_needs_keys_for_updates():
    from engine.validation import validate_config
    cfg = {"console_url": URL, "console_token": "agt_x", "console_rulepack_updates": True,
           "rulepack_public_keys": []}
    errors = validate_config(cfg)[0]
    assert any("CONSOLE_RULEPACK_UPDATES" in e for e in errors)
