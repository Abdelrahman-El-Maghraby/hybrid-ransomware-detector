"""Console transport and authentication hardening.

A real console (uvicorn, its own TLS certificate and an agents CA for mutual
TLS) runs on a free loopback port with a throwaway database; certificates are
made for the test with `cryptography`. The agent side is the real
core/console_client.py over `requests`.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

pytest.importorskip("fastapi")
uvicorn = pytest.importorskip("uvicorn")
requests = pytest.importorskip("requests")
x509 = pytest.importorskip("cryptography.x509")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from api.console import ConsoleStore, check_bind, create_app, tls_options  # noqa: E402
from core import console_client as C  # noqa: E402

ADMIN = "admin-" + "z" * 30


def _name(cn: str) -> Any:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(cn: str, issuer: Tuple[Any, Any] = None, ca: bool = False, server: bool = False):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(cn))
         .issuer_name(issuer[0].subject if issuer else _name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         # Python 3.13+ verifies with VERIFY_X509_STRICT: key identifiers and
         # key usage must be present, as in any real certificate.
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                        critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             issuer[1].public_key() if issuer else key.public_key()), critical=False)
         .add_extension(x509.KeyUsage(
             digital_signature=not ca, content_commitment=False, key_encipherment=False,
             data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
             encipher_only=False, decipher_only=False), critical=True))
    if not ca:
        usage = x509.oid.ExtendedKeyUsageOID
        b = b.add_extension(x509.ExtendedKeyUsage(
            [usage.SERVER_AUTH] if server else [usage.CLIENT_AUTH]), critical=False)
    if server:
        b = b.add_extension(x509.SubjectAlternativeName(
            [x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress")
                                                       .ip_address("127.0.0.1"))]),
            critical=False)
    cert = b.sign(issuer[1] if issuer else key, hashes.SHA256())
    return cert, key


def _write(d: Path, stem: str, cert, key) -> Tuple[str, str]:
    c, k = d / f"{stem}.crt", d / f"{stem}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return str(c), str(k)


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> Dict[str, Any]:
    d = tmp_path_factory.mktemp("pki")
    server_ca = _cert("Console CA", ca=True)
    agents_ca = _cert("Agents CA", ca=True)
    other_ca = _cert("Someone else's CA", ca=True)
    out: Dict[str, Any] = {}
    out["server_ca"], _ = _write(d, "server-ca", *server_ca)
    out["agents_ca"], _ = _write(d, "agents-ca", *agents_ca)
    out["server"] = _write(d, "server", *_cert("localhost", server_ca, server=True))
    out["agent"] = _write(d, "laptop", *_cert("laptop-01", agents_ca))
    out["stranger"] = _write(d, "stranger", *_cert("laptop-01", other_ca))
    return out


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Console:
    def __init__(self, tmp_path: Path, env: Dict[str, str], monkeypatch, **store_kw):
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        self.store = ConsoleStore(tmp_path / "console.sqlite3", **store_kw)
        self.port = _free_port()
        tls = tls_options()
        cfg = uvicorn.Config(create_app(self.store, ADMIN), host="127.0.0.1", port=self.port,
                             log_level="warning", **tls)
        self.server = uvicorn.Server(cfg)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 15
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)
        assert self.server.started
        self.url = f"https://localhost:{self.port}"

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
        self.store.close()


@pytest.fixture()
def mtls(tmp_path, monkeypatch, pki):
    cert, key = pki["server"]
    c = Console(tmp_path, {"AEGIS_CONSOLE_TLS_CERT": cert, "AEGIS_CONSOLE_TLS_KEY": key,
                           "AEGIS_CONSOLE_TLS_CLIENT_CA": pki["agents_ca"]}, monkeypatch)
    yield c
    c.stop()


def _alert(i: int = 1) -> Dict[str, Any]:
    return {"alert_id": f"a{i}", "kind": "verdict", "verdict": "High", "file_path": f"/x/{i}"}


def _agent_cfg(c: Console, token: str, pki, client=("agent",), ca=True) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {"console_url": c.url, "console_token": token}
    if ca:
        cfg["console_ca_file"] = pki["server_ca"]
    if client:
        cfg["console_client_cert"], cfg["console_client_key"] = pki[client[0]]
    return cfg


def test_agent_with_certificate_and_token_delivers(mtls, pki):
    token = mtls.store.add_agent("laptop-01")
    C.sender(_agent_cfg(mtls, token, pki))(_alert())
    assert C.send_heartbeat(_agent_cfg(mtls, token, pki))
    (ev,) = mtls.store.events()
    assert ev["agent"] == "laptop-01" and ev["alert"]["file_path"] == "/x/1"


@pytest.mark.parametrize("client", [(), ("stranger",)])
def test_handshake_refuses_a_client_without_an_agents_ca_certificate(mtls, pki, client):
    token = mtls.store.add_agent("laptop-01")
    with pytest.raises(C.ConsoleError) as e:
        C.sender(_agent_cfg(mtls, token, pki, client=client))(_alert())
    assert token not in str(e.value) and e.value.status == 0      # no HTTP answer at all
    assert mtls.store.events() == []


def test_a_certificate_without_a_token_is_still_refused(mtls, pki):
    r = requests.post(mtls.url + "/v1/events", json=_alert(), verify=pki["server_ca"],
                      cert=pki["agent"], timeout=10)
    assert r.status_code == 401


def test_agent_refuses_a_console_it_cannot_verify(mtls, pki):
    token = mtls.store.add_agent("laptop-01")
    with pytest.raises(C.ConsoleError):            # system CAs do not know this console
        C.sender(_agent_cfg(mtls, token, pki, ca=False))(_alert())
    assert mtls.store.events() == []


def test_server_only_tls(tmp_path, monkeypatch, pki):
    cert, key = pki["server"]
    c = Console(tmp_path, {"AEGIS_CONSOLE_TLS_CERT": cert, "AEGIS_CONSOLE_TLS_KEY": key},
                monkeypatch)
    try:
        token = c.store.add_agent("pc")
        C.sender(_agent_cfg(c, token, pki, client=()))(_alert())
        assert len(c.store.events()) == 1
        with pytest.raises(requests.exceptions.SSLError):
            requests.get(c.url + "/health", timeout=10)            # unverified: refused
        assert requests.get(c.url + "/health", verify=pki["server_ca"], timeout=10).ok
    finally:
        c.stop()


def test_tls_options_and_the_bind_rule(tmp_path, pki):
    cert, key = pki["server"]
    assert tls_options({}) == {}
    opts = tls_options({"AEGIS_CONSOLE_TLS_CERT": cert, "AEGIS_CONSOLE_TLS_KEY": key,
                        "AEGIS_CONSOLE_TLS_CLIENT_CA": pki["agents_ca"]})
    assert opts["ssl_cert_reqs"] == ssl.CERT_REQUIRED and opts["ssl_ca_certs"] == pki["agents_ca"]
    for bad in ({"AEGIS_CONSOLE_TLS_CERT": cert},
                {"AEGIS_CONSOLE_TLS_CLIENT_CA": pki["agents_ca"]},
                {"AEGIS_CONSOLE_TLS_CERT": cert, "AEGIS_CONSOLE_TLS_KEY": str(tmp_path / "no")},
                {"AEGIS_CONSOLE_TLS_CERT": cert, "AEGIS_CONSOLE_TLS_KEY": pki["agent"][1]}):
        with pytest.raises(RuntimeError):
            tls_options(bad)
    check_bind("127.0.0.1", {}, False)
    check_bind("0.0.0.0", opts, False)
    check_bind("0.0.0.0", {}, True)
    with pytest.raises(RuntimeError, match="plain HTTP"):
        check_bind("0.0.0.0", {}, False)


def test_serve_refuses_plain_http_off_loopback(tmp_path, monkeypatch, capsys):
    from api.console import main
    monkeypatch.setenv("AEGIS_CONSOLE_ADMIN_TOKEN", ADMIN)
    for k in ("AEGIS_CONSOLE_TLS_CERT", "AEGIS_CONSOLE_TLS_KEY", "AEGIS_CONSOLE_TLS_CLIENT_CA",
              "AEGIS_CONSOLE_ALLOW_PLAIN_HTTP"):
        monkeypatch.delenv(k, raising=False)
    assert main(["--db", str(tmp_path / "c.sqlite3"), "serve", "--host", "0.0.0.0"]) == 2
    assert "plain HTTP" in capsys.readouterr().err


# ------------------------------------------------------------------ auth policy
def _client(tmp_path, monkeypatch, **env):
    from fastapi.testclient import TestClient
    for k, v in env.items():
        monkeypatch.setenv(k, str(v))
    store = ConsoleStore(tmp_path / "c.sqlite3")
    return TestClient(create_app(store, ADMIN)), store


def test_wrong_tokens_do_not_lock_valid_agents_out(tmp_path, monkeypatch):
    client, store = _client(tmp_path, monkeypatch, AEGIS_CONSOLE_AUTH_FAILURES=3)
    token = store.add_agent("pc1")
    for _ in range(3):                         # a stranger behind the same address
        assert client.post("/v1/events", json=_alert(),
                           headers={"Authorization": "Bearer agt_wrong"}).status_code == 401
    r = client.post("/v1/events", json=_alert(9), headers={"Authorization": "Bearer agt_x"})
    assert r.status_code == 429                # unknown tokens: locked
    r = client.post("/v1/events", json=_alert(), headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 201                # the real agent: served
    # the admin's own table is untouched, and agent successes never reset it
    for _ in range(3):
        assert client.get("/v1/agents", headers={"Authorization": "Bearer xxxx"}).status_code \
            == 401
    client.post("/v1/events", json=_alert(2), headers={"Authorization": f"Bearer {token}"})
    assert client.get("/v1/agents",
                      headers={"Authorization": f"Bearer {ADMIN}"}).status_code == 429


def test_each_agent_keeps_only_its_newest_events(tmp_path):
    store = ConsoleStore(tmp_path / "c.sqlite3", max_events_per_agent=3)
    a, b = store.add_agent("a"), store.add_agent("b")
    ida, idb = store.agent_for(a)[0], store.agent_for(b)[0]
    store.add_event(idb, _alert(100))
    for i in range(6):
        store.add_event(ida, _alert(i))
    kept = sorted(e["alert"]["alert_id"] for e in store.events(agent="a"))
    assert kept == ["a3", "a4", "a5"]
    assert [e["alert"]["alert_id"] for e in store.events(agent="b")] == ["a100"]
    unlimited = ConsoleStore(tmp_path / "u.sqlite3")
    t = unlimited.agent_for(unlimited.add_agent("x"))[0]
    for i in range(5):
        unlimited.add_event(t, _alert(i))
    assert len(unlimited.events()) == 5


def test_admin_page_cannot_be_framed(tmp_path, monkeypatch):
    client, _ = _client(tmp_path, monkeypatch)
    r = client.get("/", headers={"Authorization": f"Bearer {ADMIN}"})
    assert r.status_code == 200 and r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_agent_tls_settings_are_validated(tmp_path, pki):
    from engine.validation import validate_config
    base = {"console_url": "https://c.example.org", "console_token": "agt_" + "x" * 40}
    errors, _ = validate_config(dict(base, console_ca_file=str(tmp_path / "none.pem")))
    assert any("CONSOLE_CA_FILE" in e for e in errors)
    errors, _ = validate_config(dict(base, console_client_key=pki["agent"][1]))
    assert any("CONSOLE_CLIENT_KEY is set without" in e for e in errors)
    errors, _ = validate_config(dict(base, console_ca_file=pki["server_ca"],
                                     console_client_cert=pki["agent"][0],
                                     console_client_key=pki["agent"][1]))
    assert not any("CONSOLE" in e for e in errors)
    assert C.tls_kwargs(dict(base, console_ca_file="ca.pem", console_client_cert="c.pem",
                             console_client_key="k.pem")) == {"verify": "ca.pem",
                                                              "cert": ("c.pem", "k.pem")}
    assert C.tls_kwargs(base) == {}
