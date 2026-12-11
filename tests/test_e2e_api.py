"""A3 end-to-end: the REST API (Stage 2 part 2.15), `api.server` started as its
own process on 127.0.0.1 with a test token and a temporary home, and spoken to
over HTTP. See tests/e2e_support.py for the isolation."""

import json
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

import pytest

from tests.e2e_support import ROOT, child_env, free_port, indicators, needs_no_env_file, schema_errors
from tests.test_regression_corpus import EXPECTED, build_corpus

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")
pytestmark = needs_no_env_file

TOKEN = "e2e-" + secrets.token_hex(16)                # generated per run, test-only
NAMES = ["notes.txt", "setup.exe", "parcel.zip", "lure.eml", "clean.docx", "hidden.docx"]


class _Api:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"

    def call(self, method, path, token=None, body=None, headers=None):
        request = urllib.request.Request(self.base + path, data=body, method=method,
                                         headers=dict(headers or {}))
        if token is not None:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.status, response.read(), dict(response.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def partial_upload(self, declared, token=None):
        """Headers announcing a `declared`-byte upload, then only 1 KB of it: the
        status of an answer that comes without the rest of the body."""
        host, port = self.base.rsplit("/", 1)[1].split(":")
        head = ["POST /scan HTTP/1.1", f"Host: {host}:{port}",
                "Content-Type: multipart/form-data; boundary=x",
                f"Content-Length: {declared}", "Connection: close"]
        if token is not None:
            head.append(f"Authorization: Bearer {token}")
        with socket.create_connection((host, int(port)), timeout=30) as conn:
            conn.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + b"A" * 1024)
            reply = conn.recv(4096)                    # times out if the server waits
        return int(reply.split(b" ", 2)[1])

    def scan(self, name, data, token=TOKEN):
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                f"filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self.call("POST", "/scan", token, body,
                         {"Content-Type": f"multipart/form-data; boundary={boundary}"})


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    return build_corpus(tmp_path_factory.mktemp("e2e_api") / "corpus")


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    base = tmp_path_factory.mktemp("e2e_api_home")
    port = free_port()
    env = child_env(base / "home", AEGIS_API_TOKEN=TOKEN, AEGIS_API_HOST="127.0.0.1",
                    AEGIS_API_PORT=str(port), AEGIS_API_MAX_UPLOAD_MB="1",
                    # generous limits: these checks are about the main path, and the
                    # wrong-token probes below must not lock the test client out
                    AEGIS_API_AUTH_FAILURES="1000", AEGIS_API_BURST="1000",
                    AEGIS_API_RATE_PER_MINUTE="6000", AEGIS_API_IP_BURST="1000",
                    AEGIS_API_IP_RATE_PER_MINUTE="6000", CACHE_ENABLED="false",
                    PYTHONPATH=str(ROOT))
    log = open(base / "server.log", "w+", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "api.server"], cwd=base, env=env,
                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    client = _Api(port)
    deadline = time.monotonic() + 120
    while True:
        try:
            if client.call("GET", "/health")[0] == 200:
                break
        except OSError:
            pass
        if proc.poll() is not None or time.monotonic() > deadline:
            proc.kill()
            log.seek(0)
            pytest.fail("the API did not start:\n" + log.read()[-3000:])
        time.sleep(0.5)
    yield client
    proc.terminate()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=30)
    log.close()


def test_health_and_ready_answer_without_a_token(api):
    status, body, _ = api.call("GET", "/health")
    assert status == 200 and json.loads(body) == {"status": "ok"}
    status, body, _ = api.call("GET", "/ready")
    assert status == 200 and json.loads(body) == {"ready": True}
    status, body, _ = api.call("GET", "/ready", TOKEN)
    assert status == 200 and len(json.loads(body)) > 1             # checks and layer states


@pytest.mark.parametrize("path", ["/version", "/schema", "/metrics"])
def test_protected_endpoints_need_the_token(api, path):
    assert api.call("GET", path)[0] == 401
    assert api.call("GET", path, "wrong-token-of-enough-length")[0] == 401
    assert api.call("GET", path, TOKEN)[0] == 200


def test_scan_refuses_a_missing_or_wrong_token_and_an_oversized_upload(api):
    data = b"inert text " * 100
    assert api.scan("a.txt", data, token=None)[0] == 401
    assert api.scan("a.txt", data, token="wrong-token-of-enough-length")[0] == 401
    # Refused before the body is read: 1 KB of a large upload is enough for an
    # answer (part 2.15): a missing or wrong token gets 401, a body over the cap
    # 413, token or not.
    assert api.partial_upload(900_000) == 401
    assert api.partial_upload(900_000, "wrong-token-of-enough-length") == 401
    assert api.partial_upload(3 * 1024 * 1024, TOKEN) == 413
    assert api.partial_upload(3 * 1024 * 1024) == 413
    # Just over 1 MB but under the body cap: the token is checked first; with it,
    # the stored file is over the 1 MB limit.
    assert api.partial_upload(1_100_000) == 401
    status, body, _ = api.scan("big.txt", b"A" * 1_100_000)
    assert status == 413 and b"larger than 1 MB" in body, body[:300]


def test_scans_match_the_corpus_and_the_schema(api, corpus):
    records = []
    for name in NAMES:
        status, body, _ = api.scan(name, (corpus / name).read_bytes())
        assert status == 200, (name, body[:500])
        record = json.loads(body)
        verdict, risk, expected = EXPECTED[name]
        assert (record["verdict"], record["risk_score"], indicators(record)) == (
            verdict, risk, expected), name
        assert record["file_name"] == name and record["file_path"] == name
        assert "aegis_api_" not in body.decode("utf-8", "replace")   # no work-folder path
        records.append(record)
    assert schema_errors(records) == []
