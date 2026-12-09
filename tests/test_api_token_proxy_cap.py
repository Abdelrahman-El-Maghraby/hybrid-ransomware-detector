"""Part 5.4 (A5): refuse an API token that no HTTP client can send, and derive the
proxy's request-body cap from AEGIS_API_MAX_UPLOAD_MB (findings register section 4)."""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.test_scanner_integration import _config

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "proxy-start.sh"
MIB = 1024 * 1024

BAD_TOKENS = [
    "pässwörd-" + "x" * 30,          # non-ASCII: sent as UTF-8, read back as Latin-1
    "token with spaces " + "x" * 20,
    "x" * 31 + "\t",                 # a control character
    "x" * 31 + "\n",                 # a newline left by `echo > secret`
]


# ------------------------------------------------------------------ the tokens
@pytest.mark.parametrize("token", BAD_TOKENS)
def test_the_api_refuses_a_token_a_client_cannot_send(tmp_path, token):
    from api.server import create_app
    with pytest.raises(RuntimeError, match="visible ASCII"):
        create_app(_config(tmp_path), token=token, isolate=False)


@pytest.mark.parametrize("token", BAD_TOKENS)
def test_the_intel_service_refuses_such_a_token_too(token):
    from api.intel import create_intel_app
    with pytest.raises(RuntimeError, match="visible ASCII"):
        create_intel_app(token=token + "y" * 8, service=object())


def test_a_non_ascii_token_could_never_authenticate(tmp_path):
    """Why the refusal: what a client sends as UTF-8 the server reads as Latin-1."""
    sent = "pässwörd".encode()
    assert sent.decode("latin-1").encode() != "pässwörd".encode()


def test_a_url_safe_random_token_is_accepted(tmp_path):
    import secrets

    from api.server import create_app
    create_app(_config(tmp_path), token=secrets.token_urlsafe(32), isolate=False)


# ------------------------------------------------------------------ the proxy cap
def _start(tmp_path, mb):
    """Run deploy/proxy-start.sh with a stand-in `caddy` that prints its cap."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "caddy"
    fake.write_text('#!/bin/sh\necho "cap=$AEGIS_PROXY_MAX_BODY_MIB args=$*"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    env = {"PATH": f"{bin_dir}{os.pathsep}/usr/bin:/bin"}
    if mb is not None:
        env["AEGIS_API_MAX_UPLOAD_MB"] = mb
    return subprocess.run(["/bin/sh", str(SCRIPT)], env=env, capture_output=True, text=True,
                          timeout=10)


@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None,
                    reason="the proxy runs in a Linux container; needs /bin/sh")
@pytest.mark.parametrize("mb, cap", [(None, 51), ("", 51), ("50", 51), ("100", 101),
                                     ("10.5", 11), ("1", 2), (".5", 1), ("50.", 51)])
def test_the_proxy_cap_follows_the_api_upload_limit(tmp_path, mb, cap):
    out = _start(tmp_path, mb)
    assert out.returncode == 0, out.stderr
    assert f"cap={cap} " in out.stdout
    assert "run --config /etc/caddy/Caddyfile --adapter caddyfile" in out.stdout
    from api.server import MULTIPART_OVERHEAD
    api_limit = float(mb or 50) * MIB + MULTIPART_OVERHEAD      # the API reads it the same way
    assert api_limit <= cap * MIB <= api_limit + 2 * MIB         # above, and still tight


@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None,
                    reason="the proxy runs in a Linux container; needs /bin/sh")
@pytest.mark.parametrize("mb", ["fifty", "-5", "5MB", "1.2.3", "0", "0.0", ".", "50 ; id"])
def test_a_bad_upload_limit_stops_the_proxy_with_a_message(tmp_path, mb):
    out = _start(tmp_path, mb)
    assert out.returncode != 0
    assert "AEGIS_API_MAX_UPLOAD_MB" in out.stderr and "cap=" not in out.stdout


def test_the_caddyfile_takes_the_cap_from_the_start_script():
    text = (ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    assert re.search(r"max_size\s+\{\$AEGIS_PROXY_MAX_BODY_MIB:51\}MiB", text)


def test_the_proxy_image_starts_through_the_script():
    docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    proxy = docker.split("AS proxy", 1)[1].split("\nFROM ", 1)[0]
    assert "COPY deploy/proxy-start.sh /usr/local/bin/aegis-proxy-start" in proxy
    assert 'ENTRYPOINT ["/bin/sh", "/usr/local/bin/aegis-proxy-start"]' in proxy


def test_the_start_script_is_in_the_build_context():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "deploy" in lines and "!deploy/proxy-start.sh" in lines


def test_compose_gives_the_proxy_the_same_upload_limit():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
    assert (services["proxy"]["environment"]["AEGIS_API_MAX_UPLOAD_MB"]
            == services["analysis"]["environment"]["AEGIS_API_MAX_UPLOAD_MB"])


def test_kubernetes_gives_the_proxy_the_same_upload_limit():
    docs = list(yaml.safe_load_all((ROOT / "deploy" / "kubernetes" / "base" / "analysis.yaml")
                                   .read_text()))
    pods = [d for d in docs if d and d.get("kind") in ("Deployment", "StatefulSet")]
    containers = pods[0]["spec"]["template"]["spec"]["containers"]
    proxy = next(c for c in containers if c["name"] == "proxy")
    [ref] = [e for e in proxy.get("env", []) if e["name"] == "AEGIS_API_MAX_UPLOAD_MB"]
    key = ref["valueFrom"]["configMapKeyRef"]
    assert key == {"name": "aegis-analysis-config", "key": "AEGIS_API_MAX_UPLOAD_MB"}
