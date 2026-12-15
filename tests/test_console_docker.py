"""The console in Docker (docker-compose.console.yml, deploy/install-console.sh).
CI (.github/workflows/console-docker.yml) starts it for real; these check the
files and the parts that need no Docker."""

import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from api.console import admin_token_from_env

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = yaml.safe_load((ROOT / "docker-compose.console.yml").read_text())
CONSOLE = COMPOSE["services"]["console"]
SCRIPT = ROOT / "deploy" / "install-console.sh"
posix_only = pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None,
                                reason="POSIX shell script")


def test_admin_token_from_the_environment_or_a_file(tmp_path):
    assert admin_token_from_env({"AEGIS_CONSOLE_ADMIN_TOKEN": "abc"}) == "abc"
    assert admin_token_from_env({}) == ""
    f = tmp_path / "admin_token"
    f.write_text("from-file\nsecond line ignored\n")
    assert admin_token_from_env({"AEGIS_CONSOLE_ADMIN_TOKEN_FILE": str(f)}) == "from-file"


def test_admin_token_both_set_or_unreadable_is_an_error(tmp_path):
    f = tmp_path / "admin_token"
    f.write_text("x\n")
    with pytest.raises(RuntimeError, match="not both"):
        admin_token_from_env({"AEGIS_CONSOLE_ADMIN_TOKEN": "a",
                              "AEGIS_CONSOLE_ADMIN_TOKEN_FILE": str(f)})
    with pytest.raises(RuntimeError, match="cannot read"):
        admin_token_from_env({"AEGIS_CONSOLE_ADMIN_TOKEN_FILE": str(tmp_path / "missing")})


def test_the_console_container_is_hardened_and_runs_as_its_own_user():
    assert CONSOLE["user"] == "10004:10004"
    assert CONSOLE["read_only"] is True and CONSOLE["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in CONSOLE["security_opt"]
    assert CONSOLE["build"]["target"] == "server"
    assert {"mem_limit", "cpus", "pids_limit", "healthcheck"} <= set(CONSOLE)
    assert CONSOLE["command"][:3] == ["python", "-m", "api.console"]


def test_the_admin_token_is_a_secret_file_not_an_environment_value():
    env = CONSOLE["environment"]
    assert "AEGIS_CONSOLE_ADMIN_TOKEN" not in env
    assert env["AEGIS_CONSOLE_ADMIN_TOKEN_FILE"] == "/run/secrets/console_admin_token"
    assert CONSOLE["secrets"] == ["console_admin_token"]
    assert "console_admin_token" in COMPOSE["secrets"]


def test_tls_is_on_and_the_database_is_in_a_volume():
    env = CONSOLE["environment"]
    assert env["AEGIS_CONSOLE_TLS_CERT"].startswith("/etc/aegis-console/tls/")
    assert env["AEGIS_CONSOLE_TLS_KEY"].startswith("/etc/aegis-console/tls/")
    assert "AEGIS_CONSOLE_ALLOW_PLAIN_HTTP" not in env
    assert env["AEGIS_CONSOLE_DB"].startswith("/var/lib/aegis-console/")
    assert any(v.startswith("console-data:/var/lib/aegis-console") for v in CONSOLE["volumes"])
    assert any(v.endswith(":/etc/aegis-console/tls:ro") for v in CONSOLE["volumes"])


def test_the_image_has_the_console_user():
    text = (ROOT / "Dockerfile").read_text()
    assert "useradd -r -M -u 10004 -g console" in text
    assert "chown console:console /var/lib/aegis-console" in text


def test_the_console_install_files_stay_out_of_git_and_the_image():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert {"deploy/console-secrets/", "deploy/console-tls/", "deploy/console.env"} <= set(ignored)
    docker_ignored = (ROOT / ".dockerignore").read_text().splitlines()
    assert "deploy" in docker_ignored                     # the whole folder, a few files re-added
    assert not [p for p in docker_ignored if p.startswith("!deploy/console")]


def _env(tmp_path):
    return dict(os.environ, AEGIS_CONSOLE_INSTALL_ENV=str(tmp_path / "console.env"),
                AEGIS_CONSOLE_SECRETS_DIR=str(tmp_path / "secrets"),
                AEGIS_CONSOLE_TLS_DIR=str(tmp_path / "tls"))


@posix_only
@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_the_console_install_prepares_token_and_tls_once_and_keeps_them(tmp_path):
    env = _env(tmp_path)
    first = subprocess.run([str(SCRIPT), "--hostname", "console.test", "--port", "9766",
                            "--no-start"], env=env, capture_output=True, text=True, timeout=120)
    assert first.returncode == 0, first.stderr
    token = (tmp_path / "secrets" / "admin_token").read_text().strip()
    assert len(token) >= 40 and token not in first.stdout
    assert os.stat(tmp_path / "secrets").st_mode & 0o777 == 0o700
    assert os.stat(tmp_path / "tls").st_mode & 0o777 == 0o755
    settings = (tmp_path / "console.env").read_text()
    assert "AEGIS_CONSOLE_PORT=9766" in settings and "AEGIS_CONSOLE_HOSTNAME=console.test" in settings
    assert "AEGIS_CONSOLE_TLS_CLIENT_CA=\n" in settings
    assert os.stat(tmp_path / "console.env").st_mode & 0o777 == 0o600
    cert = subprocess.run(["openssl", "x509", "-in", str(tmp_path / "tls" / "cert.pem"),
                           "-noout", "-text"], capture_output=True, text=True, check=True).stdout
    assert "DNS:console.test" in cert and "DNS:localhost" in cert and "TLS Web Server" in cert

    ca = tmp_path / "agents-ca.pem"
    ca.write_text((tmp_path / "tls" / "cert.pem").read_text())     # any PEM file will do here
    env2 = dict(env)
    del env2["AEGIS_CONSOLE_SECRETS_DIR"], env2["AEGIS_CONSOLE_TLS_DIR"]   # kept in console.env
    again = subprocess.run([str(SCRIPT), "--client-ca", str(ca), "--no-start"], env=env2,
                           capture_output=True, text=True, timeout=120)
    assert again.returncode == 0, again.stderr
    assert (tmp_path / "secrets" / "admin_token").read_text().strip() == token
    assert "(kept)" in again.stdout and "existing certificate" in again.stdout
    kept = (tmp_path / "console.env").read_text()
    assert "AEGIS_CONSOLE_PORT=9766" in kept and "AEGIS_CONSOLE_HOSTNAME=console.test" in kept
    assert "AEGIS_CONSOLE_TLS_CLIENT_CA=/etc/aegis-console/tls/client-ca.pem" in kept
    assert (tmp_path / "tls" / "client-ca.pem").read_text() == ca.read_text()
    assert "AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS=\n" in kept                 # rule packs off

    key = base64.b64encode(b"k" * 32).decode()
    third = subprocess.run([str(SCRIPT), "--rulepack-key", key, "--no-start"], env=env2,
                           capture_output=True, text=True, timeout=120)
    assert third.returncode == 0, third.stderr
    assert f"AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS={key}\n" in (tmp_path / "console.env").read_text()
    fourth = subprocess.run([str(SCRIPT), "--no-start"], env=env2, capture_output=True,
                            text=True, timeout=120)
    assert fourth.returncode == 0, fourth.stderr
    assert f"AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS={key}\n" in (tmp_path / "console.env").read_text()


@posix_only
def test_console_install_refuses_bad_options(tmp_path):
    env = _env(tmp_path)
    for args in (["--purge"], ["--port", "80a"], ["--hostname", "bad name"],
                 ["--add-agent", "bad name"], ["--client-ca", str(tmp_path / "missing")],
                 ["--rulepack-key", "not a key;"], ["--publish-rulepack", str(tmp_path / "none")],
                 ["--nope"]):
        r = subprocess.run([str(SCRIPT), *args, "--no-start"], env=env, capture_output=True,
                           text=True, timeout=60)
        assert r.returncode != 0, args
    assert not (tmp_path / "console.env").exists()


def test_compose_passes_the_rule_pack_settings():
    text = (ROOT / "docker-compose.console.yml").read_text()
    assert "AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS: ${AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS:-}" in text
    assert "AEGIS_CONSOLE_RULEPACKS_KEEP" in text
