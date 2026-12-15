"""The native installers (tools/make_installer.py, installers/windows) and the
one-command server install (deploy/install.sh), without building the bundle:
a fake folder build stands in for dist/HybridRansomwareDetector. The real
build, install, run and uninstall happen in .github/workflows/installers.yml."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("make_installer", ROOT / "tools" / "make_installer.py")
assert spec and spec.loader
MI = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MI)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX shell and permissions")


def _fake_build(tmp_path: Path) -> Path:
    src = tmp_path / "HybridRansomwareDetector"
    (src / "_internal" / "rules").mkdir(parents=True)
    for prog in MI.PROGRAMS:
        exe = src / prog
        exe.write_text("#!/bin/sh\necho ok\n")
        exe.chmod(0o755)
    (src / "_internal" / "rules" / "a.yar").write_text("rule a { condition: false }\n")
    return src


@pytest.mark.parametrize("version,expected", [
    ("4.9.0", "4.9.0"), ("4.9.0-beta.2", "4.9.0~beta.2"), ("5.0.0-rc1", "5.0.0~rc1")])
def test_versions_map_to_what_dpkg_and_windows_accept(version, expected):
    assert MI.deb_version(version) == expected
    assert MI.numeric_version(version) == version.split("-")[0]


def test_a_version_dpkg_would_refuse_is_rejected():
    with pytest.raises(ValueError):
        MI.deb_version("latest build")


@posix_only
def test_the_package_tree_installs_under_opt_with_launchers_and_a_menu_entry(tmp_path):
    root = MI.stage_deb(_fake_build(tmp_path), tmp_path / "pkg", "4.9.0-beta.2", "amd64",
                        libc="2.35")
    opt = root / "opt" / "aegis-sentinel"
    assert (opt / "hrd-scanner").is_file() and (opt / "_internal" / "rules" / "a.yar").is_file()
    for prog in MI.PROGRAMS:
        launcher = root / "usr" / "bin" / prog
        assert launcher.read_text() == f'#!/bin/sh\nexec /opt/aegis-sentinel/{prog} "$@"\n'
        assert os.stat(launcher).st_mode & 0o777 == 0o755
        assert os.stat(opt / prog).st_mode & 0o777 == 0o755
    assert os.stat(opt / "_internal" / "rules" / "a.yar").st_mode & 0o777 == 0o644
    desktop = (root / "usr/share/applications/aegis-sentinel.desktop").read_text()
    assert "Exec=hrd-scanner-gui" in desktop
    control = (root / "DEBIAN" / "control").read_text()
    fields = dict(line.split(": ", 1) for line in control.splitlines() if not line.startswith(" "))
    assert fields["Package"] == "aegis-sentinel" and fields["Version"] == "4.9.0~beta.2"
    assert fields["Architecture"] == "amd64" and fields["Depends"] == "libc6 (>= 2.35)"
    assert int(fields["Installed-Size"]) >= 1
    assert "@" not in fields["Maintainer"]
    assert (root / "usr/share/doc/aegis-sentinel/copyright").read_text() == (ROOT / "LICENSE").read_text()


def test_a_folder_that_is_not_a_build_is_refused(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit):
        MI.stage_deb(tmp_path / "empty", tmp_path / "pkg", "4.9.0", "amd64")


@pytest.mark.skipif(shutil.which("dpkg-deb") is None, reason="dpkg-deb not installed")
def test_dpkg_deb_builds_a_package_it_can_read_back(tmp_path):
    out = MI.build_deb(_fake_build(tmp_path), tmp_path, "4.9.0")
    info = subprocess.run(["dpkg-deb", "-f", str(out), "Package", "Version"],
                          capture_output=True, text=True, check=True).stdout
    assert "Package: aegis-sentinel" in info and "Version: 4.9.0" in info
    listing = subprocess.run(["dpkg-deb", "-c", str(out)], capture_output=True,
                             text=True, check=True).stdout
    assert "./opt/aegis-sentinel/hrd-scanner" in listing
    assert "root/root" in listing                     # --root-owner-group
    MI.add_checksum(out)
    assert out.name in (tmp_path / "SHA256SUMS").read_text()


def test_the_windows_setup_installs_per_user_and_cleans_its_path_entry():
    iss = MI.ISS.read_text(encoding="utf-8")
    assert "PrivilegesRequired=lowest" in iss                 # no admin needed
    assert "AppId={{6E0F3B52-8C2D-4C55-9C1A-3F7A2D9B4E61}" in iss   # fixed: upgrades in place
    assert "LicenseFile" not in iss                           # no accept page for the user
    assert 'Root: HKCU; Subkey: "Environment"' in iss and "RemoveFromPath" in iss
    for define in ("AppVersion", "SourceDir"):
        assert f"#ifndef {define}" in iss
    names = [d.split("=")[0] for d in MI.iscc_defines(Path("src"), Path("out"), "4.9.0-rc1")]
    assert names == ["/DAppVersion", "/DAppNumericVersion", "/DSourceDir", "/DOutputDir", "/DRepoDir"]
    assert "/DAppNumericVersion=4.9.0" in MI.iscc_defines(Path("s"), Path("o"), "4.9.0-rc1")
    assert "OutputBaseFilename=aegis-sentinel-{#AppVersion}-windows-x86_64-setup" in iss


@posix_only
@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_the_server_install_prepares_secrets_and_tls_once_and_keeps_them(tmp_path):
    env = dict(os.environ, AEGIS_INSTALL_ENV=str(tmp_path / "install.env"),
               AEGIS_SECRETS_DIR=str(tmp_path / "secrets"), AEGIS_TLS_DIR=str(tmp_path / "tls"))
    run = [str(ROOT / "deploy" / "install.sh"), "--hostname", "aegis.test", "--port", "9443",
           "--no-start"]
    first = subprocess.run(run, env=env, capture_output=True, text=True, timeout=120)
    assert first.returncode == 0, first.stderr
    api = (tmp_path / "secrets" / "api_token").read_text()
    intel = (tmp_path / "secrets" / "intel_token").read_text()
    assert len(api.strip()) >= 40 and api != intel and api.strip() not in first.stdout
    assert (tmp_path / "secrets" / "virustotal_api_key").read_bytes() == b""
    assert os.stat(tmp_path / "secrets").st_mode & 0o777 == 0o700
    settings = (tmp_path / "install.env").read_text()
    assert "AEGIS_HTTPS_PORT=9443" in settings and "AEGIS_HOSTNAME=aegis.test" in settings
    assert os.stat(tmp_path / "tls").st_mode & 0o777 == 0o755     # the proxy (uid 10003) opens it
    cert = subprocess.run(["openssl", "x509", "-in", str(tmp_path / "tls" / "cert.pem"),
                           "-noout", "-text"], capture_output=True, text=True, check=True).stdout
    assert "DNS:aegis.test" in cert and "DNS:localhost" in cert

    env2 = dict(env)
    del env2["AEGIS_SECRETS_DIR"], env2["AEGIS_TLS_DIR"]     # remembered in install.env
    again = subprocess.run([str(ROOT / "deploy" / "install.sh"), "--no-start"], env=env2,
                           capture_output=True, text=True, timeout=120)
    assert again.returncode == 0, again.stderr
    assert (tmp_path / "secrets" / "api_token").read_text() == api
    assert "existing certificate" in again.stdout and "all kept" in again.stdout
    kept = (tmp_path / "install.env").read_text()
    assert "AEGIS_HTTPS_PORT=9443" in kept and "AEGIS_HOSTNAME=aegis.test" in kept


@posix_only
def test_purge_without_uninstall_and_bad_options_are_refused(tmp_path):
    env = dict(os.environ, AEGIS_INSTALL_ENV=str(tmp_path / "install.env"))
    for args in (["--purge"], ["--port", "80a"], ["--hostname", "bad name"], ["--nope"]):
        r = subprocess.run([str(ROOT / "deploy" / "install.sh"), *args, "--no-start"], env=env,
                           capture_output=True, text=True, timeout=60)
        assert r.returncode != 0, args
    assert not (tmp_path / "install.env").exists()


def test_build_py_offers_the_installer_step():
    out = subprocess.run([sys.executable, str(ROOT / "build.py"), "--help"],
                         capture_output=True, text=True, timeout=60)
    assert "--installer" in out.stdout
