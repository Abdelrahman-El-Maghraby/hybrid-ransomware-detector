"""CR-31: deploy/restore.sh emptied each volume before unpacking its archive and
never tested the archive, so a corrupt backup left the volume empty and the stack
down; deploy/backup.sh wrote the volume archives with the container's umask, so
they were not private; deploy/isolation_check.py appended to the real
allowlist.txt when it could. A stand-in `docker` runs each `docker run` command
on this machine with the volumes as folders under the test's own directory, so
the scripts' own shell runs; nothing reaches a real Docker."""

import os
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt",
                                reason="bash scripts")

FAKE_DOCKER = r'''#!PYTHON
import os, re, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "calls"), "a") as fh:
    fh.write(" ".join(args) + "\n")
if args[:2] == ["image", "inspect"]:
    sys.exit(0)
if args[:2] == ["volume", "ls"]:
    vol = [a.rsplit("=", 1)[1] for a in args if a.startswith("label=com.docker.compose.volume=")]
    print("proj_" + vol[0])
    sys.exit(0)
if args[0] == "compose":
    sys.exit(0)
if args[0] == "run":
    mounts, entry, rest, i = {}, None, [], 1
    while i < len(args):
        a = args[i]
        if a == "-v":
            src, dst = args[i + 1].split(":")[:2]
            if not src.startswith("/"):
                src = os.path.join(os.environ["FAKE_VOLUMES"], src)
            mounts[dst] = src
            i += 2
        elif a == "--entrypoint":
            entry = args[i + 1]
            i += 2
        elif a in ("--network", "--user"):
            i += 2
        elif a == "--rm":
            i += 1
        else:
            rest = args[i + 1:]          # args[i] is the image
            break
    def mapped(text):
        for dst in sorted(mounts, key=len, reverse=True):
            text = re.sub(r"(?<![\w/.])" + re.escape(dst) + r"(?=/|\s|$|\")", mounts[dst], text)
        return text
    os.umask(0o022)                      # a container's usual umask, not the script's
    sys.exit(subprocess.call([entry] + [mapped(a) for a in rest]))
sys.exit(0)
'''


def _setup(tmp_path, script):
    (tmp_path / "deploy").mkdir()
    shutil.copy(ROOT / "deploy" / script, tmp_path / "deploy" / script)
    (tmp_path / ".env").write_text("LOG_FORMAT=json\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(FAKE_DOCKER.replace("PYTHON", sys.executable, 1))
    fake.chmod(0o755)
    volumes = tmp_path / "vols"
    for vol in ("content", "analysis-state", "intel-state"):
        (volumes / f"proj_{vol}").mkdir(parents=True)
        (volumes / f"proj_{vol}" / "old.txt").write_text(f"old {vol}")
    env = {k: v for k, v in os.environ.items() if k != "AEGIS_VERSION"}
    env["PATH"] = f"{bin_dir}{os.pathsep}/usr/bin:/bin"
    env["FAKE_VOLUMES"] = str(volumes)
    return env, volumes, bin_dir / "calls"


def _run(tmp_path, script, env, arg):
    return subprocess.run(["bash", f"deploy/{script}", str(arg)], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=60)


def _archive(path, files):
    path.parent.mkdir(parents=True, exist_ok=True)
    src = path.parent / (path.name + ".src")
    src.mkdir()
    for name, text in files.items():
        (src / name).write_text(text)
    with tarfile.open(path, "w:gz") as tar:
        for name in files:
            tar.add(src / name, arcname=f"./{name}")
    shutil.rmtree(src)


def test_a_corrupt_volume_archive_stops_the_restore_before_anything_changes(tmp_path):
    env, volumes, calls = _setup(tmp_path, "restore.sh")
    backup = tmp_path / "backup"
    _archive(backup / "volumes" / "content.tar.gz", {"rules.yar": "new"})
    (backup / "volumes" / "analysis-state.tar.gz").write_bytes(b"\x1f\x8b not a gzip archive")
    run = _run(tmp_path, "restore.sh", env, backup)
    for vol in ("content", "analysis-state"):
        assert (volumes / f"proj_{vol}" / "old.txt").read_text() == f"old {vol}"
    assert "compose" not in calls.read_text()                 # the stack was not stopped
    assert run.returncode != 0
    assert "analysis-state.tar.gz" in run.stderr


def test_a_corrupt_config_archive_stops_the_restore_before_anything_changes(tmp_path):
    env, volumes, calls = _setup(tmp_path, "restore.sh")
    backup = tmp_path / "backup"
    _archive(backup / "volumes" / "content.tar.gz", {"rules.yar": "new"})
    (backup / "config.tar.gz").write_bytes(b"truncated")
    run = _run(tmp_path, "restore.sh", env, backup)
    assert run.returncode != 0 and "config.tar.gz" in run.stderr
    assert "compose" not in calls.read_text()
    assert (volumes / "proj_content" / "old.txt").exists()


def test_a_good_backup_replaces_the_volume_content(tmp_path):
    env, volumes, calls = _setup(tmp_path, "restore.sh")
    backup = tmp_path / "backup"
    _archive(backup / "volumes" / "content.tar.gz", {"rules.yar": "new", "allowlist.txt": "a"})
    run = _run(tmp_path, "restore.sh", env, backup)
    assert run.returncode == 0, run.stderr
    assert sorted(p.name for p in (volumes / "proj_content").iterdir()) == \
        ["allowlist.txt", "rules.yar"]
    assert (volumes / "proj_analysis-state" / "old.txt").exists()     # no archive: kept


def test_the_volume_archives_are_private(tmp_path):
    env, volumes, calls = _setup(tmp_path, "backup.sh")
    dest = tmp_path / "out"
    run = _run(tmp_path, "backup.sh", env, dest)
    assert run.returncode == 0, run.stderr
    archives = sorted((dest / "volumes").iterdir())
    assert [p.name for p in archives] == ["analysis-state.tar.gz", "content.tar.gz",
                                          "intel-state.tar.gz"]
    for path in archives:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path.name
        with tarfile.open(path) as tar:
            assert "./old.txt" in tar.getnames()


def test_the_isolation_check_never_writes_the_real_allowlist():
    text = (ROOT / "deploy" / "isolation_check.py").read_text(encoding="utf-8")
    assert '"allowlist.txt"), "a"' not in text and "'allowlist.txt'), 'a'" not in text
    assert ".aegis-check-write-test" in text and "os.remove(probe)" in text
