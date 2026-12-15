"""Installing the protection service (core/service_install.py) without installing it.

systemctl, launchctl and icacls are replaced by a recorder, and the unit and
plist go to a temporary folder, so these tests check what would be written and
run on every platform. Nothing here registers or starts a real service."""

import os
import plistlib
import sys
from pathlib import Path

import pytest

from core import service_install as SI


class Runner:
    """Stands in for _run: records each command, answers (code, detail)."""

    def __init__(self, fail=None, detail="unit not found"):
        self.fail = fail or ()
        self.detail = detail
        self.calls = []

    def __call__(self, cmd):
        self.calls.append(cmd)
        return (1, self.detail) if any(word in cmd for word in self.fail) else (0, "")


@pytest.fixture
def runner(monkeypatch):
    r = Runner()
    monkeypatch.setattr(SI, "_run", r)
    return r


@pytest.mark.parametrize("platform, expect", [
    ("darwin", Path("/Library/Application Support/AegisSentinel")),
    ("linux", Path("/var/lib/aegis-sentinel")),
])
def test_state_folder_is_a_system_folder(monkeypatch, platform, expect):
    monkeypatch.setattr(SI.sys, "platform", platform)
    assert SI.system_state_dir() == expect


def test_state_folder_on_windows_is_under_program_data(monkeypatch):
    monkeypatch.setattr(SI.sys, "platform", "win32")
    monkeypatch.setenv("ProgramData", "D:\\Data")
    assert SI.system_state_dir() == Path("D:\\Data") / "AegisSentinel"
    monkeypatch.delenv("ProgramData")
    assert SI.system_state_dir() == Path("C:\\ProgramData") / "AegisSentinel"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_prepare_state_dir_is_private_to_root(tmp_path):
    folder = tmp_path / "a" / "state"
    SI.prepare_state_dir(folder)
    assert folder.is_dir() and (folder.stat().st_mode & 0o777) == 0o700


def test_prepare_state_dir_on_windows_grants_system_and_administrators(tmp_path, monkeypatch,
                                                                         runner):
    monkeypatch.setattr(SI.sys, "platform", "win32")
    SI.prepare_state_dir(tmp_path / "state")
    (cmd,) = runner.calls
    assert cmd[:4] == ["icacls", str(tmp_path / "state"), "/inheritance:r", "/grant:r"]
    assert "*S-1-5-18:(OI)(CI)F" in cmd and "*S-1-5-32-544:(OI)(CI)F" in cmd
    assert "*S-1-5-32-545:(OI)(CI)RX" in cmd                    # users may only read


def test_is_admin_on_windows_asks_shell32(monkeypatch):
    import ctypes

    class Shell:
        def __init__(self, answer):
            self.answer = answer

        def IsUserAnAdmin(self):
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

    monkeypatch.setattr(SI.sys, "platform", "win32")
    for answer, expect in ((1, True), (0, False), (OSError("no shell32"), False)):
        monkeypatch.setattr(ctypes, "windll", type("W", (), {"shell32": Shell(answer)})(),
                            raising=False)
        assert SI.is_admin() is expect


def test_is_admin_elsewhere_means_root(monkeypatch):
    monkeypatch.setattr(SI.sys, "platform", "linux")
    monkeypatch.setattr(SI.os, "geteuid", lambda: 0, raising=False)
    assert SI.is_admin()
    monkeypatch.setattr(SI.os, "geteuid", lambda: 1000, raising=False)
    assert not SI.is_admin()


@pytest.mark.parametrize("item", ["NO_EQUALS", "=x", "BAD-NAME=1", "A B=1",
                                  "A=one\ntwo", "A=one\rtwo", "A=x\x00y"])
def test_parse_env_rejects_what_a_service_file_cannot_hold(item):
    with pytest.raises(ValueError):
        SI.parse_env([item])


def test_parse_env_keeps_values_with_equals_signs():
    assert SI.parse_env([" KEY_1 =a=b", "EMPTY="]) == {"KEY_1": "a=b", "EMPTY": ""}


def test_service_command_without_a_script_runs_the_program_itself():
    assert SI.service_command("C:\\Aegis\\aegis.exe", "") == ["C:\\Aegis\\aegis.exe",
                                                              "--service-run"]


def test_run_returns_the_exit_code_and_the_first_error_text():
    code, detail = SI._run([sys.executable, "-c",
                            "import sys; sys.stderr.write('  oops ' * 100); sys.exit(3)"])
    assert code == 3 and detail.startswith("oops") and len(detail) == 300
    assert SI._run([sys.executable, "-c", "print('done')"]) == (0, "done")


# ------------------------------------------------------------------ Linux
def test_systemd_install_needs_systemctl(tmp_path, monkeypatch, runner):
    monkeypatch.setattr(SI.shutil, "which", lambda name: None)
    assert SI._install_systemd(["/usr/bin/python3", "--service-run"], {}, tmp_path) == \
        (False, "systemctl not found (this needs systemd)")
    assert runner.calls == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("failing", ["daemon-reload", "enable", "restart"])
def test_systemd_install_reports_the_command_that_failed(tmp_path, monkeypatch, failing):
    r = Runner(fail=(failing,))
    monkeypatch.setattr(SI, "_run", r)
    monkeypatch.setattr(SI.shutil, "which", lambda name: "/usr/bin/systemctl")
    ok, detail = SI._install_systemd(["/usr/bin/python3", "--service-run"], {}, tmp_path)
    assert not ok and detail.endswith(": unit not found") and failing in detail
    assert r.calls[-1] == next(c for c in r.calls if failing in c)    # nothing after it


def test_systemd_remove(tmp_path, runner):
    assert SI._remove_systemd(tmp_path) == (True, "not installed")
    assert runner.calls == []
    unit = tmp_path / SI.SYSTEMD_UNIT
    unit.write_text("[Unit]\n", encoding="utf-8")
    assert SI._remove_systemd(tmp_path) == (True, f"removed {unit}")
    assert not unit.exists()
    assert runner.calls == [["systemctl", "disable", "--now", SI.SYSTEMD_UNIT],
                            ["systemctl", "daemon-reload"]]


# ------------------------------------------------------------------ macOS
def test_launchd_install_writes_a_root_owned_plist(tmp_path, monkeypatch, runner):
    owners = []
    monkeypatch.setattr(SI.os, "chown", lambda path, uid, gid: owners.append((path, uid, gid)),
                        raising=False)
    ok, detail = SI._install_launchd(["/usr/bin/python3", "x.py", "--service-run"],
                                     {"A": "1"}, "/var/log/aegis.log", tmp_path)
    path = tmp_path / f"{SI.LAUNCHD_LABEL}.plist"
    assert (ok, detail) == (True, str(path))
    body = plistlib.loads(path.read_bytes())
    assert body["ProgramArguments"] == ["/usr/bin/python3", "x.py", "--service-run"]
    assert body["EnvironmentVariables"] == {"A": "1"} and body["KeepAlive"] is True
    assert owners == [(path, 0, 0)]
    assert runner.calls == [["launchctl", "bootout", f"system/{SI.LAUNCHD_LABEL}"],
                            ["launchctl", "bootstrap", "system", str(path)]]


def test_launchd_install_reports_a_failed_bootstrap(tmp_path, monkeypatch):
    monkeypatch.setattr(SI, "_run", Runner(fail=("bootstrap",), detail="Bootstrap failed: 5"))
    monkeypatch.setattr(SI.os, "chown", lambda *a: None, raising=False)
    assert SI._install_launchd(["/bin/x"], {}, "/tmp/l", tmp_path) == \
        (False, "launchctl bootstrap: Bootstrap failed: 5")


def test_launchd_plist_without_settings_has_no_environment():
    assert "EnvironmentVariables" not in plistlib.loads(SI.launchd_plist(["/bin/x"], {}, "l"))


def test_launchd_remove(tmp_path, runner):
    assert SI._remove_launchd(tmp_path) == (True, "not installed")
    path = tmp_path / f"{SI.LAUNCHD_LABEL}.plist"
    path.write_bytes(b"<plist/>")
    assert SI._remove_launchd(tmp_path) == (True, f"removed {path}")
    assert not path.exists()
    assert runner.calls == [["launchctl", "bootout", f"system/{SI.LAUNCHD_LABEL}"]] * 2


# ------------------------------------------------------------------ entry points
@pytest.mark.parametrize("platform, called", [("win32", "windows"), ("darwin", "launchd"),
                                              ("linux", "systemd")])
def test_install_and_remove_pick_the_service_manager(monkeypatch, platform, called):
    from core import winservice
    seen = []
    monkeypatch.setattr(SI, "is_admin", lambda: True)
    monkeypatch.setattr(SI.sys, "platform", platform)
    monkeypatch.setattr(winservice, "install", lambda cmd, env: seen.append(("windows", cmd))
                        or (True, "w"))
    monkeypatch.setattr(winservice, "remove", lambda: seen.append(("windows", None))
                        or (True, "w"))
    monkeypatch.setattr(SI, "_install_launchd", lambda cmd, env, log: seen.append(
        ("launchd", cmd)) or (True, "l"))
    monkeypatch.setattr(SI, "_remove_launchd", lambda: seen.append(("launchd", None))
                        or (True, "l"))
    monkeypatch.setattr(SI, "_install_systemd", lambda cmd, env: seen.append(
        ("systemd", cmd)) or (True, "s"))
    monkeypatch.setattr(SI, "_remove_systemd", lambda: seen.append(("systemd", None))
                        or (True, "s"))
    assert SI.install_service("py", "s.py", {}, "log")[0]
    assert SI.remove_service()[0]
    assert seen == [(called, ["py", "s.py", "--service-run"]), (called, None)]


def test_remove_refuses_without_admin(monkeypatch):
    monkeypatch.setattr(SI, "is_admin", lambda: False)
    assert SI.remove_service() == (False, "removing the protection service needs "
                                          "administrator / root rights")


def test_program_paths_cover_the_code_folders(tmp_path, monkeypatch):
    script = tmp_path / "RansomwareScanner.py"
    root = str(tmp_path.resolve())
    assert SI.program_paths(str(script)) == [str(script), root] + [
        os.path.join(root, d) for d in ("core", "engine", "detectors", "rules")]
    monkeypatch.setattr(SI.sys, "executable", "/opt/aegis/aegis")
    assert SI.program_paths("") == ["/opt/aegis/aegis"]


def test_windows_location_warning(tmp_path, monkeypatch):
    monkeypatch.setattr(SI.sys, "platform", "linux")
    assert SI.windows_unprotected_location(str(tmp_path)) is None   # a Windows-only check
    monkeypatch.setattr(SI.sys, "platform", "win32")
    program_files = tmp_path / "Program Files"
    monkeypatch.setenv("ProgramFiles", str(program_files))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    monkeypatch.delenv("ProgramW6432", raising=False)
    assert SI.windows_unprotected_location(str(program_files / "Aegis" / "aegis.exe")) is None
    inside_name_only = str(tmp_path / "Program Files Extra" / "aegis.exe")
    warning = SI.windows_unprotected_location(inside_name_only)
    assert warning and warning.startswith(inside_name_only) and "outside Program Files" in warning
