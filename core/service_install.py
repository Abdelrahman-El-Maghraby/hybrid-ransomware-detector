"""Install Aegis Sentinel's background service as a system service (tamper
protection, owner's request 2026-12-13; docs/TAMPER_PROTECTION.md).

The per-user autostart (`--setup-autostart`) runs the scanner as the logged-in
user, so any process of that user can kill it. `--install-service` instead
registers a system service that runs as root / LocalSystem and runs
`--service-run` (the supervisor in core/tamper.py):

* Linux: /etc/systemd/system/aegis-sentinel.service, Restart=always, RestartSec=1.
* macOS: /Library/LaunchDaemons/com.abdelrahman.aegis-sentinel.plist, KeepAlive.
* Windows: a service in the Service Control Manager (core/winservice.py),
  automatic start, restart on failure (1 s, 1 s, 5 s), and a security
  descriptor that lets only SYSTEM and Administrators stop, change or delete it.

An ordinary user's process can then neither signal the service's processes nor
stop or remove the service. Installing needs administrator / root rights.
"""

from __future__ import annotations

import logging
import os
import plistlib
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("RansomwareScanner")

SERVICE_NAME = "AegisSentinel"                       # Windows service name
SERVICE_DISPLAY = "Aegis Sentinel protection service"
SYSTEMD_UNIT = "aegis-sentinel.service"
SYSTEMD_DIR = Path("/etc/systemd/system")
LAUNCHD_LABEL = "com.abdelrahman.aegis-sentinel"
LAUNCHD_DIR = Path("/Library/LaunchDaemons")


def system_state_dir() -> Path:
    """Where the system service keeps its run markers and the program's
    fingerprint: a folder only root / Administrators can write."""
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "AegisSentinel"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/AegisSentinel")
    return Path("/var/lib/aegis-sentinel")


def prepare_state_dir(path: Path) -> None:
    """Create it with access for root / SYSTEM and Administrators only."""
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        # SYSTEM and Administrators full control, Users read; nothing inherited.
        _run(["icacls", str(path), "/inheritance:r", "/grant:r",
              "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"])
    else:
        os.chmod(path, 0o700)


def is_admin() -> bool:
    if sys.platform == "win32":
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def parse_env(pairs: Sequence[str]) -> Dict[str, str]:
    """--service-env NAME=VALUE items. Names: letters, digits and _; values one line."""
    out: Dict[str, str] = {}
    for item in pairs:
        name, sep, value = item.partition("=")
        name = name.strip()
        if not sep or not name or not all(c.isalnum() or c == "_" for c in name):
            raise ValueError(f"not NAME=VALUE: {item!r}")
        if "\n" in value or "\r" in value or "\x00" in value:
            raise ValueError(f"{name}: the value must be one line")
        out[name] = value
    return out


def service_command(python_exe: str, script_path: str) -> List[str]:
    return [python_exe] + ([script_path] if script_path else []) + ["--service-run"]


# ------------------------------------------------------------------ Linux
def _systemd_quote(arg: str) -> str:
    """One ExecStart word: quoted, with \\, " and % escaped (systemd.service(5))."""
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def systemd_unit(command: Sequence[str], env: Mapping[str, str]) -> str:
    lines = [
        "[Unit]",
        f"Description={SERVICE_DISPLAY}",
        "After=network-online.target",
        "StartLimitIntervalSec=0",
        "",
        "[Service]",
        "Type=simple",
        "ExecStart=" + " ".join(_systemd_quote(a) for a in command),
        "Restart=always",
        "RestartSec=1",
        "KillMode=mixed",
        "TimeoutStopSec=30",
    ]
    for name, value in sorted(env.items()):
        lines.append("Environment=" + _systemd_quote(f"{name}={value}"))
    lines += ["", "[Install]", "WantedBy=multi-user.target", ""]
    return "\n".join(lines)


def _run(cmd: List[str]) -> Tuple[int, str]:
    result = subprocess.run(cmd, capture_output=True, text=True)  # nosec B603
    return result.returncode, (result.stderr or result.stdout or "").strip()[:300]


def _install_systemd(command: Sequence[str], env: Mapping[str, str],
                     unit_dir: Path = SYSTEMD_DIR) -> Tuple[bool, str]:
    if not shutil.which("systemctl"):
        return False, "systemctl not found (this needs systemd)"
    path = unit_dir / SYSTEMD_UNIT
    path.write_text(systemd_unit(command, env), encoding="utf-8")
    os.chmod(path, 0o644)
    for cmd in (["systemctl", "daemon-reload"],
                ["systemctl", "enable", "--now", SYSTEMD_UNIT],
                ["systemctl", "restart", SYSTEMD_UNIT]):
        code, detail = _run(cmd)
        if code != 0:
            return False, f"{' '.join(cmd)}: {detail or code}"
    return True, str(path)


def _remove_systemd(unit_dir: Path = SYSTEMD_DIR) -> Tuple[bool, str]:
    path = unit_dir / SYSTEMD_UNIT
    if not path.exists():
        return True, "not installed"
    _run(["systemctl", "disable", "--now", SYSTEMD_UNIT])
    path.unlink()
    _run(["systemctl", "daemon-reload"])
    return True, f"removed {path}"


# ------------------------------------------------------------------ macOS
def launchd_plist(command: Sequence[str], env: Mapping[str, str], log_file: str) -> bytes:
    body = {"Label": LAUNCHD_LABEL, "ProgramArguments": list(command),
            "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 5,
            "ProcessType": "Interactive", "ExitTimeOut": 30,
            "StandardOutPath": log_file, "StandardErrorPath": log_file}
    if env:
        body["EnvironmentVariables"] = dict(env)
    return plistlib.dumps(body)


def _install_launchd(command: Sequence[str], env: Mapping[str, str], log_file: str,
                     folder: Path = LAUNCHD_DIR) -> Tuple[bool, str]:
    path = folder / f"{LAUNCHD_LABEL}.plist"
    _run(["launchctl", "bootout", f"system/{LAUNCHD_LABEL}"])
    path.write_bytes(launchd_plist(command, env, log_file))
    os.chown(path, 0, 0)
    os.chmod(path, 0o644)
    code, detail = _run(["launchctl", "bootstrap", "system", str(path)])
    if code != 0:
        return False, f"launchctl bootstrap: {detail or code}"
    return True, str(path)


def _remove_launchd(folder: Path = LAUNCHD_DIR) -> Tuple[bool, str]:
    path = folder / f"{LAUNCHD_LABEL}.plist"
    _run(["launchctl", "bootout", f"system/{LAUNCHD_LABEL}"])
    if path.exists():
        path.unlink()
        return True, f"removed {path}"
    return True, "not installed"


# ------------------------------------------------------------------ entry points
def install_service(python_exe: str, script_path: str, env: Mapping[str, str],
                    log_file: str) -> Tuple[bool, str]:
    """Install and start the system service. (ok, detail)."""
    if not is_admin():
        return False, "installing the protection service needs administrator / root rights"
    command = service_command(python_exe, script_path)
    if sys.platform == "win32":
        from core import winservice
        return winservice.install(command, env)
    if sys.platform == "darwin":
        return _install_launchd(command, env, log_file)
    return _install_systemd(command, env)


def remove_service() -> Tuple[bool, str]:
    if not is_admin():
        return False, "removing the protection service needs administrator / root rights"
    if sys.platform == "win32":
        from core import winservice
        return winservice.remove()
    if sys.platform == "darwin":
        return _remove_launchd()
    return _remove_systemd()


def program_paths(script_path: str) -> List[str]:
    """The program file and the folders an attacker could use to swap its code."""
    if not script_path:
        return [sys.executable]
    root = Path(script_path).resolve().parent
    return [script_path, str(root)] + [str(root / d) for d in ("core", "engine", "detectors",
                                                               "rules")]


def windows_unprotected_location(path: str) -> Optional[str]:
    """Windows: a warning when the program is outside Program Files (where only
    administrators can change files by default)."""
    if sys.platform != "win32":
        return None
    roots = [os.environ.get(n, "") for n in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
    resolved = os.path.normcase(os.path.abspath(path))
    if any(r and resolved.startswith(os.path.normcase(os.path.abspath(r)) + os.sep) for r in roots):
        return None
    return (f"{path} is outside Program Files: a user who can write there can change the "
            "service's code. Install the program under Program Files for tamper protection.")
