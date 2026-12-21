#!/usr/bin/env python3
"""
Hybrid Ransomware Detection System - command-line entry point.

Scans documents (PDF, Word, Excel, PowerPoint, RTF), ZIP archives and e-mails
(.eml / .msg) for ransomware / malicious behaviour by fusing independent
detection layers through a transparent weighted scoring matrix.

Where things live:
  engine/config.py      version, per-user paths, logging, .env, CONFIG
  engine/scanner.py     RansomwareScanner: runs the pipeline, walks folders,
                        quarantine and canaries
  engine/layers.py      the ordered detection layers (the scan pipeline)
  engine/containers.py  ZIP / e-mail handling: members re-scanned recursively
  engine/external.py    LLM and VirusTotal lookups (cached)
  engine/text.py        text and string extraction
  engine/report.py      text + JSON reports
  detectors/            the individual detection engines
  core/                 quarantine vault, canaries, cache, HTTP helpers
  this file             autostart, shortcuts, hash-DB import and the CLI

Importing this module keeps every name the GUI and older integrations used
(RansomwareScanner, CONFIG, ENGINE_VERSION, the *_AVAILABLE flags, ...).

This tool is for DEFENSIVE and educational use - analysing suspect documents,
never executing or creating malware. No macro or payload is ever run.
"""

import argparse
import csv
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import schedule

# Windows registry module (Windows only); None elsewhere, where autostart is
# disabled gracefully. Any: its names exist only in the Windows type stubs.
try:
    import winreg as _winreg
    winreg: Any = _winreg
except ImportError:
    winreg = None

# Engine: configuration first (creates the app folders, logging, .env), then
# the scanner. Every name below is re-exported for the GUI and older callers.
from core import WATCHDOG_AVAILABLE, CanaryWatcher, QuarantineError
from detectors import (
    DEFUSEDXML_AVAILABLE,
    FUZZY_AVAILABLE,
    MSG_AVAILABLE,
    OLEVBA_AVAILABLE,
    SKLEARN_AVAILABLE,
    YARA_AVAILABLE,
    FuzzyHasher,
    MLClassifier,
)
from detectors.relationship_scanner import defang  # noqa: F401
from engine.config import (  # noqa: F401
    APP_DIR,
    BUNDLED_FUZZY_SIGS,
    BUNDLED_RULES_DIR,
    CONFIG,
    DATA_DIR,
    ENGINE_VERSION,
    ENV_FILE,
    FROZEN,
    KEYSTORE_DIR,
    LOG_FILE,
    QUARANTINE_DIR,
    REPORT_DIR,
    SCRIPT_DIR,
    SUPPORTED_EXTENSIONS,
    USER_HOME,
    VERDICT_RANK,
    _env_bool,
    _env_float,
    init_runtime,
    logger,
)
from engine.metrics import METRICS
from engine.scanner import RansomwareScanner
from engine.text import extract_suspicious_strings  # noqa: F401
from engine.validation import ConfigError, check_config

# ---------------------------------------------------------------------------
# Cross-platform autostart  (run the scanner automatically at login/startup)
# ---------------------------------------------------------------------------

AUTOSTART_LABEL = "com.abdelrahman.ransomwarescanner"   # macOS launchd label
AUTOSTART_NAME = "RansomwareScanner"                     # Windows registry value
SYSTEMD_UNIT = "ransomware-scanner.service"             # Linux systemd unit
CRON_MARKER = "# RansomwareScanner autostart"           # Linux/macOS cron marker


def _resolve_python_and_script() -> Tuple[str, str]:
    """Return (program, script) used to relaunch the scanner.

    From source that is the interpreter plus this file. In a PyInstaller build
    the executable *is* the program, so the script part is empty.
    """
    if FROZEN:
        return sys.executable, ""
    python_exe = sys.executable or "python3"
    script_path = str(Path(__file__).resolve())
    return python_exe, script_path


def _q(script_path: str) -> str:
    """' "script"' when running from source, '' for a frozen executable."""
    return f' "{script_path}"' if script_path else ""


def _systemd_exec(python_exe: str, script_path: str) -> str:
    """The unit's ExecStart line; systemd expands % specifiers, so % is doubled (CR-34)."""
    line = f'"{python_exe}"{_q(script_path)}'.replace("%", "%%")
    return f"ExecStart={line} --background"


def _desktop_exec(python_exe: str, script_path: str) -> str:
    """A .desktop Exec line; % starts a field code there, so it is doubled (CR-34)."""
    line = f'"{python_exe}"{_q(script_path)}'.replace("%", "%%")
    return f"Exec={line} --scan-now"


def _cron_line(python_exe: str, script_path: str) -> str:
    """The @reboot crontab line; cron turns an unescaped % into a newline (CR-34)."""
    line = f'"{python_exe}"{_q(script_path)}'.replace("%", "\\%")
    return f"@reboot {line} --background  {CRON_MARKER}"


def setup_windows_autostart() -> bool:
    """Register the scanner to run at login via the Windows registry (HKCU\\...\\Run)."""
    if winreg is None or os.name != "nt":
        print("ℹ️  Windows autostart is only available on Windows.")
        return False
    try:
        python_exe, script_path = _resolve_python_and_script()
        pythonw = python_exe.replace("python.exe", "pythonw.exe")  # no console window
        command = f'"{pythonw}"{_q(script_path)} --background'
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, AUTOSTART_NAME, 0, winreg.REG_SZ, command)
        logger.info("Added scanner to Windows startup registry.")
        print("✅ Configured to run at Windows login.")
        return True
    except Exception as e:
        logger.error(f"Windows autostart failed: {e}")
        print(f"❌ Windows autostart failed: {e}")
        return False


def setup_macos_autostart() -> bool:
    """Install a launchd LaunchAgent so the scanner runs at login on macOS."""
    try:
        python_exe, script_path = _resolve_python_and_script()
        agents_dir = Path.home() / "Library" / "LaunchAgents"
        agents_dir.mkdir(parents=True, exist_ok=True)
        plist_path = agents_dir / f"{AUTOSTART_LABEL}.plist"
        # L-C5: plistlib escapes the paths ("&", "<" in a home or install folder).
        import plistlib
        args = [str(python_exe)] + ([str(script_path)] if script_path else []) + ["--background"]
        plist_path.write_bytes(plistlib.dumps({
            "Label": AUTOSTART_LABEL, "ProgramArguments": args,
            "RunAtLoad": True, "KeepAlive": True,
            "StandardOutPath": str(LOG_FILE), "StandardErrorPath": str(LOG_FILE)}))
        # Reload the agent (unload first in case it already exists)
        subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True, text=True)
        result = subprocess.run(["launchctl", "load", str(plist_path)], capture_output=True, text=True)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()[:200]
            logger.error(f"launchctl load failed ({result.returncode}): {detail}")
            print(f"❌ macOS autostart: launchctl load failed ({detail or result.returncode}).")
            return False
        logger.info(f"Installed launchd agent at {plist_path}")
        print(f"✅ Configured to run at macOS login (launchd agent: {plist_path}).")
        return True
    except Exception as e:
        logger.error(f"macOS autostart failed: {e}")
        print(f"❌ macOS autostart failed: {e}")
        return False


def _setup_systemd_autostart(python_exe: str, script_path: str) -> bool:
    """Install a systemd *user* service (preferred on modern Linux)."""
    if not shutil.which("systemctl"):
        return False
    try:
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        unit_path = unit_dir / SYSTEMD_UNIT
        unit = f"""[Unit]
Description=Hybrid Ransomware Detection System (background scanner)
After=network-online.target

[Service]
Type=simple
{_systemd_exec(python_exe, script_path)}
Restart=on-failure

[Install]
WantedBy=default.target
"""
        unit_path.write_text(unit)
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True)
        result = subprocess.run(
            ["systemctl", "--user", "enable", "--now", SYSTEMD_UNIT],
            capture_output=True, text=True)
        if result.returncode != 0:
            logger.warning(f"systemctl enable reported: {result.stderr.strip()}")
        logger.info(f"Installed systemd user unit at {unit_path}")
        print(f"✅ Configured to run at Linux login (systemd user unit: {unit_path}).")
        print("   Tip: run 'loginctl enable-linger $USER' to keep it running without an active session.")
        return True
    except Exception as e:
        logger.error(f"systemd autostart failed: {e}")
        return False


def _setup_cron_autostart(python_exe: str, script_path: str) -> bool:
    """Fallback: add a @reboot crontab entry (Linux/macOS without systemd)."""
    if not shutil.which("crontab"):
        return False
    try:
        cron_line = _cron_line(python_exe, script_path)
        existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
        current = existing.stdout if existing.returncode == 0 else ""
        if CRON_MARKER in current:
            print("ℹ️  Cron autostart entry already present.")
            return True
        sep = "\n" if current and not current.endswith("\n") else ""
        new_crontab = current + sep + cron_line + "\n"
        proc = subprocess.run(["crontab", "-"], input=new_crontab, text=True, capture_output=True)
        if proc.returncode != 0:
            logger.error(f"crontab update failed: {proc.stderr.strip()}")
            return False
        logger.info("Added @reboot crontab entry.")
        print("✅ Configured to run at startup via cron (@reboot).")
        return True
    except Exception as e:
        logger.error(f"cron autostart failed: {e}")
        return False


def setup_linux_autostart() -> bool:
    """Configure Linux autostart: systemd user service, falling back to cron."""
    python_exe, script_path = _resolve_python_and_script()
    if _setup_systemd_autostart(python_exe, script_path):
        return True
    print("ℹ️  systemd user service unavailable; falling back to cron.")
    if _setup_cron_autostart(python_exe, script_path):
        return True
    print("❌ Could not configure Linux autostart (neither systemd nor cron available).")
    return False


def setup_autostart() -> bool:
    """Dispatch to the correct autostart implementation for the current OS."""
    system = platform.system()
    if system == "Windows":
        return setup_windows_autostart()
    if system == "Darwin":
        return setup_macos_autostart()
    if system == "Linux":
        return setup_linux_autostart()
    print(f"ℹ️  Autostart is not supported on this platform: {system}")
    return False


def remove_autostart() -> bool:
    """Remove any autostart entry this scanner created on the current OS."""
    system = platform.system()
    try:
        if system == "Windows":
            if winreg is None:
                return False
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_WRITE) as key:
                try:
                    winreg.DeleteValue(key, AUTOSTART_NAME)
                except FileNotFoundError:
                    pass
            print("✅ Removed Windows autostart entry (if it existed).")
            return True

        if system == "Darwin":
            plist_path = Path.home() / "Library" / "LaunchAgents" / f"{AUTOSTART_LABEL}.plist"
            if plist_path.exists():
                subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True, text=True)
                plist_path.unlink()
                print(f"✅ Removed macOS launchd agent: {plist_path}")
            else:
                print("ℹ️  No macOS launchd agent found.")
            return True

        if system == "Linux":
            removed = False
            unit_path = Path.home() / ".config" / "systemd" / "user" / SYSTEMD_UNIT
            if unit_path.exists() and shutil.which("systemctl"):
                subprocess.run(["systemctl", "--user", "disable", "--now", SYSTEMD_UNIT],
                               capture_output=True, text=True)
                unit_path.unlink()
                subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True)
                removed = True
            if shutil.which("crontab"):
                existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
                if existing.returncode == 0 and CRON_MARKER in existing.stdout:
                    filtered = "\n".join(line for line in existing.stdout.splitlines()
                                         if CRON_MARKER not in line)
                    filtered = (filtered + "\n") if filtered.strip() else ""
                    subprocess.run(["crontab", "-"], input=filtered, text=True, capture_output=True)
                    removed = True
            print("✅ Removed Linux autostart entry." if removed else "ℹ️  No Linux autostart entry found.")
            return True
    except Exception as e:
        logger.error(f"Failed to remove autostart: {e}")
        print(f"❌ Failed to remove autostart: {e}")
        return False
    print(f"ℹ️  Autostart removal is not supported on this platform: {system}")
    return False


def create_desktop_shortcut() -> bool:
    """Create a desktop shortcut/launcher (Windows .lnk or Linux .desktop)."""
    system = platform.system()
    python_exe, script_path = _resolve_python_and_script()

    if system == "Windows":
        try:
            import win32com.client
            shell = win32com.client.Dispatch("WScript.Shell")
            desktop = shell.SpecialFolders("Desktop")
            shortcut_path = os.path.join(desktop, "Ransomware Scanner.lnk")
            shortcut = shell.CreateShortCut(shortcut_path)
            shortcut.TargetPath = python_exe
            shortcut.Arguments = f'{_q(script_path).strip()} --scan-now'.strip()
            shortcut.WorkingDirectory = os.path.dirname(script_path or python_exe)
            shortcut.IconLocation = python_exe + ",0"
            shortcut.Description = "Run Ransomware Scanner"
            shortcut.Save()
            print(f"✅ Created desktop shortcut: {shortcut_path}")
            return True
        except Exception as e:
            print(f"❌ Failed to create shortcut: {e}")
            print("Note: install pywin32 for shortcut support:  pip install pywin32")
            return False

    if system == "Linux":
        try:
            desktop_dir = Path.home() / "Desktop"
            desktop_dir.mkdir(parents=True, exist_ok=True)
            launcher = desktop_dir / "ransomware-scanner.desktop"
            launcher.write_text(
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=Ransomware Scanner\n"
                f"{_desktop_exec(python_exe, script_path)}\n"
                "Terminal=true\n"
                "Categories=Utility;Security;\n"
            )
            launcher.chmod(0o755)
            print(f"✅ Created desktop launcher: {launcher}")
            return True
        except Exception as e:
            print(f"❌ Failed to create launcher: {e}")
            return False

    print("ℹ️  Desktop shortcuts are supported on Windows and Linux only.")
    return False


_MD5_RE = re.compile(r"[0-9a-fA-F]{32}")


def import_hash_database(source_path: str, destination_path: Optional[str] = None) -> Dict[str, Any]:
    """Copy a malware-hash CSV into the app data directory and validate its format.

    Shared by the CLI (--import-database) and the GUI so both use one code path.
    Returns a dict:
        ok               True when the copy succeeded and all required columns exist
        error_kind       None | "missing_source" | "exception"
        message          human-readable status
        destination      final path of the database
        entries          number of data rows found
        missing_columns  required columns absent from the header
        refused_rows     data rows without a valid md5Hash (not counted in entries)
    """
    destination_path = destination_path or CONFIG["kaggle_database_path"]
    outcome: Dict[str, Any] = {"ok": False, "error_kind": None, "message": "",
               "destination": destination_path, "entries": 0, "missing_columns": [],
               "refused_rows": 0}

    if not os.path.exists(source_path):
        outcome["error_kind"] = "missing_source"
        outcome["message"] = f"Cannot find database file at {source_path}"
        return outcome

    try:
        # L-C1: check the new file first; the working database is replaced only
        # by a valid one, and atomically.
        with open(source_path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            header = reader.fieldnames or []
            valid = refused = 0
            for row in reader:
                if _MD5_RE.fullmatch((row.get("md5Hash") or "").strip()):
                    valid += 1
                else:
                    refused += 1
        outcome["entries"], outcome["refused_rows"] = valid, refused

        required_columns = ['FileName', 'md5Hash', 'Benign']
        outcome["missing_columns"] = [col for col in required_columns if col not in header]
        if outcome["missing_columns"]:
            outcome["message"] = (f"Missing required columns: "
                                  f"{', '.join(outcome['missing_columns'])}; "
                                  "the current database was kept")
            return outcome
        if not valid:
            # CR-34: a header-only file, or one with no hash, would empty layer 1
            outcome["message"] = (f"The file has no valid md5Hash row ({refused} row(s) "
                                  "refused); the current database was kept")
            return outcome
        tmp = f"{destination_path}.tmp"
        os.makedirs(os.path.dirname(os.path.abspath(destination_path)), exist_ok=True)   # CR-30
        try:
            shutil.copy2(source_path, tmp)
            os.replace(tmp, destination_path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        outcome["ok"] = True
        note = f" {refused} row(s) refused (no valid md5Hash)." if refused else ""
        outcome["message"] = f"Database format validated. Found {valid} entries.{note}"
        logger.info(f"Hash database imported from {source_path} -> {destination_path} "
                    f"({outcome['entries']} entries)")
        return outcome
    except Exception as e:
        outcome["error_kind"] = "exception"
        outcome["message"] = str(e)
        logger.error(f"Error importing database: {e}")
        return outcome


def _allow_file(path: str, note: str, allowlist_path: str) -> None:
    """Append a file's SHA-256 (and a note) to the allowlist."""
    import hashlib

    from core.allowlist import load_allowlist
    if not os.path.isfile(path):
        print(f"Error: file not found: {path}")
        return
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    if digest in load_allowlist(allowlist_path):
        print(f"Already on the allowlist: {digest}")
        return
    os.makedirs(os.path.dirname(allowlist_path) or ".", exist_ok=True)
    clean_note = " ".join((note or os.path.basename(path)).split())
    # a last line without a newline would swallow the new entry (and break the
    # old one): read the last byte in binary mode (text-mode seeks are opaque on Windows)
    newline = ""
    if os.path.isfile(allowlist_path) and os.path.getsize(allowlist_path):
        with open(allowlist_path, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            newline = "" if fh.read(1) == b"\n" else "\n"
    with open(allowlist_path, "a", encoding="utf-8") as fh:
        fh.write(f"{newline}{digest}  # {clean_note}\n")
    print(f"Added to {allowlist_path}: {digest}  # {clean_note}")


def _print_fuzzy_hash(path: str) -> None:
    """Print a file's fuzzy digests so the user can add them to a signature DB.

    This is the intended workflow for growing `fuzzy_signatures.json`: run this
    against a confirmed-malicious sample, then paste the TLSH (and/or ssdeep)
    value into a signature entry with the family name. Matching is then done by
    structural similarity, so polymorphic variants of that family are caught
    without an exact hash.
    """
    if not os.path.exists(path):
        print(f"Error: file not found: {path}")
        return
    if not FUZZY_AVAILABLE:
        print("Fuzzy hashing libraries are not installed.")
        print("Install them with:  pip install python-tlsh ppdeep")
        return

    hasher = FuzzyHasher()
    digests = hasher.hash_file(path)
    print(f"File:   {path}")
    print(f"Size:   {os.path.getsize(path)} bytes")
    print(f"TLSH:   {digests.get('tlsh') or '(unavailable - input too small/uniform)'}")
    print(f"ssdeep: {digests.get('ssdeep') or '(unavailable)'}")
    print()
    print("Add to your fuzzy_signatures.json like:")
    print(json.dumps({
        "family": "Example.Family.Name",
        "tlsh": digests.get("tlsh") or "",
        "ssdeep": digests.get("ssdeep") or "",
        "note": "describe the sample / source here"
    }, indent=2))


def _print_quarantine_list(scanner: "RansomwareScanner") -> None:
    items = scanner.quarantine_vault.list()
    if not items:
        print("The quarantine vault is empty.")
        return
    print(f"{len(items)} item(s) in {scanner.config.get('quarantine_dir')}:")
    for item in items:
        extra = item.get("extra") or {}
        verdict = f"  [{extra.get('verdict')}]" if extra.get("verdict") else ""
        print(f"  {item.get('id')}  {item.get('quarantined_at', '?')}  "
              f"{item.get('original_path', '?')}{verdict}")
        if item.get("reason"):
            print(f"      reason: {item['reason']}")


def _ask_passphrase(confirm: bool) -> str:
    """Passphrase for key backups: HRD_KEY_PASSPHRASE, or asked without echo."""
    env = os.getenv("HRD_KEY_PASSPHRASE")
    if env:
        return env
    import getpass
    phrase = getpass.getpass("Key backup passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != phrase:
        raise QuarantineError("The passphrases did not match.")
    return phrase


def _train_ml_cli(benign_dir: str, malicious_dir: str, out_path: str) -> int:
    """--train-ml: fit the RandomForest on two folders and report honest metrics."""
    from detectors.ml_classifier import collect_files
    for d in (benign_dir, malicious_dir):
        if not Path(d).is_dir():
            print(f"❌ Not a directory: {d}")
            return 2
    if not SKLEARN_AVAILABLE:
        print("❌ Training needs scikit-learn and joblib:  pip install -r requirements-ml.txt")
        return 2
    benign, malicious = collect_files(benign_dir), collect_files(malicious_dir)
    print(f"Extracting features: {len(benign)} benign, {len(malicious)} malicious file(s)...")
    clf = MLClassifier()
    try:
        metrics = clf.train(benign, malicious)
    except ValueError as e:
        print(f"❌ {e}")
        return 2
    clf.save(out_path)
    c = metrics["confusion"]
    print(f"✅ Model saved to {out_path}")
    print(f"   Held-out set ({metrics['holdout_size']} files): "
          f"accuracy {metrics['accuracy']:.1%}, precision {metrics['precision']:.1%}, "
          f"recall {metrics['recall']:.1%}, false-positive rate "
          f"{metrics['false_positive_rate']:.1%}  (tn={c['tn']} fp={c['fp']} "
          f"fn={c['fn']} tp={c['tp']})")
    top = sorted(clf.model_info["feature_importances"].items(),
                 key=lambda kv: kv[1], reverse=True)[:5]
    print("   Most informative features: " + ", ".join(f"{k} ({v:.2f})" for k, v in top))
    print("   Note: metrics are only as representative as the folders you trained on.")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cross-platform ransomware & malicious-document scanner "
                    "(PDF, Office, RTF, ZIP)")
    parser.add_argument("--version", action="version",
                        version=f"hybrid-ransomware-detector {ENGINE_VERSION}")
    parser.add_argument("--capabilities", nargs="?", const="", metavar="FLAVOUR",
                        choices=["", "cli", "gui", "api"],
                        help="Print the state of every detection layer (up / down / disabled) "
                             "as JSON, then exit. With FLAVOUR (cli, gui or api), exit 1 when "
                             "a layer that build flavour requires is not up")
    parser.add_argument("--scan-now", action="store_true",
                        help="Run a scan immediately")
    parser.add_argument("--background", action="store_true",
                        help="Run in the background with scheduled scans and canary checks")
    parser.add_argument("--setup-autostart", action="store_true",
                        help="Run automatically at login/startup (Windows, macOS, or Linux)")
    parser.add_argument("--remove-autostart", action="store_true",
                        help="Remove the autostart entry created on this machine")
    parser.add_argument("--install-service", action="store_true",
                        help="Tamper protection (administrator / root): run the background "
                             "service as a system service that ordinary users cannot stop or "
                             "remove, restarted and alerted on when killed or frozen")
    parser.add_argument("--remove-service", action="store_true",
                        help="Stop and remove the protection service (administrator / root)")
    parser.add_argument("--service-env", metavar="NAME=VALUE", action="append", default=[],
                        help="With --install-service: a setting for the service "
                             "(repeatable), e.g. RUNTIME_GUARD=1")
    parser.add_argument("--service-run", action="store_true",
                        help=argparse.SUPPRESS)       # what the installed service runs
    parser.add_argument("--create-shortcut", action="store_true",
                        help="Create a desktop shortcut/launcher (Windows/Linux)")
    parser.add_argument("--import-database",
                        help="Import a malware-hash CSV database from the given path")
    parser.add_argument("--gui", action="store_true",
                        help="Launch the graphical interface")
    parser.add_argument("--scan-file", metavar="PATH",
                        help="Scan a single file and print its full verdict, then exit")
    parser.add_argument("--fuzzy-hash", metavar="PATH",
                        help="Print a file's TLSH and ssdeep digests (use these to "
                             "populate your fuzzy signature DB), then exit")
    parser.add_argument("--update-rules", metavar="PACK",
                        help="Install a signed rule pack (PACK + PACK.sig), verified against "
                             "RULEPACK_PUBLIC_KEYS, then exit")
    parser.add_argument("--allow-downgrade", action="store_true",
                        help="Refused since 4.7: older content could be a replay; a rollback "
                             "is a signed pack with a newer version (docs/RULE_PACKS.md)")
    parser.add_argument("--jsonl", metavar="FILE",
                        help="Also append each result as one JSON line to FILE (for SIEM ingestion)")
    parser.add_argument("--allow", metavar="PATH",
                        help="Add a known-good file's SHA-256 to the allowlist (it is still "
                             "scanned and reported, but not scored), then exit")
    parser.add_argument("--note", metavar="TEXT", default="",
                        help="Note stored with --allow (who checked it and why)")
    parser.add_argument("--llm-provider", choices=["auto", "ollama", "openai", "none"],
                        help="Override the LLM backend for this run. 'auto' (default) "
                             "prefers a reachable local Ollama for OPSEC and only falls "
                             "back to OpenAI if a key is set; 'none' disables the layer.")
    # --- v4: protection features ------------------------------------------
    parser.add_argument("--deploy-canaries", nargs="*", metavar="DIR",
                        help="Plant canary files in DIR(s): a rapid-containment and "
                             "damage-mitigation tripwire, not kernel-level prevention "
                             "(default: the configured scan directories)")
    parser.add_argument("--verify-canaries", action="store_true",
                        help="Check every canary file now (exit code 2 if tripped)")
    parser.add_argument("--remove-canaries", action="store_true",
                        help="Delete all canary files this tool planted")
    parser.add_argument("--flush-alerts", action="store_true",
                        help="Deliver the alerts waiting in the outbox now (exit code 4 "
                             "while any is still queued)")
    parser.add_argument("--resume-pid", metavar="PID[,PID...]|all", type=_pid_list,
                        help="Resume processes the stop_writers response suspended "
                             "(after you checked they are not ransomware); others are refused")
    parser.add_argument("--unlock-folders", action="store_true",
                        help="Give back the write access the lock_folders response removed")
    parser.add_argument("--unblock-remote", action="store_true",
                        help="Remove the firewall blocks runtime protection put on SMB "
                             "clients that encrypted shared files")
    parser.add_argument("--recover", metavar="DEST",
                        help="Write the last good copy of every file the recovery store "
                             "finds missing or encrypted into the new folder DEST "
                             "(never overwrites)")
    parser.add_argument("--recover-list", action="store_true",
                        help="List the damaged files the recovery store has a copy of")
    parser.add_argument("--recover-under", metavar="DIR", action="append", default=[],
                        help="With --recover / --recover-list / --recover-shadows: only "
                             "files under DIR")
    parser.add_argument("--recover-shadows", metavar="DEST",
                        help="Windows: copy the newest good shadow-copy (VSS) version of "
                             "every missing or encrypted file under --recover-under DIR "
                             "into the new folder DEST (never overwrites, read only)")
    parser.add_argument("--quarantine", metavar="PATH",
                        help="Move a file into the encrypted quarantine vault")
    parser.add_argument("--list-quarantine", action="store_true",
                        help="List the items in the quarantine vault")
    parser.add_argument("--restore", metavar="ID",
                        help="Restore a quarantined item (full id or unique prefix)")
    parser.add_argument("--restore-to", metavar="PATH",
                        help="Destination for --restore (default: original location)")
    parser.add_argument("--export-key", metavar="PATH",
                        help="Back up the quarantine key to PATH, encrypted with a passphrase "
                             "(asked for, or HRD_KEY_PASSPHRASE)")
    parser.add_argument("--import-key", metavar="PATH",
                        help="Install a quarantine key backup (e.g. on a new machine)")
    parser.add_argument("--replace-key", action="store_true",
                        help="With --import-key: replace a DIFFERENT existing key "
                             "(the old one is kept as quarantine.key.bak-<time>)")
    parser.add_argument("--no-cache", action="store_true",
                        help="Don't use or update the VirusTotal/LLM result cache this run")
    parser.add_argument("--clear-cache", action="store_true",
                        help="Delete all cached VirusTotal/LLM results, then exit")
    parser.add_argument("--train-ml", nargs=2, metavar=("BENIGN_DIR", "MALICIOUS_DIR"),
                        help="Train the ML classifier on two labelled folders and save it "
                             "to ML_MODEL_PATH (needs requirements-ml.txt)")
    parser.add_argument("--ml-model-out", metavar="PATH",
                        help="Where --train-ml saves the model (default: ML_MODEL_PATH)")
    parser.add_argument("--scan-imap", action="store_true",
                        help="Scan new messages in the IMAP mailbox (IMAP_HOST, IMAP_USER, "
                             "IMAP_PASSWORD; read-only, TLS only), then exit")
    return parser


def _apply_overrides(args) -> None:
    """Options that change CONFIG for this run only."""
    if args.jsonl:
        CONFIG["jsonl_path"] = args.jsonl

    # An explicit --llm-provider overrides config/env for this process.
    if args.llm_provider:
        CONFIG["llm_provider"] = args.llm_provider
    if args.no_cache:
        CONFIG["cache_enabled"] = False


def _capabilities_command(args) -> bool:
    """--capabilities [FLAVOUR]: what this installation (or packaged build) can run."""
    if args.capabilities is None:
        return False
    from engine.capabilities import (
        external_services,
        flavour_problems,
        layer_states,
        ocr_state,
        production_problems,
    )
    states = layer_states(RansomwareScanner(CONFIG))
    report: Dict = {"engine_version": ENGINE_VERSION, "profile": CONFIG.get("profile", "standard"),
                    "layers": states, "ocr": ocr_state(),
                    "external_services": external_services(states),
                    "production_problems": production_problems(states)}
    problems = flavour_problems(states, args.capabilities) if args.capabilities else []
    if args.capabilities:
        report.update(flavour=args.capabilities, flavour_problems=problems)
    print(json.dumps(report, indent=2))
    sys.exit(1 if problems else 0)


def _standalone_command(args) -> bool:
    """Commands that need no scanner or banner. True when one ran."""
    if args.train_ml:
        sys.exit(_train_ml_cli(args.train_ml[0], args.train_ml[1],
                               args.ml_model_out or CONFIG["ml_model_path"]))

    if args.allow:
        _allow_file(args.allow, args.note, CONFIG["allowlist_path"])
        return True

    if args.flush_alerts:
        sys.exit(flush_alerts(CONFIG))

    if args.update_rules:
        from core.rulepack import RulePackError, install_pack
        try:
            info = install_pack(args.update_rules, CONFIG["data_dir"], CONFIG["rulepack_public_keys"],
                                ENGINE_VERSION, allow_downgrade=args.allow_downgrade)
        except (RulePackError, OSError, ValueError) as e:
            print(f"❌ Rule pack rejected: {e}")
            sys.exit(1)
        print(f"✅ Rule pack {info['version']} installed ({info['files']} file(s)); "
              "used from the next scan.")
        return True

    # --fuzzy-hash is a standalone utility: it needs no DB, no API keys, no banner.
    if args.fuzzy_hash:
        _print_fuzzy_hash(args.fuzzy_hash)
        return True

    if args.gui:
        try:
            import gui
        except ImportError as e:
            print("The GUI needs the 'customtkinter' package. Install it with:")
            print("    pip install customtkinter")
            print(f"Details: {e}")
            return True
        gui.main()
        return True
    return False


def _is_utility_mode(args) -> bool:
    """A one-off maintenance command (no banner, no API-key warning)."""
    return bool(args.background or args.setup_autostart or args.remove_autostart
                    or args.install_service or args.remove_service or args.service_run
                    or args.create_shortcut or args.import_database
                    or args.deploy_canaries is not None or args.verify_canaries
                    or args.remove_canaries or args.quarantine or args.list_quarantine
                    or args.restore or args.clear_cache or args.export_key
                    or args.import_key or args.resume_pid or args.unlock_folders
                    or args.unblock_remote
                    or args.recover or args.recover_list or args.recover_shadows)


def _print_banner() -> None:
    print("=" * 56)
    print("  HYBRID RANSOMWARE DETECTION SYSTEM  v" + ENGINE_VERSION)
    print("  Multi-layer document & archive scanner")
    print("=" * 56)
    print(f"Platform:          {platform.system()} ({platform.machine()})")
    print(f"App directory:     {APP_DIR}")
    print(f"Log file:          {LOG_FILE}")
    print(f"Report directory:  {CONFIG['report_directory']}")
    print(f"Database path:     {CONFIG['kaggle_database_path']}")
    print("-" * 56)
    print("Detection layers:")
    print("  Cryptographic hashes ....... enabled")
    print("  Local hash database ........ enabled")
    print(f"  Fuzzy hashing (TLSH/ssdeep)  {'enabled' if FUZZY_AVAILABLE else 'unavailable (pip install python-tlsh ppdeep)'}")
    print(f"  VBA/XLM macro analysis ..... {'enabled' if OLEVBA_AVAILABLE else 'unavailable (pip install oletools)'}")
    print(f"  YARA structural rules ...... {'enabled' if YARA_AVAILABLE else 'unavailable (pip install yara-python)'}")
    print("  File integrity heuristics .. enabled")
    print(f"  Hidden content / injection . {'enabled' if DEFUSEDXML_AVAILABLE else 'PDF only (pip install defusedxml)'}")
    print(f"  Office external links ...... {'enabled' if DEFUSEDXML_AVAILABLE else 'RTF only (pip install defusedxml)'}")
    print("  ZIP archive inspection ..... enabled")
    print(f"  E-mail (.eml/.msg) ......... {'enabled' if MSG_AVAILABLE else '.eml only (pip install oletools)'}")
    _ml_model = Path(CONFIG.get("ml_model_path", ""))
    print("  ML classifier .............. " + (
        "disabled (ML_ENABLED=0)" if not CONFIG.get("ml_enabled", True) else
        f"trained model ({_ml_model.name})" if _ml_model.is_file() and SKLEARN_AVAILABLE
        else "rule engine (no trained model)"))
    print(f"  LLM semantic analysis ...... provider='{CONFIG.get('llm_provider', 'auto')}'")
    print(f"  VirusTotal reputation ...... {'key set' if CONFIG.get('virustotal_api_key') else 'no key (layer skipped)'}")
    print("=" * 56)


def _setup_command(args) -> bool:
    """Autostart, protection service, shortcut and database import. True when one ran."""
    if args.setup_autostart:
        setup_autostart()
        return True

    if args.install_service or args.remove_service:
        _service_setup(args)
        return True

    if args.service_run:
        _run_service()
        return True

    if args.remove_autostart:
        remove_autostart()
        return True

    if args.create_shortcut:
        create_desktop_shortcut()
        return True

    if args.import_database:
        outcome = import_hash_database(args.import_database)
        if outcome["error_kind"] == "missing_source":
            print(f"Error: Cannot find database file at {args.import_database}")
            sys.exit(EXIT_INPUT_ERROR)
        if outcome["error_kind"] == "exception":
            print(f"❌ Error importing database: {outcome['message']}")
            sys.exit(EXIT_INPUT_ERROR)
        if outcome["missing_columns"]:                     # L-C1: nothing was replaced
            print(f"❌ Not imported: missing required columns: "
                  f"{', '.join(outcome['missing_columns'])}. The current database was kept.")
            sys.exit(EXIT_INPUT_ERROR)
        if not outcome["ok"]:                              # CR-34: no row with a valid hash
            print(f"❌ Not imported: {outcome['message']}")
            sys.exit(EXIT_INPUT_ERROR)
        print(f"✅ Successfully imported database from {args.import_database}")
        print(f"   Database saved to {outcome['destination']}")
        print(f"✅ {outcome['message']}")
        return True
    return False


def _pid_list(text: str) -> str:
    """argparse type for --resume-pid: "all" or comma-separated numbers (CR-34)."""
    raw = text.strip()
    if raw.lower() != "all":
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if not parts or not all(p.isascii() and p.isdigit() for p in parts):
            raise argparse.ArgumentTypeError(
                f"expected PID[,PID...] or all, got {text!r}")
    return raw


def _release_containment(args) -> None:
    """--resume-pid / --unlock-folders / --unblock-remote: undo containment actions."""
    import getpass

    from core.containment import resume_recorded, unlock_folders
    failed = False
    who = getpass.getuser()
    state_file = Path(CONFIG["containment_state_file"])
    raw = (args.resume_pid or "").strip()
    if raw:
        pids = None if raw.lower() == "all" else [int(p) for p in raw.split(",") if p.strip()]
        resumed, problems = resume_recorded(state_file, pids, who=who)
        for pid in resumed:
            print(f"✅ Resumed pid {pid}.")
        for p in problems:
            failed = True
            print(f"❌ {p}")
    if args.unlock_folders:
        restored, problems = unlock_folders(state_file)
        logger.warning("UNLOCKED %d file(s) / folder(s) locked by the tripwire, by %s",
                       restored, who, extra={"event": "containment_unlock"})
        print(f"✅ Write access restored on {restored} file(s) / folder(s).")
        for p in problems:
            failed = True
            print(f"❌ {p}")
    if args.unblock_remote:
        from core.remote_sessions import unblock_recorded
        done, problems = unblock_recorded(state_file)
        logger.warning("UNBLOCKED %d SMB client address(es) blocked by runtime protection, by %s",
                       len(done), who, extra={"event": "remote_unblock"})
        for client in done:
            print(f"✅ Unblocked {client}.")
        if not done and not problems:
            print("No remote client is blocked.")
        for p in problems:
            failed = True
            print(f"❌ {p}")
    if failed:
        sys.exit(1)


def _recover_files(args) -> None:
    """--recover DEST / --recover-list: bring back files from the recovery store."""
    from core.recovery import iter_damaged_text, recovery_dir, store_from_config
    if not (recovery_dir(CONFIG) / "index.sqlite3").is_file():
        print("The recovery store is empty (RECOVERY_STORE with RUNTIME_GUARD fills it).")
        sys.exit(1)
    store = store_from_config(CONFIG)
    try:
        items = store.damaged(args.recover_under)
        if not items:
            print("No missing or encrypted-looking file has a copy in the recovery store.")
            return
        print(f"{len(items)} damaged file(s) with a copy:")
        for line in iter_damaged_text(items):
            print(line)
        if args.recover:
            dest = Path(args.recover).expanduser()
            if dest.exists() and any(dest.iterdir()):
                print(f"❌ {dest} is not empty; give a new folder (nothing is overwritten).")
                sys.exit(1)
            result = store.restore(items, dest)
            logger.warning("RECOVERED %d file(s) into %s", len(result["restored"]), dest,
                           extra={"event": "recovery_restore"})
            print(f"✅ Restored {len(result['restored'])} file(s) into {dest}. "
                  "Check them, then move them back yourself.")
            for problem in result["failed"]:
                print(f"❌ {problem}")
            if result["failed"]:
                sys.exit(1)
    finally:
        store.close()


def _recover_from_shadows(args) -> None:
    """--recover-shadows DEST --recover-under DIR: good copies from VSS shadow copies."""
    from core import shadow_copies as V
    if not args.recover_under:
        print("❌ --recover-shadows needs --recover-under DIR (the folder to bring back).")
        sys.exit(1)
    dest = Path(args.recover_shadows).expanduser()
    if dest.exists() and any(dest.iterdir()):
        print(f"❌ {dest} is not empty; give a new folder (nothing is overwritten).")
        sys.exit(1)
    try:
        shadows = V.list_shadows()
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"❌ Could not list shadow copies: {e}")
        sys.exit(1)
    if not shadows:
        print("No shadow copies on this machine (Windows only; ransomware often deletes them).")
        sys.exit(1)
    failed = False
    for folder in args.recover_under:
        mount, volume = V.volume_of(folder)
        if not mount:
            print(f"❌ {folder}: volume not found")
            failed = True
            continue
        items = V.plan(folder, shadows, mount, volume)
        print(f"{folder}: {len(items)} damaged file(s) with a good shadow copy")
        for live, _copy, reason in items[:200]:
            print(f"  {reason:9} {live}")
        result = V.restore(items, dest)
        logger.warning("RECOVERED %d file(s) from shadow copies into %s",
                       len(result["restored"]), dest, extra={"event": "recovery_restore"})
        print(f"✅ Restored {len(result['restored'])} file(s) into {dest}. "
              "Check them, then move them back yourself.")
        for line in result["failed"]:
            print(f"❌ {line}")
        for line in result["too_large"]:
            print(f"⚠️ too large, not copied: {line}")
        failed = failed or bool(result["failed"])
    if failed:
        sys.exit(1)


def _protection_command(args, scanner) -> bool:
    """Cache, canaries, key backup and quarantine. True when one ran."""
    # --- protection utilities -------------------------------------------------
    if args.clear_cache:
        removed = scanner.cache.clear() if scanner.cache is not None else 0
        print(f"✅ Cleared {removed} cached result(s).")
        return True

    if args.deploy_canaries is not None:
        targets = args.deploy_canaries or scanner.scan_dirs
        created = scanner.deploy_canaries(targets)
        for entry in created:
            print(f"✅ Canary planted: {entry['path']}")
        total = len(scanner.canaries.entries())
        print(f"{len(created)} new canary file(s); {total} registered in total.")
        print("The background mode (--background) checks them every "
              f"{CONFIG['canary_check_minutes']} minute(s).")
        return True

    if args.verify_canaries:
        report = scanner.check_canaries(notify=False)
        print(report.summary())
        for f in report.findings:
            print(f"  [{f.status}] {f.path}\n      {f.evidence}")
        sys.exit(2 if report.triggered else 0)

    if args.remove_canaries:
        removal = scanner.canaries.remove_report()      # CR-15: kept and renamed named
        print(("✅ " if not (removal.kept or removal.renamed) else "⚠️  ") + removal.summary())
        return True

    if args.resume_pid or args.unlock_folders or args.unblock_remote:
        _release_containment(args)
        return True

    if args.recover or args.recover_list or args.recover_shadows:
        (_recover_from_shadows if args.recover_shadows else _recover_files)(args)
        return True

    if args.export_key or args.import_key:
        try:
            vault = scanner.quarantine_vault
            if args.export_key:
                phrase = _ask_passphrase(confirm=True)
                dest = vault.export_key(args.export_key, phrase)
                print(f"✅ Quarantine key backed up to {dest}")
                print(f"   fingerprint {vault.key_fingerprint()} - keep the file and the "
                      "passphrase in separate places.")
            if args.import_key:
                status = vault.import_key(args.import_key, _ask_passphrase(confirm=False),
                                          replace=args.replace_key)
                print(f"✅ Quarantine key {status.replace('-', ' ')} "
                      f"(fingerprint {vault.key_fingerprint()}).")
        except (QuarantineError, OSError) as e:
            print(f"❌ {e}")
            sys.exit(1)
        return True

    if args.quarantine or args.list_quarantine or args.restore:
        try:
            if args.quarantine:
                meta = scanner.quarantine_file(args.quarantine, reason="manual (CLI)")
                print(f"✅ Quarantined {meta['original_path']}")
                print(f"   vault id: {meta['id']}   (restore with --restore {meta['id']})")
                if not meta["original_removed"]:
                    print("⚠️  The original could not be deleted (file in use?). Delete it manually.")
            if args.restore:
                dest = scanner.quarantine_vault.restore(args.restore, destination=args.restore_to)
                print(f"✅ Restored to {dest}")
            if args.list_quarantine:
                _print_quarantine_list(scanner)
        except QuarantineError as e:
            print(f"❌ {e}")
            sys.exit(1)
        return True
    return False


def _mailbox_command(args, scanner) -> bool:
    """--scan-imap: one pass over the mailbox. True when it ran."""
    if not args.scan_imap:
        return False
    from core.mailbox import MailboxError
    try:
        report, run = scanner.scan_mailbox()
    except MailboxError as e:
        print(f"❌ {e}")
        sys.exit(1)
    print(report)
    if run.skipped_too_large:
        print(f"⚠️  {len(run.skipped_too_large)} message(s) over IMAP_MAX_MB were not scanned "
              f"(UIDs {', '.join(map(str, run.skipped_too_large[:10]))}).")
    if run.fetch_failed:
        print(f"⚠️  {len(run.fetch_failed)} message(s) could not be fetched from the server "
              f"and were not scanned (UIDs {', '.join(map(str, run.fetch_failed[:10]))}).")
    if run.more_waiting:
        print("⚠️  More new messages are waiting; run --scan-imap again.")
    if run.not_scanned:
        _isolation_error(run.not_scanned)
        print("   They were not marked as seen and are fetched again on the next run.",
              file=sys.stderr)
        sys.exit(EXIT_ISOLATION_UNAVAILABLE)
    return True


EXIT_INPUT_ERROR = 1            # L-C2: a missing file or a database that was not imported
EXIT_ISOLATION_UNAVAILABLE = 3
EXIT_INCOMPLETE = 4             # CR-1, CR-17: not everything scanned or delivered


def _outcome_problems(outcome) -> list:
    """CR-1 and CR-17: what the scan did not cover or deliver, one line each."""
    outcome = outcome or {}
    lines = []
    folders = outcome.get("folders_not_read") or []
    if folders:
        lines.append(f"{len(folders)} folder(s) could not be read; their files were not "
                     "scanned (listed in the report)")
    if outcome.get("failed_scans"):
        lines.append(f"{outcome['failed_scans']} file scan(s) failed; their findings were "
                     "not assessed (listed in the report)")
    if outcome.get("jsonl_error"):
        lines.append(f"the JSON Lines output was not written ({outcome['jsonl_error']})")
    if outcome.get("alerts_undelivered"):
        lines.append(f"{outcome['alerts_undelivered']} alert(s) not delivered yet; the "
                     "background service, the next scan or --flush-alerts retries them")
    return lines


def _report_outcome(outcome) -> bool:
    """Print what was not covered or delivered; True when anything was."""
    problems = _outcome_problems(outcome)
    if problems:
        print(f"⚠️  The scan was not complete or not fully delivered (exit code "
              f"{EXIT_INCOMPLETE}):", file=sys.stderr)
        for line in problems:
            print(f"   - {line}", file=sys.stderr)
    return bool(problems)


def flush_alerts(config) -> int:
    """--flush-alerts (CR-17): deliver what the outbox holds, once. 0 when nothing
    is left, EXIT_INCOMPLETE while any alert is still queued or one expired."""
    from core.outbox import outbox_for, senders_for
    box = outbox_for(config)
    counts = box.flush(senders_for(config))
    left = int(box.status().get("pending", 0))
    print(f"Alert outbox: {counts.get('sent', 0)} alert(s) sent, {left} alert(s) still "
          f"queued, {counts.get('expired', 0)} expired (not delivered within the maximum age).")
    return EXIT_INCOMPLETE if left or counts.get("expired") else 0


def _isolation_error(count: int) -> None:
    """The CLI side of failing closed (D-E): say why files were not scanned."""
    print(f"❌ Isolated scan workers could not start: {count} file(s) were not scanned. "
          "No file was scanned in the main process. See the log for the cause.",
          file=sys.stderr)


def _pause(prompt: str) -> None:
    """Wait for Enter in an interactive terminal. Without one (cron, a service
    manager, a SIEM job) or when input is closed, carry on at once, so the exit
    code still says whether every file was scanned. Ctrl-C still interrupts."""
    stdin = sys.stdin
    if stdin is None or not stdin.isatty():
        return
    try:
        input(prompt)
    except EOFError:
        print()


def _scan_or_schedule(args, scanner) -> None:
    """--scan-file, --scan-now and the scheduled background loop."""
    # --scan-file: analyse exactly one file (in an isolated worker), print its
    # verdict, and exit.
    if args.scan_file:
        if not os.path.exists(args.scan_file):
            print(f"Error: file not found: {args.scan_file}")
            sys.exit(EXIT_INPUT_ERROR)
        result = scanner.scan_one(args.scan_file)
        from core.outputs import deliver
        from engine.completeness import scan_outcome
        try:
            print(scanner.generate_report([result]))
        finally:              # M17: alerts and the exit status even when the report fails
            delivered = deliver([result], getattr(scanner, "config", None) or CONFIG)
            if scanner.last_not_scanned:
                _isolation_error(scanner.last_not_scanned)
                sys.exit(EXIT_ISOLATION_UNAVAILABLE)
            if _report_outcome(scan_outcome([result], None, delivered)):
                sys.exit(EXIT_INCOMPLETE)
        return

    if args.scan_now:
        print("Starting scan. This may take some time depending on the number of files...")
        report = scanner.run_scan()
        print("\n" + "=" * 56)
        print(report)
        print("=" * 56)
        print(f"\nDetailed reports saved to: {CONFIG['report_directory']}")
        unscanned = scanner.last_not_scanned
        if unscanned:
            _isolation_error(unscanned)
        incomplete = _report_outcome(getattr(scanner, "last_outcome", None))
        if not args.background:
            _pause("\nPress Enter to exit...")
            if unscanned:
                sys.exit(EXIT_ISOLATION_UNAVAILABLE)
            if incomplete:
                sys.exit(EXIT_INCOMPLETE)

    if args.background or not args.scan_now:
        if not os.path.exists(CONFIG['kaggle_database_path']):
            print(f"⚠️  Malware-hash database not found at {CONFIG['kaggle_database_path']}")
            print("   Import one with the --import-database option, e.g.:")
            print(f"   python {Path(__file__).name} --import-database /path/to/your/dataset.csv")
            if not args.background:
                _pause("\nPress Enter to continue anyway...")

        watcher = CanaryWatcher(
            scanner.canaries, lambda: scanner.check_canaries(touched=watcher.take_touched()))
        _schedule_background_jobs(scanner, watcher, CONFIG)
        service_jobs = _ServiceJobThread()          # I-4: short jobs keep their cadence
        service_jobs.start()
        canary_jobs = _ServiceJobThread(CANARY_JOBS, name="aegis-canary-jobs")   # RV-C1
        canary_jobs.start()
        from core.folder_watch import monitor_from_config
        monitor = monitor_from_config(scanner, CONFIG)      # WATCH_DIRS (desktop, F1)
        if monitor is not None:
            monitor.start()
        watchers = [w for w in (monitor, *_start_runtime_guards()) if w is not None]

        previous = _stop_on_sigterm()
        tamper = _start_worker_tamper()
        try:
            if not args.scan_now:
                _guarded("scan", scanner.run_scan)()
            _run_background_loop()
        except KeyboardInterrupt:
            logger.info("Scanner stopped by user.")
        except _ServiceStop:
            logger.info("Scanner stopped by the service manager (SIGTERM).")
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
            service_jobs.stop()
            canary_jobs.stop()
            watcher.stop()
            for w in watchers:
                w.stop()
            _stop_worker_tamper(tamper)


def _start_runtime_guards():
    """RUNTIME_GUARD (desktop only): the running guards (the main one and, on
    Windows with REMOTE_GUARD, the SMB-session one); empty when off."""
    if not CONFIG.get("runtime_guard"):
        return []
    from core.runtime_guard import guard_from_config, remote_guard_from_config
    out = []
    for make in (guard_from_config, remote_guard_from_config):
        guard = make(CONFIG)
        if guard is not None and guard.start():
            out.append(guard)
    return out


# ---------------------------------------------------------------------------
# Tamper protection (core/tamper.py, core/service_install.py)
# ---------------------------------------------------------------------------

FINGERPRINT_FILE = "service_fingerprint.json"


def _service_state_dir() -> Path:
    return Path(CONFIG.get("service_state_dir") or DATA_DIR)


def _own_fingerprint() -> Dict[str, str]:
    from core.tamper import program_fingerprint
    if FROZEN:
        import hashlib
        try:
            return {Path(sys.executable).name: hashlib.sha256(
                Path(sys.executable).read_bytes()).hexdigest()}
        except OSError:
            return {}
    return program_fingerprint(Path(__file__).resolve().parent)


def _service_setup(args) -> None:
    """--install-service / --remove-service."""
    from core import service_install
    if args.remove_service:
        ok, detail = service_install.remove_service()
        print(("✅ Protection service: " if ok else "❌ Protection service: ") + detail)
        if not ok:
            sys.exit(EXIT_INPUT_ERROR)
        return
    try:
        env = service_install.parse_env(args.service_env)
    except ValueError as e:
        print(f"❌ --service-env: {e}")
        sys.exit(EXIT_INPUT_ERROR)
    if not service_install.is_admin():
        print("❌ Installing the protection service needs administrator / root rights.")
        sys.exit(EXIT_INPUT_ERROR)
    python_exe, script_path = _resolve_python_and_script()
    state = Path(env.get("SERVICE_STATE_DIR") or service_install.system_state_dir())
    service_install.prepare_state_dir(state)
    env["SERVICE_STATE_DIR"] = str(state)
    (state / FINGERPRINT_FILE).write_text(json.dumps(_own_fingerprint(), sort_keys=True),
                                          encoding="utf-8")
    from core.tamper import writable_by_others
    for warning in ([f"{p} can be changed by a non-root user, who could then change the "
                     "service's code. Install the program in a folder owned by root."
                     for p in writable_by_others(service_install.program_paths(script_path))]
                    + [w for w in [service_install.windows_unprotected_location(
                        script_path or sys.executable)] if w]):
        print(f"⚠️  {warning}")
    ok, detail = service_install.install_service(python_exe, script_path, env, str(LOG_FILE))
    if not ok:
        print(f"❌ Protection service not installed: {detail}")
        sys.exit(EXIT_INPUT_ERROR)
    print(f"✅ Protection service installed and started: {detail}")
    print("   Ordinary users cannot stop or remove it; it restarts when killed and alerts.")
    print("   Remove the per-user autostart (--remove-autostart) so only one copy runs.")


def _check_own_files(alert) -> None:
    """Alert when the program's files differ from the fingerprint taken at
    --install-service (code swapped, deleted or added)."""
    from core.tamper import compare_fingerprints
    path = _service_state_dir() / FINGERPRINT_FILE
    try:
        baseline = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    diff = compare_fingerprints(baseline, _own_fingerprint())
    if any(diff.values()):
        alert("integrity_changed", {k: ", ".join(v[:5]) for k, v in diff.items() if v})


def _linux_shutting_down() -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        result = subprocess.run(["systemctl", "is-system-running"], capture_output=True,
                                text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.stdout.strip() == "stopping"


def _make_supervisor():
    from core.tamper import Supervisor, make_alerter
    alert = make_alerter(CONFIG)
    _check_own_files(alert)
    python_exe, script_path = _resolve_python_and_script()
    command = [python_exe] + ([script_path] if script_path else []) + ["--background"]
    return Supervisor(command, _service_state_dir(), alert)


def _run_service() -> None:
    """--service-run: what the installed service runs (the supervisor)."""
    if sys.platform == "win32":
        from core import winservice
        if winservice.run_as_service(_make_supervisor):
            return
    supervisor = _make_supervisor()

    def stop(signum, frame):
        if signum == signal.SIGINT:
            supervisor.orderly_stop_reason = ""
        elif sys.platform.startswith("linux"):
            supervisor.orderly_stop_reason = ("system_shutdown" if _linux_shutting_down()
                                              else "service_manager_stop")
        supervisor.stop()

    signal.signal(signal.SIGINT, stop)
    if sys.platform != "win32":
        signal.signal(signal.SIGTERM, stop)
    supervisor.run()


def _start_worker_tamper():
    """The background worker's side: its run marker and heartbeat, the alert for
    an unclean previous stop (when no supervisor reports it) and the watch on
    the supervisor that started it."""
    from core.tamper import Heartbeat, RunMarker, SupervisorWatch, make_alerter, supervisor_from_env
    marker = RunMarker(_service_state_dir(), "worker")
    try:
        previous = marker.begin()
    except OSError as e:
        logger.warning("Tamper protection: no run marker (%s).", e)
        return None
    supervisor = supervisor_from_env()
    if previous is not None and not supervisor:
        make_alerter(CONFIG)("service_unclean_stop", {
            "role": "background", "previous_pid": previous.get("pid"),
            "last_heartbeat": previous.get("heartbeat")})
    beat = Heartbeat(marker).start()
    watch = SupervisorWatch(supervisor, _on_supervisor_lost).start() if supervisor else None
    return marker, beat, watch


def _on_supervisor_lost() -> None:
    """End the worker in order (the SIGTERM path; Ctrl+C on Windows), and for
    good after 15 s if a job does not let it."""
    import _thread
    if sys.platform != "win32":
        os.kill(os.getpid(), signal.SIGTERM)
    else:
        _thread.interrupt_main()
    timer = threading.Timer(15.0, os._exit, args=(0,))
    timer.daemon = True
    timer.start()


def _stop_worker_tamper(parts) -> None:
    if not parts:
        return
    marker, beat, watch = parts
    if watch is not None:
        watch.stop()
    beat.stop()
    marker.end()


class _ServiceStop(Exception):
    """SIGTERM from a service manager (launchd, systemd stop)."""


def _stop_on_sigterm():
    """CR-19: SIGTERM takes the Ctrl+C shutdown path (log line, threads stopped).
    Returns the previous handler, or None where none can be set (Windows has no
    service SIGTERM; a handler is only allowed in the main thread)."""
    if sys.platform == "win32" or threading.current_thread() is not threading.main_thread():
        return None

    def stop(signum, frame):
        raise _ServiceStop()

    return signal.signal(signal.SIGTERM, stop)


def _guarded(name: str, job):
    """A scheduled job that cannot end the background service (PR-07): an
    exception is logged and counted, and the job runs again at its next time.
    The schedule library itself does not catch anything."""
    def run():
        try:
            return job()
        except Exception as e:
            METRICS.job_failed(name)
            logger.error("Background job '%s' failed: %s: %s (it runs again on schedule).",
                         name, type(e).__name__, e,
                         extra={"event": "scheduled_job_failed", "job": name})
            return None
    run.__name__ = f"guarded_{name}"
    return run


# I-4: the short jobs (canary checks, alert retries, cloud uploads) run on their own
# scheduler and thread, so a long folder scan or mailbox check no longer holds them
# back. Scans and mailbox checks stay on the main loop, one at a time, as before:
# they never overlap, and Ctrl+C stops them and their workers as before.
SERVICE_JOBS = schedule.Scheduler()
# RV-C1: the canary check and refresh on a thread of their own, so a slow outbox
# flush or cloud upload (network timeouts, no total budget) cannot hold them back
CANARY_JOBS = schedule.Scheduler()


def _schedule_background_jobs(scanner, watcher, config) -> None:
    """Register the background service's jobs, each one guarded: the scans on the
    main scheduler (`schedule`), the short jobs on SERVICE_JOBS (I-4), the canary
    jobs on CANARY_JOBS (RV-C1)."""
    logger.info(f"Scheduling scans every {config['scan_interval_hours']} hours.")
    schedule.every(config['scan_interval_hours']).hours.do(_guarded("scan", scanner.run_scan))
    # Always scheduled: with no canaries deployed the check is a no-op, and
    # canaries deployed later (from the GUI or CLI) are picked up live.
    minutes = max(1, int(config.get("canary_check_minutes", 5)))
    if scanner.canaries.entries():
        realtime = watcher.start()
        logger.info("Canary tripwires armed: %s, plus a check every %d minute(s).",
                    "watched in real time" if realtime else
                    ("no real-time watching (pip install watchdog)"
                     if not WATCHDOG_AVAILABLE else "real-time watching unavailable"),
                    minutes)
    CANARY_JOBS.every(minutes).minutes.do(_guarded("canary_check", scanner.check_canaries))
    # Canaries deployed or removed later (GUI or CLI) are picked up here.
    CANARY_JOBS.every(minutes).minutes.do(_guarded("canary_refresh", watcher.refresh))
    # optional cloud storage (core/cloud.py): spool cleaned at start and daily,
    # uploads every 5 minutes; nothing is queued or uploaded while it is off
    from core import cloud
    _guarded("cloud_cleanup", lambda: cloud.run_uploads(config, cleanup=True))()
    SERVICE_JOBS.every(5).minutes.do(_guarded("cloud_upload", lambda: cloud.run_uploads(config)))
    SERVICE_JOBS.every(1).days.do(_guarded("cloud_cleanup",
                                           lambda: cloud.run_uploads(config, cleanup=True)))
    # alerts a receiver did not take yet (core/outbox.py) are retried every minute
    from core.outbox import flush_pending
    SERVICE_JOBS.every(1).minutes.do(_guarded("alert_outbox", lambda: flush_pending(config)))
    # central console (core/console_client.py): this machine's status, if configured
    from core.console_client import console_configured, send_heartbeat, update_rulepack
    if console_configured(config):
        _guarded("console_heartbeat", lambda: send_heartbeat(config))()
        SERVICE_JOBS.every(int(config.get("console_heartbeat_minutes") or 5)).minutes.do(
            _guarded("console_heartbeat", lambda: send_heartbeat(config)))
        if config.get("console_rulepack_updates"):
            # signed rule packs the console publishes (opt-in; checked against this
            # machine's own RULEPACK_PUBLIC_KEYS before they are installed)
            _guarded("console_rulepack", lambda: update_rulepack(config))()
            SERVICE_JOBS.every(int(config.get("console_heartbeat_minutes") or 5)).minutes.do(
                _guarded("console_rulepack", lambda: update_rulepack(config)))
    imap_minutes = int(config.get("imap_check_minutes", 0) or 0)
    if imap_minutes > 0 and config.get("imap_host"):
        logger.info("Mailbox %s checked every %d minute(s).", config["imap_folder"], imap_minutes)
        schedule.every(imap_minutes).minutes.do(_guarded("mailbox", scanner.scan_mailbox_safely))


def _run_background_loop(sleep=time.sleep, keep_going=lambda: True, jobs=None) -> None:
    """Run due jobs every 30 s until interrupted. Jobs are guarded; anything
    else that goes wrong in one pass is logged and the loop carries on. `jobs` is
    a schedule.Scheduler; by default the main one (scans and mailbox checks)."""
    while keep_going():
        try:
            (schedule if jobs is None else jobs).run_pending()
        except Exception as e:
            logger.error("Background scheduler error: %s", e,
                         extra={"event": "scheduled_job_failed", "job": "scheduler"})
        sleep(30)


class _ServiceJobThread:
    """Runs SERVICE_JOBS on a daemon thread until stop() (I-4). Every job there is
    guarded and short; the outbox and cloud spool lock their folders for every
    thread and process, and canary checks are serialised (ProtectionMixin)."""

    def __init__(self, jobs: schedule.Scheduler = SERVICE_JOBS, tick: float = 30.0,
                 name: str = "aegis-service-jobs"):
        self.jobs, self.tick = jobs, tick
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)

    def _loop(self) -> None:
        _run_background_loop(sleep=lambda _s: self._stop.wait(self.tick),
                             keep_going=lambda: not self._stop.is_set(), jobs=self.jobs)

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> bool:
        """Ask the thread to end after the job it is running; True once it has."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout)
        return not self._thread.is_alive()


def main():
    """Main entry point for the script."""
    # Output redirected to a file on Windows uses the ANSI code page (cp1252),
    # which cannot encode characters such as "→": replace them rather than crash.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    args = _build_parser().parse_args()
    # folders, .env, logging: only for the program. --capabilities prints JSON for
    # scripts and build checks, so its log lines go to the log file only.
    init_runtime(console=args.capabilities is None)
    _apply_overrides(args)
    try:
        check_config(CONFIG)
    except ConfigError as e:
        print(f"❌ {e}")
        sys.exit(2)
    from core.cloud import install_event_spool
    install_event_spool(CONFIG)          # only with CLOUD_UPLOAD=true
    if _capabilities_command(args) or _standalone_command(args):
        return
    utility_mode = _is_utility_mode(args)
    if not utility_mode:
        _print_banner()
    if _setup_command(args):
        return
    # Warn if API keys are not configured (set them in a local .env file)
    if not utility_mode and (not CONFIG["chatgpt_api_key"] or not CONFIG["virustotal_api_key"]):
        print("⚠️  One or more API keys are missing. Copy .env.example to .env and add your keys.")
        print("    The local layers still work; the VirusTotal and cloud-LLM layers need keys.\n")
    scanner = RansomwareScanner(CONFIG)
    if _protection_command(args, scanner) or _mailbox_command(args, scanner):
        return
    _scan_or_schedule(args, scanner)


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()   # isolated scan workers in frozen builds
    main()
