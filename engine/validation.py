"""
Startup validation of the configuration.

Every setting has a default, so before 4.6 a typo such as SCAN_WORKERS=four or
CANARY_RESPONSE=network-off was silently replaced by the default (or ignored)
and the user believed a protection was on. The entry points now call
check_config() right after init_runtime(): errors stop the program with one
line per problem, warnings are logged.

The rules are data (RULES) checked by a few small functions, so a new setting
adds one line, not a new branch.
"""

from __future__ import annotations

import logging
import math
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("RansomwareScanner")

VERDICTS = ("Clean", "Low", "Medium", "High", "Critical")


class ConfigError(ValueError):
    """The configuration cannot be used; `problems` lists every reason."""

    def __init__(self, problems: Sequence[str]):
        self.problems = list(problems)
        super().__init__("Invalid configuration:\n" + "\n".join(f"  - {p}" for p in problems))


# key -> (environment variable, minimum, maximum); None = unbounded.
NUMBERS: Dict[str, Tuple[str, Optional[float], Optional[float]]] = {
    "scan_workers": ("SCAN_WORKERS", 0, 64),
    "scan_timeout_seconds": ("SCAN_TIMEOUT_SECONDS", 1, 86_400),
    "worker_memory_mb": ("WORKER_MEMORY_MB", 0, 1_048_576),
    "http_timeout": ("HTTP_TIMEOUT", 1, 3_600),
    "virustotal_requests_per_minute": ("VT_REQUESTS_PER_MINUTE", 0, 100_000),
    "cache_ttl_hours": ("CACHE_TTL_HOURS", 0, None),
    "sandbox_wait_seconds": ("SANDBOX_WAIT_SECONDS", 1, 86_400),
    "emulation_timeout": ("EMULATION_TIMEOUT", 1, 3_600),
    "imap_port": ("IMAP_PORT", 1, 65_535),
    "imap_since_days": ("IMAP_SINCE_DAYS", 0, 3_650),
    "imap_max_messages": ("IMAP_MAX_MESSAGES", 1, 100_000),
    "imap_max_mb": ("IMAP_MAX_MB", 1, 2_048),
    "imap_check_minutes": ("IMAP_CHECK_MINUTES", 0, 10_080),
    "canary_check_minutes": ("CANARY_CHECK_MINUTES", 1, 10_080),
    "scan_interval_hours": ("SCAN_INTERVAL_HOURS", 1, 8_760),
    "archive_max_depth": ("", 0, 16),
    "archive_max_members": ("", 1, 1_000_000),
    "archive_scan_members": ("", 0, 100_000),
    "max_nesting": ("", 0, 8),
    "smtp_port": ("SMTP_PORT", 1, 65_535),
    "alert_email_per_hour": ("ALERT_EMAIL_PER_HOUR", 1, 10_000),
    "alert_email_per_day": ("ALERT_EMAIL_PER_DAY", 1, 100_000),
    "outbox_max_age_hours": ("OUTBOX_MAX_AGE_HOURS", 1, 720),
    "outbox_max_pending": ("OUTBOX_MAX_PENDING", 10, 1_000_000),
    "watch_settle_seconds": ("WATCH_SETTLE_SECONDS", 0.2, 3_600),
    "watch_max_queue": ("WATCH_MAX_QUEUE", 1, 1_000_000),
    "watch_retry_minutes": ("WATCH_RETRY_MINUTES", 0.1, 1_440),
    "runtime_guard_window_seconds": ("RUNTIME_GUARD_WINDOW_SECONDS", 1, 600),
    "runtime_guard_encrypted_files": ("RUNTIME_GUARD_ENCRYPTED_FILES", 2, 10_000),
    "runtime_guard_note_files": ("RUNTIME_GUARD_NOTE_FILES", 1, 10_000),
    "runtime_fileless_interval": ("RUNTIME_FILELESS_INTERVAL", 0.1, 60),
    "recovery_max_mb": ("RECOVERY_MAX_MB", 16, 1_048_576),
    "recovery_max_file_mb": ("RECOVERY_MAX_FILE_MB", 1, 4096),
    "recovery_versions": ("RECOVERY_VERSIONS", 1, 100),
    "console_heartbeat_minutes": ("CONSOLE_HEARTBEAT_MINUTES", 1, 1_440),
    "cloud_spool_days": ("CLOUD_SPOOL_DAYS", 1, 365),
    "cloud_spool_max_mb": ("CLOUD_SPOOL_MAX_MB", 1, 1_048_576),
}

# key -> (environment variable, allowed values, case-insensitive)
CHOICES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "profile": ("AEGIS_PROFILE", ("standard", "production")),
    "llm_provider": ("LLM_PROVIDER", ("auto", "ollama", "openai", "none")),
    "sandbox_submit": ("SANDBOX_SUBMIT", ("suspicious", "all")),
    "webhook_min_verdict": ("WEBHOOK_MIN_VERDICT", VERDICTS),
    "console_min_verdict": ("CONSOLE_MIN_VERDICT", VERDICTS),
    "auto_quarantine": ("AUTO_QUARANTINE", ("", "off", "medium", "high", "critical")),
    "canary_contain_mode": ("CANARY_CONTAIN_MODE", ("suspend", "terminate")),
    "runtime_guard_mode": ("RUNTIME_GUARD_MODE", ("suspend", "terminate")),
    "runtime_guard_source": ("RUNTIME_GUARD_SOURCE", ("auto", "fanotify", "etw", "endpointsecurity", "fsevents", "watchdog")),
    "smtp_security": ("SMTP_SECURITY", ("tls", "starttls")),         # no plaintext option
    "alert_email_min_verdict": ("ALERT_EMAIL_MIN_VERDICT", VERDICTS),
    "siem_min_verdict": ("SIEM_MIN_VERDICT", VERDICTS),
    "siem_format": ("SIEM_FORMAT", ("ecs", "cef")),
    "siem_syslog_facility": ("SIEM_SYSLOG_FACILITY", ("local0", "local1", "local2", "local3",
                                                      "local4", "local5", "local6", "local7",
                                                      "user", "daemon", "auth", "security")),
}

URLS = {"ollama_host": "OLLAMA_HOST", "webhook_url": "WEBHOOK_URL", "console_url": "CONSOLE_URL",
        "sandbox_url": "SANDBOX_URL", "chatgpt_api_url": ""}


def validate_config(config: Mapping[str, Any],
                    env_problems: Sequence[str] = ()) -> Tuple[List[str], List[str]]:
    """(errors, warnings) for a configuration; never raises."""
    errors: List[str] = list(env_problems)
    warnings: List[str] = []
    for check in CHECKS:
        check(config, errors, warnings)
    return errors, warnings


def check_config(config: Mapping[str, Any], env_problems: Optional[Sequence[str]] = None,
                 log: bool = True) -> List[str]:
    """Raise ConfigError on any error; log and return the warnings."""
    if env_problems is None:
        from engine.config import ENV_PROBLEMS
        env_problems = ENV_PROBLEMS
    errors, warnings = validate_config(config, env_problems)
    if errors:
        raise ConfigError(errors)
    if log:
        for w in warnings:
            logger.warning("Configuration: %s", w)
    return warnings


# ------------------------------------------------------------------ the checks
def _name(key: str, env: str) -> str:
    return env or key


def _numbers(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    for key, (env, low, high) in NUMBERS.items():
        if key not in cfg:
            continue
        value = cfg[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{_name(key, env)} must be a number, got {value!r}")
        elif not math.isfinite(value):                  # L-E2: nan passes the range check
            errors.append(f"{_name(key, env)}={value!r} is not a finite number")
        elif (low is not None and value < low) or (high is not None and value > high):
            span = f"{low:g}..{high:g}" if high is not None else f">= {low:g}"
            errors.append(f"{_name(key, env)}={value:g} is out of range ({span})")


def _choices(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    for key, (env, allowed) in CHOICES.items():
        if key not in cfg:
            continue
        value = str(cfg[key] or "").strip()
        if value.lower() not in {a.lower() for a in allowed}:
            shown = ", ".join(a or '""' for a in allowed)
            errors.append(f"{_name(key, env)}={value!r} is not one of: {shown}")


def _urls(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    for key, env in URLS.items():
        value = str(cfg.get(key) or "").strip()
        if value and not value.lower().startswith(("http://", "https://")):
            errors.append(f"{_name(key, env)}={value!r} must start with http:// or https://")
    hook = str(cfg.get("webhook_url") or "")
    if hook.lower().startswith("http://") and not _is_local(hook):
        warnings.append("WEBHOOK_URL uses plain http to a remote host: alerts and their "
                        "signature travel unencrypted")
    if hook and not cfg.get("webhook_secret"):
        warnings.append("WEBHOOK_URL is set without WEBHOOK_SECRET: the receiver cannot "
                        "verify that alerts come from this scanner")


def _console(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """Central console agent (core/console_client.py): HTTPS, a token, desktop."""
    url = str(cfg.get("console_url") or "").strip()
    token = str(cfg.get("console_token") or "")
    if not url and not token:
        return
    if not url or not token:
        errors.append("CONSOLE_URL and CONSOLE_TOKEN go together (the token comes from "
                      "`aegis-console add-agent` on the console)")
        return
    if url.lower().startswith("http://") and not _is_local(url):
        errors.append("CONSOLE_URL uses plain http to a remote host: the agent token and "
                      "the alerts would travel unencrypted; use https")
    if _with_intel(cfg):
        errors.append("CONSOLE_URL is a desktop setting; the Docker edition has no route "
                      "to the console yet")
    if any(ch.isspace() or not ch.isprintable() for ch in token):
        errors.append("CONSOLE_TOKEN contains spaces or control characters")
    ca = str(cfg.get("console_ca_file") or "").strip()
    cert = str(cfg.get("console_client_cert") or "").strip()
    key = str(cfg.get("console_client_key") or "").strip()
    for name, path in (("CONSOLE_CA_FILE", ca), ("CONSOLE_CLIENT_CERT", cert),
                       ("CONSOLE_CLIENT_KEY", key)):
        if path and not os.path.isfile(path):
            errors.append(f"{name}: no such file {path}")
    if key and not cert:
        errors.append("CONSOLE_CLIENT_KEY is set without CONSOLE_CLIENT_CERT")
    if cfg.get("console_rulepack_updates") and not [
            k for k in (cfg.get("rulepack_public_keys") or []) if str(k).strip()]:
        errors.append("CONSOLE_RULEPACK_UPDATES needs RULEPACK_PUBLIC_KEYS: a rule pack from "
                      "the console is installed only if this machine trusts its signer")
    if (ca or cert) and url.lower().startswith("http://"):
        warnings.append("CONSOLE_CA_FILE / CONSOLE_CLIENT_CERT have no effect on a plain "
                        "http CONSOLE_URL")


def _is_local(url: str) -> bool:
    host = url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    return host in ("localhost", "127.0.0.1", "::1", "[::1]")


def _siem(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """SIEM export (core/siem.py): syslog over TLS, TCP or UDP, desktop only."""
    url = str(cfg.get("siem_url") or "").strip()
    if not url:
        return
    from core.siem import SiemError, parse_url
    try:
        scheme, host, _port = parse_url(url)
    except SiemError as e:
        errors.append(f"{e} (SIEM_URL={url!r})")
        return
    if scheme in ("tcp", "udp") and host.lower() not in ("localhost", "127.0.0.1", "::1"):
        warnings.append(f"SIEM_URL uses plain {scheme} to a remote host: alerts (file paths, "
                        "hashes, verdicts) travel unencrypted; use tls://")
    if scheme == "udp":
        warnings.append("SIEM_URL uses udp: delivery is not confirmed, so an alert lost on "
                        "the way is not sent again; use tls:// or tcp:// where you can")
    if _with_intel(cfg):
        errors.append("SIEM_URL is a desktop setting; the Docker scan service has no route "
                      "to a SIEM yet")
    ca = str(cfg.get("siem_ca_file") or "").strip()
    cert = str(cfg.get("siem_client_cert") or "").strip()
    key = str(cfg.get("siem_client_key") or "").strip()
    for name, path in (("SIEM_CA_FILE", ca), ("SIEM_CLIENT_CERT", cert),
                       ("SIEM_CLIENT_KEY", key)):
        if path and not os.path.isfile(path):
            errors.append(f"{name}: no such file {path}")
    if key and not cert:
        errors.append("SIEM_CLIENT_KEY is set without SIEM_CLIENT_CERT")
    if (ca or cert) and scheme in ("tcp", "udp"):
        warnings.append(f"SIEM_CA_FILE / SIEM_CLIENT_CERT have no effect on a {scheme}:// "
                        "SIEM_URL")


def _canary(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    raw = str(cfg.get("canary_response") or "")
    names = [n.strip().lower() for n in raw.split(",") if n.strip()]
    if names:                        # only then: scanning never loads containment
        try:
            from core.response import ACTIONS
        except ImportError:          # the server image ships without containment
            errors.append("CANARY_RESPONSE is set, but this build has no containment "
                          "(canary responses are part of the desktop builds only)")
            return
        unknown = [n for n in names if n not in ACTIONS]
        if unknown:
            errors.append(f"CANARY_RESPONSE has unknown action(s) {', '.join(unknown)}; "
                          f"known: {', '.join(ACTIONS)}")
    script = str(cfg.get("canary_response_script") or "")
    if "script" in names and not script:
        errors.append("CANARY_RESPONSE includes 'script' but CANARY_RESPONSE_SCRIPT is not set")
    if script and not os.path.isabs(script):
        errors.append(f"CANARY_RESPONSE_SCRIPT={script!r} must be an absolute path")
    for d in _split_dirs(str(cfg.get("canary_lock_dirs") or "")):
        if not os.path.isdir(d):
            warnings.append(f"CANARY_LOCK_DIRS: {d} is not a folder (skipped when locking)")


def _split_dirs(raw: str) -> List[str]:
    import re
    seps = r";" if os.name == "nt" else r"[;:]"
    return [d.strip() for d in re.split(seps, raw) if d.strip()]


def _imap(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    if int(cfg.get("imap_check_minutes") or 0) > 0 and not (cfg.get("imap_host")
                                                           and cfg.get("imap_user")):
        errors.append("IMAP_CHECK_MINUTES is set but IMAP_HOST / IMAP_USER are not")
    if cfg.get("imap_host") and not cfg.get("imap_password"):
        warnings.append("IMAP_HOST is set without IMAP_PASSWORD (use an app password)")


def _email(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """E-mail alerts (core/mailer.py): all of host, sender and recipients, or none."""
    from core.mailer import recipients, valid_address, valid_host
    host, sender, to = str(cfg.get("smtp_host") or ""), str(cfg.get("alert_email_from") or ""), \
        recipients(cfg)
    if not (host or sender or to):
        return
    if not host:
        errors.append("ALERT_EMAIL_FROM / ALERT_EMAIL_TO are set but SMTP_HOST is not")
    elif not valid_host(host):
        errors.append(f"SMTP_HOST={host[:60]!r} must be a host name or an IP address "
                      "(no scheme, port or path)")
    if host and not sender:
        errors.append("SMTP_HOST is set but ALERT_EMAIL_FROM is not")
    elif sender and not valid_address(sender):
        errors.append(f"ALERT_EMAIL_FROM={sender[:60]!r} is not an e-mail address")
    if host and not to:
        errors.append("SMTP_HOST is set but ALERT_EMAIL_TO (comma-separated recipients) is not")
    bad = [a for a in to if not valid_address(a)]
    if bad:
        errors.append(f"ALERT_EMAIL_TO has {len(bad)} entr(y/ies) that are not e-mail addresses")
    if cfg.get("smtp_user") and not cfg.get("smtp_password"):
        warnings.append("SMTP_USER is set without SMTP_PASSWORD (store it with --set-secret "
                        "or SMTP_PASSWORD_FILE)")


def _watch(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """Folder monitoring (core/folder_watch.py): desktop only (decision D-B)."""
    from core.folder_watch import WATCHDOG_AVAILABLE, split_dirs
    dirs = split_dirs(cfg.get("watch_dirs"))
    if not dirs:
        return
    production = str(cfg.get("profile") or "").strip().lower() == "production"
    if _with_intel(cfg) or production:
        errors.append("WATCH_DIRS is a desktop feature; the Docker edition and the REST API "
                      "have no folder monitoring (decision D-B)")
    if not WATCHDOG_AVAILABLE:
        warnings.append("WATCH_DIRS is set but 'watchdog' is not installed: no folder "
                        "monitoring (pip install watchdog)")
    for d in dirs:
        if not os.path.isdir(d):
            warnings.append(f"WATCH_DIRS: {d} is not a folder (not watched)")


def _runtime_guard(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """Runtime protection (core/runtime_guard.py): desktop only, like containment."""
    if not cfg.get("runtime_guard"):
        return
    production = str(cfg.get("profile") or "").strip().lower() == "production"
    if _with_intel(cfg) or production:
        errors.append("RUNTIME_GUARD suspends or kills processes on the host; it is part of "
                      "the desktop builds only, outside the Docker edition and the production "
                      "profile")
        return
    from core.folder_watch import split_dirs
    dirs = split_dirs(cfg.get("runtime_guard_dirs")) or split_dirs(cfg.get("watch_dirs"))
    if not dirs:
        errors.append("RUNTIME_GUARD is on but there is no folder to watch: set "
                      "RUNTIME_GUARD_DIRS (or WATCH_DIRS)")
    for d in dirs:
        if not os.path.isdir(d):
            warnings.append(f"RUNTIME_GUARD_DIRS: {d} is not a folder (not watched)")
    source = str(cfg.get("runtime_guard_source") or "auto").lower()
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        from core.runtime_etw import is_admin
    except ImportError:                       # server image: no runtime protection
        def is_admin() -> bool:
            return False
    win_admin = sys.platform == "win32" and is_admin()
    if source == "fanotify" and not (sys.platform.startswith("linux") and root):
        errors.append("RUNTIME_GUARD_SOURCE=fanotify needs Linux and root (CAP_SYS_ADMIN)")
    elif source == "etw" and not win_admin:
        errors.append("RUNTIME_GUARD_SOURCE=etw needs Windows and administrator rights")
    elif source in ("fsevents", "endpointsecurity") and sys.platform != "darwin":
        errors.append(f"RUNTIME_GUARD_SOURCE={source} needs macOS")
    elif source == "endpointsecurity" and not root:
        errors.append("RUNTIME_GUARD_SOURCE=endpointsecurity needs root, Apple's Endpoint "
                      "Security entitlement and Full Disk Access "
                      "(docs/MACOS_ENDPOINT_SECURITY.md)")
    elif sys.platform == "darwin" and source in ("auto", "fsevents"):
        warnings.append("Runtime protection on macOS: when the Endpoint Security helper is not "
                        "installed and entitled, "
                        "writers are found by sampling (FSEvents and libproc), best effort, "
                        "and observe-only" + ("" if root else "; without root only your own "
                                              "processes are seen")
                        + " (docs/RUNTIME_PROTECTION.md)")
    elif source != "watchdog" and not (sys.platform.startswith("linux") and root) \
            and not win_admin:
        warnings.append("Runtime protection without fanotify (Linux as root) or ETW (Windows as "
                        "administrator): processes are "
                        "found from file events and open files, best effort; a fast "
                        "encryptor can be missed (docs/RUNTIME_PROTECTION.md)")
    for a in (n.strip().lower() for n in str(cfg.get("runtime_guard_response") or "").split(",")):
        if a:
            from core.response import ACTIONS
            if a not in ACTIONS:
                errors.append(f"RUNTIME_GUARD_RESPONSE has an unknown action {a!r}; known: "
                              f"{', '.join(ACTIONS)}")



def _recovery(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """File recovery store (core/recovery.py): fed by runtime protection."""
    if not cfg.get("recovery_store"):
        return
    if not cfg.get("runtime_guard"):
        warnings.append("RECOVERY_STORE is on but RUNTIME_GUARD is off: nothing feeds the "
                        "store, so no copies are kept")
        return
    from core.folder_watch import split_dirs
    store = os.path.realpath(str(cfg.get("recovery_dir") or ""))
    for d in split_dirs(cfg.get("runtime_guard_dirs")) or split_dirs(cfg.get("watch_dirs")):
        real = os.path.realpath(d)
        if store == real or store.startswith(real.rstrip(os.sep) + os.sep):
            errors.append(f"RECOVERY_DIR is inside the protected folder {d}: ransomware "
                          "walking that folder would reach the copies; put it elsewhere")
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        warnings.append("The recovery store belongs to the same user as the files it "
                        "protects: ransomware running as that user can delete it too "
                        "(docs/RUNTIME_PROTECTION.md section 7)")


_BUCKET = r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
_PREFIX = r"^[A-Za-z0-9!_.*'()-]+(/[A-Za-z0-9!_.*'()-]+)*$"


def _cloud(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """Optional cloud storage (core/cloud.py): desktop only, HTTPS, complete."""
    import re
    if not cfg.get("cloud_upload"):
        return
    production = str(cfg.get("profile") or "").strip().lower() == "production"
    if _with_intel(cfg) or production:
        errors.append("CLOUD_UPLOAD is a desktop feature; the Docker edition keeps its own "
                      "log shipping (decision D-D2)")
    endpoint = str(cfg.get("cloud_endpoint") or "")
    if not endpoint.lower().startswith("https://"):
        errors.append("CLOUD_UPLOAD needs CLOUD_ENDPOINT as an https:// URL (certificates "
                      "are verified)")
    if not re.match(_BUCKET, str(cfg.get("cloud_bucket") or "")):
        errors.append("CLOUD_UPLOAD needs CLOUD_BUCKET (3-63 lowercase letters, digits, "
                      "dots and hyphens)")
    prefix = str(cfg.get("cloud_prefix") or "aegis")
    if not re.match(_PREFIX, prefix) or any(part in (".", "..") for part in prefix.split("/")):
        errors.append("CLOUD_PREFIX may hold letters, digits and !_.*'()- separated by /")
    if not cfg.get("cloud_access_key_id") or not cfg.get("cloud_secret_access_key"):
        errors.append("CLOUD_UPLOAD needs CLOUD_ACCESS_KEY_ID and CLOUD_SECRET_ACCESS_KEY "
                      "(a secret: keyring, environment or _FILE)")
    bundle = str(cfg.get("cloud_ca_bundle") or "")
    if bundle and not Path(bundle).is_file():
        errors.append(f"CLOUD_CA_BUNDLE={bundle} does not exist")
    if cfg.get("cloud_upload_full"):
        warnings.append("CLOUD_UPLOAD_FULL is on: uploads carry paths and file names")


def _paths(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    rules = str(cfg.get("yara_rules_dir") or "")
    if rules and not Path(rules).is_dir():
        warnings.append(f"YARA_RULES_DIR={rules} does not exist: the YARA layer will be off")
    override = str(cfg.get("weights_override") or "")
    if override and not Path(override).is_file():
        errors.append(f"WEIGHTS_OVERRIDE={override} does not exist")
    elif override:
        # CR-26: a bad weight would score silently wrong; refuse it at start-up
        from detectors.registry import REGISTRY, load_overrides
        try:
            REGISTRY.with_overrides(load_overrides(override))
        except Exception as e:              # YAML, shape or value
            errors.append(f"WEIGHTS_OVERRIDE={override}: {type(e).__name__}: {e}"[:300])
    for key, env in (("jsonl_path", "JSONL_PATH"),):
        value = str(cfg.get(key) or "")
        if value and Path(value).exists() and Path(value).is_dir():
            errors.append(f"{env}={value} is a folder, not a file")
    exts = cfg.get("file_extensions")
    if exts is not None and (not isinstance(exts, (list, tuple)) or not all(
            isinstance(e, str) and e.startswith(".") for e in exts)):
        errors.append("file_extensions must be a list like ['.pdf', '.docx'] "
                      "(FILE_EXTENSIONS=.pdf,.docx)")
    dirs = cfg.get("scan_directories")
    if dirs is not None and not isinstance(dirs, (list, tuple)):
        errors.append("scan_directories must be a list of folders")
    elif dirs and not _with_intel(cfg):         # the Docker edition has no folder scans
        for d in dirs:
            if not os.path.isdir(d):
                warnings.append(f"SCAN_DIRECTORIES: {d} is not a folder (skipped by scans)")


def _sandbox_wait(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """M26: the sandbox layer waits inside the scan worker, and the wait is cut
    10 % of the worker's limit before it ends; a configured wait that is not below
    that limit can never be reached."""
    wait, limit = cfg.get("sandbox_wait_seconds"), cfg.get("scan_timeout_seconds")
    if not (cfg.get("sandbox_url") and cfg.get("isolate_scans") is not False
            and isinstance(wait, (int, float)) and isinstance(limit, (int, float))
            and wait >= limit):
        return
    text = (f"SANDBOX_WAIT_SECONDS={wait:g} is not below SCAN_TIMEOUT_SECONDS={limit:g}: "
            "the sandbox wait is cut short before the scan limit, so slower reports are never "
            "used (the sandbox layer reads timeout and the scan partial)")
    production = str(cfg.get("profile") or "").strip().lower() == "production"
    (errors if production else warnings).append(text)


def _conflicts(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    if (str(cfg.get("llm_provider") or "").lower() == "openai"
            and not cfg.get("chatgpt_api_key")):
        errors.append("LLM_PROVIDER=openai needs OPENAI_API_KEY")
    if cfg.get("virustotal_upload_unknown") and not cfg.get("virustotal_api_key"):
        warnings.append("VT_UPLOAD_UNKNOWN is on but VIRUSTOTAL_API_KEY is empty: nothing "
                        "will be uploaded")
    if cfg.get("isolate_scans") is False:
        production = str(cfg.get("profile") or "").strip().lower() == "production"
        if not production:                           # the profile check makes it an error
            warnings.append("ISOLATE_SCANS is off (development only): files are parsed in the "
                            "scanning process, without the time and memory limits, and a "
                            "hostile file can hang or crash it; results record "
                            "provenance.isolation=in_process")
        if int(cfg.get("worker_memory_mb") or 0) > 0 and int(cfg.get("scan_workers") or 0) > 1:
            warnings.append("ISOLATE_SCANS is off: SCAN_WORKERS and WORKER_MEMORY_MB have no "
                            "effect")
    if (str(cfg.get("canary_contain_mode") or "").lower() == "terminate"
            and "stop_writers" not in str(cfg.get("canary_response") or "")):
        warnings.append("CANARY_CONTAIN_MODE is set but CANARY_RESPONSE does not include "
                        "stop_writers")


# WM-1 (verification matrix section 28): on Linux the limit is RLIMIT_AS (virtual
# memory). Below about 1 GB, OpenBLAS cannot start its threads while scipy loads,
# so no worker starts and every file fails closed unscanned.
MIN_LINUX_WORKER_MEMORY_MB = 1024


def _worker_memory(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    mb = cfg.get("worker_memory_mb")
    if (sys.platform.startswith("linux") and cfg.get("isolate_scans") is not False
            and isinstance(mb, int) and not isinstance(mb, bool)
            and 0 < mb < MIN_LINUX_WORKER_MEMORY_MB):
        errors.append(f"WORKER_MEMORY_MB={mb} is too low on Linux: scan workers cannot start "
                      f"below {MIN_LINUX_WORKER_MEMORY_MB} (use 0 for no limit, or "
                      f"{MIN_LINUX_WORKER_MEMORY_MB} or more; the default is 2048)")


# Settings that switch off a layer the production profile requires (docs/RELEASE_SCOPE.md).
PRODUCTION_SWITCHES = (("qr_scan_enabled", "QR_SCAN_ENABLED", "qr"),
                       ("ml_enabled", "ML_ENABLED", "ml"))


def _profile(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """AEGIS_PROFILE=production: a required layer may not be switched off, and the
    layers that execute attacker code may not be switched on. Whether each required
    layer is also *available* is reported by GET /ready and --capabilities."""
    if str(cfg.get("profile") or "standard").strip().lower() != "production":
        return
    for key, env, layer in PRODUCTION_SWITCHES:
        if key in cfg and not cfg[key]:
            errors.append(f"{env}=0 switches off the '{layer}' layer, which the production "
                          "profile requires")
    if cfg.get("emulation_enabled"):
        errors.append("EMULATION_ENABLED runs attacker JavaScript; it is outside the "
                      "production profile (use it in an analysis VM)")
    rules = str(cfg.get("yara_rules_dir") or "")
    if rules and not Path(rules).is_dir():
        errors.append(f"YARA_RULES_DIR={rules} does not exist: the production profile "
                      "requires the YARA layer")
    if str(cfg.get("llm_provider") or "auto").strip().lower() == "auto" and not _with_intel(cfg):
        errors.append("LLM_PROVIDER=auto can fall back to a cloud LLM when the local one is not "
                      "reachable; the production profile needs an explicit choice: none, "
                      "ollama or openai")
    if str(cfg.get("canary_response") or "").strip():
        errors.append("CANARY_RESPONSE suspends, kills or locks on the host; containment is "
                      "part of the desktop builds only, outside the production profile")
    if cfg.get("isolate_scans") is False:            # D-E1: development only
        errors.append("ISOLATE_SCANS=0 parses every file in the scanning process; it is a "
                      "development opt-out and the production profile requires isolated "
                      "workers")


# Secrets and destinations that belong to the intel service, not to analysis.
INTEL_OWNED = (("virustotal_api_key", "VIRUSTOTAL_API_KEY"), ("chatgpt_api_key", "OPENAI_API_KEY"),
               ("sandbox_url", "SANDBOX_URL"), ("sandbox_token", "SANDBOX_TOKEN"),
               ("smtp_host", "SMTP_HOST"), ("smtp_user", "SMTP_USER"),
               ("smtp_password", "SMTP_PASSWORD"), ("alert_email_to", "ALERT_EMAIL_TO"),
               ("alert_email_from", "ALERT_EMAIL_FROM"))


def _with_intel(cfg: Mapping[str, Any]) -> bool:
    from core.intel_client import intel_configured
    return intel_configured(cfg)


def _intel(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """With AEGIS_INTEL_SOCKET (Docker) or AEGIS_INTEL_URL (Kubernetes) the external
    services are the intel service's: the analysis side needs the token and must
    not hold their secrets (in the production profile that is an error - the point
    is that a compromised parser finds no key to steal)."""
    if not _with_intel(cfg):
        return
    via = "AEGIS_INTEL_SOCKET" if cfg.get("intel_socket") else "AEGIS_INTEL_URL"
    if cfg.get("intel_socket") and cfg.get("intel_url"):
        errors.append("AEGIS_INTEL_SOCKET and AEGIS_INTEL_URL are both set: choose one "
                      "transport (the socket in Docker, the URL in Kubernetes)")
    if cfg.get("intel_url"):
        from core.intel_client import TlsEndpoint
        try:
            endpoint = TlsEndpoint.parse(str(cfg["intel_url"]), str(cfg.get("intel_ca_file") or ""),
                                         str(cfg.get("intel_server_name") or ""))
        except ValueError as e:
            errors.append(str(e))
        else:
            if not os.access(endpoint.ca_file, os.R_OK):
                errors.append(f"AEGIS_INTEL_CA_FILE={endpoint.ca_file} cannot be read")
    from engine.secret_store import from_environment
    if not (cfg.get("intel_token") or from_environment("AEGIS_INTEL_TOKEN")):
        errors.append(f"{via} is set but AEGIS_INTEL_TOKEN (or _FILE) is not")
    held = [env for key, env in INTEL_OWNED if cfg.get(key)]
    if held:
        text = (f"{', '.join(held)} set on the analysis side: with {via} these "
                "belong to the intel service only")
        production = str(cfg.get("profile") or "").strip().lower() == "production"
        (errors if production else warnings).append(text)


Check = Callable[[Mapping[str, Any], List[str], List[str]], None]
CHECKS: Tuple[Check, ...] = (_numbers, _choices, _urls, _console, _siem, _canary, _imap, _email,
                             _watch, _runtime_guard, _recovery, _cloud,
                             _sandbox_wait,
                             _paths, _conflicts, _worker_memory, _profile, _intel)


def _plugins(cfg: Mapping[str, Any], errors: List[str], warnings: List[str]) -> None:
    """Detector plugins (engine/plugins.py): valid names and a points value the
    statistical category can hold. Whether a plugin is installed is checked when
    the scanner loads it (a missing one is a warning there, not a start-up error)."""
    from engine.plugins import MAX_POINTS_LIMIT, NAME_RE, requested
    for name in requested(dict(cfg)):
        if not NAME_RE.match(name):
            errors.append(f"PLUGINS: {name!r} is not a plugin name (lower-case letters, "
                          "digits, '-' and '_', at most 40 characters)")
    points = cfg.get("plugin_max_points", 0)
    if isinstance(points, bool) or not isinstance(points, (int, float)) \
            or not math.isfinite(points) or not 0 <= points <= MAX_POINTS_LIMIT:
        errors.append(f"PLUGIN_MAX_POINTS={points!r} is out of range "
                      f"(0..{MAX_POINTS_LIMIT:g})")
    elif points > 0 and not requested(dict(cfg)):
        warnings.append("PLUGIN_MAX_POINTS is set but PLUGINS lists no plugin")


CHECKS = CHECKS + (_plugins,)
