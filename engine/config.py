"""
Engine configuration: version, per-user paths, the .env file and the default
CONFIG dict.

Importing this module has no side effects: it creates no folder, configures
no logging and does not change os.environ (the .env file is only read). The
entry points (RansomwareScanner.py, gui.py, api/server.py) call init_runtime()
once, which does those three things, and validate the configuration with
engine.validation.check_config() so a bad value stops the program with a
clear message instead of surfacing later as a silent default.
"""

import logging
import math
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import dotenv_values, load_dotenv

ENGINE_VERSION = "4.9.0"

# Resolve per-user paths dynamically so they adapt to the host OS (Windows/macOS/Linux)
USER_HOME = Path.home()
APP_DIR = USER_HOME / "RansomwareScanner"
DATA_DIR = APP_DIR / "data"
REPORT_DIR = APP_DIR / "scan_reports"
LOG_FILE = APP_DIR / "ransomware_scanner.log"
QUARANTINE_DIR = APP_DIR / "quarantine"
KEYSTORE_DIR = APP_DIR / "keystore"

# Repo-relative assets that ship with the scanner (YARA rules, sample signatures).
# In a PyInstaller build they are unpacked to sys._MEIPASS instead.
FROZEN = bool(getattr(sys, "frozen", False))
SCRIPT_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))


def _bundled_rules_dir() -> Path:
    """The YARA rules that ship with the scanner: rules/ next to the code (a
    source tree, an editable install, the PyInstaller bundle, the Docker image),
    else the `aegis_sentinel_rules` package a wheel installs them as (M15)."""
    local = SCRIPT_DIR / "rules"
    if local.is_dir():
        return local
    try:
        import importlib.util
        spec = importlib.util.find_spec("aegis_sentinel_rules")
    except (ImportError, ValueError):
        spec = None
    for place in (spec.submodule_search_locations or []) if spec else []:
        if Path(place).is_dir():
            return Path(place)
    return local


BUNDLED_RULES_DIR = _bundled_rules_dir()
BUNDLED_FUZZY_SIGS = SCRIPT_DIR / "fuzzy_signatures.sample.json"

logger = logging.getLogger("RansomwareScanner")
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

# API keys and settings may come from a local .env file (NEVER commit real keys).
# From source it sits next to this script; a packaged build keeps it in the
# per-user app folder, because the bundle directory is temporary or read-only.
ENV_FILE = (APP_DIR / ".env") if FROZEN else (SCRIPT_DIR / ".env")


def _read_dotenv(path: Path) -> Dict[str, str]:
    try:
        return {k: v for k, v in dotenv_values(path).items() if v is not None}
    except OSError:                       # unreadable .env: the environment still applies
        return {}


_DOTENV = _read_dotenv(ENV_FILE)
# Imported here, before init_runtime() copies .env into os.environ: it remembers which
# secrets the process environment really set (environment > OS keyring > .env).
from engine import secret_store  # noqa: E402

# Values that could not be parsed (reported by engine.validation, not ignored).
ENV_PROBLEMS: List[str] = []


def _raw(name: str) -> Optional[str]:
    """The environment wins over .env (as load_dotenv without override)."""
    return os.environ.get(name, _DOTENV.get(name))


def _getenv(name: str, default: str = "") -> str:
    value = _raw(name)
    return default if value is None else value


_RUNTIME_READY = False


def init_runtime(console: bool = True, level: int = logging.INFO) -> None:
    """For entry points, once: create the per-user folders, make .env values
    visible to os.getenv (some settings are read outside CONFIG), and send
    logs to the log file (and stdout). Calling it again does nothing."""
    global _RUNTIME_READY
    if _RUNTIME_READY:
        return
    APP_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    from engine.logs import configure_logging
    configure_logging(LOG_FILE, console=console, level=level)
    if ENV_FILE.is_file():                  # first run after 4.6: secrets out of .env
        secret_store.migrate_env_file(ENV_FILE, _DOTENV)
    load_dotenv(ENV_FILE)
    sources = secret_store.apply(CONFIG)
    logging.getLogger("RansomwareScanner").info(
        "Secrets -> %s", "  ".join(f"{name}:{src}" for name, src in sources.items()),
        extra={"event": "secrets", "sources": sources})
    _RUNTIME_READY = True


_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")


def _env_bool(name: str, default: bool = False) -> bool:
    value = _raw(name)
    if value is None or not value.strip():
        return default
    v = value.strip().lower()
    if v not in _TRUE + _FALSE:
        ENV_PROBLEMS.append(f"{name}={value!r} is not a yes/no value (use true or false)")
        return default
    return v in _TRUE


def _env_float(name: str, default: float) -> float:
    value = _raw(name)
    if value is None or not str(value).strip():
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        ENV_PROBLEMS.append(f"{name}={value!r} is not a number")
        return default
    if not math.isfinite(number):            # L-E2: nan and inf pass every comparison
        ENV_PROBLEMS.append(f"{name}={value!r} is not a finite number")
        return default
    return number


def _env_int(name: str, default: int) -> int:
    """A whole-number setting. A positive value below 1 is reported (L-E2): it
    would become 0, which means off, no limit or automatic for some settings."""
    number = _env_float(name, default)
    if 0 < number < 1:
        ENV_PROBLEMS.append(f"{name}={number:g} would be read as 0; use a whole number")
        return default
    return int(number)


def env_is_set(name: str) -> bool:
    """True when the environment or .env sets `name` (even to an empty value)."""
    return _raw(name) is not None


def split_dir_list(raw: str) -> List[str]:
    """Folders separated by ';' (and ':' outside Windows), as for WATCH_DIRS."""
    import re
    items = re.split(r";" if os.name == "nt" else r"[;:]", raw or "")
    return [os.path.expanduser(x.strip()) for x in items if x.strip()]


def split_extension_list(raw: str) -> List[str]:
    """File types separated by commas: ".pdf,.docx"."""
    return [e.strip().lower() for e in (raw or "").split(",") if e.strip()]


# Every file type the engine understands. The GUI lets you pick a subset.
# I-1 (owner-approved 2026-11-12): the eight macro-capable types the macro layer
# reads (.dot .xlsb .xltm .xlam .xlm .potm .ppam .ppsm) were only reachable by
# --scan-file, the API and containers; folder scans, the monitor and the GUI
# now offer them too.
# CR-40 (owner's request of 2026-12-22): the other twelve types a layer reads, the
# shortcuts and consoles the YARA rules are for, and the names a program can have. A
# program under any other name is found by its content (engine/file_types.py).
SUPPORTED_EXTENSIONS = [
    ".pdf", ".docx", ".doc", ".docm", ".dotx", ".dotm", ".dot", ".rtf",
    ".xlsx", ".xlsm", ".xls", ".xlsb", ".xltx", ".xltm", ".xlt", ".xlam", ".xla", ".xlm",
    ".pptx", ".pptm", ".ppt", ".potx", ".potm", ".pot", ".ppsx", ".ppsm", ".pps", ".ppam",
    ".ppa", ".sldm", ".vsdx", ".vsdm", ".vssx", ".vssm", ".vstx", ".vstm", ".vsd", ".vss", ".vst", ".pub", ".mpp",
    ".wbk", ".wiz", ".xlw", ".xlk", ".slk", ".xml", ".mht", ".mhtml",
    ".one", ".chm", ".txt",
    ".eml", ".msg", ".html", ".htm", ".shtml", ".shtm", ".xhtml", ".xht", ".svg",
    ".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".iso", ".img", ".pkg", ".mpkg", ".dmg",
    ".xz", ".bz2", ".txz", ".tbz", ".tbz2", ".jar", ".msix", ".appx", ".msixbundle", ".appxbundle",
    ".cab", ".arj", ".ace", ".vhd", ".vhdx",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".ps1", ".psm1", ".bat", ".cmd",
    ".sh", ".command",
    ".lnk", ".url", ".msc",
    ".library-ms", ".settingcontent-ms", ".scf", ".iqy", ".csv", ".rdp", ".reg", ".sct", ".jnlp", ".appinstaller",
    ".exe", ".dll", ".scr", ".cpl", ".sys", ".com", ".pif", ".msi", ".xll", ".elf",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"]
# Pictures are supported but not scanned in folder scans by default: a Downloads
# folder can hold thousands, and each one would cost a VirusTotal lookup. Images
# inside archives and e-mails are always checked; tick them in the GUI to add them.
IMAGE_SCAN_EXTENSIONS = [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"]
DEFAULT_EXTENSIONS = [e for e in SUPPORTED_EXTENSIONS if e not in IMAGE_SCAN_EXTENSIONS]
# What each version added to the default, the newest first: see current_extensions().
_ADDED_LATER = (
    ".vsdx .vsdm .vssx .vssm .vstx .vstm .vsd .vss .vst .pub .mpp .wbk .wiz .xlw .xlk .slk .xml .mht .mhtml .shtm .xht",
    ".vhd .vhdx",
    ".cab .arj .ace",
    ".xz .bz2 .txz .tbz .tbz2 .jar .msix .appx .msixbundle .appxbundle",
    ".txt",
    ".library-ms .settingcontent-ms .scf .iqy .csv .rdp .reg .sct .jnlp .appinstaller",
    ".dotx .pot .potx .pps .ppsx .xla .xlt .xltx .psm1 .wsh .shtml .xhtml .sh .command "
    ".lnk .url .msc .com .pif .elf .ppa .sldm",                                # after 4.9
    ".tar .tgz .gz",                                                           # 4.9
    ".dot .xlsb .xltm .xlam .xlm .potm .ppam .ppsm")                           # 4.8


def current_extensions(types: List[str]) -> List[str]:
    """A saved list of file types, brought up to date. The window saves the whole list, so
    one that holds everything an earlier version had was never a choice: it gets the types
    added since (CR-40). Any other list stays exactly as it is."""
    documents = set(types) - set(IMAGE_SCAN_EXTENSIONS)
    earlier = set(DEFAULT_EXTENSIONS)
    for added in _ADDED_LATER:
        earlier -= set(added.split())
        if documents == earlier:
            return [e for e in SUPPORTED_EXTENSIONS if e in types or e in DEFAULT_EXTENSIONS]
    return types


# Configuration - paths derive from the user's home directory and adapt to the OS
CONFIG: Dict[str, Any] = {
    # "production" = the supported on-prem edition (docs/RELEASE_SCOPE.md): every
    # required layer must be available and enabled, emulation is refused.
    "profile": _getenv("AEGIS_PROFILE", "standard").strip().lower(),
    # M28: one setting for the GUI, the CLI and the background service at login.
    # Unset: the defaults. Set, even to an empty value: exactly that list.
    "scan_directories": (split_dir_list(_getenv("SCAN_DIRECTORIES"))
                         if env_is_set("SCAN_DIRECTORIES") else [str(USER_HOME / "Downloads")]),
    "file_extensions": (current_extensions(split_extension_list(_getenv("FILE_EXTENSIONS")))
                        if env_is_set("FILE_EXTENSIONS") else list(DEFAULT_EXTENSIONS)),
    "kaggle_database_path": str(DATA_DIR / "data_file.csv"),

    # --- LLM semantic layer -------------------------------------------------
    # llm_provider: "auto" (prefer a reachable LOCAL Ollama for OPSEC, else fall
    # back to OpenAI if a key is set), "ollama", "openai", or "none".
    "llm_provider": _getenv("LLM_PROVIDER", "auto"),
    "ollama_host": _getenv("OLLAMA_HOST", "http://localhost:11434"),
    "ollama_model": _getenv("OLLAMA_MODEL", "llama3.1"),
    "chatgpt_api_key": _getenv("OPENAI_API_KEY", ""),
    "chatgpt_api_url": "https://api.openai.com/v1/chat/completions",
    "openai_model": _getenv("OPENAI_MODEL", "gpt-4"),

    # --- Fuzzy / similarity hashing ----------------------------------------
    # Falls back to the bundled sample if no per-user DB exists.
    # Optional self-hosted CAPEv2 sandbox (dynamic analysis). Empty URL = off.
    "sandbox_url": _getenv("SANDBOX_URL", ""),
    "sandbox_token": _getenv("SANDBOX_TOKEN", ""),
    "sandbox_wait_seconds": _env_int("SANDBOX_WAIT_SECONDS", 600),
    # "suspicious": only files the static layers already rate Medium or worse; "all": every top-level file
    "sandbox_submit": _getenv("SANDBOX_SUBMIT", "suspicious"),
    # Docker deployment: the analysis service has no network and reaches VirusTotal,
    # the LLM and the sandbox through the intel service on this Unix socket
    # (api/intel.py; the token is AEGIS_INTEL_TOKEN or AEGIS_INTEL_TOKEN_FILE).
    "intel_socket": _getenv("AEGIS_INTEL_SOCKET", ""),
    # Kubernetes (option E): the same service over TLS on one port instead of the
    # socket: https://SERVICE-CLUSTER-IP:PORT, the private CA and the certificate's
    # name (core/intel_client.py, docs/KUBERNETES.md)
    "intel_url": _getenv("AEGIS_INTEL_URL", ""),
    "intel_ca_file": _getenv("AEGIS_INTEL_CA_FILE", ""),
    "intel_server_name": _getenv("AEGIS_INTEL_SERVER_NAME", ""),
    # Optional JavaScript emulation with box-js. Runs the attacker's script in a
    # Node sandbox: enable inside an analysis VM / container only.
    "emulation_enabled": _env_bool("EMULATION_ENABLED", False),
    "emulation_tool": _getenv("EMULATION_TOOL", "box-js"),
    "emulation_timeout": _env_int("EMULATION_TIMEOUT", 20),
    # Reviewed weight changes (e.g. from tools/calibrate_weights.py); empty = registry as shipped
    "weights_override": _getenv("WEIGHTS_OVERRIDE", ""),
    # Folder scans: each file in a worker process with a time and memory limit
    "isolate_scans": _env_bool("ISOLATE_SCANS", True),
    "scan_workers": _env_int("SCAN_WORKERS", 0),          # 0 = automatic (up to 4)
    "scan_timeout_seconds": _env_int("SCAN_TIMEOUT_SECONDS", 300),
    "worker_memory_mb": _env_int("WORKER_MEMORY_MB", 2048),  # 0 = no limit
    # Machine-readable outputs (SIEM / SOC): JSON Lines file and alert webhook
    "jsonl_path": _getenv("JSONL_PATH", ""),
    "webhook_url": _getenv("WEBHOOK_URL", ""),
    "webhook_secret": _getenv("WEBHOOK_SECRET", ""),
    "webhook_min_verdict": _getenv("WEBHOOK_MIN_VERDICT", "High"),
    # Central console (api/console.py; agent side core/console_client.py): this
    # machine's alerts and a heartbeat go to one server for many machines.
    # Desktop builds only. CONSOLE_TOKEN is the token `aegis-console add-agent`
    # printed for this machine.
    "console_url": _getenv("CONSOLE_URL", ""),
    "console_token": _getenv("CONSOLE_TOKEN", ""),
    # Optional TLS pinning and mutual TLS for the console (docs/CONSOLE.md)
    "console_ca_file": _getenv("CONSOLE_CA_FILE", ""),
    "console_client_cert": _getenv("CONSOLE_CLIENT_CERT", ""),
    "console_client_key": _getenv("CONSOLE_CLIENT_KEY", ""),
    "console_min_verdict": _getenv("CONSOLE_MIN_VERDICT", "Medium"),
    "console_heartbeat_minutes": _env_int("CONSOLE_HEARTBEAT_MINUTES", 5),
    # Off by default: when on, the background service asks the console for a newer
    # signed rule pack at every heartbeat and installs it after checking it against
    # this machine's own RULEPACK_PUBLIC_KEYS (core/console_client.update_rulepack)
    "console_rulepack_updates": _env_bool("CONSOLE_RULEPACK_UPDATES", False),
    # SIEM export (core/siem.py): alerts as ECS JSON or CEF, one RFC 5424 syslog
    # message each over tls:// (or tcp://, or udp://) - a third outbox channel.
    # Desktop only.
    "siem_url": _getenv("SIEM_URL", ""),
    "siem_format": _getenv("SIEM_FORMAT", "ecs").lower(),
    "siem_min_verdict": _getenv("SIEM_MIN_VERDICT", "Medium"),
    "siem_syslog_facility": _getenv("SIEM_SYSLOG_FACILITY", "local0").lower(),
    "siem_ca_file": _getenv("SIEM_CA_FILE", ""),
    "siem_client_cert": _getenv("SIEM_CLIENT_CERT", ""),
    "siem_client_key": _getenv("SIEM_CLIENT_KEY", ""),
    # E-mail alerts (core/mailer.py): metadata only, SMTP with TLS; the password
    # comes from the secret store (SMTP_PASSWORD). In Docker these belong to the
    # intel service, which sends for the analysis service.
    "smtp_host": _getenv("SMTP_HOST", ""),
    "smtp_port": _env_int("SMTP_PORT", 465),
    "smtp_security": _getenv("SMTP_SECURITY", "tls").lower(),
    "smtp_user": _getenv("SMTP_USER", ""),
    "smtp_password": _getenv("SMTP_PASSWORD", ""),
    "alert_email_from": _getenv("ALERT_EMAIL_FROM", ""),
    "alert_email_to": _getenv("ALERT_EMAIL_TO", ""),
    "alert_email_min_verdict": _getenv("ALERT_EMAIL_MIN_VERDICT", "High"),
    "alert_email_per_hour": _env_int("ALERT_EMAIL_PER_HOUR", 20),
    "alert_email_per_day": _env_int("ALERT_EMAIL_PER_DAY", 100),
    # The alert outbox (core/outbox.py): pending alerts, retried until delivered
    "outbox_dir": _getenv("OUTBOX_DIR", str(APP_DIR / "outbox")),
    "outbox_max_age_hours": _env_float("OUTBOX_MAX_AGE_HOURS", 24),
    "outbox_max_pending": _env_int("OUTBOX_MAX_PENDING", 10_000),
    # Folder monitoring (core/folder_watch.py, desktop): scan files as they arrive
    "watch_dirs": _getenv("WATCH_DIRS", ""),
    "watch_settle_seconds": _env_float("WATCH_SETTLE_SECONDS", 2),
    "watch_max_queue": _env_int("WATCH_MAX_QUEUE", 1000),
    "watch_retry_minutes": _env_float("WATCH_RETRY_MINUTES", 5),
    # Optional cloud storage of reports and logs (core/cloud.py): off by default,
    # desktop only, a redacted upload view to one S3-compatible bucket over HTTPS.
    "cloud_upload": _env_bool("CLOUD_UPLOAD", False),
    "cloud_endpoint": _getenv("CLOUD_ENDPOINT", ""),
    "cloud_region": _getenv("CLOUD_REGION", "us-east-1"),
    "cloud_bucket": _getenv("CLOUD_BUCKET", ""),
    "cloud_prefix": _getenv("CLOUD_PREFIX", "aegis"),
    "cloud_access_key_id": _getenv("CLOUD_ACCESS_KEY_ID", ""),
    "cloud_secret_access_key": _getenv("CLOUD_SECRET_ACCESS_KEY", ""),
    "cloud_pseudonym_key": _getenv("CLOUD_PSEUDONYM_KEY", ""),
    "cloud_ca_bundle": _getenv("CLOUD_CA_BUNDLE", ""),
    "cloud_conditional_writes": _env_bool("CLOUD_CONDITIONAL_WRITES", True),
    "cloud_upload_full": _env_bool("CLOUD_UPLOAD_FULL", False),
    "cloud_spool_dir": _getenv("CLOUD_SPOOL_DIR", str(APP_DIR / "cloud_spool")),
    "cloud_spool_days": _env_float("CLOUD_SPOOL_DAYS", 30),
    "cloud_spool_max_mb": _env_float("CLOUD_SPOOL_MAX_MB", 1024),
    # Signed rule packs: base64 Ed25519 public keys allowed to sign them (comma-separated)
    "rulepack_public_keys": [k for k in _getenv("RULEPACK_PUBLIC_KEYS", "").split(",") if k.strip()],
    "data_dir": str(DATA_DIR),
    # Known-good files: one SHA-256 per line, optional "# note" after it
    "allowlist_path": _getenv("ALLOWLIST_PATH", str(DATA_DIR / "allowlist.txt")),
    "fuzzy_signature_db": _getenv("FUZZY_SIGNATURE_DB", str(DATA_DIR / "fuzzy_signatures.json")),
    "fuzzy_max_bytes": 20 * 1024 * 1024,   # don't fuzzy-hash files larger than this

    # --- YARA ---------------------------------------------------------------
    "yara_rules_dir": _getenv("YARA_RULES_DIR", str(BUNDLED_RULES_DIR)),

    # --- VirusTotal ---------------------------------------------------------
    "virustotal_api_key": _getenv("VIRUSTOTAL_API_KEY", ""),
    # Privacy: by default only the file's SHA-256 is looked up. Uploading an
    # unknown file shares its full content with VirusTotal (and, through it,
    # with VT Enterprise subscribers) - opt in explicitly if you accept that.
    "virustotal_upload_unknown": _env_bool("VT_UPLOAD_UNKNOWN", False),
    # Free public API: 4 requests/minute. Set 0 to disable client-side pacing.
    "virustotal_requests_per_minute": _env_float("VT_REQUESTS_PER_MINUTE", 4),
    "http_timeout": _env_int("HTTP_TIMEOUT", 30),

    # --- Result cache (VirusTotal + LLM answers, keyed by SHA-256) ---------
    "cache_enabled": _env_bool("CACHE_ENABLED", True),
    "cache_db_path": _getenv("CACHE_DB_PATH", str(DATA_DIR / "scan_cache.sqlite3")),
    "cache_ttl_hours": _env_float("CACHE_TTL_HOURS", 24),

    # --- Archives -----------------------------------------------------------
    "archive_max_depth": 3,
    "archive_max_total_mb": 100,
    "archive_max_members": 500,
    "archive_scan_members": 25,       # members that get the full pipeline
    # Containers inside containers (mail -> zip -> document) are followed this
    # many levels deep; deeper ones are still inspected but not unpacked.
    "max_nesting": 2,

    # --- E-mail (MailGuard) -------------------------------------------------
    "mail_max_attachments": 50,
    "mail_scan_attachments": 25,      # attachments that get the full pipeline

    # --- ML classifier ------------------------------------------------------
    # Without a trained model the transparent rule engine is used. Train one
    # with --train-ml BENIGN_DIR MALICIOUS_DIR (needs requirements-ml.txt).
    "ml_enabled": _env_bool("ML_ENABLED", True),
    "ml_model_path": _getenv("ML_MODEL_PATH", str(DATA_DIR / "ml_model.joblib")),

    # --- Pipeline staging (4.4.0-beta.2) ------------------------------------
    # The slow layers (ML, LLM, VirusTotal) run last. They are skipped when the
    # earlier layers already put the file at 100/100, where nothing can change the
    # verdict, and otherwise run at the same time instead of one after another.
    "skip_heavy_when_saturated": _env_bool("SKIP_HEAVY_WHEN_SATURATED", True),
    "parallel_heavy_layers": _env_bool("PARALLEL_HEAVY_LAYERS", True),
    "qr_scan_enabled": _env_bool("QR_SCAN_ENABLED", True),
    # Detector plugins (engine/plugins.py): installed packages to load, by name
    # (comma-separated; none by default), and the points a plugin's "high"
    # finding adds (0, the default: reported, not scored; at most 20).
    "plugins": [n.strip() for n in _getenv("PLUGINS", "").split(",") if n.strip()],
    "plugin_max_points": _env_float("PLUGIN_MAX_POINTS", 0),

    # --- Quarantine ---------------------------------------------------------
    "quarantine_dir": str(QUARANTINE_DIR),
    "keystore_dir": str(KEYSTORE_DIR),
    # "" (off, default) | "critical" | "high": quarantine files at/above this
    # verdict automatically after they are scanned.
    "auto_quarantine": _getenv("AUTO_QUARANTINE", "").strip().lower(),

    # --- Mailbox (IMAP) scanning -------------------------------------------
    # Read-only, TLS only. Use an app password. Empty host = off.
    "imap_host": _getenv("IMAP_HOST", ""),
    "imap_port": _env_int("IMAP_PORT", 993),
    "imap_starttls": _env_bool("IMAP_STARTTLS", False),
    "imap_user": _getenv("IMAP_USER", ""),
    "imap_password": _getenv("IMAP_PASSWORD", ""),
    "imap_folder": _getenv("IMAP_FOLDER", "INBOX"),
    "imap_since_days": _env_int("IMAP_SINCE_DAYS", 7),
    "imap_max_messages": _env_int("IMAP_MAX_MESSAGES", 200),
    "imap_max_mb": _env_float("IMAP_MAX_MB", 25),
    "imap_state_path": str(DATA_DIR / "imap_state.json"),
    "imap_check_minutes": _env_int("IMAP_CHECK_MINUTES", 0),   # background mode; 0 = off

    # --- Canary tripwires ---------------------------------------------------
    "canary_registry": str(DATA_DIR / "canaries.json"),
    "canary_check_minutes": _env_int("CANARY_CHECK_MINUTES", 5),
    # On a NEW trigger: "" (alert only, default) or any of "network_off,script"
    "canary_response": _getenv("CANARY_RESPONSE", ""),
    "canary_response_script": _getenv("CANARY_RESPONSE_SCRIPT", ""),
    "canary_contain_mode": _getenv("CANARY_CONTAIN_MODE", "suspend"),   # or "terminate"
    "canary_contain_exclude": _getenv("CANARY_CONTAIN_EXCLUDE", ""),    # extra process names
    "canary_lock_dirs": _getenv("CANARY_LOCK_DIRS", ""),                # default: canary folders
    "containment_state_file": str(DATA_DIR / "containment_state.json"),

    # --- Runtime protection (core/runtime_guard.py, background mode) ---------
    # Off by default. Watches which process writes which file in RUNTIME_GUARD_DIRS
    # (default: WATCH_DIRS) and stops one that writes encrypted-looking files at
    # ransomware speed. The thresholds are this layer's own documented defaults
    # (docs/RUNTIME_PROTECTION.md); no other layer's weight or threshold is used.
    "runtime_guard": _env_bool("RUNTIME_GUARD", False),
    "runtime_guard_dirs": _getenv("RUNTIME_GUARD_DIRS", ""),
    "runtime_guard_source": _getenv("RUNTIME_GUARD_SOURCE", "auto"),   # fanotify, etw, endpointsecurity, fsevents, watchdog
    # macOS: the Endpoint Security helper to start as a child when the system
    # extension's socket is absent (deploy/macos-es, docs/MACOS_ENDPOINT_SECURITY.md).
    "runtime_es_helper": _getenv("RUNTIME_ES_HELPER", ""),
    "runtime_guard_window_seconds": _env_float("RUNTIME_GUARD_WINDOW_SECONDS", 10),
    "runtime_guard_encrypted_files": _env_int("RUNTIME_GUARD_ENCRYPTED_FILES", 10),
    "runtime_guard_note_files": _env_int("RUNTIME_GUARD_NOTE_FILES", 3),
    "runtime_guard_mode": _getenv("RUNTIME_GUARD_MODE", "suspend"),    # or "terminate"
    "runtime_guard_exclude": _getenv("RUNTIME_GUARD_EXCLUDE", ""),     # extra process names
    "runtime_guard_response": _getenv("RUNTIME_GUARD_RESPONSE", ""),   # e.g. lock_folders
    # Remote encryption over SMB (core/remote_sessions.py): end the client's
    # session and block its address when the writer is the file server.
    "remote_guard": _env_bool("REMOTE_GUARD", True),
    "remote_guard_block": _env_bool("REMOTE_GUARD_BLOCK", True),
    "remote_guard_ports": _getenv("REMOTE_GUARD_PORTS", "445,139"),
    "remote_guard_never_block": _getenv("REMOTE_GUARD_NEVER_BLOCK", ""),
    "remote_guard_poll_seconds": _env_float("REMOTE_GUARD_POLL_SECONDS", 0.5),
    "samba_conf": _getenv("SAMBA_CONF", ""),
    # Fileless / in-memory checks (core/fileless.py), part of runtime protection:
    # script-host and LOLBin command lines, memfd programs, executable memory
    # without a file, YARA rules in rules/memory/ on flagged processes' memory.
    "runtime_fileless": _env_bool("RUNTIME_FILELESS", True),
    "runtime_fileless_yara": _env_bool("RUNTIME_FILELESS_YARA", True),
    "runtime_fileless_interval": _env_float("RUNTIME_FILELESS_INTERVAL", 1.0),
    # --- File recovery store (core/recovery.py; fed by runtime protection) -----
    # Keeps the last good copy of files in the protected folders so files
    # encrypted before the guard stopped the process can be restored with
    # --recover. New feature defaults, docs/RUNTIME_PROTECTION.md section 7.
    "recovery_store": _env_bool("RECOVERY_STORE", False),
    "recovery_dir": _getenv("RECOVERY_DIR", str(APP_DIR / "recovery")),
    "recovery_max_mb": _env_int("RECOVERY_MAX_MB", 1024),
    "recovery_max_file_mb": _env_int("RECOVERY_MAX_FILE_MB", 32),
    "recovery_versions": _env_int("RECOVERY_VERSIONS", 3),
    # --- Tamper protection (core/tamper.py, docs/TAMPER_PROTECTION.md) --------
    # Where the background service keeps its run markers and heartbeats. The
    # system service (--install-service) sets it to a folder only root /
    # Administrators can write (/var/lib/aegis-sentinel and the like).
    "service_state_dir": _getenv("SERVICE_STATE_DIR", str(DATA_DIR)),

    "report_directory": str(REPORT_DIR),
    "scan_interval_hours": _env_int("SCAN_INTERVAL_HOURS", 6),
}

VERDICT_RANK = {"Clean": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
