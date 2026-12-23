"""Settings persistence, the log bridge and the scan worker thread."""

import json
import logging
import queue
import threading
from typing import Optional

from aegis_gui.common import RS, SETTINGS_FILE
from engine.logs import TextFormatter

# --- Settings persistence -----------------------------------------------------

class SettingsStore:
    """Small JSON-backed store for GUI preferences (API keys stay in .env)."""

    DEFAULTS = {
        "scan_directories": None,      # seeded from RS.CONFIG on first run
        "file_extensions": None,
        "scan_interval_hours": None,
        "schedule_enabled": True,
        "appearance": "system",        # or "light" / "dark"
        "diagnostics_seen": False,     # the first-run check has been shown
        "watch_dirs": None,            # folder monitoring (seeded from WATCH_DIRS)
        "monitor_enabled": False,      # monitoring was on when the app closed
    }

    def __init__(self):
        self.data = {}
        try:
            if SETTINGS_FILE.exists():
                self.data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        except Exception as e:
            logging.getLogger("RansomwareScanner.GUI").error(
                "Could not read GUI settings: %s", e)
        for key, default in self.DEFAULTS.items():
            self.data.setdefault(key, default)
        # M28: a value set in the environment or .env is shared with the background
        # service and wins; otherwise the GUI's saved choice, or the default.
        from aegis_gui.integration import SCAN_FIELDS
        from engine.config import current_extensions, env_is_set
        self.data["file_extensions"] = current_extensions(self.data["file_extensions"] or [])
        self.unsaved_scan_settings = False      # GUI choices the .env file lacks
        for env, key in SCAN_FIELDS.items():
            shared = RS.CONFIG[key]
            if env_is_set(env) or not self.data[key]:
                self.data[key] = list(shared) if isinstance(shared, list) else int(shared)
            elif self.data[key] != shared:
                self.unsaved_scan_settings = True
        if self.data["watch_dirs"] is None:
            from core.folder_watch import split_dirs
            self.data["watch_dirs"] = split_dirs(RS.CONFIG.get("watch_dirs"))

    def save(self) -> None:
        try:
            tmp = SETTINGS_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            tmp.replace(SETTINGS_FILE)
        except Exception as e:
            logging.getLogger("RansomwareScanner.GUI").error(
                "Could not save GUI settings: %s", e)

    def __getitem__(self, key):
        return self.data[key]

    def __setitem__(self, key, value):
        self.data[key] = value
        self.save()


# --- Logging bridge -----------------------------------------------------------

class QueueLogHandler(logging.Handler):
    """Forwards scanner log records to the UI thread through a queue."""

    def __init__(self, log_queue: queue.Queue):
        super().__init__()
        self.log_queue = log_queue
        self.setFormatter(TextFormatter("[%(asctime)s] %(levelname)s  %(message)s",  # L-E9
                                        "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.log_queue.put_nowait(self.format(record))
        except Exception:
            pass


# --- Scan controller (worker thread) -------------------------------------------

class ScanController:
    """Owns the scan worker thread; reports back through the app event bus."""

    def __init__(self, bus: queue.Queue):
        self.bus = bus
        self.thread: Optional[threading.Thread] = None
        self.cancel_event = threading.Event()        # start() makes a new one for each scan
        self.running = False

    def start(self, scanner: "RS.RansomwareScanner", mode: str, target: Optional[str] = None) -> bool:
        if self.running:
            return False
        self.running = True
        self.cancel_event = threading.Event()
        self.thread = threading.Thread(target=self._work, daemon=True,
                                       args=(scanner, mode, target))
        self.thread.start()
        return True

    def stop(self) -> None:
        self.cancel_event.set()

    def _work(self, scanner, mode, target):
        bus = self.bus
        delivered = None
        try:
            def callback(done, total, path, res):
                bus.put(("progress", done, total, path, res))
            if mode == "file":                      # isolated like a folder scan (PR-03)
                bus.put(("progress", 0, 1, target, None))
                results = [scanner.scan_one(target)]
                bus.put(("progress", 1, 1, target, results[0]))
            elif mode == "dir":
                results = scanner.scan_directory(target, callback, self.cancel_event)
            else:
                results = scanner.scan_all_directories(callback, self.cancel_event)
            delivered = results                      # alerts go out even if the report fails

            cancelled = self.cancel_event.is_set()
            report_text = None
            if results and not cancelled:
                impact = scanner.last_impact if mode != "file" else None
                report_text = scanner.generate_report(results, impact=impact)
            bus.put(("scan_done", results, report_text, cancelled))
            if getattr(scanner, "last_not_scanned", 0):     # fail closed (D-E)
                bus.put(("isolation_unavailable", scanner.last_not_scanned, mode, target))
        except Exception as e:
            logging.getLogger("RansomwareScanner.GUI").exception("Scan failed")
            bus.put(("scan_error", str(e)))
        finally:
            self.running = False                  # a new scan may start while alerts go out
        if delivered:
            self._deliver(scanner, delivered)

    @staticmethod
    def _deliver(scanner, results) -> None:
        """The configured outputs (JSON Lines, webhook and e-mail alerts through
        the outbox), as the CLI, the background service and folder monitoring do
        after a scan. Also for a cancelled scan: what was found is still reported.
        A delivery problem is logged; it does not turn the scan into an error."""
        try:
            from core.outputs import deliver
            deliver(results, scanner.config)
        except Exception:
            logging.getLogger("RansomwareScanner.GUI").exception(
                "Delivering scan results to the configured outputs failed")
