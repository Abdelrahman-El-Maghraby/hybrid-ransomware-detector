"""The main window: sidebar, pages, timers."""

import logging
import platform
import queue
import threading
from typing import Any

from aegis_gui.common import (
    APP_VERSION,
    BG,
    ENV_FILE,
    MUTED,
    PANEL,
    PANEL_3,
    RS,
    SELECT,
    SIDEBAR,
    SIDEBAR_2,
    TEXT,
    Path,
    ctk,
    datetime,
    messagebox,
    timedelta,
    tkfont,
    ttk,
)
from aegis_gui.formatting import count, humanize_delta, mono_family, read_report, when_text
from aegis_gui.pages.dashboard import DashboardPage
from aegis_gui.pages.database import DatabasePage
from aegis_gui.pages.logs import LogsPage
from aegis_gui.pages.monitoring import MonitoringPage
from aegis_gui.pages.outputs import OutputsPage
from aegis_gui.pages.protection import ProtectionPage
from aegis_gui.pages.reports import ReportsPage
from aegis_gui.pages.scan import ScanPage
from aegis_gui.pages.settings import SettingsPage
from aegis_gui.state import QueueLogHandler, ScanController, SettingsStore
from aegis_gui.widgets import fit_wrapped_labels, match_title_bar

# --- Appearance -----------------------------------------------------------------------

def apply_appearance(wanted: str) -> None:
    """Light, dark, or as the computer is set ("system")."""
    if wanted == "system" and platform.system() == "Linux":
        # customtkinter asks the computer 33 times a second, and on Linux every
        # question starts a program (gsettings): there the app asks once.
        wanted = "dark" if ctk.AppearanceModeTracker.detect_appearance_mode() else "light"
    ctk.set_appearance_mode(wanted)


# --- Application ---------------------------------------------------------------------

class App(ctk.CTk):
    NAV = [("dashboard", "Overview"), ("scan", "Scan"), ("monitoring", "Monitoring"),
           ("protection", "Protection"), ("reports", "Reports"), ("logs", "Logs"),
           ("database", "Known malware"), ("outputs", "Alerts & cloud"),
           ("settings", "Settings")]
    NAV_HEADINGS = {"reports": "History", "database": "Set up"}      # above that page's name
    DELIVERY_SECONDS = 60              # retry queued alerts, upload the cloud spool

    def __init__(self):
        self.settings = SettingsStore()
        apply_appearance(self.settings["appearance"])
        super().__init__(fg_color=BG)
        self.title("Aegis Sentinel")
        self.geometry("1180x760")
        self.minsize(1024, 660)

        # The computer's own font (a font needs the window to exist first).
        family = tkfont.nametofont("TkDefaultFont").actual("family")
        ctk.ThemeManager.theme["CTkFont"]["family"] = family      # buttons and other widgets
        self.font_ui = ctk.CTkFont(family, 13)
        self.font_bold = ctk.CTkFont(family, 13, "bold")
        self.font_small = ctk.CTkFont(family, 12)
        self.font_h1 = ctk.CTkFont(family, 24, "bold")
        self.font_h2 = ctk.CTkFont(family, 18, "bold")
        self.font_mono_small = ctk.CTkFont(mono_family(), 11)
        self._style_table()

        # state
        self.scanner = RS.RansomwareScanner(self._build_config())
        if self.settings.unsaved_scan_settings:    # M28: chosen before they were shared
            self.save_scan_settings()
        self.bus: queue.Queue[Any] = queue.Queue()
        self.log_queue: queue.Queue[str] = queue.Queue()
        self.controller = ScanController(self.bus)
        self.next_scan_at = None
        self.last_scan_at = None
        self.last_canary_report = None
        self.layer_problems = 0          # needed checks that cannot run (Settings counts them)
        self._canary_check_running = False
        self._alerted_signature = None
        # Real-time tripwire watching (watchdog thread -> bus -> UI thread).
        self.canary_watcher = RS.CanaryWatcher(self.scanner.canaries,
                                               lambda: self.bus.put(("canary_event",)))
        self.monitor = None              # core.folder_watch.FolderMonitor (F1)
        self._delivery_ticks = 0
        self._cleaned_spool_at = None
        from core.cloud import install_event_spool
        install_event_spool(self.scanner.config)       # only with CLOUD_UPLOAD=true

        log_handler = QueueLogHandler(self.log_queue)
        logging.getLogger("RansomwareScanner").addHandler(log_handler)
        self.gui_log = logging.getLogger("RansomwareScanner.GUI")

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self.content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")

        self.pages = {
            "dashboard": DashboardPage(self),
            "scan": ScanPage(self),
            "monitoring": MonitoringPage(self),
            "protection": ProtectionPage(self),
            "outputs": OutputsPage(self),
            "reports": ReportsPage(self),
            "database": DatabasePage(self),
            "logs": LogsPage(self),
            "settings": SettingsPage(self),
        }
        self.current_page = None
        self.show_page("dashboard")

        self._bootstrap_last_report()
        self.after(600, self._first_run_check)
        self.reset_schedule()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(120, self._poll)
        self.after(1000, self._tick)
        self.after(4000, self._canary_tick)
        if self.settings["monitor_enabled"] and self.settings["watch_dirs"]:
            self.start_monitor()
        match_title_bar(self)
        self.gui_log.info(f"GUI started (v{APP_VERSION}) on {platform.system()}")

    # -- construction helpers ---------------------------------------------------------

    def save_scan_settings(self) -> None:
        """Share the scan folders, file types and interval with the background
        service through the .env file (M28)."""
        from aegis_gui.integration import save_scan_settings
        save_scan_settings(self.scanner.config, self.settings, ENV_FILE)

    def _build_config(self) -> dict:
        config = dict(RS.CONFIG)
        config["scan_directories"] = list(self.settings["scan_directories"])
        config["file_extensions"] = list(self.settings["file_extensions"])
        config["scan_interval_hours"] = int(self.settings["scan_interval_hours"])
        return config

    def _build_sidebar(self):
        sidebar = ctk.CTkFrame(self, fg_color=SIDEBAR, width=204, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.pack_propagate(False)
        ctk.CTkFrame(sidebar, height=18, fg_color="transparent").pack()

        self.nav_buttons = {}
        for key, label in self.NAV:
            if key in self.NAV_HEADINGS:
                ctk.CTkLabel(sidebar, text=self.NAV_HEADINGS[key], font=self.font_small,
                             text_color=MUTED, anchor="w", height=16
                             ).pack(fill="x", padx=17, pady=(18, 4))
            button = ctk.CTkButton(sidebar, text=label, anchor="w", height=30,
                                   corner_radius=6, fg_color="transparent",
                                   hover_color=SIDEBAR_2, text_color=TEXT, font=self.font_ui,
                                   command=lambda k=key: self.show_page(k))
            button.pack(fill="x", padx=10, pady=1)
            self.nav_buttons[key] = button

        ctk.CTkLabel(sidebar, text=f"Version {APP_VERSION}", font=self.font_small, height=16,
                     text_color=MUTED, anchor="w").pack(side="bottom", fill="x", padx=17,
                                                       pady=(2, 18))
        self.protection_label = ctk.CTkLabel(sidebar, text="", font=self.font_small, height=16,
                                             text_color=MUTED, anchor="w")
        self.protection_label.pack(side="bottom", fill="x", padx=17)
        # What the app is doing now; seen from every page.
        self.status_label = ctk.CTkLabel(sidebar, text="", font=self.font_small, height=16,
                                         text_color=TEXT, anchor="w", justify="left",
                                         wraplength=164)
        self.status_label.pack(side="bottom", fill="x", padx=17, pady=(0, 6))

    def _style_table(self):
        """The results table is a ttk widget: it takes one colour, not a (light, dark)
        pair, and does not follow the display scaling by itself."""
        def pick(pair):
            return self._apply_appearance_mode(pair)
        scale = ctk.ScalingTracker.get_widget_scaling(self)
        family, panel = self.font_ui.actual("family"), pick(PANEL)
        style = ttk.Style(self)
        style.theme_use("clam")
        flat = dict(borderwidth=0, relief="flat", bordercolor=panel, lightcolor=panel,
                    darkcolor=panel)
        style.configure("RD.Treeview", background=panel, fieldbackground=panel,
                        foreground=pick(TEXT), rowheight=round(30 * scale),
                        font=(family, -round(13 * scale)), **flat)
        style.configure("RD.Treeview.Heading", background=panel, foreground=pick(MUTED),
                        font=(family, -round(12 * scale)), **flat)
        style.map("RD.Treeview", background=[("selected", pick(SELECT))],
                  foreground=[("selected", pick(TEXT))])
        style.map("RD.Treeview.Heading", background=[("active", panel)])
        # No room for the arrow of a folder: the table has no levels.
        style.layout("RD.Treeview.Item", [("Treeitem.padding", {"sticky": "nswe", "children": [
            ("Treeitem.image", {"side": "left", "sticky": ""}),
            ("Treeitem.text", {"side": "left", "sticky": ""})]})])

    def _set_scaling(self, *args, **kwargs):
        super()._set_scaling(*args, **kwargs)          # moved to a screen with another scaling
        if hasattr(self, "font_ui"):
            self._style_table()

    def _set_appearance_mode(self, mode_string):
        super()._set_appearance_mode(mode_string)      # customtkinter calls this on a change
        if hasattr(self, "font_ui"):                   # not while the window is being made
            self._style_table()
            for window in (self, *self.winfo_children()):
                if window is self or isinstance(window, ctk.CTkToplevel):
                    match_title_bar(window)

    def _bootstrap_last_report(self):
        """Fill the Overview page from the most recent JSON report, if any."""
        dashboard = self.pages["dashboard"]
        dashboard.load_results([])
        try:
            reports = sorted(Path(self.scanner.report_dir).glob("ransomware_scan_*.json"),
                             key=lambda p: p.stat().st_mtime, reverse=True)
            if reports:
                self.last_scan_at = datetime.fromtimestamp(reports[0].stat().st_mtime)
                dashboard.load_results(read_report(reports[0]))
        except Exception:                      # the app starts whatever that file holds
            self.gui_log.exception("Could not load the latest report")
            dashboard.load_results([])
            dashboard.problem = "The last report cannot be read"
        dashboard.refresh()

    # -- navigation ----------------------------------------------------------------------

    def show_page(self, key: str):
        if self.current_page is not None:
            self.pages[self.current_page].pack_forget()
        self.current_page = key
        page = self.pages[key]
        page.pack(fill="both", expand=True)
        page.on_show()
        fit_wrapped_labels(page)
        for nav_key, button in self.nav_buttons.items():
            chosen = nav_key == key
            button.configure(fg_color=PANEL_3 if chosen else "transparent",
                             hover_color=PANEL_3 if chosen else SIDEBAR_2)

    # -- scanning ------------------------------------------------------------------------

    def start_full_scan(self):
        self.start_scan(mode="all")

    def start_scan(self, mode="all", target=None):
        if self.controller.running:
            return
        if mode == "all" and not self.settings["scan_directories"]:
            self.show_page("scan")
            messagebox.showinfo("No folders chosen", "Choose at least one folder to scan first.")
            return
        self.pages["dashboard"].scan_started()
        self.pages["scan"].set_running(True)
        self.status_label.configure(text="Scanning…")
        if self.controller.start(self.scanner, mode, target):
            self.gui_log.info(f"Scan started from GUI (mode={mode})")
            if self.current_page != "dashboard":
                self.show_page("dashboard")

    def stop_scan(self):
        if self.controller.running:
            self.controller.stop()
            self.status_label.configure(text="Stopping after this file…")

    def _scan_finished(self, results, problem=""):
        self.pages["dashboard"].scan_finished(results, problem)
        self.pages["scan"].set_running(False)
        self.status_label.configure(text="")

    # -- event bus / polling ------------------------------------------------------------------

    def _poll(self):
        try:
            while True:
                event = self.bus.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        try:
            while True:
                line = self.log_queue.get_nowait()
                if self.current_page == "logs":
                    self.pages["logs"].append(line)
        except queue.Empty:
            pass
        self.after(120, self._poll)

    def _handle_event(self, event):
        kind = event[0]
        dashboard = self.pages["dashboard"]
        if kind == "progress":
            _, done, total, path, result = event
            dashboard.scan_progress(done, total, path, result)
            self.status_label.configure(text=f"Scanning {done:,} of {total:,}")
        elif kind == "scan_done":
            _, results, _report_text, cancelled = event
            self.last_scan_at = datetime.now()
            self.reset_schedule()
            self._scan_finished(results, "The scan was stopped before it finished"
                                if cancelled else "")
        elif kind == "scan_error":
            self._scan_finished(None, f"The scan failed: {event[1]}")
        elif kind == "isolation_unavailable":
            self._on_isolation_unavailable(*event[1:])
        elif kind == "monitor_results":
            for result in event[1]:
                dashboard.table.add(result, first=True)
            dashboard.refresh()
            if self.current_page == "monitoring":
                self.pages["monitoring"].refresh_status()
        elif kind == "output_test":
            self.pages["outputs"].show_test_result(event[1], event[2])
        elif kind == "autostart_done":
            self.pages["settings"].autostart_finished(event[1], event[2])
        elif kind == "canary_report":
            self._canary_check_running = False
            self._on_canary_report(event[1])
        elif kind == "canary_event":
            self.check_canaries_now()

    def _on_isolation_unavailable(self, missed, mode, target):
        """Isolated workers could not start: say so, never scan in this process."""
        self._scan_finished(None, f"{count(missed, 'file')} not scanned: the isolated scan "
                                  "workers could not start")
        if messagebox.askretrycancel(
                "Aegis Sentinel: isolated scanning unavailable",
                f"Isolated scan workers could not start, so {missed} file(s) were not "
                "scanned. No file was scanned in the main process.\n\n"
                "The cause is in the Logs page. Retry the scan?"):
            self.start_scan(mode=mode, target=target)

    # -- canary tripwires ---------------------------------------------------------------------

    def check_canaries_now(self):
        """Verify canaries in a worker thread; the result arrives on the bus."""
        self.canary_watcher.refresh()          # follows canaries deployed / removed
        if self._canary_check_running or not self.scanner.canaries.entries():
            self.refresh_protection_views()
            return
        self._canary_check_running = True

        def work():
            try:
                report = self.scanner.check_canaries(
                    notify=True, touched=self.canary_watcher.take_touched())
            except Exception:
                self.gui_log.exception("Canary check failed")
                report = None
            self.bus.put(("canary_report", report))

        threading.Thread(target=work, daemon=True).start()

    def _canary_tick(self):
        self.check_canaries_now()
        minutes = max(1, int(self.scanner.config.get("canary_check_minutes", 5)))
        self.after(minutes * 60 * 1000, self._canary_tick)

    def _on_canary_report(self, report):
        if report is None:
            return
        self.last_canary_report = report
        self.refresh_protection_views()
        if report.triggered:
            signature = tuple(sorted((f.path, f.status) for f in report.findings))
            if signature != self._alerted_signature:
                self._alerted_signature = signature
                details = "\n".join(f"[{f.status}] {f.path}" for f in report.findings[:8])
                messagebox.showwarning(
                    "Ransomware tripwire triggered",
                    f"{report.summary()}\n\n{details}\n\nDisconnect from the network and "
                    "investigate running processes before rebooting.")
        else:
            self._alerted_signature = None

    def refresh_protection_views(self):
        try:
            self.pages["dashboard"].refresh()
            if self.current_page == "protection":
                self.pages["protection"].on_show()
        except Exception:
            self.gui_log.exception("Could not refresh protection views")

    # -- schedule -----------------------------------------------------------------------------

    def reset_schedule(self):
        if self.settings["schedule_enabled"]:
            hours = int(self.settings["scan_interval_hours"])
            self.next_scan_at = datetime.now() + timedelta(hours=hours)
        else:
            self.next_scan_at = None
        self._refresh_protection()
        self.pages["dashboard"].refresh_meta()

    def _tick(self):
        if (self.next_scan_at is not None and datetime.now() >= self.next_scan_at
                and not self.controller.running):
            self.gui_log.info("Scheduled scan triggered.")
            self.start_scan(mode="all")
        if self.current_page == "dashboard":
            self.pages["dashboard"].refresh_meta()
        if self.current_page == "monitoring":
            self.pages["monitoring"].refresh_status()
        self._delivery_ticks += 1
        if self._delivery_ticks >= self.DELIVERY_SECONDS:
            self._delivery_ticks = 0
            self.run_deliveries()
        self.after(1000, self._tick)

    # -- monitoring, alerts and cloud (F1, F4, F5) ------------------------------------------
    def start_monitor(self):
        """Start (or restart) folder monitoring; an error sentence, or None."""
        from core.folder_watch import FolderMonitor
        self.stop_monitor()
        folders = list(self.settings["watch_dirs"])
        if not folders:
            return "Add a folder to watch first."
        cfg = self.scanner.config
        monitor = FolderMonitor(self.scanner, folders, float(cfg.get("watch_settle_seconds") or 2),
                                int(cfg.get("watch_max_queue") or 1000),
                                float(cfg.get("watch_retry_minutes") or 5),
                                on_results=lambda rs: self.bus.put(("monitor_results", rs)))
        if not monitor.start():
            return ("Monitoring could not start: install 'watchdog' (pip install watchdog) "
                    "and check that the folders exist.")
        self.monitor = monitor
        self.settings["monitor_enabled"] = True
        return None

    def stop_monitor(self, remember: bool = True):
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor = None
            if remember:
                self.settings["monitor_enabled"] = False

    def config_changed(self):
        """Settings saved on the Alerts & cloud page: use them from now on."""
        from core import cloud, outbox
        outbox._MAILERS.clear()
        cloud._UPLOADER.clear()
        cloud.install_event_spool(self.scanner.config)
        RS.CONFIG.update({k: v for k, v in self.scanner.config.items() if k in RS.CONFIG})

    def run_deliveries(self):
        """Retry queued alerts and upload the cloud spool, off the UI thread."""
        from core import cloud
        from core.outbox import flush_pending
        cfg = self.scanner.config
        cleanup = (self._cleaned_spool_at is None
                   or (datetime.now() - self._cleaned_spool_at).total_seconds() > 86_400)
        if cleanup:
            self._cleaned_spool_at = datetime.now()

        def work():
            flush_pending(cfg)
            try:
                cloud.run_uploads(cfg, cleanup=cleanup)
            except Exception as e:                       # logged; retried next minute
                logging.getLogger("RansomwareScanner.GUI").warning("Cloud upload: %s", e)
        threading.Thread(target=work, name="aegis-deliveries", daemon=True).start()

    def _refresh_protection(self):
        # Item 11: this shows the scheduled-scan setting only; "Protection on"
        # suggested a guarantee that scheduled scans do not give.
        enabled = self.settings["schedule_enabled"]
        self.protection_label.configure(
            text="Scheduled scans on" if enabled else "Scheduled scans off")

    def last_scan_text(self) -> str:
        return f"Last scan: {when_text(self.last_scan_at)}" if self.last_scan_at else ""

    def next_scan_text(self) -> str:
        if self.next_scan_at is None:
            return "Scheduled scans are off"
        delta = (self.next_scan_at - datetime.now()).total_seconds()
        return f"Next scan in {humanize_delta(delta)}"

    # -- shutdown ---------------------------------------------------------------------------------

    def _first_run_check(self):
        """Once: if a needed check cannot run on this computer, say so and show the
        Settings page, instead of letting every scan quietly be partial."""
        if self.settings.data.get("diagnostics_seen"):
            return
        self.settings.data["diagnostics_seen"] = True
        self.settings.save()
        problems = [t for lvl, t in self.pages["settings"].refresh_diagnostics() if lvl == "problem"]
        if not problems:
            return
        self.show_page("settings")
        messagebox.showwarning(
            "Some checks cannot run",
            "Scans on this computer will be marked partial until these are fixed:\n\n"
            + "\n".join(f"• {p}" for p in problems[:8])
            + "\n\nSettings › Checks lists everything and can copy a report.",
            parent=self)

    def _on_close(self):
        if self.controller.running:
            if not messagebox.askyesno("Scan in progress",
                                       "A scan is still running. Stop it and exit?"):
                return
            self.controller.stop()
        self.gui_log.info("GUI closed.")
        self.destroy()

    def destroy(self):
        watcher = getattr(self, "canary_watcher", None)
        if watcher is not None:
            watcher.stop()
        if getattr(self, "monitor", None) is not None:
            self.stop_monitor(remember=False)      # starts again with the app next time
        super().destroy()


def main():
    from engine.config import CONFIG, init_runtime
    from engine.validation import ConfigError, check_config
    init_runtime()
    try:
        check_config(CONFIG)
    except ConfigError as e:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Aegis Sentinel: invalid configuration", str(e))
        root.destroy()
        raise SystemExit(2) from e
    app = App()
    app.mainloop()
