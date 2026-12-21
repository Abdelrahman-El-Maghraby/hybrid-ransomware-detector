"""Monitoring page (F2 for F1): watched folders, start/stop, live status, and the
pause when isolated workers cannot start (with a retry)."""

from typing import Any, List

from aegis_gui.common import AMBER_SOFT, MUTED, OK, RED_SOFT, ctk, filedialog
from aegis_gui.formatting import count
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import Group, fit_wrapped_labels, quiet_button, switch, text_label


class MonitoringPage(BasePage):
    # a dialog attribute, so the GUI smoke test can answer it
    ask_folder = staticmethod(lambda: filedialog.askdirectory(title="Watch a folder"))

    def __init__(self, app: Any) -> None:
        super().__init__(app, "Monitoring", scroll=True)
        rows = Group(self.body, app, note="Dangerous files are quarantined only if you chose that on "
                                          "the Protection page. The app's own folders are never "
                                          "scanned, and links that lead out of a watched folder are "
                                          "not followed.").rows
        self.watch_row = rows.add("Watch folders for new files")
        self.running_var = ctk.BooleanVar()
        switch(self.watch_row.right, self.running_var, self._toggle).pack(side="right")
        self.retry_button = quiet_button(self.watch_row.right, text="Try again now",
                                         command=self._retry)

        self.folders = Group(self.body, app, "Watched folders")
        self.status_group = Group(self.body, app, "Since monitoring started")
        self.status_label = self.status_group.rows.add_widget(
            lambda master: text_label(master, app, font=app.font_ui, height=20))
        self.status_group.pack_forget()

    def on_show(self) -> None:
        self._refresh_folders()
        self.refresh_status()

    # -- views -----------------------------------------------------------------------
    def _running(self) -> bool:
        return self.app.monitor is not None and self.app.monitor.running

    def _refresh_folders(self) -> None:
        rows, folders = self.folders.rows, self.app.settings["watch_dirs"]
        rows.clear()
        for folder in folders:
            quiet_button(rows.add(folder).right, text="Remove",
                         command=lambda f=folder: self._remove(f)).pack()
        last = rows.add("" if folders else "No folder is watched yet")
        quiet_button(last.right, text="Add folder…", command=self._add).pack()
        fit_wrapped_labels(rows)

    def refresh_status(self) -> None:
        running = self._running()
        self.running_var.set(running)
        if not running:
            self.retry_button.pack_forget()
            self.status_group.pack_forget()
            self.watch_row.say("New and changed files are checked as soon as they stop changing.")
            return
        st = self.app.monitor.status()
        if st["paused"]:
            self.watch_row.say(f"Paused: {st['paused']}. Files are tried again automatically.",
                               RED_SOFT)
            self.retry_button.pack(side="left", padx=(0, 10))
        else:
            self.watch_row.say(f"Watching {count(len(st['folders']), 'folder')}.", OK)
            self.retry_button.pack_forget()
        self.status_label.configure(
            text=f"Scanned: {st['scanned']}     Waiting: {st['pending']}     "
                 f"Unchanged, skipped: {st['duplicates']}     "
                 f"Not scanned, too many at once: {st['dropped']}",
            text_color=RED_SOFT if st["dropped"] else MUTED)
        if not self.status_group.winfo_manager():
            self.status_group.pack(fill="x", pady=(0, 22))
            fit_wrapped_labels(self.status_group)

    # -- actions ---------------------------------------------------------------------
    def _save(self, folders: List[str]) -> None:
        self.app.settings["watch_dirs"] = folders
        if self._running():
            self.app.start_monitor()                 # restart with the new folders
        self._refresh_folders()
        self.refresh_status()

    def _add(self) -> None:
        folder = self.ask_folder()
        if folder and folder not in self.app.settings["watch_dirs"]:
            self._save(list(self.app.settings["watch_dirs"]) + [folder])

    def _remove(self, folder: str) -> None:
        self._save([f for f in self.app.settings["watch_dirs"] if f != folder])

    def _toggle(self) -> None:
        message = None
        if self._running():
            self.app.stop_monitor()
        else:
            message = self.app.start_monitor()
        self.refresh_status()
        if message:                                  # it could not start: say why
            self.watch_row.say(message, AMBER_SOFT)

    def _retry(self) -> None:
        if self.app.monitor is not None:
            self.app.monitor.resume()
        self.refresh_status()
