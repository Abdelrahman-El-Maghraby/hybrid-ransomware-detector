"""Settings page: appearance, schedule, start at login, keys, the checks, locations."""

import logging
import platform
import threading
from typing import Any, List, Tuple

from aegis_gui.common import (
    ACCENT,
    AMBER_SOFT,
    BORDER_2,
    ENV_FILE,
    MUTED,
    OK,
    RED_SOFT,
    RS,
    Path,
    ctk,
    set_key,
)
from aegis_gui.formatting import (
    check_rows,
    count,
    diagnostic_rows,
    diagnostics_text,
    mask_key,
    open_path,
)
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import (
    Fold,
    Group,
    choice,
    entry,
    primary_button,
    quiet_button,
    switch,
    text_label,
)

APPEARANCE = {"System": "system", "Light": "light", "Dark": "dark"}


class SettingsPage(BasePage):
    def __init__(self, app: Any) -> None:
        super().__init__(app, "Settings", scroll=True)
        self._build_general()
        self._build_services()
        self._build_checks()
        rows = Group(self.body, app, "Files on this computer").rows
        for label, target in [("Application folder", RS.APP_DIR), ("Reports", RS.REPORT_DIR),
                              ("Log file", RS.LOG_FILE)]:
            quiet_button(rows.add(label, str(target)).right, text="Open",
                         command=lambda t=target: open_path(t)).pack()

    def _build_general(self) -> None:
        app = self.app
        rows = Group(self.body, app).rows
        self.appearance_var = ctk.StringVar(value=next(
            (k for k, v in APPEARANCE.items() if v == app.settings["appearance"]), "System"))
        choice(rows.add("Appearance").right, app, list(APPEARANCE), self.appearance_var,
               self._appearance_changed).pack()

        self.schedule_var = ctk.BooleanVar(value=app.settings["schedule_enabled"])
        switch(rows.add("Scan automatically", "All your folders, while this window is open").right,
               self.schedule_var, self._schedule_toggled).pack()
        self.interval_row = rows.add("")
        self.interval_slider = ctk.CTkSlider(
            self.interval_row.right, from_=1, to=24, number_of_steps=23, width=220, height=16,
            progress_color=ACCENT, fg_color=BORDER_2, button_color=ACCENT,
            button_hover_color=ACCENT, command=self._interval_changed)
        self.interval_slider.set(app.settings["scan_interval_hours"])
        self.interval_slider.pack()
        self._interval_changed(app.settings["scan_interval_hours"])

        self.autostart_var = ctk.BooleanVar(value=detect_autostart())
        self.autostart_row = rows.add("Start the background scanner at login",
                                      "It scans your folders when this window is closed.")
        self.autostart_switch = switch(self.autostart_row.right, self.autostart_var,
                                       self._autostart_toggled)
        self.autostart_switch.pack()

    def _build_services(self) -> None:
        app = self.app
        rows = Group(self.body, app, "Online services (optional)",
                     "Keys are kept in the computer's keyring (macOS Keychain, Windows Credential "
                     "Manager, Linux Secret Service), never in a file. An environment variable "
                     "with the same name is used first. An empty field keeps the current key.").rows
        self.key_rows = {}
        for env_name, config_key, label in [
                ("VIRUSTOTAL_API_KEY", "virustotal_api_key", "VirusTotal key"),
                ("OPENAI_API_KEY", "chatgpt_api_key", "OpenAI key")]:
            row = rows.add(label, mask_key(app.scanner.config.get(config_key)))
            field = entry(row.right, app, show="•", placeholder_text="Paste a new key")
            field.pack()
            self.key_rows[env_name] = (field, row.text, config_key)
        save_row = rows.add("")
        self.keys_label = save_row.title
        primary_button(save_row.right, text="Save keys", command=self._save_keys).pack()
        self.vt_upload_var = ctk.BooleanVar(
            value=bool(app.scanner.config.get("virustotal_upload_unknown")))
        switch(rows.add("Send VirusTotal the files it has never seen",
                        "The whole file is shared with VirusTotal. When this is off, only the "
                        "file's fingerprint is sent.").right,
               self.vt_upload_var, self._vt_upload_toggled).pack()

    def _build_checks(self) -> None:
        rows = Group(self.body, self.app, "Checks").rows
        self.checks_row = rows.add("")
        quiet_button(self.checks_row.right, text="Check again",
                     command=self.refresh_diagnostics).pack(side="left")
        self.checks_fold = rows.fold(self.checks_row, "Show all", self._show_checks)
        self.diag_label = self.checks_row.text
        self.refresh_diagnostics()

    # -- the checks ----------------------------------------------------------------------

    def diagnostics(self) -> list:
        from engine.capabilities import layer_states
        from engine.config import ENV_PROBLEMS
        from engine.validation import validate_config
        _, warnings = validate_config(self.app.scanner.config, ENV_PROBLEMS)
        return diagnostic_rows(layer_states(self.app.scanner), warnings)

    def refresh_diagnostics(self) -> List[Tuple[str, str]]:
        """What needs attention, on the page; everything else is under "Show all"."""
        rows = self.diagnostics()
        problems = [t for level, t in rows if level == "problem"]
        shown = problems + [t for level, t in rows if level == "warning"]
        self.app.layer_problems = len(problems)
        self.checks_row.title.configure(
            text=f"{count(len(problems), 'check')} cannot run on this computer" if problems
            else "Every needed check can run")
        self.checks_row.say(
            "\n".join((["Scans are marked partial until this is fixed."] if problems else []) + shown),
            RED_SOFT if problems else AMBER_SOFT)
        if self.checks_fold.winfo_manager():
            self.checks_fold.close()
            self.checks_fold.turn()
        return rows

    def _show_checks(self, fold: Fold) -> None:
        from engine.capabilities import layer_states
        scanner, colours = self.app.scanner, {"Ready": OK, "Cannot run": AMBER_SOFT}
        for name, detail, word in check_rows(layer_states(scanner), scanner.llm_backend):
            fold.add(name, detail).state(self.app, word, colours.get(word, MUTED))
        notes = [t for level, t in self.diagnostics() if level == "note"]
        if notes:
            fold.add_widget(lambda master: text_label(master, self.app, "\n".join(notes)))
        last = fold.add("For a support request", "Copies the state of the checks. It holds no "
                                                 "file names, paths or keys.")
        quiet_button(last.right, text="Copy report", command=self._copy_diagnostics).pack()

    def _copy_diagnostics(self) -> None:
        report = diagnostics_text(self.diagnostics(), RS.ENGINE_VERSION,
                                  f"{platform.system()} {platform.release()}")
        self.clipboard_clear()
        self.clipboard_append(report)
        self.app.gui_log.info("Diagnostics copied to the clipboard.")

    # -- callbacks ------------------------------------------------------------------

    def _appearance_changed(self, label: str) -> None:
        from aegis_gui.app import apply_appearance
        self.app.settings["appearance"] = APPEARANCE[label]
        apply_appearance(APPEARANCE[label])

    def _schedule_toggled(self) -> None:
        self.app.settings["schedule_enabled"] = bool(self.schedule_var.get())
        self.app.reset_schedule()

    def _interval_changed(self, value: float) -> None:
        hours = int(round(float(value)))
        self.interval_row.title.configure(text=f"Every {count(hours, 'hour')}")
        if hours != self.app.settings["scan_interval_hours"]:
            self.app.settings["scan_interval_hours"] = hours
            self.app.scanner.config["scan_interval_hours"] = hours
            self.app.save_scan_settings()
            self.app.reset_schedule()

    def _autostart_toggled(self) -> None:
        desired = bool(self.autostart_var.get())
        self.autostart_switch.configure(state="disabled")
        self.autostart_row.say("Applying…")
        threading.Thread(target=self._apply_autostart, args=(desired,),
                         daemon=True).start()

    def _apply_autostart(self, desired: bool) -> None:
        try:
            ok = RS.setup_autostart() if desired else RS.remove_autostart()
        except Exception:
            logging.getLogger("RansomwareScanner.GUI").exception("Autostart change failed")
            ok = False
        self.app.bus.put(("autostart_done", desired, ok))

    def autostart_finished(self, desired: bool, ok: bool) -> None:
        self.autostart_switch.configure(state="normal")
        if ok:
            self.autostart_row.say("On: it starts the next time you log in." if desired
                                   else "Off: it no longer starts at login.", OK)
        else:
            self.autostart_var.set(detect_autostart())
            self.autostart_row.say("This could not be changed. The Logs page says why.", RED_SOFT)

    def _vt_upload_toggled(self) -> None:
        enabled = bool(self.vt_upload_var.get())
        text = ("VirusTotal uploads ON: unknown files will be shared with VirusTotal."
                if enabled else "VirusTotal uploads OFF: only fingerprints are looked up.")
        color = AMBER_SOFT if enabled else OK
        try:
            ENV_FILE.touch(exist_ok=True)
            set_key(str(ENV_FILE), "VT_UPLOAD_UNKNOWN", "true" if enabled else "false")
        except Exception as e:
            text = f"{text} Only until the app closes: could not save the setting: {e}"
            color = RED_SOFT
        RS.CONFIG["virustotal_upload_unknown"] = enabled
        self.app.scanner.config["virustotal_upload_unknown"] = enabled
        self.keys_label.configure(text=text, text_color=color)

    def _save_keys(self) -> None:
        from engine.secret_store import SecretStoreError, store
        changed = []
        try:
            for env_name, (field, status, config_key) in self.key_rows.items():
                value = field.get().strip()
                if not value:
                    continue
                store(env_name, value)           # written, read back and compared
                RS.CONFIG[config_key] = value
                self.app.scanner.config[config_key] = value
                status.configure(text=mask_key(value))
                field.delete(0, "end")
                changed.append(env_name)
        except SecretStoreError as e:            # the message never holds the key
            self.keys_label.configure(
                text=f"Could not save to the OS keyring: {e}. Nothing was written to disk; "
                     "set the key as an environment variable instead.",
                text_color=RED_SOFT)
            return
        if changed:
            self.keys_label.configure(text=f"Saved to the OS keyring: {', '.join(changed)}",
                                      text_color=OK)
            logging.getLogger("RansomwareScanner.GUI").info(
                "API keys updated via GUI: %s", ', '.join(changed))
            self.refresh_diagnostics()
        else:
            self.keys_label.configure(text="Nothing to save: both fields are empty.",
                                      text_color=MUTED)


def detect_autostart() -> bool:
    """Best-effort check of whether the CLI autostart entry currently exists."""
    system = platform.system()
    try:
        if system == "Windows" and RS.winreg is not None:
            with RS.winreg.OpenKey(RS.winreg.HKEY_CURRENT_USER,
                                   r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
                RS.winreg.QueryValueEx(key, RS.AUTOSTART_NAME)
            return True
        if system == "Darwin":
            return (Path.home() / "Library" / "LaunchAgents" /
                    f"{RS.AUTOSTART_LABEL}.plist").exists()
        return (Path.home() / ".config" / "systemd" / "user" / RS.SYSTEMD_UNIT).exists()
    except Exception:
        return False
