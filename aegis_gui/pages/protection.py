"""Protection page: decoy files, the quarantine and its key, saved answers."""

import os
from typing import Any

from aegis_gui.common import (
    AMBER_SOFT,
    ENV_FILE,
    MUTED,
    OK,
    PANEL,
    RED,
    RS,
    ctk,
    datetime,
    filedialog,
    messagebox,
    set_key,
)
from aegis_gui.findings import safe_line
from aegis_gui.formatting import count, when_text
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import (
    Group,
    SecretDialog,
    choice,
    fit_wrapped_labels,
    primary_button,
    quiet_button,
)

AUTO_QUARANTINE_CHOICES = {"Off": "", "High and above": "high", "Critical only": "critical"}


class ProtectionPage(BasePage):
    """Decoy files (canaries), the encrypted quarantine, and the result cache."""

    def __init__(self, app: Any) -> None:
        super().__init__(app, "Protection", scroll=True)
        self._build_decoys()
        self._build_quarantine()
        self._build_cache()

    def _build_decoys(self) -> None:
        app = self.app
        minutes = int(app.scanner.config.get("canary_check_minutes", 5))
        watched = (f"They are watched all the time, and checked every {count(minutes, 'minute')},"
                   if RS.WATCHDOG_AVAILABLE else
                   f"They are checked every {count(minutes, 'minute')} (install 'watchdog' to "
                   "watch them all the time)")
        # The limits stay on the page: an alarm is not prevention.
        group = Group(self.body, app, "Decoy files",
                      "Documents named !000_… in the folders you scan. Nobody should open or "
                      "change them: when one changes, ransomware is probably running right now. "
                      f"{watched} while this window is open and by the background scanner. The "
                      "alarm comes after encryption has started, so it limits the damage; it does "
                      "not stop an attack from starting. The CANARY_RESPONSE setting can also "
                      "suspend the program, lock folders or cut the network.")
        self.canary_row = group.rows.add("Decoy files")
        self.deploy_button = primary_button(self.canary_row.right, text="Set up",
                                            command=self._deploy)
        self.check_button = quiet_button(self.canary_row.right, text="Check now",
                                         command=app.check_canaries_now)
        self.canary_fold = group.rows.fold(self.canary_row, "Manage")
        self.canary_list = self.canary_fold.add_widget(
            lambda master: ctk.CTkTextbox(master, height=110, fg_color=PANEL, text_color=MUTED,
                                          font=app.font_mono_small, wrap="none", border_width=0))
        row = self.canary_fold.add("All decoy files", "Add them to folders you chose later, or "
                                                      "delete every one.")
        quiet_button(row.right, text="Add missing", command=self._deploy).pack(side="left")
        quiet_button(row.right, text="Remove all", text_color=RED,
                     command=self._remove).pack(side="left", padx=(8, 0))

    def _build_quarantine(self) -> None:
        app = self.app
        rows = Group(self.body, app, "Quarantine",
                     "A file in quarantine is encrypted (AES-256-GCM) and cannot run. It leaves its "
                     "folder only after the encrypted copy has been checked.").rows
        row = rows.add("Quarantine files after a scan", "Which files are moved without asking you.")
        current = str(app.scanner.config.get("auto_quarantine") or "")
        label = next((k for k, v in AUTO_QUARANTINE_CHOICES.items() if v == current), "Off")
        self.auto_var = ctk.StringVar(value=label)
        choice(row.right, app, list(AUTO_QUARANTINE_CHOICES), self.auto_var,
               self._auto_changed).pack()
        self.key_row = rows.add("Quarantine key", "Without it, files in quarantine cannot be "
                                                    "restored on another computer or after a "
                                                    "reinstall. Keep a backup.")
        quiet_button(self.key_row.right, text="Back up…",
                     command=self._export_key).pack(side="left")
        quiet_button(self.key_row.right, text="Restore key…",
                     command=self._import_key).pack(side="left", padx=(8, 0))
        self.vault = Group(self.body, app, "Files in quarantine")

    def _build_cache(self) -> None:
        self.cache_row = Group(self.body, self.app, "Saved answers").rows.add("")
        self.clear_button = quiet_button(self.cache_row.right, text="Clear",
                                         command=self._clear_cache)
        self.clear_button.pack()

    # -- refresh -------------------------------------------------------------------
    def on_show(self) -> None:
        self._refresh_canaries()
        self._refresh_vault()
        self._refresh_cache()

    def _refresh_canaries(self) -> None:
        entries = self.app.scanner.canaries.entries()
        report = self.app.last_canary_report
        alarm = bool(entries and report is not None and report.triggered)
        title = f"{count(len(entries), 'decoy file')} in place" if entries else "Not set up"
        if alarm:
            title, text, colour = "A decoy file was changed", report.summary(), RED
        elif not entries:
            text, colour = "They raise the alarm when ransomware starts changing your files.", MUTED
        elif report is not None:
            text, colour = f"None was changed. Last check: {self._checked_at(report)}", OK
        else:
            text, colour = "The first check has not run yet.", MUTED
        self.canary_row.title.configure(text=title)
        self.canary_row.say(text, colour)
        for button in (self.deploy_button, self.check_button, self.canary_fold.button):
            button.pack_forget()
        if entries:
            self.check_button.pack(side="left")
            self.canary_fold.button.pack(side="left", padx=(8, 0))
        else:
            self.canary_fold.close()
            self.deploy_button.pack(side="left")

        lines = [safe_line(e["path"], 1000) for e in entries] or ["—"]
        if alarm:
            lines = [safe_line(f"[{f.status}] {f.path}", 1000) for f in report.findings] + [""] + lines
        self.canary_list.configure(state="normal", height=min(180, 22 + 15 * len(lines)))
        self.canary_list.delete("1.0", "end")
        self.canary_list.insert("1.0", "\n".join(lines))
        self.canary_list.configure(state="disabled")

    @staticmethod
    def _checked_at(report: Any) -> str:
        try:
            return when_text(datetime.strptime(report.checked_at, "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            return str(report.checked_at)

    def _refresh_vault(self) -> None:
        rows = self.vault.rows
        rows.clear()
        try:
            items = self.app.scanner.quarantine_vault.list()
        except Exception as e:
            rows.add("The quarantine cannot be opened").say(str(e), AMBER_SOFT)
            return
        if not items:
            rows.add("Nothing in quarantine")
        for item in items[:100]:
            path = safe_line(item.get("original_path") or "?", 1000)      # L-E9
            verdict = (item.get("extra") or {}).get("verdict")
            row = rows.add(os.path.basename(path) or path, "\n".join(filter(None, [
                f"{verdict or 'Quarantined'}  ·  {item.get('quarantined_at', '?')}  ·  "
                f"{item.get('id')}", path, safe_line(item.get("reason") or "")])))
            quiet_button(row.right, text="Restore",
                         command=lambda i=item["id"]: self._restore(i)).pack(side="left")
            quiet_button(row.right, text="Delete", text_color=RED,
                         command=lambda i=item["id"]: self._delete(i)).pack(side="left", padx=(8, 0))
        if len(items) > 100:
            rows.add(f"{len(items) - 100} more", "The command line lists all of them: "
                                                 "--list-quarantine")
        fit_wrapped_labels(rows)

    def _refresh_cache(self) -> None:
        cache = self.app.scanner.cache
        if cache is None or not cache.enabled:
            self.cache_row.title.configure(text="Answers are not saved")
            self.clear_button.pack_forget()
            return
        st = cache.stats()
        self.clear_button.configure(state="normal" if st["entries"] else "disabled")
        self.cache_row.title.configure(
            text=f"{count(st['entries'], 'answer') if st['entries'] else 'No answers'} from "
                 "VirusTotal and the language model")
        self.cache_row.say("An unchanged file is not asked about again."
                           + (f" {st['expired']} out of date." if st["expired"] else ""))

    # -- actions ---------------------------------------------------------------------
    # (the dialogs are attributes so the GUI smoke test can answer them)
    ask_save_path = staticmethod(lambda: filedialog.asksaveasfilename(
        title="Save the quarantine key backup", defaultextension=".aegiskey",
        initialfile="quarantine-key.aegiskey"))
    ask_open_path = staticmethod(lambda: filedialog.askopenfilename(
        title="Choose a quarantine key backup"))

    def ask_secret(self, title: str, prompt: str) -> Any:
        return SecretDialog.ask(self.app, title, prompt)

    def _export_key(self) -> None:
        from aegis_gui.integration import export_key_backup
        path = self.ask_save_path()
        if not path:
            return
        first = self.ask_secret("Key backup", "Passphrase for the backup (10+ characters):")
        if not first:
            return
        again = self.ask_secret("Key backup", "The same passphrase again:")
        if again is None:
            return
        message = export_key_backup(self.app.scanner.quarantine_vault, path, first, again)
        self.key_row.say(message, OK if message.startswith("Key backup written") else AMBER_SOFT)

    def _import_key(self) -> None:
        from aegis_gui.integration import import_key_backup
        path = self.ask_open_path()
        if not path:
            return
        passphrase = self.ask_secret("Key backup", "Passphrase of the backup:")
        if not passphrase:
            return
        vault = self.app.scanner.quarantine_vault
        message = import_key_backup(vault, path, passphrase)
        if "different quarantine key is already installed" in message and messagebox.askyesno(
                "Replace the quarantine key?",
                "A different key is installed. Items it encrypted can only be restored "
                "with it. Replace it (the current key is kept as a .bak file)?"):
            message = import_key_backup(vault, path, passphrase, replace=True)
        self.key_row.say(message, AMBER_SOFT if message.startswith("Not imported") else OK)
        self._refresh_vault()

    def _deploy(self) -> None:
        dirs = [d for d in self.app.settings["scan_directories"] if os.path.isdir(d)]
        if not dirs:
            messagebox.showinfo("No folders", "Choose a folder on the Scan page first.")
            return
        created = self.app.scanner.deploy_canaries(dirs)
        self.app.gui_log.info(f"Deployed {len(created)} canary file(s) from GUI.")
        messagebox.showinfo("Decoy files are set up",
                            f"{count(len(created), 'new decoy file')} in {count(len(dirs), 'folder')}.")
        self.app.check_canaries_now()

    def _remove(self) -> None:
        if not messagebox.askyesno("Remove decoy files", "Delete every decoy file this app created?"):
            return
        removal = self.app.scanner.canaries.remove_report()
        self.app.last_canary_report = None
        self.app.gui_log.info(f"Removed {removal.removed} canary file(s) from GUI.")
        if removal.kept or removal.renamed:      # CR-15: never only in the log
            messagebox.showwarning("Decoy files kept", removal.summary())
        self.app.refresh_protection_views()
        self.on_show()

    def _restore(self, item_id: str, confirm: bool = True) -> None:
        if confirm and not messagebox.askyesno(
                "Restore file", "Decrypt this file and put it back where it was?\n\n"
                                "Only do this if you are sure it is a false positive."):
            return
        try:
            dest = self.app.scanner.quarantine_vault.restore(item_id)
        except Exception as e:
            messagebox.showerror("Restore failed", str(e))
            return
        self.app.gui_log.warning(f"Restored vault item {item_id} -> {dest}")
        if confirm:
            messagebox.showinfo("Restored", f"Restored to:\n{dest}")
        self.app.refresh_protection_views()
        self.on_show()

    def _delete(self, item_id: str, confirm: bool = True) -> None:
        if confirm and not messagebox.askyesno("Delete permanently",
                                               "Permanently delete this file from quarantine?"):
            return
        try:
            self.app.scanner.quarantine_vault.delete(item_id)
        except Exception as e:
            messagebox.showerror("Delete failed", str(e))
            return
        self.app.refresh_protection_views()
        self.on_show()

    def _auto_changed(self, label: str) -> None:
        value = AUTO_QUARANTINE_CHOICES.get(label, "")
        try:
            ENV_FILE.touch(exist_ok=True)
            set_key(str(ENV_FILE), "AUTO_QUARANTINE", value)
        except Exception as e:
            self.app.gui_log.error(f"Could not save AUTO_QUARANTINE: {e}")
        RS.CONFIG["auto_quarantine"] = value
        self.app.scanner.config["auto_quarantine"] = value
        self.app.gui_log.info(f"Automatic quarantine set to: {label}")

    def _clear_cache(self) -> None:
        if self.app.scanner.cache is not None:
            removed = self.app.scanner.cache.clear()
            self.app.gui_log.info(f"Cleared {removed} cached result(s).")
        self._refresh_cache()
