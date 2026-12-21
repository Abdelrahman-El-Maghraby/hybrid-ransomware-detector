"""The window with the result of one file: the verdict, what can be done about it, the
reasons, and (one step deeper) what every check found."""

import os
import webbrowser
from typing import Any

from aegis_gui.common import AMBER_SOFT, BG, MUTED, TEXT, ctk, messagebox
from aegis_gui.findings import CLEAN, FOUND, findings, findings_summary, reasons, safe_line
from aegis_gui.formatting import (
    CHECK_NAMES,
    STATE_COLOURS,
    count,
    gap_rows,
    local_folder,
    open_path,
    provenance_rows,
    result_risk,
    result_state,
    result_verdict,
    size_text,
    verdict_text,
    virustotal_link,
)
from aegis_gui.widgets import (
    Fold,
    Group,
    ScrollArea,
    StateSign,
    fit_wrapped_labels,
    match_title_bar,
    primary_button,
    quiet_button,
    text_label,
)


class DetailWindow(ctk.CTkToplevel):
    REASONS = 8                          # shown at once; the others are in a fold

    def __init__(self, app: Any, result: dict) -> None:
        super().__init__(app, fg_color=BG)
        self.app = app
        self.result = result
        status = result.get("scan_status") or "complete"
        self.partial, self.failed = status != "complete", status == "failed"
        self.title(safe_line(result.get("file_name", "Scan result")))
        self.geometry("680x640")
        self.minsize(560, 480)
        self.after(80, self._to_front)
        self.bind("<Escape>", lambda _event: self.destroy())

        self.scroll_area = ScrollArea(self)
        self.scroll_area.pack(fill="both", expand=True, padx=(24, 6), pady=(22, 6))
        self._header()
        self._actions()
        self._why()
        self._gaps()
        self._file_facts()
        self._details()
        fit_wrapped_labels(self)
        match_title_bar(self)

    def _to_front(self) -> None:
        if self.winfo_exists():
            self.lift()
            self.focus_force()

    # -- what it is, and what can be done ------------------------------------------------
    def _header(self) -> None:
        app, result = self.app, self.result
        state = result_state(result)
        head = ctk.CTkFrame(self.scroll_area, fg_color="transparent")
        head.pack(fill="x")
        sign = StateSign(head, app)
        sign.show(state)
        sign.pack(side="left", padx=(0, 14))
        words = ctk.CTkFrame(head, fg_color="transparent")
        words.pack(side="left", fill="x", expand=True)
        text_label(words, app, safe_line(result.get("file_name", "?")), TEXT, 520,
                   font=app.font_h2, height=24).pack(fill="x")
        text_label(words, app, f"{verdict_text(result)}  ·  risk {result_risk(result)} of 100",
                   STATE_COLOURS[state], 520, font=app.font_ui).pack(fill="x", pady=(2, 0))
        if (result.get("quarantine") or {}).get("original_removed"):
            text_label(words, app, "In quarantine. It can be restored on the Protection page.",
                       wrap=520).pack(fill="x", pady=(2, 0))

    def _actions(self) -> None:
        result = self.result
        actions = ctk.CTkFrame(self.scroll_area, fg_color="transparent", height=0)
        actions.pack(fill="x", pady=(14, 20))
        path = str(result.get("file_path", ""))
        self.undo_button = None
        if "!/" not in path and os.path.isfile(path):
            make = primary_button if result_state(result) == "danger" else quiet_button
            self.quarantine_button = make(actions, text="Quarantine file", command=self._quarantine)
            self.quarantine_button.pack(side="left", padx=(0, 8))
            # shown once the file is in the vault: puts it back where it was
            self.undo_button = quiet_button(actions, text="Undo", command=self._undo_quarantine)
        folder = local_folder(result.get("file_path"))   # CR-30: none for imap://
        if folder is not None:
            quiet_button(actions, text="Show in folder",
                         command=lambda: open_path(folder)).pack(side="left", padx=(0, 8))
        vt = (result.get("scan_results") or {}).get("virustotal") or {}
        link = virustotal_link(vt.get("permalink"))      # CR-30
        if link:
            quiet_button(actions, text="VirusTotal report",
                         command=lambda: webbrowser.open(link)).pack(side="left")

    # -- the reasons -----------------------------------------------------------------------
    def _why(self) -> None:
        why = reasons(self.result)
        group = Group(self.scroll_area, self.app, "Why", (
            "The points add up to the risk. Each kind of evidence has a limit, and the total "
            "stops at 100.") if any(r.points for r in why) else "")
        if not why:
            group.rows.add("This file was not checked" if self.failed else
                           "Nothing suspicious was found"
                           + (" in what was checked" if self.partial else ""))
        self._reason_rows(group.rows, why[:self.REASONS])
        rest = why[self.REASONS:]
        if rest:
            group.rows.fold(group.rows.add(count(len(rest), "more reason")), "Show",
                            lambda fold: self._reason_rows(fold, rest))

    def _reason_rows(self, rows: Any, why: list) -> None:
        for reason in why:
            row = rows.add(reason.title, reason.text)
            if reason.points:
                row.state(self.app, f"+{reason.points:g}", TEXT)

    def _gaps(self) -> None:
        """What was not inspected, and why (engine/completeness.py)."""
        gaps = gap_rows(self.result)
        names = {**CHECK_NAMES, "worker": "The scan failed", "isolation": "The scan did not start"}
        if gaps:
            rows = Group(self.scroll_area, self.app,
                         "Not checked" if self.failed else "Not fully checked",
                         "The verdict covers only what was checked.").rows
            for layer, reason, where in gaps:
                rows.add(names.get(layer, layer) or "More",
                         safe_line(reason) + (f"\n{safe_line(where)}" if where else ""))

    # -- the file, and how it was checked --------------------------------------------------
    def _file_facts(self) -> None:
        result = self.result
        rows = Group(self.scroll_area, self.app, "File").rows
        rows.add("Location", safe_line(result.get("file_path", "—"), 1000))
        rows.add("Size", size_text(result.get("file_size")))
        rows.add("Checked", safe_line(result.get("scan_time", "—")))
        row = rows.add("SHA-256", safe_line(result.get("sha256_hash") or "—"))
        quiet_button(row.right, text="Copy", command=self._copy_sha).pack()
        rows.add("MD5", safe_line(result.get("md5_hash") or "—"))

    def _details(self) -> None:
        rows = Group(self.scroll_area, self.app, "Details").rows
        found = findings(self.result)
        row = rows.add("What each check found", findings_summary(found) if not self.failed else
                       "The scan failed." + (" What it had found is kept." if found else ""))
        if found:
            rows.fold(row, "Show", lambda fold: self._finding_rows(fold, found))
        made_by = provenance_rows(self.result)
        if made_by:
            rows.fold(rows.add("Rules and services", "What this result was made with, and what was "
                                                     "sent outside this computer."), "Show",
                      lambda fold: self._fact_rows(fold, made_by))

    @staticmethod
    def _fact_rows(rows: Any, facts: list) -> None:
        for label, value in facts:
            rows.add(label, safe_line(value, 2000))

    def _finding_rows(self, fold: Fold, found: list) -> None:
        colours = {FOUND: AMBER_SOFT, CLEAN: MUTED}
        for f in found:
            fold.add(f.check, "\n".join([f.text, *f.evidence]).strip()).state(
                self.app, f.state, colours.get(f.state, MUTED))

    # -- actions -----------------------------------------------------------------------------
    def _copy_sha(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.result.get("sha256_hash", ""))

    def _quarantine(self, confirm: bool = True) -> None:
        path = str(self.result.get("file_path", ""))
        if confirm and not messagebox.askyesno(
                "Quarantine file",
                f"Move this file to the quarantine?\n\n{safe_line(path, 1000)}\n\n"
                "It is encrypted with AES-256-GCM and removed from its folder. "
                "You can restore it from the Protection page.", parent=self):
            return
        verdict = result_verdict(self.result)
        try:
            meta = self.app.scanner.quarantine_file(
                path, reason=f"manual (GUI): {verdict}, risk {result_risk(self.result)}/100",
                result=self.result)
        except Exception as e:
            messagebox.showerror("Quarantine failed", str(e), parent=self)
            return
        self.result["quarantine"] = {"id": meta["id"], "vault_file": meta["vault_file"],
                                     "original_removed": meta["original_removed"]}
        self.quarantine_button.configure(state="disabled", text="In quarantine")
        if self.undo_button is not None:
            self.undo_button.pack(side="left", padx=(0, 8), after=self.quarantine_button)
        self.app.gui_log.warning(f"Quarantined from GUI: {path} -> vault id {meta['id']}")
        self.app.refresh_protection_views()
        if confirm:
            messagebox.showinfo("Quarantined", f"The file is in quarantine (id {meta['id']}). "
                                "Undo puts it back.", parent=self)

    def _undo_quarantine(self, confirm: bool = True) -> Any:
        """Restore the file this window quarantined to where it was. The vault never
        overwrites: if a new file took its place, it comes back as
        <name>.restored-<id>. Every restore is in the audit log (RESTORED ...)."""
        item = (self.result.get("quarantine") or {}).get("id")
        if not item:
            return None
        path = str(self.result.get("file_path", ""))
        if confirm and not messagebox.askyesno(
                "Undo quarantine",
                f"Put this file back where it was?\n\n{safe_line(path, 1000)}\n\nIts result was "
                f"{result_verdict(self.result)}, risk {result_risk(self.result)} of 100. Only "
                "restore it if you are sure it is safe.", parent=self):
            return None
        try:
            dest = self.app.scanner.quarantine_vault.restore(item)
        except Exception as e:
            messagebox.showerror("Undo failed", str(e), parent=self)
            return None
        self.result.pop("quarantine", None)
        self.quarantine_button.configure(state="normal", text="Quarantine file")
        if self.undo_button is not None:
            self.undo_button.pack_forget()
        self.app.gui_log.warning(f"Quarantine undone from GUI: vault id {item} -> {dest}")
        self.app.refresh_protection_views()
        if confirm:
            moved = "" if str(dest) == path else ("\n\nA new file had taken its place, so it was "
                                                  f"restored as:\n{dest}")
            messagebox.showinfo("Restored", f"The file is back in its folder.{moved}", parent=self)
        return dest
