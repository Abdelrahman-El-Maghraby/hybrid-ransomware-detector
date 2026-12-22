"""Scan page: the folders and file types to scan, and a scan of one file."""

import os
from functools import partial
from typing import Any, Dict

from aegis_gui.common import (
    ACCENT,
    ACCENT_HOVER,
    AMBER_SOFT,
    BORDER_2,
    MUTED,
    ON_ACCENT,
    RS,
    TEXT,
    ctk,
    filedialog,
)
from aegis_gui.formatting import TypeGroup, count, file_type_groups
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import Group, Rows, fit_wrapped_labels, primary_button, quiet_button, switch


class ScanPage(BasePage):
    def __init__(self, app: Any) -> None:
        super().__init__(app, "Scan", scroll=True)
        self.scan_button = primary_button(self.header, text="Scan now", width=100, height=32,
                                          command=app.start_full_scan)
        self.scan_button.pack(side="right")
        self.file_button = quiet_button(self.header, text="Scan one file…", height=32,
                                        command=self._scan_single_file)
        self.file_button.pack(side="right", padx=8)
        self.stop_button = quiet_button(self.header, text="Stop", width=84, height=32,
                                        command=app.stop_scan)

        self.folders = Group(self.body, app, "Folders",
                             "The background scanner that can start at login uses the same "
                             "folders and file types.")
        self._build_file_types()
        self.refresh_directories()

    # -- folders -----------------------------------------------------------------------

    def refresh_directories(self) -> None:
        rows = self.folders.rows
        rows.clear()
        directories = self.app.settings["scan_directories"]
        for directory in directories:
            exists = os.path.isdir(directory)
            row = rows.add(os.path.basename(directory.rstrip("/\\")) or directory)
            row.say(directory if exists else f"{directory}\nThis folder cannot be found.",
                    MUTED if exists else AMBER_SOFT)
            quiet_button(row.right, text="Remove",
                         command=lambda d=directory: self._remove_directory(d)).pack()
        last = rows.add("" if directories else "No folders chosen yet")
        quiet_button(last.right, text="Add folder…", command=self._add_directory).pack()
        fit_wrapped_labels(rows)

    def _save_directories(self, directories: list) -> None:
        self.app.settings["scan_directories"] = directories
        self.app.scanner.scan_dirs = directories
        self.app.save_scan_settings()
        self.refresh_directories()

    def _add_directory(self) -> None:
        chosen = filedialog.askdirectory(title="Choose a folder to scan")
        if chosen and chosen not in self.app.settings["scan_directories"]:
            self._save_directories([*self.app.settings["scan_directories"], chosen])

    def _remove_directory(self, directory: str) -> None:
        self._save_directories([d for d in self.app.settings["scan_directories"] if d != directory])

    # -- file types ----------------------------------------------------------------------

    def _build_file_types(self) -> None:
        app = self.app
        rows = Group(self.body, app, "File types").rows
        self.ext_vars: Dict[str, Any] = {
            ext: ctk.BooleanVar(value=ext in app.settings["file_extensions"])
            for ext in RS.SUPPORTED_EXTENSIONS}
        self._type_rows = []
        for kind in file_type_groups(RS.SUPPORTED_EXTENSIONS):
            row, chosen = rows.add(kind.title, kind.text), ctk.BooleanVar()
            switch(row.right, chosen, partial(self._choose_group, kind, chosen)).pack()
            self._type_rows.append((kind, row, chosen))
        single = rows.add("Single file types", "Choose exactly which types are scanned.")
        self._build_single_types(rows.fold(single, "Choose…"))
        self._show_types()

    def _build_single_types(self, rows: Rows) -> None:
        def boxes(master: Any) -> Any:
            grid = ctk.CTkFrame(master, fg_color="transparent")
            for i, (ext, var) in enumerate(self.ext_vars.items()):
                ctk.CTkCheckBox(grid, text=ext, variable=var, font=self.app.font_ui, width=88,
                                checkbox_width=18, checkbox_height=18, corner_radius=5,
                                border_width=1, text_color=TEXT, fg_color=ACCENT,
                                hover_color=ACCENT_HOVER, border_color=BORDER_2,
                                checkmark_color=ON_ACCENT, command=self._extensions_changed
                                ).grid(row=i // 8, column=i % 8, sticky="w", pady=3)
            return grid
        rows.add_widget(boxes)

    def _choose_group(self, kind: TypeGroup, chosen: Any) -> None:
        for ext in kind.extensions:
            self.ext_vars[ext].set(chosen.get())
        self._extensions_changed()

    def _extensions_changed(self) -> None:
        selected = [ext for ext, var in self.ext_vars.items() if var.get()]
        if not selected:                             # a scan of no type at all finds nothing
            self.ext_vars[".pdf"].set(True)
            selected = [".pdf"]
        self.app.settings["file_extensions"] = selected
        self.app.scanner.file_extensions = selected
        self.app.save_scan_settings()                # M28: also for the service
        self._show_types()

    def _show_types(self) -> None:
        """The group switches follow the single types: on while any type is chosen."""
        for kind, row, chosen in self._type_rows:
            on = sum(1 for ext in kind.extensions if self.ext_vars[ext].get())
            chosen.set(on > 0)
            some = 0 < on < len(kind.extensions)
            row.say(f"{on} of {count(len(kind.extensions), 'type')} chosen" if some else kind.text)

    # -- scanning ----------------------------------------------------------------------

    def _scan_single_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Choose a file to scan",
            filetypes=[("Documents & archives",
                        " ".join("*" + e for e in RS.SUPPORTED_EXTENSIONS)),
                       ("All files", "*.*")])
        if chosen:
            self.app.start_scan(mode="file", target=chosen)

    def set_running(self, running: bool) -> None:
        self.file_button.configure(state="disabled" if running else "normal")
        shown, hidden = ((self.stop_button, self.scan_button) if running
                         else (self.scan_button, self.stop_button))
        hidden.pack_forget()
        shown.pack(side="right", before=self.file_button)
