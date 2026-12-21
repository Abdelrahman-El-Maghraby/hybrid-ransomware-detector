"""Reports page: the results of past scans, and decoy file alarms."""

import json
from pathlib import Path
from typing import Any, Dict, Optional

from aegis_gui.common import MUTED, PANEL, PANEL_2, RED, SELECT, TEXT, ctk, datetime
from aegis_gui.formatting import count, open_path, overview_headline, when_text
from aegis_gui.pages.base import BasePage
from aegis_gui.results import ResultsTable
from aegis_gui.widgets import ScrollArea, quiet_button, text_label


class ReportsPage(BasePage):
    LIMIT = 120                          # the newest reports in the list

    def __init__(self, app: Any) -> None:
        super().__init__(app, "Reports")
        quiet_button(self.header, text="Open reports folder", height=32,
                     command=lambda: open_path(app.scanner.report_dir)).pack(side="right")
        self.body.grid_columnconfigure(1, weight=1)
        self.body.grid_rowconfigure(0, weight=1)
        self.list_frame = ScrollArea(self.body, fg_color=PANEL, corner_radius=10, width=210)
        self.list_frame.grid(row=0, column=0, sticky="nsw", padx=(0, 14), pady=(0, 24))
        self.buttons: Dict[Path, Any] = {}
        self.shown: Optional[Path] = None

        side = ctk.CTkFrame(self.body, fg_color=PANEL, corner_radius=10)
        side.grid(row=0, column=1, sticky="nsew", pady=(0, 24))
        self.title = text_label(side, app, "", TEXT, font=app.font_h2, height=24)
        self.title.pack(fill="x", padx=16, pady=(14, 0))
        self.about = text_label(side, app)
        self.about.pack(fill="x", padx=16, pady=(1, 8))
        self.table = ResultsTable(side, app)
        self.alarm = ctk.CTkTextbox(side, fg_color=PANEL, text_color=TEXT, font=app.font_mono_small,
                                    wrap="word", border_width=0)

    def on_show(self) -> None:
        for child in self.list_frame.winfo_children():
            child.destroy()
        self.buttons.clear()
        folder = Path(self.app.scanner.report_dir)
        files = sorted([*folder.glob("ransomware_scan_*.json"), *folder.glob("canary_alert_*")],
                       key=lambda p: p.stat().st_mtime, reverse=True)[:self.LIMIT]
        for path in files:
            alarm = path.name.startswith("canary_alert_")
            when = when_text(datetime.fromtimestamp(path.stat().st_mtime))
            button = ctk.CTkButton(
                self.list_frame, text=when[0].upper() + when[1:] + ("  ·  alarm" if alarm else ""),
                anchor="w", height=30, corner_radius=6, font=self.app.font_ui, fg_color="transparent",
                hover_color=PANEL_2, text_color=RED if alarm else TEXT,
                command=lambda p=path: self._show(p))
            button.pack(fill="x", pady=1)
            self.buttons[path] = button
        if files:
            self._show(self.shown if self.shown in self.buttons else files[0])
        else:
            text_label(self.list_frame, self.app, "No reports yet").pack(anchor="w", padx=10, pady=8)
            self._say("No scan has been run yet", "Each scan is kept here.")
            self.table.pack_forget()
            self.alarm.pack_forget()

    def _say(self, title: str, about: str) -> None:
        self.title.configure(text=title)
        self.about.configure(text=about, text_color=MUTED)

    def _show(self, path: Path) -> None:
        self.shown = path
        for other, button in self.buttons.items():
            button.configure(fg_color=SELECT if other == path else "transparent")
        self.table.pack_forget()
        self.alarm.pack_forget()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            if path.suffix != ".json":
                self._say("A decoy file was changed", path.name)
                self.alarm.configure(state="normal")
                self.alarm.delete("1.0", "end")
                self.alarm.insert("1.0", text)
                self.alarm.configure(state="disabled")
                self.alarm.pack(fill="both", expand=True, padx=10, pady=(0, 10))
                return
            results = json.loads(text)
            # What the scan found then, whether or not the files are still there.
            self._say(overview_headline(results, in_place=lambda _path: True)[1],
                      f"{count(len(results), 'file')} checked  ·  {path.name}")
            self.table.load(results, "")
            self.table.pack(fill="both", expand=True, padx=(12, 6), pady=(0, 10))
        except Exception as e:
            self._say("This report cannot be read", f"{path.name}: {e}")
