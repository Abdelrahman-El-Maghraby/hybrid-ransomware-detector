"""Overview: what the last scan found, what still has to be set up, and the results."""

from typing import Any, List, Optional

from aegis_gui.common import ACCENT, PANEL, PANEL_2, TEXT, ctk
from aegis_gui.formatting import count, open_path, overview_headline, setup_steps, short_path
from aegis_gui.pages.base import BasePage
from aegis_gui.results import ResultsTable
from aegis_gui.widgets import (
    Group,
    StateSign,
    link_button,
    primary_button,
    quiet_button,
    text_label,
)
from engine.logs import printable


class DashboardPage(BasePage):
    def __init__(self, app: Any) -> None:
        super().__init__(app, "Overview")
        self.scanning = False                # from "Scan now" until its result is shown
        self.problem = ""                    # what kept the last scan from checking every file
        self._steps: Optional[List[Any]] = None

        self.stop_button = quiet_button(self.header, text="Stop", width=84, height=32,
                                        command=app.stop_scan)
        self.scan_button = primary_button(self.header, text="Scan now", width=100, height=32,
                                          command=app.start_full_scan)
        self.scan_button.pack(side="right")
        self._build_summary()
        self.steps = Group(self.body, app, "Finish setting up")
        self._build_results()

    def _build_summary(self) -> None:
        app = self.app
        self.summary = ctk.CTkFrame(self.body, fg_color=PANEL, corner_radius=12)
        self.summary.pack(fill="x", pady=(0, 22))
        self.summary.grid_columnconfigure(1, weight=1)
        self.sign = StateSign(self.summary, app)
        self.sign.grid(row=0, column=0, padx=(18, 14), pady=18)
        words = ctk.CTkFrame(self.summary, fg_color="transparent", corner_radius=0)
        words.grid(row=0, column=1, sticky="ew", padx=(0, 18))
        self.headline = text_label(words, app, "", TEXT, font=app.font_h2, height=24)
        self.headline.pack(fill="x")
        self.meta_label = text_label(words, app, font=app.font_ui, height=20)
        self.meta_label.pack(fill="x", pady=(1, 0))
        self.progress_bar = ctk.CTkProgressBar(words, height=6, corner_radius=3, border_width=0,
                                               fg_color=PANEL_2, progress_color=ACCENT)

    def _build_results(self) -> None:
        app = self.app
        self.results = Group(self.body, app, "Results")
        self.results.pack(fill="both", expand=True, pady=(0, 24))
        self.results.rows.pack(fill="both", expand=True)
        link_button(self.results.heading, text="Open reports folder", height=22,
                    command=lambda: open_path(app.scanner.report_dir)).pack(side="right")
        self.details_button = link_button(self.results.heading, text="Show details", height=22,
                                          state="disabled",
                                          command=lambda: self.table.open_selected())
        self.details_button.pack(side="right", padx=4)

        self.table: ResultsTable = ResultsTable(self.results.rows, app, self._row_chosen)
        self.table.pack(fill="both", expand=True, padx=(12, 6), pady=10)
        self.row_results = self.table.row_results

    def _row_chosen(self, chosen: bool) -> None:
        self.details_button.configure(state="normal" if chosen else "disabled")

    def load_results(self, results: List[dict]) -> None:
        self.table.load(results, "Nothing here yet. “Scan now” checks your folders.")

    # -- a scan, from start to finish --------------------------------------------------

    def scan_started(self) -> None:
        self.scanning, self.problem = True, ""
        self.table.clear()
        self.scan_button.pack_forget()
        self.stop_button.pack(side="right")
        self.sign.show("busy")
        self.headline.configure(text="Scanning…")
        self.meta_label.configure(text="Looking for files")
        self.progress_bar.configure(mode="indeterminate")
        self.progress_bar.pack(fill="x", pady=(8, 0))
        self.progress_bar.start()

    def scan_progress(self, done: int, total: int, path: str, result: Optional[dict]) -> None:
        if self.progress_bar.cget("mode") == "indeterminate":
            self.progress_bar.stop()
            self.progress_bar.configure(mode="determinate")
        self.progress_bar.set(done / total if total else 0)
        self.meta_label.configure(text=f"{done:,} of {total:,}  ·  {short_path(printable(path))}")
        if result is not None:
            self.table.add(result)

    def scan_finished(self, results: Optional[List[dict]], problem: str = "") -> None:
        """`results` is None when the scan failed: what it had checked stays shown."""
        self.scanning, self.problem = False, problem
        self.progress_bar.stop()
        self.progress_bar.pack_forget()
        self.stop_button.pack_forget()
        self.scan_button.pack(side="right")
        self.load_results(list(self.row_results.values()) if results is None else results)
        self.refresh()

    # -- what the page says --------------------------------------------------------------

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        """The headline and the steps left. Not on every tick: it looks at the files."""
        app = self.app
        if not self.scanning:
            state, sentence = overview_headline(
                list(self.row_results.values()), canary_report=app.last_canary_report,
                scanned=app.last_scan_at is not None, problem=self.problem)
            self.sign.show(state)
            self.headline.configure(text=sentence)
            self.refresh_meta()
        steps = setup_steps(len(app.settings["scan_directories"]),
                            len(app.scanner.canaries.entries()), app.layer_problems)
        if steps == self._steps:
            return
        self._steps = steps
        self.steps.rows.clear()
        for step in steps:
            row = self.steps.rows.add(step.title, step.text)
            quiet_button(row.right, text=step.button, width=84,
                         command=lambda page=step.page: app.show_page(page)).pack()
        if steps:
            self.steps.pack(fill="x", pady=(0, 22), after=self.summary)
        else:
            self.steps.pack_forget()

    def refresh_meta(self) -> None:
        """The line under the headline, every second (the time to the next scan)."""
        if self.scanning:
            return
        parts = [self.problem] if self.problem != self.headline.cget("text") else []
        parts.append(self.app.last_scan_text())
        if self.row_results:
            parts.append(count(len(self.row_results), "file"))
        parts.append(self.app.next_scan_text())
        self.meta_label.configure(text="  ·  ".join(p for p in parts if p))
