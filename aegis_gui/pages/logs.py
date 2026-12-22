"""Logs page: the live log stream."""

from typing import Any

from aegis_gui.common import PANEL, RS, TEXT, Path, ctk
from aegis_gui.formatting import open_path
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import quiet_button


class LogsPage(BasePage):
    def __init__(self, app: Any) -> None:
        super().__init__(app, "Logs")
        quiet_button(self.header, text="Open log file", height=32,
                     command=lambda: open_path(RS.LOG_FILE)).pack(side="right")
        frame = ctk.CTkFrame(self.body, fg_color=PANEL, corner_radius=10)
        frame.pack(fill="both", expand=True, pady=(0, 24))
        self.box = ctk.CTkTextbox(frame, fg_color=PANEL, text_color=TEXT,
                                  font=app.font_mono_small, wrap="none", border_width=0)
        self.box.pack(fill="both", expand=True, padx=8, pady=8)
        self.box.configure(state="disabled")

    def on_show(self) -> None:
        try:
            lines = Path(RS.LOG_FILE).read_text(encoding="utf-8",
                                                errors="replace").splitlines()[-400:]
            text = "\n".join(lines) if lines else "The log is empty."
        except Exception:
            text = "There is no log file yet."
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.box.insert("1.0", text)
        self._show_last_line()

    def append(self, line: str) -> None:
        self.box.configure(state="normal")
        self.box.insert("end", "\n" + line)
        self._show_last_line()

    def _show_last_line(self) -> None:
        # CR-37: see("end") on an unwrapped box also scrolls to the end of the
        # last line, hiding the start of every line; keep column 0 in view. The
        # box is laid out first: on a page just shown it has no size yet, and
        # see("end") then left the last lines below the visible area.
        self.box.update_idletasks()
        self.box.see("end")
        self.box.xview_moveto(0)
        self.box.configure(state="disabled")
