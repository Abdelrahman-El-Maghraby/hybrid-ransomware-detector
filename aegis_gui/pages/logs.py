"""Logs page: the live log stream."""

from aegis_gui.common import BLUE, BORDER, PANEL, RS, TEXT, Path, ctk
from aegis_gui.formatting import open_path
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import outline_button


class LogsPage(BasePage):
    def __init__(self, app):
        super().__init__(app)
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x")
        ctk.CTkLabel(header, text="Logs", font=app.font_h1, text_color=TEXT,
                     anchor="w").pack(side="left")
        outline_button(header, text="Open log file", height=30, font=app.font_small,
                       text_color=BLUE,
                       command=lambda: open_path(RS.LOG_FILE)).pack(side="right")
        outline_button(header, text="Reload", height=30, font=app.font_small,
                       command=self.on_show).pack(side="right", padx=8)

        box_frame = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=10,
                                 border_width=1, border_color=BORDER)
        box_frame.pack(fill="both", expand=True, pady=(12, 0))
        self.box = ctk.CTkTextbox(box_frame, fg_color=PANEL, text_color=TEXT,
                                  font=app.font_mono_small, wrap="none", border_width=0)
        self.box.pack(fill="both", expand=True, padx=8, pady=8)
        self.box.configure(state="disabled")

    def on_show(self):
        try:
            lines = Path(RS.LOG_FILE).read_text(encoding="utf-8",
                                                errors="replace").splitlines()[-400:]
            text = "\n".join(lines) if lines else "Log file is empty."
        except Exception:
            text = "Log file not found yet."
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.box.insert("1.0", text)
        self._show_last_line()

    def append(self, line: str):
        self.box.configure(state="normal")
        self.box.insert("end", "\n" + line)
        self._show_last_line()

    def _show_last_line(self):
        # CR-37: see("end") on an unwrapped box also scrolls to the end of the
        # last line, hiding the start of every line; keep column 0 in view. The
        # box is laid out first: on a page just shown it has no size yet, and
        # see("end") then left the last lines below the visible area.
        self.box.update_idletasks()
        self.box.see("end")
        self.box.xview_moveto(0)
        self.box.configure(state="disabled")
