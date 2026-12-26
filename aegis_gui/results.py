"""The table of scan results, on the Overview page and for a past report."""

import base64
import io
import tkinter
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

from PIL import Image, ImageDraw

from aegis_gui.common import AMBER_DOT, BORDER_2, MUTED, PANEL, RED, ctk, tkfont, ttk
from aegis_gui.detail import DetailWindow
from aegis_gui.formatting import (
    gap_text,
    result_risk,
    result_state,
    result_verdict,
    shorten,
    top_reasons,
    verdict_text,
)
from aegis_gui.widgets import follow_view, scroll_bar, soon
from engine.logs import printable

DOTS = {"danger": RED, "warning": AMBER_DOT, "none": MUTED, "ok": BORDER_2}  # a clean file stays quiet


def dot(colour: str, size: int = 9) -> bytes:
    """A small filled circle, as image data. A row of a ttk table has one text colour,
    so the dot carries the colour and the words stay readable."""
    big = Image.new("RGBA", ((size + 9) * 8, (size + 2) * 8))
    ImageDraw.Draw(big).ellipse((0, 8, size * 8, (size + 1) * 8), fill=colour)
    png = io.BytesIO()
    big.resize((size + 9, size + 2), Image.Resampling.LANCZOS).save(png, "PNG")
    return base64.b64encode(png.getvalue())


class ResultsTable(ctk.CTkFrame):
    """One row per file: its name, the result in a word and the main reasons.
    `on_select` is told whether a row is chosen."""

    RESULT = 146                         # the width of the middle column

    def __init__(self, master: Any, app: Any,
                 on_select: Optional[Callable[[bool], None]] = None) -> None:
        super().__init__(master, fg_color=PANEL, corner_radius=0)
        self.app = app
        self.row_results: Dict[str, dict] = {}
        self._texts: Dict[str, Tuple[str, str]] = {}         # the whole name and reasons
        self.tree = ttk.Treeview(self, columns=("verdict", "why"), style="RD.Treeview",
                                 selectmode="browse", height=3)
        for col, label in (("#0", "File"), ("verdict", "Result"), ("why", "Why")):
            self.tree.heading(col, text=label, anchor="w")
            self.tree.column(col, width=100, anchor="w")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.tree.grid(row=0, column=0, sticky="nsew")
        bar = scroll_bar(self, self.tree.yview)
        bar.grid(row=0, column=1, sticky="ns")
        follow, self._shorten_soon = follow_view(bar, self.tree.yview), soon(self.tree, self._shorten)
        self.tree.configure(yscrollcommand=lambda *_view: (follow(), self._shorten_soon()))
        self._share_soon = soon(self.tree, self._share_width)
        self.tree.bind("<Configure>", self._share_soon)
        self.tree.bind("<ButtonRelease-1>", self._shorten_soon)      # a column was dragged
        self.dots = {state: tkinter.PhotoImage() for state in DOTS}
        self._paint_dots()
        for event in ("<Double-1>", "<Return>"):
            self.tree.bind(event, lambda _event: self.open_selected())
        if on_select is not None:
            self.tree.bind("<<TreeviewSelect>>",
                           lambda _event: on_select(bool(self.tree.selection())))
        self.empty_label = ctk.CTkLabel(self, text="", font=app.font_ui, text_color=MUTED)

    def _share_width(self) -> None:
        """The columns fill the table exactly: ttk lets them stand out of a narrow one."""
        result = round(self._apply_widget_scaling(self.RESULT))
        rest = max(self.tree.winfo_width() - result, result)
        for col, width in (("#0", rest * 9 // 20), ("verdict", result), ("why", rest * 11 // 20)):
            self.tree.column(col, width=width)
        self._shorten()

    def _set_scaling(self, *args: Any, **kwargs: Any) -> None:
        super()._set_scaling(*args, **kwargs)          # customtkinter calls this on a change
        self._share_soon()

    def _shorten(self) -> None:
        """A ttk table cuts a long text off without a sign, and with it the extension of a
        file: put "…" in the rows on the screen instead."""
        style = ttk.Style(self)
        measure = tkfont.Font(font=style.lookup("RD.Treeview", "font")).measure
        room = {col: self.tree.column(col, "width") - round(self._apply_widget_scaling(pad))
                for col, pad in (("#0", 28), ("why", 10))}
        bottom, step = self.tree.winfo_height() - 1, int(style.lookup("RD.Treeview", "rowheight"))
        for y in (*range(0, bottom, step), bottom):
            iid = self.tree.identify_row(y)
            if iid in self._texts:
                name, why = self._texts[iid]
                self.tree.item(iid, text=shorten(name, room["#0"], measure, tail=12))
                self.tree.set(iid, "why", shorten(why, room["why"], measure))

    def _paint_dots(self) -> None:
        for state, image in self.dots.items():
            image.configure(data=dot(self._apply_appearance_mode(DOTS[state])))

    def _set_appearance_mode(self, mode_string: str) -> None:
        super()._set_appearance_mode(mode_string)      # customtkinter calls this on a change
        self._paint_dots()

    def clear(self) -> None:
        self.row_results.clear()
        self._texts.clear()
        self.tree.delete(*self.tree.get_children())
        self.empty_label.place_forget()

    def add(self, result: dict, first: bool = False) -> None:
        name = printable(result.get("file_name", "?"))           # L-E9
        why = gap_text(result) if result_verdict(result) == "Clean" else top_reasons(result)
        iid = self.tree.insert("", 0 if first else "end", image=self.dots[result_state(result)],
                               text=name, values=(verdict_text(result), why))
        self.row_results[iid], self._texts[iid] = result, (name, why)
        self._shorten_soon()
        self.empty_label.place_forget()
        self.tree.see(iid)

    def load(self, results: Iterable[dict], empty: str) -> None:
        """Show these results, the ones that need a decision first; or the text `empty`."""
        self.clear()
        order = {"danger": 0, "warning": 1, "none": 2, "ok": 3}
        for result in sorted(results, key=lambda r: (order[result_state(r)], -result_risk(r))):
            self.add(result)
        self.tree.yview_moveto(0)
        if not self.row_results:
            self.empty_label.configure(text=empty)
            self.empty_label.place(relx=0.5, rely=0.5, anchor="center")

    def open_selected(self) -> None:
        for iid in self.tree.selection():
            if iid in self.row_results:
                DetailWindow(self.app, self.row_results[iid])
