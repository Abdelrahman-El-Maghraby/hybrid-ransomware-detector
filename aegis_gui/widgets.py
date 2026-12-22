"""Small reusable widgets: buttons, groups of rows, a scroll area, the state sign."""

import sys
import tkinter
from typing import Any, Callable, List, Optional, Tuple

from aegis_gui.common import (
    ACCENT,
    ACCENT_HOVER,
    AMBER_SOFT,
    BG,
    BORDER,
    BORDER_2,
    LINK,
    MUTED,
    OK,
    ON_ACCENT,
    PANEL,
    PANEL_2,
    PANEL_3,
    RED,
    TEXT,
    TINTS,
    ctk,
)

Colour = Tuple[str, str]

# --- Wrapped text that fits -------------------------------------------------------


def fit_wrapped_labels(root) -> None:
    """Wrap every wrapped label under `root` at the width it really has.

    A label's wraplength is a fixed width that customtkinter multiplies by the
    display scaling, so at 125 % or 150 %, or in a narrow window, a line could be
    wider than its panel and was cut off. Each wrapped label now keeps its
    wraplength as an upper bound and lowers it to the width it is given. Safe to
    call again: labels already handled are skipped.
    """
    todo = [root]
    while todo:
        widget = todo.pop()
        todo.extend(widget.winfo_children())
        if (isinstance(widget, ctk.CTkLabel) and widget.cget("wraplength")
                and not hasattr(widget, "_wrap_cap")):
            widget._wrap_cap = widget.cget("wraplength")
            # The frame's own <Configure>, added beside customtkinter's handler.
            # customtkinter widgets are tkinter Frames; the stubs do not say so.
            tkinter.Frame.bind(widget, "<Configure>",  # type: ignore[call-overload]
                               lambda _event, label=widget: _fit_later(label), "+")


def _fit_later(label: Any) -> None:
    """Fit every label that got another width together, once the layout is done. Fitted in
    the middle of it, each one laid the whole window out again, thousands of times."""
    app = label._root()
    waiting = app.__dict__.setdefault("_labels_to_fit", {})
    if not waiting:
        app.after(1, lambda: _fit_waiting(app))
    waiting[label] = True


def _fit_waiting(app: Any) -> None:
    labels, app._labels_to_fit = list(app._labels_to_fit), {}
    for label in labels:
        if label.winfo_exists():
            width = int(label.winfo_width() / label._get_widget_scaling()) - 8
            wanted = max(120, min(label._wrap_cap, width))
            if wanted != label.cget("wraplength"):
                label.configure(wraplength=wanted)


# --- Text and buttons -------------------------------------------------------------

def text_label(master: Any, app: Any, text: str = "", colour: Colour = MUTED,
               wrap: int = 620, **options: Any) -> Any:
    """Left-aligned text that wraps (fit_wrapped_labels lowers `wrap` to the space)."""
    settings = {"font": app.font_small, "height": 16, "anchor": "w", "justify": "left"}
    return ctk.CTkLabel(master, text=text, text_color=colour, wraplength=wrap,
                        **{**settings, **options})


def _button(master: Any, options: Any, **look: Any) -> Any:
    # A small `width`: the button is as wide as its text needs.
    return ctk.CTkButton(master, **{"width": 60, "height": 28, "corner_radius": 7,
                                    **look, **options})


def primary_button(master: Any, **options: Any) -> Any:
    """The one main action of a page: filled with the accent colour."""
    return _button(master, options, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                   text_color=ON_ACCENT)


def quiet_button(master: Any, **options: Any) -> Any:
    """Any other action: a grey button."""
    return _button(master, options, fg_color=PANEL_2, hover_color=PANEL_3, text_color=TEXT)


def link_button(master: Any, **options: Any) -> Any:
    """An action beside a heading: coloured text, no fill."""
    return _button(master, options, fg_color="transparent", hover_color=PANEL_2, text_color=LINK)


class Switch(ctk.CTkSwitch):
    """customtkinter's switch with the knob inside its track, as on a phone or a Mac.
    customtkinter draws a knob as high as the track, which has no edge on a white panel."""

    KNOB = "aegis_knob"

    def __init__(self, master: Any, **options: Any) -> None:
        super().__init__(master, text="", width=38, switch_width=38, switch_height=22,
                         border_width=0, fg_color=BORDER_2, progress_color=ACCENT, **options)
        self.grid_columnconfigure(1, minsize=0)  # no room for words: it ends where buttons end

    def _draw(self, no_color_updates: bool = False) -> None:
        super()._draw(no_color_updates)
        canvas, on = self._canvas, self._check_state
        track = self._apply_appearance_mode(self._progress_color if on else self._fg_color)
        canvas.itemconfig("slider_parts", fill=track, outline=track)
        width, height, edge = (self._apply_widget_scaling(n) for n in (
            self._switch_width, self._switch_height, 2))
        x, y, r = (width - height / 2 if on else height / 2), height / 2, height / 2 - edge
        canvas.delete(self.KNOB)
        if sys.platform == "darwin":             # only here an oval has smooth edges
            canvas.create_oval(x - r, y - r, x + r, y + r, fill="#FFFFFF", outline="#FFFFFF",
                               tags=self.KNOB)
        else:
            canvas.create_aa_circle(round(x), round(y), round(r), fill="#FFFFFF", tags=self.KNOB)

    def _on_enter(self, event: Any = 0) -> None:
        """No change under the pointer: customtkinter would paint its own knob again."""

    _on_leave = _on_enter


def switch(master: Any, variable: Any, command: Optional[Callable[[], None]] = None) -> Any:
    """An on/off switch; the words beside it belong to its row."""
    return Switch(master, variable=variable, command=command)


def choice(master: Any, app: Any, values: list, variable: Any,
           command: Optional[Callable[[str], None]] = None) -> Any:
    """A choice of a few words, side by side."""
    chosen = ("#FFFFFF", "#6B6B71")
    return ctk.CTkSegmentedButton(
        master, values=values, variable=variable, command=command, font=app.font_small, height=26,
        corner_radius=7, fg_color=PANEL_2, unselected_color=PANEL_2, unselected_hover_color=PANEL_3,
        selected_color=chosen, selected_hover_color=chosen, text_color=TEXT)


def entry(master: Any, app: Any, width: int = 320, **options: Any) -> Any:
    return ctk.CTkEntry(master, width=width, height=28, corner_radius=6, border_width=1,
                        font=app.font_ui, fg_color=BG, border_color=BORDER_2, text_color=TEXT,
                        placeholder_text_color=MUTED, **options)


# --- Groups of rows ---------------------------------------------------------------

class Row(ctk.CTkFrame):
    """One row of a group: words on the left (`title`, and `text` under it) and the
    row's controls on the right (pack them into `right`)."""

    def __init__(self, master: Any, app: Any, title: str, text: str) -> None:
        super().__init__(master, fg_color="transparent", corner_radius=0)
        self.grid_columnconfigure(0, weight=1)      # the words give way, never the control
        words = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        words.grid(row=0, column=0, sticky="ew")
        self.title = text_label(words, app, title, TEXT, font=app.font_ui, height=20)
        self.title.pack(fill="x")
        self.text = text_label(words, app)
        self.right = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0, width=0, height=0)
        self.right.grid(row=0, column=1, sticky="e", padx=(16, 0))
        self.say(text)

    def say(self, text: str, colour: Colour = MUTED) -> None:
        """Change the line under the title; an empty one takes no space."""
        self.text.configure(text=text, text_color=colour)
        if text:
            self.text.pack(fill="x", pady=(1, 0))
        else:
            self.text.pack_forget()

    def state(self, app: Any, text: str = "", colour: Colour = MUTED) -> Any:
        """A word at the right of the row, such as "Ready" or "Off"."""
        label = ctk.CTkLabel(self.right, text=text, text_color=colour, font=app.font_ui, height=20)
        label.pack(side="left")
        return label


class Rows(ctk.CTkFrame):
    """Rows under each other, with a thin line between two of them."""

    inset = 16                           # from the edge of the panel to the words
    line_first = False                   # a line above the first row too

    def __init__(self, master: Any, app: Any, **options: Any) -> None:
        look = {"fg_color": "transparent", "corner_radius": 0, "width": 0, "height": 0}
        super().__init__(master, **{**look, **options})
        self.app = app

    def _line(self) -> None:
        if self.line_first or self.winfo_children():
            ctk.CTkFrame(self, height=1, corner_radius=0, fg_color=BORDER).pack(
                fill="x", padx=self.inset)

    def add(self, title: str, text: str = "") -> Row:
        self._line()
        row = Row(self, self.app, title, text)
        row.pack(fill="x", padx=self.inset, pady=9)
        return row

    def add_widget(self, make: Callable[..., Any], **pack: Any) -> Any:
        """A row that is one widget over the whole width, such as a text box."""
        self._line()
        widget = make(self)
        widget.pack(**{"fill": "x", "padx": self.inset, "pady": 10, **pack})
        return widget

    def clear(self) -> None:
        for child in self.winfo_children():
            child.destroy()

    def fold(self, row: Row, text: str, fill: Optional[Callable[["Fold"], None]] = None) -> "Fold":
        """Rows under `row` that stay hidden until its button is pressed; `fill` makes
        them anew each time it is."""
        return Fold(self, row, text, fill)


class Fold(Rows):
    """What most people never need: one step away, not in the way. It stands EDGE inside
    the panel, or its square corners would cover the round ones of the panel."""

    EDGE = 10
    inset = Rows.inset - EDGE
    line_first = True

    def __init__(self, master: Rows, row: Row, text: str,
                 fill: Optional[Callable[["Fold"], None]]) -> None:
        super().__init__(master, master.app)
        self.row, self.words, self.fill = row, text, fill
        self.button = quiet_button(row.right, text=text, command=self.turn)
        self.button.pack(side="left", padx=(8, 0))

    def turn(self) -> None:
        if self.winfo_manager():
            self.close()
        else:
            if self.fill is not None:
                self.clear()
                self.fill(self)
            self.pack(fill="x", padx=self.EDGE, after=self.row)
            self.button.configure(text="Close")
            fit_wrapped_labels(self)

    def close(self) -> None:
        self.pack_forget()
        self.button.configure(text=self.words)


class Group(ctk.CTkFrame):
    """Rows that belong together on one panel: a heading above it, a note below."""

    def __init__(self, master: Any, app: Any, title: str = "", note: str = "") -> None:
        super().__init__(master, fg_color="transparent", corner_radius=0)
        self.heading = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0, height=0)
        if title:
            self.heading.pack(fill="x", padx=2, pady=(0, 6))
            self.title = ctk.CTkLabel(self.heading, text=title, text_color=TEXT, height=20,
                                      font=app.font_bold, anchor="w")
            self.title.pack(side="left")
        self.rows = Rows(self, app, fg_color=PANEL, corner_radius=10)
        self.rows.pack(fill="x")
        self.note = text_label(self, app, note)
        if note:
            self.note.pack(fill="x", padx=2, pady=(6, 0))
        self.pack(fill="x", pady=(0, 22))


def scroll_bar(master: Any, command: Callable[..., Any]) -> Any:
    return ctk.CTkScrollbar(master, command=command, fg_color="transparent",
                            button_color=BORDER_2, button_hover_color=MUTED)


def soon(widget: Any, work: Callable[[], None]) -> Callable[..., None]:
    """A callback that does `work` a moment later, once however often it is called. From a
    timer: Tk calls back in the middle of a layout too, where a widget that is hidden is
    put back on the screen. The root's timer: `widget` can be gone by then."""
    waiting: List[Any] = []

    def run() -> None:
        waiting.clear()
        if widget.winfo_exists():
            work()

    def ask(*_event: Any) -> None:
        if not waiting:
            waiting.append(widget._root().after(1, run))
    return ask


def follow_view(bar: Any, view: Callable[[], Tuple[float, float]]) -> Callable[..., None]:
    """The yscrollcommand of a scrolled widget: its bar follows `view()` and is hidden
    while everything fits."""
    def settle() -> None:
        bar.set(*view())                 # this can lay the page out, so the view is asked again
        if view() == (0.0, 1.0):
            bar.grid_remove()
        else:
            bar.grid()
    return soon(bar, settle)


class ScrollArea(ctk.CTkScrollableFrame):
    """A scrollable page body; its scroll bar is hidden while everything fits."""

    BAR = 16                             # the width that is kept for the scroll bar

    def __init__(self, master: Any, **options: Any) -> None:
        super().__init__(master, **{"fg_color": "transparent", "corner_radius": 0,
                                    "scrollbar_button_color": BORDER_2,
                                    "scrollbar_button_hover_color": MUTED, **options})
        self._parent_frame.grid_columnconfigure(1, minsize=self._apply_widget_scaling(self.BAR))
        # A width until the page is shown, wide enough for every text. Without one the content
        # is as wide as its texts, which are fitted to it: each fit made the next one smaller.
        self._parent_canvas.itemconfigure(self._create_window_id,
                                          width=self._apply_widget_scaling(960))
        self._parent_canvas.configure(
            yscrollcommand=follow_view(self._scrollbar, self._parent_canvas.yview))


class StateSign(ctk.CTkFrame):
    """The round sign beside a headline: a tick, an exclamation mark or a dash."""

    LOOK = {"ok": ("✓", OK), "warning": ("!", AMBER_SOFT), "danger": ("!", RED),
            "none": ("–", MUTED), "busy": ("…", LINK)}

    def __init__(self, master: Any, app: Any, size: int = 46) -> None:
        super().__init__(master, width=size, height=size, corner_radius=size // 2)
        self.mark = ctk.CTkLabel(self, text="", font=app.font_h1, width=0, height=0)
        self.mark.place(relx=0.5, rely=0.5, anchor="center")
        self.show("none")

    def show(self, state: str) -> None:
        mark, colour = self.LOOK[state]
        self.configure(fg_color=TINTS[state])
        self.mark.configure(text=mark, text_color=colour)


def match_title_bar(window: Any) -> None:
    """On a Mac, a title bar as light or dark as the app: the two differ when Settings
    asks for the other one. (On Windows customtkinter does this.) Call it when the window
    is complete: it has to be on the screen first."""
    if sys.platform == "darwin":
        look = "darkaqua" if ctk.get_appearance_mode() == "Dark" else "aqua"
        window.update_idletasks()
        try:
            window.tk.call("::tk::unsupported::MacWindowStyle", "appearance", window, look)
        except tkinter.TclError:                 # an older Tk: the title bar stays as it is
            pass


class SecretDialog(ctk.CTkToplevel):
    """Modal prompt for a passphrase (masked); `.value` is None when cancelled."""

    def __init__(self, master, app, title: str, prompt: str):
        super().__init__(master, fg_color=BG)
        self.title(title)
        self.value = None
        self.resizable(False, False)
        text_label(self, app, prompt, TEXT, 320, font=app.font_ui).pack(
            fill="x", padx=20, pady=(18, 8))
        self.entry = entry(self, app, show="•")
        self.entry.pack(padx=20)
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(14, 18))
        primary_button(row, text="OK", width=80, command=self._ok).pack(side="right")
        quiet_button(row, text="Cancel", width=80, command=self.destroy).pack(side="right", padx=8)
        self.entry.bind("<Return>", lambda e: self._ok())
        self.after(50, self.entry.focus_set)
        match_title_bar(self)
        self.grab_set()

    def _ok(self):
        self.value = self.entry.get()
        self.destroy()

    @classmethod
    def ask(cls, app, title: str, prompt: str):
        dialog = cls(app, app, title, prompt)
        app.wait_window(dialog)
        return dialog.value
