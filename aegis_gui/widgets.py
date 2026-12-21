"""Small reusable widgets."""

import tkinter
from typing import Any

from aegis_gui.common import (
    ACCENT,
    ACCENT_HOVER,
    AMBER_SOFT,
    BORDER,
    BORDER_2,
    MUTED,
    OK,
    ON_ACCENT,
    PANEL,
    PANEL_2,
    RED,
    TEXT,
    ctk,
)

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
                               lambda e, label=widget: _refit(label, e.width), "+")


def _refit(label, width: int) -> None:
    scaling = label._get_widget_scaling()
    wanted = max(120, min(label._wrap_cap, int(width / scaling) - 8))
    if wanted != label.cget("wraplength"):
        label.configure(wraplength=wanted)


# --- Buttons ----------------------------------------------------------------------

def primary_button(master: Any, **options: Any) -> Any:
    """A page's main action: filled with the accent colour."""
    return ctk.CTkButton(master, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                         text_color=ON_ACCENT, **options)


def outline_button(master: Any, *, text_color: str = TEXT, border_color: str = BORDER_2,
                   **options: Any) -> Any:
    """Any other action: no fill, a thin border."""
    return ctk.CTkButton(master, fg_color="transparent", hover_color=PANEL_2, border_width=1,
                         border_color=border_color, text_color=text_color, **options)


# --- Reusable widgets -----------------------------------------------------------

class StatCard(ctk.CTkFrame):
    """Dashboard layer card: title, value, status dot + status text."""

    def __init__(self, master, title: str, **kwargs):
        # A cell of the shared "Engine" panel rather than a card of its own.
        super().__init__(master, fg_color="transparent", corner_radius=0, **kwargs)
        self.title_label = ctk.CTkLabel(self, text=title, text_color=MUTED,
                                        font=master.app.font_small, anchor="w")
        self.title_label.pack(fill="x", padx=16, pady=(10, 0))
        self.value_label = ctk.CTkLabel(self, text="—", text_color=TEXT,
                                        font=master.app.font_bold, anchor="w")
        self.value_label.pack(fill="x", padx=16, pady=(0, 0))
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(0, 10))
        self.dot = ctk.CTkLabel(row, text="●", width=14, anchor="w",
                                text_color=MUTED, font=master.app.font_small)
        self.dot.pack(side="left")
        # Wrapped, so a long status (the heuristic layer names) is not cut off.
        self.status_label = ctk.CTkLabel(row, text="", text_color=MUTED,
                                         font=master.app.font_small, anchor="w",
                                         justify="left", wraplength=400)
        self.status_label.pack(side="left", fill="x", expand=True)

    def update_card(self, value: str, status: str, ok: bool, alert: bool = False):
        self.value_label.configure(text=value)
        color = RED if alert else (OK if ok else AMBER_SOFT)
        self.status_label.configure(text=status, text_color=color if not ok else MUTED)
        self.dot.configure(text_color=color)


class Section(ctk.CTkFrame):
    """Settings-style section: heading + bordered panel body."""

    def __init__(self, master, title: str, app):
        super().__init__(master, fg_color="transparent")
        ctk.CTkLabel(self, text=title, text_color=TEXT, font=app.font_bold,
                     anchor="w").pack(fill="x", pady=(0, 6))
        self.body = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=10,
                                 border_width=1, border_color=BORDER)
        self.body.pack(fill="x")


class SecretDialog(ctk.CTkToplevel):
    """Modal prompt for a passphrase (masked); `.value` is None when cancelled."""

    def __init__(self, master, title: str, prompt: str):
        super().__init__(master)
        self.title(title)
        self.value = None
        self.resizable(False, False)
        ctk.CTkLabel(self, text=prompt, wraplength=360, justify="left").pack(padx=16, pady=(14, 6))
        self.entry = ctk.CTkEntry(self, show="•", width=320)
        self.entry.pack(padx=16, pady=4)
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(pady=(8, 14))
        ctk.CTkButton(row, text="OK", width=90, command=self._ok).pack(side="left", padx=6)
        ctk.CTkButton(row, text="Cancel", width=90, fg_color="transparent", border_width=1,
                      command=self.destroy).pack(side="left", padx=6)
        self.entry.bind("<Return>", lambda e: self._ok())
        self.after(50, self.entry.focus_set)
        self.grab_set()

    def _ok(self):
        self.value = self.entry.get()
        self.destroy()

    @classmethod
    def ask(cls, master, title: str, prompt: str):
        dialog = cls(master, title, prompt)
        master.wait_window(dialog)
        return dialog.value
