"""Base class of the pages."""

from typing import Any

from aegis_gui.common import TEXT, ctk
from aegis_gui.widgets import ScrollArea

EDGE = 28                    # from the content to the edge of the window
WIDEST = 960                 # in a wide window, a switch stays near the words it belongs to


class BasePage(ctk.CTkFrame):
    """A page: its title and main buttons in `header`, everything else in `body`."""

    def __init__(self, app: Any, title: str, scroll: bool = False) -> None:
        super().__init__(app.content, fg_color="transparent", corner_radius=0)
        self.app = app
        self.header = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0, height=0)
        self.header.pack(fill="x", padx=EDGE, pady=(22, 16))
        ctk.CTkLabel(self.header, text=title, font=app.font_h1, text_color=TEXT, height=30,
                     anchor="w").pack(side="left")
        if scroll:                       # the scroll bar stands in the page's right edge
            area = ScrollArea(self)
            area.pack(fill="both", expand=True, padx=(EDGE, 4))
            self.body = ctk.CTkFrame(area, fg_color="transparent", corner_radius=0)
            self.body.pack(fill="x", padx=(0, EDGE - 4 - ScrollArea.BAR))
            self.bind("<Configure>", self._limit_width)
        else:
            self.body = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
            self.body.pack(fill="both", expand=True, padx=EDGE)

    def _limit_width(self, event: Any) -> None:
        width = event.width / ctk.ScalingTracker.get_widget_scaling(self)
        right = max(EDGE, width - EDGE - WIDEST)
        self.header.pack(padx=(EDGE, right))
        self.body.pack(padx=(0, right - 4 - ScrollArea.BAR))

    def on_show(self) -> None:
        pass
