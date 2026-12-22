"""Imports, dependency guards, version, paths and the colour theme.

Other modules of the package import the names they use from here (the GUI
toolkit, the scanner module, paths and theme colours), so the dependency
guards run once and the theme has one definition.
"""
# ruff: noqa: F401   (re-exported names)

import platform
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import List

from detectors.registry import REGISTRY

# --- Dependency guards (friendly errors instead of tracebacks) --------------

try:
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, ttk
except ImportError:  # pragma: no cover
    print("Tkinter is not available. On Debian/Ubuntu install it with:")
    print("    sudo apt-get install python3-tk")
    sys.exit(1)

try:
    import customtkinter as ctk
except ImportError:  # pragma: no cover
    print("The GUI needs the 'customtkinter' package. Install it with:")
    print("    pip install customtkinter")
    sys.exit(1)

try:
    import RansomwareScanner as RS
except ImportError:  # pragma: no cover
    print("Could not import RansomwareScanner.py — run gui.py from the project folder.")
    sys.exit(1)

from dotenv import set_key

APP_VERSION = RS.ENGINE_VERSION        # the window shows the engine's version
SETTINGS_FILE = RS.APP_DIR / "gui_settings.json"
ENV_FILE = RS.ENV_FILE        # next to the script, or ~/RansomwareScanner in a build

# --- Theme --------------------------------------------------------------------
# Every colour is a (light, dark) pair; the app follows the computer's appearance
# unless Settings says otherwise. Neutral greys, one blue for actions and links.
# Red / orange / amber / green are kept for verdicts and status, so colour always
# means something. tests/test_gui_overview.py checks that text stays readable.

BG = ("#F4F4F6", "#1B1B1D")              # the page
SIDEBAR = ("#E8E8EC", "#242427")
SIDEBAR_2 = ("#E2E2E7", "#323236")       # the name of a page under the pointer
PANEL = ("#FFFFFF", "#29292C")           # a group of rows
PANEL_2 = ("#E9E9ED", "#3A3A3E")         # a quiet button; a row under the pointer
PANEL_3 = ("#DCDCE1", "#48484D")         # the same button under the pointer
BORDER = ("#E4E4E9", "#38383C")          # the line between two rows
BORDER_2 = ("#C6C6CC", "#55555B")        # the edge of a field, a switch that is off
TEXT = ("#1D1D1F", "#F2F2F4")
MUTED = ("#5F5F65", "#A9A9AF")
ACCENT = ("#0067D1", "#1473E6")
ACCENT_HOVER = ("#0058B3", "#0F66CF")
ON_ACCENT = ("#FFFFFF", "#FFFFFF")
LINK = ("#0062C4", "#6AB2FF")
OK = ("#1A7230", "#4CD381")
RED = ("#C0141A", "#FF7A75")
RED_SOFT = ("#C0141A", "#FF8F8A")
AMBER_SOFT = ("#7F5300", "#F0C050")
AMBER_DOT = ("#C87800", "#F0C050")       # beside words that say the same; too light for text
SELECT = ("#D5E5FB", "#213A5C")          # the selected row of a table
# Behind the sign of each state on the Overview page and in a result window.
TINTS = {"danger": ("#FADFE0", "#4C2526"), "warning": ("#FAEBC8", "#46391A"),
         "ok": ("#D9F1DF", "#1F402B"), "none": PANEL_2, "busy": SELECT}
