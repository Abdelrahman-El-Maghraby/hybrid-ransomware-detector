"""Aegis Sentinel desktop app (CustomTkinter), split by responsibility:

    common      imports, dependency guards, paths, colour theme
    formatting  pure result -> text / colour helpers (testable without a display)
    findings    pure: what each check found in a file, in words
    state       settings store, log bridge, scan worker thread
    widgets     small reusable widgets
    results     the table of results
    detail      per-file result window
    pages/      one module per page
    app         the main window
"""

from .app import App, main  # noqa: F401
