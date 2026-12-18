"""Open the real desktop window, scan three generated inert files, visit every
page and save a screenshot of each (.github/workflows/desktop-platforms.yml).

    python .github/desktop/gui_tour.py OUT_DIR [SCALE]

Run from the repository root with a display (xvfb-run on Linux). Everything the
app writes goes to a temporary folder; the screenshots and a summary of the
scan results go to OUT_DIR. SCALE (default 1) is customtkinter's widget and
window scaling, as a display set to 125 % or 150 % gives. The window is fitted
to the screen when the screen is smaller than its default size.

On every page, each shown text label is compared with the width it asks for;
a label narrower than its text is listed as clipped. Clipping counts as a
problem only when the window is at least the app's own minimum size. Exit 0 only when the scan
finished with the expected verdicts, every page could be shown and no label is
clipped.

Screenshots are uploaded as CI evidence, so a screenshot is taken with the window
held in front and kept only when it shows the app's own colours: an image of
whatever else is on the screen is never saved (CR-23). The temporary folder is
removed at the end, and the app's preferences and scan settings go to files in that
folder, never to the user's own settings file or the .env next to the code.
"""

import json
import platform
import shutil
import sys
import tempfile
import time
import tkinter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from PIL import ImageGrab  # noqa: E402

# The app's background, panel and border colours (aegis_gui/common.py). Most of
# every page is painted in them; another application's window is not.
APP_COLOURS = ((0x0F, 0x12, 0x16), (0x15, 0x1A, 0x20), (0x1B, 0x21, 0x29),
               (0x23, 0x2A, 0x33), (0x2F, 0x38, 0x43), (0x18, 0x23, 0x3A))
COLOUR_TOLERANCE = 14        # per channel: display colour management shifts them a little
APP_SHARE = 0.5              # the share of the image that must be in those colours


def pump(app, seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        time.sleep(0.02)


def shows_the_app(image):
    """True when most of the image is in the app's own colours."""
    small = image.convert("RGB").resize((160, 100))
    data = small.tobytes()
    pixels = [data[i:i + 3] for i in range(0, len(data), 3)]
    near = sum(1 for p in pixels if any(all(abs(a - b) <= COLOUR_TOLERANCE
                                            for a, b in zip(p, c)) for c in APP_COLOURS))
    return near >= APP_SHARE * len(pixels)


def shot(window, path):
    """Save a screenshot of the window, held in front while it is taken. Not saved
    when the image does not show the app (another window was in front)."""
    try:
        window.attributes("-topmost", True)
        window.lift()
        window.focus_force()
        pump(window, 0.3)
        x, y = window.winfo_rootx(), window.winfo_rooty()
        w, h = window.winfo_width(), window.winfo_height()
        image = ImageGrab.grab(bbox=(x, y, x + w, y + h))
    except Exception as e:                  # a screenshot is evidence, not a check
        print(f"screenshot {path.name}: {e}")
        return False
    finally:
        try:
            window.attributes("-topmost", False)
        except Exception:                   # nosec B110  # window gone
            pass
    if not shows_the_app(image):
        print(f"screenshot {path.name} not saved: the image does not show the app window")
        return False
    image.save(path)
    return True


def clipped_labels(root):
    """Shown tk labels (customtkinter draws its text in them) narrower than their text."""
    found, todo = [], [root]
    while todo:
        w = todo.pop()
        todo.extend(w.winfo_children())
        if not isinstance(w, tkinter.Label) or not w.winfo_ismapped():
            continue
        text = str(w.cget("text")).strip()
        if text and w.winfo_width() + 2 < w.winfo_reqwidth():
            found.append(f"{text[:60]!r}: {w.winfo_width()} of {w.winfo_reqwidth()} px")
    return sorted(set(found))


def fit_to_screen(app):
    """Fit the window to a smaller screen. Returns (note, below_minimum)."""
    app.update()
    sw, sh = app.winfo_screenwidth(), app.winfo_screenheight()
    w, h = app.winfo_width(), app.winfo_height()
    min_w, min_h = tkinter.Tk.wm_minsize(app)   # the app's own minimum, scaled
    if w <= sw and h + 80 <= sh:
        return None, False
    w, h = min(w, sw), min(h, sh - 80)
    below = w < min_w or h < min_h
    app.minsize(min(w, min_w), min(h, min_h))
    app.geometry(f"{w}x{h}+0+0")
    app.update()
    note = f"window fitted to the {sw} x {sh} screen: {w} x {h}"
    if below:
        note += (f", below the app's minimum of {min_w} x {min_h}; cut-off labels are "
                 "recorded, not counted")
    return note, below


def main(out, scale=1.0):
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="aegis_gui_tour_"))
    try:
        return _tour(out, scale, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _tour(out, scale, tmp):
    import customtkinter as ctk

    import gui
    import RansomwareScanner as RS
    from tests.helpers import make_docx
    from tests.test_file_integrity import _pe_bytes
    from tests.test_mail_analyzer import make_eml

    downloads = tmp / "Downloads"
    downloads.mkdir()
    make_docx(downloads / "notes.docx")
    (downloads / "invoice.pdf").write_bytes(_pe_bytes(2048))       # inert PE header bytes
    make_eml(downloads / "statement.eml", subject="Invoice overdue",
             sender='"billing@bank.example" <x@evil.example>',
             attachments=[("pay.pdf.exe", _pe_bytes(1024), "application", "octet-stream")])
    RS.CONFIG.update(scan_directories=[str(downloads)], report_directory=str(tmp / "reports"),
                     quarantine_dir=str(tmp / "vault"), keystore_dir=str(tmp / "keys"),
                     canary_registry=str(tmp / "canaries.json"))
    # The app saves its preferences to SETTINGS_FILE and its scan settings to
    # ENV_FILE (M28). Every GUI module that imported either (the settings store in
    # aegis_gui.state reads its own copy) uses the tour's own files until the tour
    # ends: a scan folder saved to the user's file would be a deleted temporary
    # folder for the next tour, and for the user.
    redirect = {"SETTINGS_FILE": tmp / "gui_settings.json", "ENV_FILE": tmp / ".env"}
    saved_env = [(m, attr, getattr(m, attr)) for n, m in list(sys.modules.items())
                 if n == "gui" or n.startswith("aegis_gui")
                 for attr in redirect if hasattr(m, attr)]
    for m, attr, _ in saved_env:
        setattr(m, attr, redirect[attr])
    gui.messagebox.showinfo = lambda *a, **k: None
    gui.messagebox.showwarning = lambda *a, **k: None

    if scale != 1.0:
        ctk.set_widget_scaling(scale)
        ctk.set_window_scaling(scale)
    problems, verdicts, shots, clipped, notes = [], {}, [], {}, []
    app = gui.App()
    try:
        app.deiconify()
        app.lift()
        pump(app, 1.0)
        note, below_minimum = fit_to_screen(app)
        if note:
            notes.append(note)
            pump(app, 0.5)
        app.start_scan(mode="all")
        deadline = time.time() + 120
        while app.controller.running and time.time() < deadline:
            pump(app, 0.1)
        if app.controller.running:
            problems.append("the scan did not finish within 120 s")
        pump(app, 0.5)
        rows = {r["file_name"]: r for r in app.pages["dashboard"].row_results.values()}
        verdicts = {name: rows[name]["verdict"] for name in sorted(rows)}
        if verdicts.get("invoice.pdf") != "Critical":
            problems.append(f"invoice.pdf: {verdicts.get('invoice.pdf')}, expected Critical")
        if verdicts.get("statement.eml") not in ("High", "Critical"):
            problems.append(f"statement.eml: {verdicts.get('statement.eml')}, expected High or Critical")
        for i, (key, label) in enumerate(app.NAV, 1):
            try:
                app.show_page(key)
                pump(app, 0.6)
            except Exception as e:
                problems.append(f"page {label}: {e!r}")
                continue
            cut = clipped_labels(app.pages[key])   # the page, not the one-line log bar
            if cut:
                clipped[key] = cut
                if not below_minimum:
                    problems.append(f"page {label}: {len(cut)} clipped label(s)")
            name = f"{i:02d}-{key}.png"
            if shot(app, out / name):
                shots.append(name)
        detail = gui.DetailWindow(app, rows["statement.eml"]) if "statement.eml" in rows else None
        if detail is not None:
            pump(app, 0.6)
            detail.update()
            cut = clipped_labels(detail)
            if cut and not below_minimum:
                clipped["detail"] = cut
                problems.append(f"detail window: {len(cut)} clipped label(s)")
            if shot(detail, out / "10-detail-statement.png"):
                shots.append("10-detail-statement.png")
            detail.destroy()
    finally:
        app.destroy()
        for m, attr, original in saved_env:
            setattr(m, attr, original)

    summary = {"platform": platform.platform(), "python": platform.python_version(),
               "scale": scale, "notes": notes, "verdicts": verdicts, "screenshots": shots,
               "clipped_labels": clipped, "problems": problems}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) > 2 else 1.0))
