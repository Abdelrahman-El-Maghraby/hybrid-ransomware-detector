"""Open the real desktop window, scan three generated inert files, visit every
page and save a screenshot of each (.github/workflows/desktop-platforms.yml).

    python .github/desktop/gui_tour.py OUT_DIR [SCALE]

Run from the repository root with a display (xvfb-run on Linux). Everything the
app writes goes to a temporary folder; the screenshots and a summary of the
scan results go to OUT_DIR. SCALE (default 1) is customtkinter's widget and
window scaling, as a display set to 125 % or 150 % gives. The window is fitted
to the screen when the screen is smaller than its default size.

On every page, closed and with everything unfolded, each shown text label is
compared with the width it asks for; a label narrower than its text is listed as
clipped. Clipping counts as a problem only when the window is at least the app's
own minimum size. Exit 0 only when the scan finished with the expected verdicts,
every page could be shown and no label is clipped.

A screenshot shows the app and nothing else of the person who runs this (CR-23,
CR-39). On macOS it is taken of the app's window by its number, whatever stands in
front of it. Elsewhere it is taken of the screen where the window is, and only in CI
(the variable CI is set), where nothing else is open; on a person's computer there
are none. The temporary folder is removed at the end, and the app's preferences and
scan settings go to files in that folder, never to the user's own settings file or
the .env next to the code.
"""

import ctypes
import faulthandler
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import tkinter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from PIL import Image, ImageGrab  # noqa: E402


def pump(app, seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        time.sleep(0.02)


def mac_window_number(title, width):
    """The number of this process's window with that title, once it has its full width
    (Stage Manager shows a window that is not in use as a small one); None when there is
    none. The windows of other programs are in the list too: they are left out by their
    process number, before anything else is read about them."""
    frameworks = "/System/Library/Frameworks/{0}.framework/{0}"
    cg = ctypes.CDLL(frameworks.format("CoreGraphics"))
    cf = ctypes.CDLL(frameworks.format("CoreFoundation"))
    ref, size = ctypes.c_void_p, ctypes.c_long
    for library, name, result, *arguments in (
            (cg, "CGWindowListCopyWindowInfo", ref, ctypes.c_uint32, ctypes.c_uint32),
            (cg, "CGRectMakeWithDictionaryRepresentation", ctypes.c_bool, ref, ref),
            (cf, "CFArrayGetCount", size, ref), (cf, "CFArrayGetValueAtIndex", ref, ref, size),
            (cf, "CFDictionaryGetValue", ref, ref, ref), (cf, "CFRelease", None, ref),
            (cf, "CFNumberGetValue", ctypes.c_bool, ref, ctypes.c_int, ref),
            (cf, "CFStringGetCString", ctypes.c_bool, ref, ctypes.c_char_p, size, ctypes.c_uint32)):
        function = getattr(library, name)
        function.restype, function.argtypes = result, arguments

    def value(window, name):
        return cf.CFDictionaryGetValue(window, ref.in_dll(cg, name))

    def number(window, name):
        out, found = ctypes.c_int64(), value(window, name)
        if found:
            cf.CFNumberGetValue(found, 4, ctypes.byref(out))              # kCFNumberSInt64Type
        return out.value

    windows = cg.CGWindowListCopyWindowInfo(0, 0)                         # every window
    try:
        for i in range(cf.CFArrayGetCount(windows)):
            window = cf.CFArrayGetValueAtIndex(windows, i)
            if number(window, "kCGWindowOwnerPID") != os.getpid():
                continue
            text, box = ctypes.create_string_buffer(512), (ctypes.c_double * 4)()
            name, bounds = value(window, "kCGWindowName"), value(window, "kCGWindowBounds")
            if (name and cf.CFStringGetCString(name, text, 512, 0x08000100)              # UTF-8
                    and text.value.decode() == title and bounds
                    and cg.CGRectMakeWithDictionaryRepresentation(bounds, box)
                    and abs(box[2] - width) < 4):                         # x, y, width, height
                return number(window, "kCGWindowNumber")
        return None
    finally:
        cf.CFRelease(windows)


def grab_window(window):
    """A picture of the window, and of nothing else that a person has open; None when
    there is no way to be sure of that."""
    if sys.platform == "darwin":
        for _ in range(20):
            number = mac_window_number(window.title(), window.winfo_width())
            if number:
                break
            pump(window, 0.1)
        else:
            return None
        handle, path = tempfile.mkstemp(suffix=".png")
        os.close(handle)
        try:
            subprocess.run(["/usr/sbin/screencapture", "-x", "-o", "-l", str(number), path],
                           check=True, timeout=30)
            with Image.open(path) as image:
                return image.convert("RGB")
        finally:
            os.unlink(path)
    if not os.environ.get("CI"):
        return None
    x, y = window.winfo_rootx(), window.winfo_rooty()
    return ImageGrab.grab(bbox=(x, y, x + window.winfo_width(), y + window.winfo_height()))


def shot(window, path):
    """Save a picture of the window. True when there is one."""
    try:
        window.attributes("-topmost", True)
        window.lift()
        window.focus_force()
        pump(window, 0.3)
        image = grab_window(window)
        if image is None:
            print(f"screenshot {path.name}: not taken, it could show another window")
            return False
        image.save(path)
        return True
    except Exception as e:                  # a screenshot is evidence, not a check
        print(f"screenshot {path.name}: {e}")
        return False
    finally:
        try:
            window.attributes("-topmost", False)
        except Exception:                   # nosec B110  # window gone
            pass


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


def folds(root):
    """The parts of a page that are hidden until their button is pressed."""
    from aegis_gui.widgets import Fold
    for child in root.winfo_children():
        if isinstance(child, Fold):
            yield child
        yield from folds(child)


def look_at(window, part, out, name):
    """Photograph `window` as it is, then with everything in `part` unfolded. Returns
    the labels that were cut off and the names of the pictures."""
    pump(window, 0.6)
    cut, hidden = set(clipped_labels(window)), list(folds(part))
    shots = [f"{name}.png"] if shot(window, out / f"{name}.png") else []
    if hidden:
        for fold in hidden:
            fold.turn()
        pump(window, 0.6)
        cut.update(clipped_labels(window))
        if shot(window, out / f"{name}-unfolded.png"):
            shots.append(f"{name}-unfolded.png")
        for fold in hidden:
            fold.turn()
    return sorted(cut), shots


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
                clipped[key], taken = look_at(app, app.pages[key], out, f"{i:02d}-{key}")
                shots += taken
            except Exception as e:
                problems.append(f"page {label}: {e!r}")
        if "statement.eml" in rows:
            detail = gui.DetailWindow(app, rows["statement.eml"])
            clipped["detail"], taken = look_at(detail, detail, out, "10-detail-statement")
            shots += taken
            detail.destroy()
        clipped = {place: cut for place, cut in clipped.items() if cut}
        if not below_minimum:
            problems += [f"{place}: {len(cut)} clipped label(s)" for place, cut in clipped.items()]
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
    faulthandler.dump_traceback_later(420, exit=True)       # a window that hangs says where
    sys.exit(main(Path(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) > 2 else 1.0))
