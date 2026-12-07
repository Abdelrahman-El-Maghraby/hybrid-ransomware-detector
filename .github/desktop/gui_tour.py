"""Open the real desktop window, scan three generated inert files, visit every
page and save a screenshot of each (.github/workflows/desktop-platforms.yml).

    python .github/desktop/gui_tour.py OUT_DIR

Run from the repository root with a display (xvfb-run on Linux). Everything the
app writes goes to a temporary folder; the screenshots and a summary of the
scan results go to OUT_DIR. Exit 0 only when the scan finished with the
expected verdicts and every page could be shown.
"""

import json
import platform
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from PIL import ImageGrab  # noqa: E402

import gui  # noqa: E402
import RansomwareScanner as RS  # noqa: E402
from tests.helpers import make_docx  # noqa: E402
from tests.test_file_integrity import _pe_bytes  # noqa: E402
from tests.test_mail_analyzer import make_eml  # noqa: E402


def pump(app, seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        time.sleep(0.02)


def shot(app, path):
    app.update()
    x, y = app.winfo_rootx(), app.winfo_rooty()
    w, h = app.winfo_width(), app.winfo_height()
    try:
        ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(path)
        return True
    except Exception as e:                  # a screenshot is evidence, not a check
        print(f"screenshot {path.name}: {e}")
        return False


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="aegis_gui_tour_"))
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
    gui.SETTINGS_FILE = tmp / "gui_settings.json"
    gui.messagebox.showinfo = lambda *a, **k: None
    gui.messagebox.showwarning = lambda *a, **k: None

    problems, verdicts, shots = [], {}, []
    app = gui.App()
    try:
        app.deiconify()
        app.lift()
        pump(app, 1.0)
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
            name = f"{i:02d}-{key}.png"
            if shot(app, out / name):
                shots.append(name)
        detail = gui.DetailWindow(app, rows["statement.eml"]) if "statement.eml" in rows else None
        if detail is not None:
            pump(app, 0.6)
            detail.update()
            x, y = detail.winfo_rootx(), detail.winfo_rooty()
            try:
                ImageGrab.grab(bbox=(x, y, x + detail.winfo_width(), y + detail.winfo_height())).save(
                    out / "10-detail-statement.png")
                shots.append("10-detail-statement.png")
            except Exception as e:
                print(f"screenshot of the detail window: {e}")
            detail.destroy()
    finally:
        app.destroy()

    summary = {"platform": platform.platform(), "python": platform.python_version(),
               "verdicts": verdicts, "screenshots": shots, "problems": problems}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
