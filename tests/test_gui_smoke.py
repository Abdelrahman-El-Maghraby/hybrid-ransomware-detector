"""Headless GUI smoke test (opt-in): builds the real window, runs a scan through
the worker thread, opens every page and a detail window, and exercises the
quarantine + canary flows. Run with an X display (e.g. under xvfb-run):

    RUN_GUI_TESTS=1 xvfb-run -a python -m pytest tests/test_gui_smoke.py
"""

import os
import sys
import time
import tkinter
from collections import Counter
from pathlib import Path

import pytest

if os.environ.get("RUN_GUI_TESTS") != "1":
    pytest.skip("GUI tests are opt-in (RUN_GUI_TESTS=1 with a display)",
                allow_module_level=True)

import aegis_gui.common
import gui
import RansomwareScanner as RS
from tests.helpers import make_docx
from tests.test_file_integrity import _pe_bytes
from tests.test_mail_analyzer import make_eml

REAL_SETTINGS_FILE = aegis_gui.common.SETTINGS_FILE   # the user's own, never touched


def _pump(app, seconds=0.3):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        time.sleep(0.02)


@pytest.fixture(autouse=True)
def _checkout_env_untouched():
    """The app saves its scan settings to the .env next to the code (M28). No test
    here may create, change or delete that file: a stray .env makes later runs from
    the checkout skip the end-to-end tests, and an existing one holds the user's keys."""
    real = Path(RS.ENV_FILE)
    before = real.read_bytes() if real.is_file() else None
    yield
    after = real.read_bytes() if real.is_file() else None
    assert after == before, f"a GUI test changed {real}"


@pytest.fixture(autouse=True)
def _user_settings_untouched():
    """The user's own GUI settings file in the app folder is never read or written
    by a test: a scan folder saved there by one test run is a deleted temporary
    folder for the next run, and for the user."""
    real = REAL_SETTINGS_FILE
    before = real.read_bytes() if real.is_file() else None
    stat = real.stat().st_mtime_ns if real.is_file() else None
    yield
    after = real.read_bytes() if real.is_file() else None
    assert after == before, f"a GUI test changed {real}"
    assert (real.stat().st_mtime_ns if real.is_file() else None) == stat, \
        f"a GUI test rewrote {real}"


def _started():
    """The app, with its window. Where one process opens window after window, a Windows
    CI machine now and then cannot read one of Tk's own files ("Can't find a usable
    init.tcl"), before any code of the app runs: then it is tried again."""
    for _ in range(2):
        try:
            return gui.App()
        except tkinter.TclError as exc:
            if "Can't find a usable" not in str(exc):
                raise
            time.sleep(1)
    return gui.App()


@pytest.fixture
def app(tmp_path, monkeypatch):
    downloads = tmp_path / "Downloads"
    downloads.mkdir()
    make_docx(downloads / "notes.docx")
    (downloads / "invoice.pdf").write_bytes(_pe_bytes(2048))
    make_eml(downloads / "statement.eml", subject="Invoice overdue",
             sender='"billing@bank.example" <x@evil.example>',
             attachments=[("pay.pdf.exe", _pe_bytes(1024), "application", "octet-stream")])
    monkeypatch.setitem(RS.CONFIG, "scan_directories", [str(downloads)])
    monkeypatch.setitem(RS.CONFIG, "report_directory", str(tmp_path / "reports"))
    monkeypatch.setitem(RS.CONFIG, "quarantine_dir", str(tmp_path / "vault"))
    monkeypatch.setitem(RS.CONFIG, "keystore_dir", str(tmp_path / "keys"))
    monkeypatch.setitem(RS.CONFIG, "canary_registry", str(tmp_path / "canaries.json"))
    # every GUI module that imported SETTINGS_FILE or ENV_FILE (the settings store
    # in aegis_gui.state reads its own copy) uses the test's own files instead
    for name, module in list(sys.modules.items()):
        if name == "gui" or name.startswith("aegis_gui"):
            if hasattr(module, "SETTINGS_FILE"):
                monkeypatch.setattr(module, "SETTINGS_FILE", tmp_path / "gui_settings.json")
            if hasattr(module, "ENV_FILE"):
                monkeypatch.setattr(module, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **k: None)
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a, **k: None)
    a = _started()
    yield a
    a.destroy()


def test_full_gui_flow(app, tmp_path):
    for key, _ in app.NAV:
        app.show_page(key)
        _pump(app, 0.1)

    app.start_scan(mode="all")
    deadline = time.time() + 60
    while app.controller.running and time.time() < deadline:
        _pump(app, 0.1)
    _pump(app, 0.3)
    dash = app.pages["dashboard"]
    rows = {r["file_name"]: r for r in dash.row_results.values()}
    assert rows["invoice.pdf"]["verdict"] == "Critical"
    assert "exe!" in gui.layers_summary(rows["invoice.pdf"])

    mail = rows["statement.eml"]
    assert mail["verdict"] in ("High", "Critical")
    summary = gui.layers_summary(mail)
    assert "mail1!1" in summary and "spoof!" in summary
    mail_win = gui.DetailWindow(app, mail)            # renders the MailGuard section
    _pump(app, 0.3)
    mail_win.destroy()

    partial = dict(rows["invoice.pdf"], scan_status="partial",
                   incomplete_reasons=[{"layer": "archive", "reason": "member not unpacked",
                                        "member_path": "x.zip!/a.doc", "status": "partial"}])
    gui.DetailWindow(app, partial).destroy()          # completeness + provenance sections
    win = gui.DetailWindow(app, rows["invoice.pdf"])
    _pump(app, 0.3)
    original = tmp_path / "Downloads" / "invoice.pdf"
    content = original.read_bytes()
    win._quarantine(confirm=False)
    assert not original.exists()
    assert win.undo_button.winfo_manager() == "pack"           # Undo offered

    # Undo from the result view puts the file back, byte for byte
    assert win._undo_quarantine(confirm=False) == original
    assert original.read_bytes() == content and app.scanner.quarantine_vault.list() == []
    assert win.quarantine_button.cget("text") == "Quarantine file"
    assert win.undo_button.winfo_manager() == ""                # hidden again

    # a new file took the name meanwhile: nothing is overwritten
    win._quarantine(confirm=False)
    original.write_bytes(b"a new, different file")
    restored = win._undo_quarantine(confirm=False)
    assert restored.name.startswith("invoice.pdf.restored-") and restored.read_bytes() == content
    assert original.read_bytes() == b"a new, different file"
    restored.unlink()
    original.write_bytes(content)
    win._quarantine(confirm=False)                              # for the vault checks below
    assert not original.exists()
    win.destroy()

    app.show_page("protection")
    _pump(app, 0.2)
    page = app.pages["protection"]
    items = app.scanner.quarantine_vault.list()
    assert len(items) == 1
    page._restore(items[0]["id"], confirm=False)
    assert (tmp_path / "Downloads" / "invoice.pdf").exists()

    page._deploy()
    deadline = time.time() + 10
    while app.last_canary_report is None and time.time() < deadline:
        _pump(app, 0.1)
    assert app.last_canary_report is not None and not app.last_canary_report.triggered
    victim = next(Path(tmp_path / "Downloads").glob("!000_*.csv"))
    victim.unlink()
    app.check_canaries_now()
    deadline = time.time() + 10
    while not app.last_canary_report.triggered and time.time() < deadline:
        _pump(app, 0.1)
    assert app.last_canary_report.triggered
    assert dash.headline.cget("text") == "Ransomware may be running on this computer"
    assert page.canary_row.title.cget("text") == "A decoy file was changed"


def test_a_damaged_report_does_not_stop_the_app_from_starting(app):
    """The newest report fills the Overview page when the app starts. One that is cut
    short, or is something else, is said to be so: never "No threats found"."""
    folder = Path(app.scanner.report_dir)
    folder.mkdir(parents=True, exist_ok=True)
    page = app.pages["dashboard"]
    for n, text in enumerate(['[{"file_name": "a.pdf"', '["a.pdf"]', '{"results": []}', "{}",
                              '[{"file_name": "a.pdf", "risk_score": "high"}]']):
        report = folder / f"ransomware_scan_20261222_00000{n}.json"
        report.write_text(text, encoding="utf-8")
        os.utime(report, (time.time() + n, time.time() + n))          # the newest one
        app._bootstrap_last_report()
        assert page.row_results == {} and page.headline.cget("text") == \
            "The last report cannot be read", text
        app.pages["reports"].on_show()
        assert app.pages["reports"].title.cget("text") == "This report cannot be read", text


def test_first_run_check_shows_diagnostics_once(app, monkeypatch):
    """A9-4: a required layer that cannot run is reported on first launch, once."""
    shown = []
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a, **k: shown.append(a))
    page = app.pages["settings"]
    monkeypatch.setattr(page, "diagnostics", lambda: [("problem", "qr: needs zbar"),
                                                      ("note", "emulation: off")])
    app.settings.data["diagnostics_seen"] = False
    app._first_run_check()
    assert len(shown) == 1 and "qr: needs zbar" in shown[0][1]
    assert app.current_page == "settings" and app.settings.data["diagnostics_seen"] is True
    assert "qr: needs zbar" in page.diag_label.cget("text")
    app._first_run_check()
    assert len(shown) == 1                                  # never again
    page._copy_diagnostics()
    assert app.clipboard_get().startswith("Aegis Sentinel ")


def test_monitoring_alerts_cloud_and_key_backup(app, tmp_path, monkeypatch):
    """4.8 (F2): watch a folder and see its result on the dashboard; save e-mail
    settings (password to the keyring only) and send a test e-mail; see the
    delivery status; export and re-import the quarantine key."""
    import aegis_gui.pages.outputs as outputs_mod
    import core.mailer
    from tests.helpers import make_pdf
    env = tmp_path / ".env"
    monkeypatch.setattr(outputs_mod, "ENV_FILE", env)
    monkeypatch.setattr(RS, "CONFIG", dict(RS.CONFIG))   # saved settings must not leak out
    ring = {}
    monkeypatch.setattr("engine.secret_store.store", lambda n, v: ring.__setitem__(n, v))
    sent = []
    monkeypatch.setattr(core.mailer.SmtpMailer, "send", lambda self, f: sent.append(f))
    cfg = app.scanner.config
    for key, name in (("outbox_dir", "outbox"), ("cloud_spool_dir", "spool")):
        monkeypatch.setitem(cfg, key, str(tmp_path / name))

    # -- monitoring -----------------------------------------------------------------
    watched = tmp_path / "watched"
    watched.mkdir()
    app.show_page("monitoring")
    page = app.pages["monitoring"]
    monkeypatch.setattr(page, "ask_folder", lambda: str(watched))
    page._add()
    assert app.settings["watch_dirs"] == [str(watched)]
    page._toggle()
    assert app.monitor is not None and app.monitor.running
    time.sleep(0.5)
    (watched / "dropped.pdf").write_bytes(make_pdf("hello"))
    dash = app.pages["dashboard"]
    deadline = time.time() + 90
    while time.time() < deadline and not any(
            r["file_name"] == "dropped.pdf" for r in dash.row_results.values()):
        _pump(app, 0.2)
    found = [r for r in dash.row_results.values() if r["file_name"] == "dropped.pdf"]
    assert found and found[0]["provenance"]["isolation"] == "worker"
    page.refresh_status()
    assert "Scanned: 1" in page.status_label.cget("text")
    page._toggle()
    assert app.monitor is None and app.settings["monitor_enabled"] is False

    # -- e-mail settings and the test send --------------------------------------------
    app.show_page("outputs")
    out = app.pages["outputs"]
    for name, value in (("SMTP_HOST", "smtp.example.org"), ("ALERT_EMAIL_FROM", "a@example.org"),
                        ("ALERT_EMAIL_TO", "soc@example.org")):
        out.entries[name].delete(0, "end")
        out.entries[name].insert(0, value)
    out.secret_entries["SMTP_PASSWORD"].insert(0, "pw-in-the-keyring-only")
    out._save_email()
    assert out.email_label.cget("text").startswith("Saved")
    assert ring == {"SMTP_PASSWORD": "pw-in-the-keyring-only"}
    assert "pw-in-the-keyring-only" not in env.read_text() and "SMTP_HOST" in env.read_text()
    out._test_email()
    deadline = time.time() + 10
    while time.time() < deadline and not out.email_label.cget("text").startswith("Test"):
        _pump(app, 0.1)
    assert out.email_label.cget("text").startswith("Test e-mail sent") and len(sent) == 1
    out.entries["CLOUD_ENDPOINT"].insert(0, "http://not-https.example.org")
    out.cloud_var.set(True)
    out._save_cloud()
    assert out.cloud_label.cget("text").startswith("Not saved") and not cfg["cloud_upload"]
    # SIEM: save a local UDP collector, then send the test alert to it
    import socket
    col = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    col.bind(("127.0.0.1", 0))
    col.settimeout(5)
    try:
        out.entries["SIEM_URL"].insert(0, f"udp://127.0.0.1:{col.getsockname()[1]}")
        out._save_siem()
        assert out.siem_label.cget("text").startswith("Saved") and "SIEM_URL" in env.read_text()
        out._test_siem()
        deadline = time.time() + 10
        while time.time() < deadline and not out.siem_label.cget("text").startswith("Test"):
            _pump(app, 0.1)
        assert out.siem_label.cget("text").startswith("Test alert sent")
        assert b"test_message" in col.recvfrom(65535)[0]
    finally:
        col.close()
    out.refresh_status()
    assert out.status_label.cget("text") == "Nothing"           # nothing waits to be sent

    # -- quarantine key backup --------------------------------------------------------
    app.show_page("protection")
    prot = app.pages["protection"]
    backup = tmp_path / "key.aegiskey"
    monkeypatch.setattr(prot, "ask_save_path", lambda: str(backup))
    monkeypatch.setattr(prot, "ask_open_path", lambda: str(backup))
    monkeypatch.setattr(prot, "ask_secret", lambda title, prompt: "a long passphrase")
    prot._export_key()
    assert backup.exists() and prot.key_row.text.cget("text").startswith("Key backup written")
    prot._import_key()
    assert prot.key_row.text.cget("text").startswith("This key is already installed")


def _clipped(root):
    import tkinter
    found, todo = [], [root]
    while todo:
        w = todo.pop()
        todo.extend(w.winfo_children())
        if isinstance(w, tkinter.Label) and w.winfo_ismapped() and str(w.cget("text")).strip():
            if w.winfo_width() + 2 < w.winfo_reqwidth():
                found.append(str(w.cget("text"))[:50])
    return found


def test_wrapped_text_fits_a_narrow_window(app):
    """Label fit (2026-12-07): wrapped descriptions follow the width they get, so
    the narrowest window the app allows (or 125-150 % scaling) cuts no line off."""
    app.geometry("1024x700")
    _pump(app, 0.5)
    for key, _label in app.NAV:
        app.show_page(key)
        _pump(app, 0.4)
        assert _clipped(app.pages[key]) == [], key


@pytest.fixture
def fits(monkeypatch):
    """How often each label got another width to wrap at, from the start of the app."""
    configure, changes = gui.ctk.CTkLabel.configure, Counter()

    def counted(label, *args, **options):
        changes[str(label)] += "wraplength" in options
        return configure(label, *args, **options)

    monkeypatch.setattr(gui.ctk.CTkLabel, "configure", counted)
    return changes


def test_a_text_is_fitted_once_for_each_size_it_gets(fits, app, tmp_path):
    """Every label followed each step of a layout, and each change laid the window out
    again: 44 changes for one label of a result. On a page that was not shown yet each
    fit made the next one smaller, 28 times in half a second on Windows."""
    _pump(app, 0.5)                                   # the Overview is open, no other page
    for key, _ in app.NAV:
        app.show_page(key)
        _pump(app, 0.1)
    window = gui.DetailWindow(app, app.scanner.scan_one(str(tmp_path / "Downloads" / "statement.eml")))
    _pump(app, 0.5)
    assert _clipped(window) == []
    window.destroy()
    assert fits and max(fits.values()) <= 4, fits.most_common(3)


def test_a_scroll_bar_is_there_only_when_something_is_out_of_sight(app):
    """A bar that was hidden in the middle of a layout came back beside a page that fits."""
    from aegis_gui.widgets import ScrollArea

    def areas(root):
        for child in root.winfo_children():
            if isinstance(child, ScrollArea):
                yield child
            yield from areas(child)

    seen = set()
    for size in ("1024x700", "1180x1000"):
        app.geometry(size)
        for key, _label in app.NAV:
            app.show_page(key)
            _pump(app, 0.4)
            for area in areas(app.pages[key]):
                fits = area._parent_canvas.yview() == (0.0, 1.0)
                assert bool(area._scrollbar.winfo_ismapped()) != fits, (key, size)
                seen.add(fits)
    assert seen == {True, False}                             # both cases were looked at


def test_the_results_table_shows_the_end_of_a_long_name(app):
    """ttk cuts a long name without a sign: "….pdf.exe" would read as a document."""
    table = app.pages["dashboard"].table
    name = "quarterly report for the board of directors, final signed version " * 2 + ".pdf.exe"
    table.load([{"file_name": name, "file_path": f"/files/{name}", "verdict": "Critical",
                 "risk_score": 95, "is_malicious": True}], "")
    _pump(app, 0.4)
    (row,) = table.tree.get_children()
    shown = table.tree.item(row, "text")
    assert shown.endswith(".pdf.exe") and "…" in shown and len(shown) < len(name)
    font = aegis_gui.common.tkfont.Font(
        font=aegis_gui.common.ttk.Style(app).lookup("RD.Treeview", "font"))
    assert font.measure(shown) <= table.tree.column("#0", "width")
    assert table.row_results[row]["file_name"] == name       # the result itself is whole
    assert sum(table.tree.column(c, "width") for c in ("#0", "verdict", "why")) \
        <= table.tree.winfo_width()


def test_a_quarantined_file_cannot_hide_what_it_is(app, tmp_path):
    """L-E9: behind a right-to-left mark "invoice?fdp.exe" reads as "invoiceexe.pdf",
    and a line break adds a line of the file's own beside the Restore button."""
    lure = tmp_path / f"invoice{chr(0x202E)}fdp.exe"
    lure.write_bytes(b"inert")
    vault = app.scanner.quarantine_vault
    vault.quarantine(str(lure), reason="test", extra={"verdict": "Critical"})
    app.show_page("protection")
    _pump(app, 0.3)

    def texts(widget):
        own = [widget.cget("text")] if isinstance(widget, gui.ctk.CTkLabel) else []
        return own + [text for child in widget.winfo_children() for text in texts(child)]

    shown = texts(app.pages["protection"].vault)
    assert any("fdp.exe" in text for text in shown), shown
    assert not any(chr(0x202E) in text for text in shown), shown


def test_light_and_dark_can_be_changed_while_the_app_runs(app):
    """The table and its dots are not customtkinter's, so the app paints them itself."""
    from aegis_gui.app import apply_appearance
    from aegis_gui.common import PANEL, TEXT, ttk
    table = app.pages["dashboard"].table
    table.load([{"file_name": "a.pdf", "file_path": "/files/a.pdf", "verdict": "Critical",
                 "risk_score": 95, "is_malicious": True}], "")
    try:
        dots = {}
        for mode, look in enumerate(("light", "dark")):
            apply_appearance(look)
            _pump(app, 0.4)
            style = ttk.Style(app)
            assert style.lookup("RD.Treeview", "background") == PANEL[mode]
            assert style.lookup("RD.Treeview", "foreground") == TEXT[mode]
            dots[look] = table.dots["danger"].cget("data")
        assert dots["light"] != dots["dark"]
    finally:
        apply_appearance(app.settings["appearance"])


def test_a_result_window_for_a_file_that_could_not_be_checked(app, tmp_path):
    from engine.workers import ISOLATION_UNAVAILABLE, failure_result
    never = failure_result(app.scanner, str(tmp_path / "Downloads" / "notes.docx"),
                           "no isolated worker could start", ISOLATION_UNAVAILABLE, "unavailable")
    win = gui.DetailWindow(app, never)
    _pump(app, 0.3)
    texts, todo = [], [win]
    while todo:
        w = todo.pop()
        todo.extend(w.winfo_children())
        if isinstance(w, aegis_gui.common.ctk.CTkLabel):
            texts.append(w.cget("text"))
    win.destroy()
    assert "This file was not checked" in texts and "no isolated worker could start" in texts
    assert not any(t.startswith("Nothing suspicious") for t in texts)


def test_the_logs_page_opens_at_the_start_of_each_line(app, tmp_path, monkeypatch):
    """CR-37: the Logs page scrolled to the end of the last (unwrapped) line, so
    the start of every line was hidden. It stays at the bottom but at column 0."""
    log = tmp_path / "scanner.log"
    log.write_text("\n".join(f"2026-12-08 INFO line {n} " + "x" * 600 for n in range(50)),
                   encoding="utf-8")
    monkeypatch.setattr(RS, "LOG_FILE", str(log))
    app.geometry("1024x700")
    app.show_page("logs")
    _pump(app, 0.5)
    page = app.pages["logs"]
    assert page.box.xview()[0] == 0.0
    assert page.box._textbox.bbox("end-1c linestart") is not None   # last line shown
    page.append("2026-12-08 INFO appended " + "y" * 600)
    _pump(app, 0.3)
    assert page.box.xview()[0] == 0.0
    assert page.box._textbox.bbox("end-1c linestart") is not None
