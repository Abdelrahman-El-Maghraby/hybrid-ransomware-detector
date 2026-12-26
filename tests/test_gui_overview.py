"""What the pages say, without a display: the headline over the last scan, the date of
that scan, what still has to be set up, the state of every check, the file-type groups of
the Scan page, and colours that can be read in light and dark mode."""

import json
from datetime import datetime
from types import SimpleNamespace

import pytest

pytest.importorskip("customtkinter")

import RansomwareScanner as RS
from aegis_gui import common
from aegis_gui import formatting as F


def _result(verdict, path="/files/a.pdf", **more):
    return dict({"verdict": verdict, "is_malicious": verdict != "Clean", "file_path": path}, **more)


def _headline(*results, **kw):
    return F.overview_headline(list(results), in_place=lambda _path: True, **kw)


def test_no_scan_yet_promises_nothing():
    assert _headline() == ("none", "No scan has been run yet")


def test_a_clean_scan_says_no_threats_found_never_protected():
    assert _headline(_result("Clean")) == ("ok", "No threats found")


def test_dangerous_and_suspicious_files_are_not_mixed():
    """`is_malicious` is true for every verdict above Clean, so the old summary
    called a Low finding malicious."""
    assert _headline(_result("Low"), _result("Medium"), _result("Clean")) == \
        ("warning", "1 suspicious file found")
    assert _headline(_result("Critical"), _result("Low")) == ("danger", "1 dangerous file found")
    assert _headline(_result("High"), _result("Critical")) == ("danger", "2 dangerous files found")


def test_a_low_result_is_no_alarm():
    """CR-60: `Low` was called suspicious, and most such files were ordinary ones."""
    low, clean = _result("Low"), _result("Clean")
    assert _headline(low, clean) == ("ok", "No threats found, 1 file is low risk")
    assert _headline(low, low) == ("ok", "No threats found, 2 files are low risk")
    left = F.overview_headline([low, _result("Critical")], in_place=lambda _path: False)
    assert left == ("ok", "No threats left from the last scan")
    assert _headline(_result("Low", scan_status="partial"))[0] == "warning"
    assert _headline(low, problem="The scan was stopped before it finished")[0] == "warning"


def test_a_partial_scan_never_reads_as_plain_clean():
    level, text = _headline(_result("Clean"), _result("Clean", scan_status="partial"))
    assert (level, text) == ("warning", "No threats found, but 1 file was not fully checked")


def test_a_scan_that_did_not_finish_never_says_no_threats_found():
    """Stopped, failed, or without its workers: the files that were checked say nothing
    about the others. What was found is still said first."""
    stopped = "The scan was stopped before it finished"
    assert _headline(_result("Clean"), problem=stopped) == ("warning", stopped)
    assert _headline(problem=stopped) == ("warning", stopped)
    assert _headline(_result("Critical"), problem=stopped) == ("danger", "1 dangerous file found")


@pytest.mark.parametrize("result, state, words", [
    (_result("Clean"), "ok", "Clean"),
    (_result("Clean", scan_status="partial"), "warning", "Clean (partial scan)"),
    (_result("Low"), "none", "Low"), (_result("Medium"), "warning", "Medium"),
    (_result("Low", scan_status="partial"), "warning", "Low (partial scan)"),
    (_result("High"), "danger", "High"), (_result("Critical"), "danger", "Critical"),
    ({"is_malicious": False}, "ok", "Clean"),                    # a report of version 2
    ({"is_malicious": True, "severity_score": 9.1}, "danger", "Critical")])
def test_the_sign_of_a_result_agrees_with_its_words(result, state, words):
    assert (F.result_state(result), F.verdict_text(result)) == (state, words)


def test_what_was_not_checked_is_named_in_words():
    gaps = [{"layer": layer, "reason": "not installed"} for layer in ("qr", "macro", "qr", "")]
    partial = _result("Clean", scan_status="partial", incomplete_reasons=gaps)
    assert F.gap_text(partial) == "not fully checked: QR codes, Office macros, a part of the file"
    assert F.gap_text(_result("Clean", scan_status="locked")) == "not fully checked"
    assert F.gap_text(_result("Clean", incomplete_reasons=gaps)) == ""        # complete


def test_a_file_that_was_not_checked_at_all_says_why():
    """Its worker stopped, or none could start: that is no "layer" of the file."""
    failed = _result("Clean", scan_status="failed", incomplete_reasons=[
        {"layer": "isolation", "reason": "no isolated worker could start", "status": "failed"}])
    assert F.gap_text(failed) == "not checked: no isolated worker could start"
    assert F.result_state(failed) == "warning"


@pytest.mark.parametrize("text", ['[{"file_name": "a.pdf"', '["a.pdf"]', '{"results": []}', "{}",
                                  "null", ""])
def test_a_report_that_holds_something_else_is_refused_whole(tmp_path, text):
    path = tmp_path / "ransomware_scan_1.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        F.read_report(path)


def test_a_report_is_read_back(tmp_path):
    path = tmp_path / "ransomware_scan_1.json"
    path.write_text(json.dumps([_result("Clean")]), encoding="utf-8")
    assert F.read_report(path) == [_result("Clean")]


@pytest.mark.parametrize("size, text", [
    (0, "0 bytes"), (1, "1 byte"), (812, "812 bytes"), (36659, "35.8 KB"), (1258291, "1.2 MB"),
    (None, "0 bytes")])
def test_sizes_in_words(size, text):
    assert F.size_text(size) == text


def test_a_long_name_keeps_its_end():
    """"report.pdf.exe" cut to "report.pdf" would look like a document."""
    name = "quarterly report for the board, final version.pdf.exe"
    cut = F.shorten(name, 30, measure=len, tail=12)
    assert cut.endswith("on.pdf.exe") and "…" in cut and len(cut) <= 30
    assert F.shorten("short.pdf", 30, measure=len, tail=12) == "short.pdf"
    assert F.shorten("a reason that is too long", 10, measure=len) == "a reason…"
    path = "/Users/me/" + "folder/" * 30 + "invoice.pdf"
    assert F.short_path(path).endswith("/invoice.pdf") and len(F.short_path(path)) == 78
    assert F.short_path("/Users/me/a.pdf") == "/Users/me/a.pdf"


def test_the_state_of_every_check_in_a_word():
    states = {"yara": {"state": "up", "detail": "33 rules"},
              "qr": {"state": "down", "detail": "needs zbar"},
              "sandbox": {"state": "disabled", "detail": "no SANDBOX_URL"},
              "local-db": {"state": "up", "detail": "0 known-bad hashes"},
              "llm": {"state": "up", "detail": "ready"}}
    cloud = SimpleNamespace(available=True, name="openai", model="gpt", is_local=False)
    rows = {name: (word, detail) for name, detail, word in F.check_rows(states, cloud)}
    assert rows["YARA rules"] == ("Ready", "33 rules")
    assert rows["QR codes"] == ("Cannot run", "needs zbar")
    assert rows["Sandbox"][0] == "Off"
    assert rows["Known malware list"][0] == "Empty"              # it runs, and can find nothing
    assert "leaves this computer" in rows["Language model"][1]


def test_quarantined_files_are_no_longer_a_danger():
    gone = {"id": "x", "original_removed": True}
    assert _headline(_result("Critical", quarantine=gone)) == \
        ("ok", "1 dangerous file was found and is in quarantine")
    kept = {"id": "x", "original_removed": False}          # the copy is safe, the file is still there
    assert _headline(_result("Critical", quarantine=kept))[0] == "danger"
    assert _headline(_result("Critical", quarantine={"error": "disk full"}))[0] == "danger"


def test_a_file_that_left_its_folder_since_the_scan_is_not_reported_as_there():
    level, text = F.overview_headline([_result("Critical")], in_place=lambda _path: False)
    assert (level, text) == ("ok", "No threats left from the last scan")
    # a mailbox result has no local file to look for
    mail = _result("Critical", path="imap://me@imap.example/INBOX;UID=4")
    assert F.overview_headline([mail], in_place=lambda _path: False)[0] == "danger"


def test_a_changed_decoy_file_comes_before_everything():
    report = SimpleNamespace(triggered=True)
    assert _headline(_result("Clean"), canary_report=report) == \
        ("danger", "Ransomware may be running on this computer")


@pytest.mark.parametrize("then, text", [
    (datetime(2026, 12, 22, 0, 33), "today at 00:33"),
    (datetime(2026, 12, 21, 18, 2), "yesterday at 18:02"),
    (datetime(2026, 12, 14, 9, 5), "14 December at 09:05"),
    (datetime(2025, 12, 31, 23, 59), "31 December 2025 at 23:59")])
def test_the_date_of_the_last_scan_is_shown_not_only_its_time(then, text):
    """"Last scan 18:02" read the same for a scan a week old."""
    assert F.when_text(then, now=datetime(2026, 12, 22, 0, 40)) == text


def test_only_steps_that_matter_are_offered():
    assert F.setup_steps(folders=1, decoys=3, problems=0) == []
    pages = [step.page for step in F.setup_steps(folders=0, decoys=0, problems=2)]
    assert pages == ["scan", "settings", "protection"]        # the most important first
    one = F.setup_steps(folders=1, decoys=1, problems=1)[0]
    assert one.title == "1 check cannot run on this computer"


def test_every_supported_file_type_is_in_one_group():
    grouped = [ext for group in F.file_type_groups(RS.SUPPORTED_EXTENSIONS) for ext in group.extensions]
    assert sorted(grouped) == sorted(RS.SUPPORTED_EXTENSIONS)
    # a type added later is still offered, not lost
    late = F.file_type_groups([*RS.SUPPORTED_EXTENSIONS, ".new"])[-1]
    assert (late.title, late.extensions) == ("Other files", (".new",))


def _luminance(colour):
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a, b):
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("mode", [0, 1], ids=["light", "dark"])
def test_text_can_be_read_on_every_background(mode):
    """WCAG AA for normal text, 4.5 to 1, in both appearances."""
    texts = ("TEXT", "MUTED", "LINK", "OK", "RED", "RED_SOFT", "AMBER_SOFT")
    for back in ("BG", "SIDEBAR", "PANEL"):
        for name in texts:
            ratio = _contrast(getattr(common, name)[mode], getattr(common, back)[mode])
            assert ratio >= 4.5, f"{name} on {back}: {ratio:.2f}"
    assert _contrast(common.ON_ACCENT[mode], common.ACCENT[mode]) >= 4.5
    assert _contrast(common.TEXT[mode], common.PANEL_2[mode]) >= 4.5
