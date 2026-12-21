"""What the Overview page says, without a display: the headline over the last scan,
the date of that scan, what still has to be set up, the file-type groups of the
Scan page, and colours that can be read in light and dark mode."""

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
        ("warning", "2 suspicious files found")
    assert _headline(_result("Critical"), _result("Low")) == ("danger", "1 dangerous file found")
    assert _headline(_result("High"), _result("Critical")) == ("danger", "2 dangerous files found")


def test_a_partial_scan_never_reads_as_plain_clean():
    level, text = _headline(_result("Clean"), _result("Clean", scan_status="partial"))
    assert (level, text) == ("warning", "No threats found, but 1 file was not fully checked")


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
