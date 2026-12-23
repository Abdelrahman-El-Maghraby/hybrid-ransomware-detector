"""What the result window says, without a display: why a file got its verdict and what
every check found. A check that failed or is off never reads as "Nothing found", what was
found is never hidden, and no text from a file can be opened or can turn a line around."""

import zipfile

import pytest

pytest.importorskip("customtkinter")

import RansomwareScanner as RS
from aegis_gui import findings as F
from aegis_gui.formatting import CHECK_NAMES
from engine.workers import failure_result
from tests.helpers import make_pdf
from tests.lnk_examples import ODD_FROM_OUTSIDE
from tests.test_file_integrity import _pe_bytes
from tests.test_mail_analyzer import make_eml
from tests.test_scanner_integration import _config


@pytest.fixture
def scanner(tmp_path):
    return RS.RansomwareScanner(_config(tmp_path, cache_enabled=False))


def _states(result):
    return {f.check: f.state for f in F.findings(result)}


def _one(layer, answer, **provenance):
    """The one finding of a result that holds this answer of `layer`."""
    found = F.findings({"scan_results": {F.READERS[layer][0]: answer}, "provenance": provenance})
    assert len(found) == 1
    return found[0]


def test_every_layer_has_a_name_and_someone_who_reads_its_answer(scanner):
    """A layer that is added later must not be missing from the window without a word."""
    layers = {layer.name for layer in scanner.pipeline}
    assert layers <= set(CHECK_NAMES)
    assert layers - {"hashes", "allowlist"} == set(F.READERS)      # these two find nothing


def test_a_clean_file(scanner, tmp_path):
    letter = tmp_path / "letter.pdf"
    letter.write_bytes(make_pdf("Quarterly report"))
    result = scanner.scan_file(str(letter))
    states = _states(result)
    assert F.reasons(result) == [] and F.FOUND not in states.values()
    assert states["YARA rules"] in (F.CLEAN, F.NOT_RUN)            # as this computer has it
    assert states["Sandbox"] == states["VirusTotal"] == F.NOT_RUN
    # checks for other kinds of files are left out: they did not look at this one
    assert not {"Linux programs", "Windows programs", "Office macros", "Files inside archives",
                "E-mail senders, links and attachments"} & set(states)


def test_what_was_found_comes_first_and_the_strongest_reason_first(scanner, tmp_path):
    make_eml(tmp_path / "statement.eml", subject="Invoice overdue",
             sender='"billing@bank.example" <x@evil.example>',
             attachments=[("pay.pdf.exe", _pe_bytes(1024), "application", "octet-stream")])
    result = scanner.scan_file(str(tmp_path / "statement.eml"))
    why = F.reasons(result)
    assert why[0].title == "Double extension" and "pay.pdf.exe" in why[0].text
    assert [r.points for r in why] == sorted((r.points for r in why), reverse=True)
    assert any(r.title.endswith("in an attachment") for r in why)
    found = F.findings(result)
    assert (found[0].check, found[0].state) == ("E-mail senders, links and attachments", F.FOUND)
    assert any("pay.pdf.exe" in line for line in found[0].evidence)
    order = [F.FOUND, F.CLEAN, F.NOT_RUN]
    assert [f.state for f in found] == sorted((f.state for f in found), key=order.index)
    assert F.findings_summary(found).startswith("1 check found something, ")


def test_the_worst_file_in_an_archive_is_named_first(scanner, tmp_path):
    pack = tmp_path / "pack.zip"
    with zipfile.ZipFile(pack, "w") as z:
        z.writestr("readme.txt", "hello")
        z.writestr("setup.exe", _pe_bytes(1024))
    archive = next(f for f in F.findings(scanner.scan_file(str(pack)))
                   if f.check == "Files inside archives")
    assert archive.state == F.FOUND and archive.evidence[0].startswith("setup.exe: ")


@pytest.mark.parametrize("layer, key", [
    ("archive", "member_results"), ("embedded", "member_results"), ("mail", "attachment_results"),
    ("web", "payload_results")])
def test_a_check_that_opened_a_harmful_file_found_something(layer, key):
    """CR-54: it read "Nothing found" above a line that called the file inside High."""
    member = {"name": "a.zip!/letter.docm", "verdict": "High", "risk_score": 60}
    assert _one(layer, {key: [member], "detail": "1 file"}).state == F.FOUND
    assert _one(layer, {key: [{**member, "verdict": "Clean", "risk_score": 0}], "detail": "1 file"}).state == F.CLEAN


@pytest.mark.parametrize("layer, answer", [
    ("yara", {"available": False, "detail": "yara-python is not installed"}),
    ("pe", {"is_pe": True, "error": "PEFormatError: truncated"}),
    ("web", {"status": "timeout", "detail": "stopped"}),
    ("llm", {"details": "LLM not configured", "is_malicious": False}),
    ("virustotal", {"details": "VirusTotal not configured"})])
def test_a_check_that_did_not_run_never_reads_as_nothing_found(layer, answer):
    assert _one(layer, answer).state == F.NOT_RUN


def test_the_reason_a_check_did_not_run_comes_from_the_record_of_the_scan():
    clean = {"available": True, "matched": False, "detail": "No YARA rules matched."}
    assert _one("yara", clean).state == F.CLEAN
    failed = _one("yara", clean, layers_failed=[{"layer": "yara", "reason": "rule pack damaged"}])
    assert (failed.state, failed.text) == (F.NOT_RUN, "rule pack damaged")
    # older reports hold only the names
    assert "Logs page" in _one("yara", clean, layers_failed=["yara"]).text


def test_what_was_found_is_shown_even_when_the_check_did_not_finish():
    partly = _one("archive", {"executable_members": ["a.exe"], "error": "too many files",
                              "detail": "1 executable member"},
                  layers_failed=[{"layer": "archive", "reason": "too many files"}])
    assert (partly.state, partly.text) == (F.FOUND, "1 executable member")


def test_a_remark_about_an_ordinary_shortcut_is_shown_and_is_no_finding(scanner, tmp_path):
    """CR-55: a program in a folder for temporary files, started by the user's own shortcut."""
    link = tmp_path / "Tool.lnk"
    link.write_bytes(ODD_FROM_OUTSIDE["odd_place"]["shared folder"])
    result = scanner.scan_file(str(link))
    [shown] = [f for f in F.findings(result) if f.check == "Shortcuts"]
    assert shown.state == F.CLEAN and F.reasons(result) == []
    assert "it starts C:\\Users\\Public\\a.exe, from a folder for temporary or shared files" in shown.evidence


def test_a_program_that_an_archive_hides_is_a_finding():
    shown = _one("archive", {"hidden_programs": ["a.zip!/data/setup.exe"], "detail": "1 program(s) hidden from view"})
    assert (shown.state, shown.text) == (F.FOUND, "1 program(s) hidden from view")


def test_a_scan_that_failed_shows_what_was_found_before_it_did(scanner, tmp_path):
    """No check has an answer then, so none is listed as if it had been left out."""
    letter = tmp_path / "letter.pdf"
    letter.write_bytes(make_pdf("Quarterly report"))
    result = failure_result(scanner, str(letter), "timed out after 60s")
    assert F.findings(result) == []
    assert F.reasons(result)[0].text.startswith("Scanning this file failed (timed out after 60s)")
    result["scan_results"]["partial_evidence"] = {
        "members_scanned": 3, "containers": ["archive"], "indicators": ["archive_executable"],
        "members": [{"name": "a.zip!/run.ps1", "verdict": "Critical", "risk_score": 95}]}
    (kept,) = F.findings(result)
    assert (kept.state, kept.evidence) == (F.FOUND, ("run.ps1: Critical, risk 95",))
    assert kept.text == "3 files inside were checked before the scan failed."


def test_text_from_a_file_is_one_line_and_its_addresses_cannot_be_opened():
    mail = {"subject": "pay\nnow \u202efdp.exe", "display_name_spoof": True,
            "deceptive_links": ["bank.example -> https://evil.example/login"],
            "detail": "see http://evil.example/a"}
    found = _one("mail", mail)
    lines = [found.text, *found.evidence]
    assert all(line.isprintable() for line in lines)
    assert not any("http://" in line or "https://" in line for line in lines)
    assert "Misleading link: bank.example -> hxxps://evil[.]example/login" in lines
    reason = F.reasons({"score_breakdown": {"contributions": [
        {"indicator": "deceptive_link", "points": 5, "detail": "https://evil.example/\nnext"}]}})[0]
    assert reason.text.startswith("hxxps://evil[.]example/") and reason.text.isprintable()
    assert len(F.safe_line("x" * 5000)) == 400


def test_a_plugin_is_shown_under_its_own_name():
    found = F.findings({"scan_results": {
        "plugin:house-rules": {"level": "medium", "reasons": ["matches the house list"]},
        "plugin:quiet": {"level": "none", "reasons": []}}})
    assert [(f.check, f.state) for f in found] == [("house-rules", F.FOUND), ("quiet", F.CLEAN)]
    assert found[0].evidence == ("matches the house list",)


def test_a_result_without_details_is_not_an_error():
    """A report of an older version."""
    assert F.findings({"verdict": "Clean"}) == [] and F.reasons({"verdict": "Clean"}) == []
    assert F.findings_summary([]) == "Nothing was recorded"
