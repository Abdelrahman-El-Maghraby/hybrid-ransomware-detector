"""CR-41: "invoice.pdf.exe" alone in a folder got nothing for its name, although the same
file scored `High` inside a ZIP or a message. Windows hides the last extension, so the
user sees "invoice.pdf". Files here are inert."""

import zipfile
from email.message import EmailMessage

import pytest

import RansomwareScanner as RS
from detectors.container_extractor import double_extension
from tests.test_scanner_integration import _config

DECEPTIVE = ["invoice.pdf.exe", "Invoice.PDF.EXE", "photo.jpg.vbs", "statement.docx.js",
             "report.pdf.hta", "contract.pdf.bat", "payslip.xlsx.cmd", "video.mp4.scr",
             "LOVE-LETTER.TXT.vbs", "cv.doc.com", "bill.pdf.pif", "archive.zip.exe",
             "scan.pdf.iso", "offer.docx.jar", "order.pdf.msi",
             "invoice.pdf" + " " * 80 + ".exe", "invoice.pdf.exe. "]
ORDINARY = ["setup-1.2.exe", "jquery.min.js", "backup.tar.gz", "invoice.pdf", "report.pdf.zip",
            "invoice.pdf.txt", "page.html.js", "data.csv.ps1", "notes.txt.sh", "deploy.zip.bat",
            "www.example.com", "Aspose.Pdf.dll", "Ionic.Zip.dll", ".pdf.exe",
            # Windows names these itself: the list of recent documents, a saved link
            "report.pdf.lnk", "report.pdf.url"]


@pytest.fixture
def scanner(tmp_path):
    return RS.RansomwareScanner(_config(tmp_path, isolate_scans=False))


def _indicators(result):
    return {c["indicator"] for c in result["score_breakdown"]["contributions"]}


@pytest.mark.parametrize("name", DECEPTIVE)
def test_a_document_name_on_something_that_runs(name):
    assert double_extension(name, loose=True) and double_extension(name)


@pytest.mark.parametrize("name", ORDINARY)
def test_an_ordinary_name(name):
    assert not double_extension(name, loose=True)


def test_inside_an_archive_a_shortcut_or_script_counts_too():
    """Nobody sends the shortcut from their list of recent documents."""
    for name in ("report.pdf.lnk", "report.pdf.url", "notes.txt.sh", "page.html.js"):
        assert double_extension(name), name
    assert not double_extension("Aspose.Pdf.dll")


def test_the_loose_file_is_scored_like_the_archive_member(scanner, tmp_path):
    p = tmp_path / "scan" / "invoice.pdf.vbs"
    p.write_bytes(b"' nothing here\r\n")
    r = scanner.scan_file(str(p))
    assert "file_double_extension" in _indicators(r) and r["risk_score"] == 60
    assert r["scan_results"]["file_integrity"]["double_extension"] == "invoice.pdf.vbs"
    p = p.rename(p.with_name("invoice.vbs"))
    r = scanner.scan_file(str(p))
    assert r["risk_score"] == 0 and "double_extension" not in r["scan_results"]["file_integrity"]


def test_a_member_is_scored_once_by_its_container(scanner, tmp_path):
    p = tmp_path / "scan" / "a.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("invoice.pdf.vbs", b"' nothing here\r\n")
    r = scanner.scan_file(str(p))
    found = _indicators(r)
    assert "archive_double_extension" in found
    assert not any("file_double_extension" in i for i in found)


def test_a_library_with_a_document_word_in_its_name_is_ordinary(scanner, tmp_path):
    """Aspose.Pdf.dll in a program's ZIP or in a message read as a lure (High)."""
    p = tmp_path / "scan" / "release.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("Aspose.Pdf.dll", b"not a real library")
    assert "archive_double_extension" not in _indicators(scanner.scan_file(str(p)))
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "a@example.org", "b@example.org", "build"
    m.set_content("The library.")
    m.add_attachment(b"not a real library", maintype="application", subtype="octet-stream",
                     filename="Aspose.Pdf.dll")
    p = tmp_path / "scan" / "build.eml"
    p.write_bytes(m.as_bytes())
    assert "mail_double_extension" not in _indicators(scanner.scan_file(str(p)))
