"""CR-12: a scanned PDF (page images, no text layer) is read by OCR whatever the LLM
setting, its text goes through the text layers (YARA included), and when OCR is not
available the scan says that no text was read instead of reading `complete`."""

import shutil

import pytest

import RansomwareScanner as RS
from engine import capabilities as cap
from engine import text as T
from tests.test_scanner_integration import _config

NOTE = ("YOUR FILES HAVE BEEN ENCRYPTED. All your documents, photos and databases are "
        "encrypted. To decrypt your files you must pay 0.5 Bitcoin to the wallet below. "
        "Do not try to recover files yourself. Contact us by email for the decryption key.")

OCR_READY = T.OCR_AVAILABLE and bool(shutil.which("tesseract")) and bool(shutil.which("pdftoppm"))


def _scanned_pdf(path, text=NOTE):
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (1700, 1000), "white")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 34)
    except OSError:
        try:
            font = ImageFont.truetype("/System/Library/Fonts/Supplemental/Arial.ttf", 34)
        except OSError:
            font = ImageFont.load_default(size=34)
    line, y = "", 60
    for word in text.split():
        if len(line) + len(word) > 70:
            draw.text((60, y), line, fill="black", font=font)
            line, y = "", y + 55
        line += word + " "
    draw.text((60, y), line, fill="black", font=font)
    img.save(path, "PDF", resolution=150)
    return path


def _scanner(tmp_path, **over):
    return RS.RansomwareScanner(_config(tmp_path, scan_workers=0, data_dir=str(tmp_path / "data"),
                                        **over))


def _rules(report):
    return {m["rule"] for m in (report["scan_results"].get("yara", {}).get("matches") or [])}


@pytest.mark.skipif(not OCR_READY, reason="needs pytesseract, pdf2image, tesseract and pdftoppm")
def test_a_scanned_ransom_note_is_read_without_an_llm(tmp_path):
    pdf = _scanned_pdf(tmp_path / "scanned_note.pdf")
    report = _scanner(tmp_path).scan_file(str(pdf))
    assert "Ransom_Note_Language" in _rules(report)
    assert report["scan_results"]["yara"]["text_matches"] == ["Ransom_Note_Language"]
    assert report["risk_score"] > 0


def test_an_image_only_pdf_without_ocr_is_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "OCR_AVAILABLE", False)
    pdf = _scanned_pdf(tmp_path / "scanned.pdf", "an ordinary scanned page")
    report = _scanner(tmp_path).scan_file(str(pdf))
    assert report["scan_status"] == "partial"
    assert "OCR" in report["scan_results"]["text_extraction"]["error"]


def test_capabilities_name_ocr(tmp_path, monkeypatch):
    state = cap.ocr_state()
    assert state["state"] in (cap.UP, cap.DOWN)
    monkeypatch.setattr(T, "OCR_AVAILABLE", False)
    assert cap.ocr_state()["state"] == cap.DOWN
    assert "pytesseract" in cap.ocr_state()["detail"]


def test_document_text_is_judged_as_prose(tmp_path):
    """Text YARA sees a .docx as prose: a quoted command in an advisory does not fire
    the shadow-copy rule (as in its .txt form), a ransom note in a .docx does."""
    import re

    from tests import fp_examples as fp
    from tests.helpers import make_docx
    texts = dict(fp.HARMLESS + fp.HARMFUL)
    s = _scanner(tmp_path)

    def scan(name):
        text = re.sub(r"<[^>]+>", " ", texts[name].decode())
        doc = make_docx(tmp_path / f"{name}.docx",
                        paragraphs=[p for p in text.splitlines() if p.strip()])
        return s.scan_file(str(doc))

    assert "Ransomware_Shadow_Copy_Deletion" not in _rules(scan("article.html"))
    assert "Ransomware_Shadow_Copy_Deletion" not in _rules(scan("advisory-wbadmin.txt"))
    note = scan("README_DECRYPT.txt")
    assert "Crypto_Ransom_Extortion_Combo" in note["scan_results"]["yara"]["text_matches"]
