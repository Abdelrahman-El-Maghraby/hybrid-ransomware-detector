"""CR-70. Text fragments only, including Unicode and ordinary service notifications."""

import io
import time
import zipfile

import pytest

from detectors.ransom_notes import contains_demand
from engine.config import DEFAULT_EXTENSIONS, current_extensions
from tests.helpers import make_pdf
from tests.test_scanner_integration import _indicators, scanner  # noqa: F401


def _scan(scanner, tmp_path, text, encoding="utf-8", packed=False):
    data = text.encode(encoding)
    folder = tmp_path / "scan"
    folder.mkdir(exist_ok=True)
    path = folder / ("note.zip" if packed else "letter.txt")
    if packed:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("letter.txt", data)
        data = out.getvalue()
    path.write_bytes(data)
    return scanner.scan_file(str(path))


NOTES = [
    "Your photos and important documents have been encrypted. Buy our decryptor. Send your ID by email.",
    "All files on your network have been encrypted. We alone have the decryption software. Contact us.",
    "Your files are encrypted. Open Tor Browser. The price doubles after 24 hours.",
    "Sus archivos han sido cifrados. Para recuperarlos debe pagar en Bitcoin.",
    "Os seus arquivos foram criptografados. Para recuperar os dados envie Bitcoin.",
    "Vos fichiers ont été chiffrés. Pour les récupérer, payez en Bitcoin.",
    "Ihre Dateien wurden verschlüsselt. Zahlen Sie in Bitcoin, um sie wiederherzustellen.",
    "Ihre Dateien wurden verschluesselt. Zahlen Sie in Bitcoin, um sie wiederherzustellen.",
]


@pytest.mark.parametrize("text", NOTES, ids=range(len(NOTES)))
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_encryption_and_a_demand_in_the_same_passage(scanner, tmp_path, text, encoding):
    r = _scan(scanner, tmp_path, text, encoding)
    assert r["risk_score"] >= 50 and "ransom_note_text" in _indicators(r)
    assert "script_analysis" not in r["scan_results"]
    assert r["scan_status"] == "complete"


def test_note_inside_an_archive_reaches_the_parent(scanner, tmp_path):
    r = _scan(scanner, tmp_path, NOTES[4], packed=True)
    assert "archive_member:ransom_note_text" in _indicators(r)


@pytest.mark.parametrize("text", [
    "Your data is encrypted at rest. Contact support@example.invalid with questions.",
    "Your files are encrypted. Use your password to access your backup.",
    "Sus archivos han sido cifrados. Consulte el manual para recuperarlos.",
    "Vos fichiers sont chiffrés. La facture du mois est disponible dans votre compte.",
    "Ihre Dateien wurden verschlüsselt. Verwenden Sie Ihr Passwort.",
    "Os seus arquivos foram criptografados. Use o aplicativo de backup.",
    "Your files are encrypted." + " section " * 800 + "Buy our decryptor and send your ID.",
    "Your files are encrypted. Your order is confirmed. Pay by credit card or Bitcoin.",
])
def test_privacy_backup_and_invoice_language_do_not_suffice(scanner, tmp_path, text):
    assert _scan(scanner, tmp_path, text)["risk_score"] < 25


def test_existing_note_evidence_is_not_counted_twice(scanner, tmp_path):
    r = _scan(scanner, tmp_path, "Your files have been encrypted. To restore your files buy our decryptor.")
    points = {c["indicator"]: c["points"] for c in r["score_breakdown"]["contributions"]}
    assert "yara_match" in points and sum(points.values()) == 60      # CR-119: the higher figure, not the first one


def test_text_is_selected_by_default_with_custom_selections_preserved():
    assert ".txt" in DEFAULT_EXTENSIONS
    # Historical defaults are tested against the saved lists in test_file_selection.
    custom = [e for e in DEFAULT_EXTENSIONS if e != ".txt"]
    assert current_extensions(custom) == custom
    assert current_extensions([".doc", ".docx"]) == [".doc", ".docx"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_complete_unicode_text_is_recognised_even_without_a_demand(scanner, tmp_path, encoding):
    r = _scan(scanner, tmp_path, "Résumé du comité régional. À bientôt.", encoding)
    assert r["scan_status"] == "complete" and r["risk_score"] < 25


def test_a_text_extension_does_not_make_a_binary_blob_complete(scanner, tmp_path):
    p = tmp_path / "scan" / "unknown.txt"
    p.write_bytes(b"\0\x01\x02\xff" * 130)
    r = scanner.scan_file(str(p))
    assert r["scan_status"] == "unsupported"


def test_the_note_limit_is_reported_even_when_the_first_paragraph_matches(scanner, tmp_path, monkeypatch):
    import detectors.ransom_notes as notes
    monkeypatch.setattr(notes, "MAX_NOTE_BYTES", 256)
    r = _scan(scanner, tmp_path, NOTES[1] + " " * 300)
    assert r["scan_status"] == "partial"
    assert "ransom_note_text" in _indicators(r)


# CR-119: the same demand in another kind of file. Invented notes, no address of them exists.
ONION = "abcdefghij234567" * 3 + "abcdefgh.onion"
DEMANDS = {
    "portal": f"Your network files have been encrypted. Install Tor Browser and open {ONION}. The price doubles in 3 days.",
    "personal ID": "All your documents and databases are locked. Write to help@example.invalid, your personal ID is 4F1C22D0. "
                   "You have to pay for the decryption tool in Bitcoin.",
    "free test": "All your files have been encrypted. Write this ID in your message, send us two files, we decrypt them "
                 "for free. Then pay in Bitcoin to restore your files with our decryptor. Contact us.",
    "address": "Sus archivos han sido cifrados. Para recuperarlos debe pagar 0,5 BTC: 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
    "French": f"Vos fichiers ont été chiffrés. Pour les récupérer, payez en Bitcoin sur {ONION}",
    "German": "Ihre Dateien wurden verschlüsselt. Zahlen Sie in Bitcoin, um sie wiederherzustellen. ID: 4F1C22D0-9A",
}
QUIET = {
    "advice": "What is ransomware? All files on your computer are encrypted and the attackers want a payment in Bitcoin before "
              "you can recover your files. Do not pay. Contact us at helpdesk@example.invalid within 24 hours.",
    "recovery service": "Your files have been encrypted? Our decryption tool restores your data. Contact us, buy a licence, "
                        "pay by invoice. We never ask for Bitcoin.",
    "backup": "All your files are encrypted on our servers. Your personal ID is on the invoice. Contact us to buy more room.",
    "defanged report": "The note says that all your files have been encrypted, asks the victim to pay in Bitcoin and to open "
                       "abcdefghij234567[.]onion to decrypt files. Buy nothing.",
}


def _page(text):
    return f"<html><head><title>a</title><style>p{{color:red}}</style></head><body><h1>!</h1><p>{text}</p></body></html>".encode()


def _docx(text):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override '
                   'PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.'
                   'document.main+xml"/></Types>')
        z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                   f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>")
    return out.getvalue()


KINDS = {
    "README.html": _page,
    "letters as numbers.htm": lambda text: _page("".join(f"&#{ord(c)};" for c in text)),
    "info.hta": lambda text: _page(text).replace(b"<style>", b"<HTA:APPLICATION ID='a'><style>"),
    "readme_to_recover": str.encode,                  # a name without an ending
    "README.txtt": str.encode,
    "README.md": lambda text: b"\xff\xfe" + text.encode("utf-16-le"),
    "note.docx": _docx,
    "message.eml": lambda text: ("From: a@example.invalid\nSubject: x\nMIME-Version: 1.0\nContent-Type: text/plain; "
                                 f"charset=utf-8\n\n{text}\n").encode(),
}


@pytest.mark.parametrize("name", KINDS)
@pytest.mark.parametrize("note", DEMANDS)
def test_a_demand_is_found_in_every_kind_of_file(scanner, tmp_path, note, name):
    path = tmp_path / name
    path.write_bytes(KINDS[name](DEMANDS[note]))
    result = scanner.scan_file(str(path))                 # one that a rule names already is not counted twice
    assert result["risk_score"] >= 50 and _indicators(result) & {"ransom_note_text", "yara_match"}


def test_a_demand_in_a_pdf_is_found(scanner, tmp_path):
    path = tmp_path / "CriticalNotice.pdf"
    path.write_bytes(make_pdf(DEMANDS["portal"]))
    assert "ransom_note_text" in _indicators(scanner.scan_file(str(path)))


@pytest.mark.parametrize("name", KINDS)
@pytest.mark.parametrize("text", QUIET)
def test_a_text_about_ransomware_is_no_demand(scanner, tmp_path, text, name):
    path = tmp_path / name
    path.write_bytes(KINDS[name](QUIET[text]))
    assert "ransom_note_text" not in _indicators(scanner.scan_file(str(path)))


def test_an_article_that_quotes_a_demand_is_no_demand(scanner, tmp_path):
    path = tmp_path / "article.html"
    path.write_bytes(_page("The group has been active since spring. " * 400 + DEMANDS["portal"]))
    assert "ransom_note_text" not in _indicators(scanner.scan_file(str(path)))


@pytest.mark.parametrize("words", ["all files ", "your data files photos ", "all ", "your files encrypted ",
                                   "all files encrypted decryptor buy ", "all data files " + "x" * 90 + " encrypted buy decryptor "])
def test_a_text_full_of_the_words_is_read_soon(tmp_path, words):
    begin = time.perf_counter()
    contains_demand(str(tmp_path / "a.txt"), "", (words * (1024 * 1024 // len(words))).encode(), [])
    assert time.perf_counter() - begin < 3
