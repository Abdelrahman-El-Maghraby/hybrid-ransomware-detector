"""CR-70. Text fragments only, including Unicode and ordinary service notifications."""

import io
import zipfile

import pytest

from engine.config import DEFAULT_EXTENSIONS, current_extensions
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
    assert "yara_match" in _indicators(r)
    assert "ransom_note_text" not in _indicators(r)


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
