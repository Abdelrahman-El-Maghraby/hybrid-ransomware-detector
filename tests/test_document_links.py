"""CR-76. Static document links only. All addresses are reserved for examples."""

import pytest

from tests.helpers import make_pdf, rel, rels_xml
from tests.test_document_objects import LINK, _office, _pdf_with, _points, _scan, scanner  # noqa: F401

_DOWNLOAD = "document_download_link"
_URL = "https://203.0.113.87:8443/patch%2EEXE?ref=example-marker#end"
_RELS = "word/_rels/document.xml.rels"


def _linked(tmp_path, kind, url):
    if kind == "pdf":
        # Give the page a text layer. A blank page requires optional OCR tools.
        text = "BT /F1 12 Tf 72 720 Td (Report) Tj ET"
        return _pdf_with(page="/Resources<</Font<</F1 4 0 R>>>>/Contents 5 0 R " + LINK % f"<</S/URI/URI({url})>>",
                         more=["<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
                               f"<</Length {len(text)}>>\nstream\n{text}\nendstream"])
    return _office(tmp_path, {_RELS: rels_xml(rel("rId2", "hyperlink", url))})


def test_pdf_without_text_keeps_link_evidence_when_ocr_is_unavailable(scanner, tmp_path, monkeypatch):
    from engine import text

    monkeypatch.setattr(text, "OCR_AVAILABLE", False)
    page = _pdf_with(page=LINK % f"<</S/URI/URI({_URL})>>")
    result = _scan(scanner, tmp_path, "blank.pdf", page)
    assert _points(result).get(_DOWNLOAD) == 35 and result["verdict"] == "Medium"
    assert result["scan_status"] == "partial"
    assert any("OCR" in reason["reason"] for reason in result["incomplete_reasons"])


@pytest.mark.parametrize("kind", ["pdf", "docx"])
@pytest.mark.parametrize("url", [
    _URL, "http://192.0.2.42/files/build.zip", "https://[2001:db8::4]/data.7z",
    "https://[2001:db8::7]:8443/setup.msixbundle", "https://192.0.2.3/install.Ps1",
    "http://198.51.100.8/x.tar.bz2#section", "HTTPS://203.0.113.6/a%20b.ISO",
])
def test_a_link_to_an_ip_and_a_program_or_archive_is_visible(scanner, tmp_path, kind, url):
    r = _scan(scanner, tmp_path, "memo." + kind, _linked(tmp_path, kind, url))
    assert _points(r).get(_DOWNLOAD) == 35
    assert r["verdict"] == "Medium" and r["scan_status"] == "complete"
    for key in ("relationships", "embedded"):
        assert "example-marker" not in str(r["scan_results"].get(key, {}))
    assert "example-marker" not in str(r["score_breakdown"])


@pytest.mark.parametrize("kind", ["pdf", "docx"])
@pytest.mark.parametrize("url", [
    "https://docs.example.invalid/notes.zip", "https://docs.example.invalid/auth",
    "https://192.0.2.2/spec.pdf", "http://192.0.2.3/?name=backup.zip",
    "http://192.0.2.4/path.exe/index.html", "http://192.0.2.5/item.zip.txt",
    "https://203.0.113.5.example.invalid/files.zip", "https://192.0.2.1@docs.example.invalid/a.exe",
    "https://[bad]/a.exe", "https://192.0.2.3:99999/a.exe", "file:///C:/folder/one.exe",
])
def test_domain_or_address_alone_and_malformed_links_stay_quiet(scanner, tmp_path, kind, url):
    r = _scan(scanner, tmp_path, "memo." + kind, _linked(tmp_path, kind, url))
    assert _DOWNLOAD not in _points(r) and r["risk_score"] < 25
    assert not r["scan_results"].get("layer_errors")


@pytest.mark.parametrize("pdf", [
    _pdf_with(page=LINK % ("<</S/U#52I/U#52I<" + _URL.encode().hex() + ">>>")),
    _pdf_with(page=LINK % "4 0 R", more=["<</S/URI/URI 5 0 R>>", f"({_URL})"]),
    _pdf_with("/OpenAction 4 0 R", more=[f"<</S/URI/URI({_URL})>>"]),
    _pdf_with(page=LINK % "<</S/Named/N/NextPage/Next 4 0 R>>", more=[f"<</S/URI/URI({_URL})>>"]),
], ids=["hex", "indirect", "open", "chained"])
def test_pdf_reads_the_action_even_when_the_uri_is_encoded(scanner, tmp_path, pdf):
    r = _scan(scanner, tmp_path, "memo.pdf", pdf)
    assert _points(r).get(_DOWNLOAD) == 35


def test_printed_text_is_not_a_link(scanner, tmp_path):
    pdf = _scan(scanner, tmp_path, "manual.pdf", make_pdf(_URL))
    word = _office(tmp_path, {"word/document.xml": f"<document><t>{_URL}</t></document>".encode()})
    doc = _scan(scanner, tmp_path, "manual.docx", word)
    assert all(_DOWNLOAD not in _points(r) and r["risk_score"] < 25 for r in (pdf, doc))


def test_office_uses_the_external_relationship_and_preserves_stronger_evidence(scanner, tmp_path):
    links = rels_xml(rel("rId1", "hyperlink", _URL), rel("rId2", "hyperlink", _URL),
                     rel("rId3", "attachedTemplate", "https://templates.example.invalid/report.dotm"))
    r = _scan(scanner, tmp_path, "memo.docx", _office(tmp_path, {_RELS: links}))
    assert _points(r).get(_DOWNLOAD) == 35
    assert _points(r)["external_relationship"] >= 70
    assert "example-marker" not in str(r["scan_results"]["relationships"])


def test_office_internal_links_and_image_parts_do_not_become_downloads(scanner, tmp_path):
    links = rels_xml(rel("rId1", "hyperlink", _URL, external=False), rel("rId2", "image", _URL))
    r = _scan(scanner, tmp_path, "memo.docx", _office(tmp_path, {_RELS: links}))
    assert r["risk_score"] < 25 and _DOWNLOAD not in _points(r)


def test_word_field_and_relationship_score_once(scanner, tmp_path):
    field = f"""<document><fldSimple instr='HYPERLINK "{_URL}"'/></document>""".encode()
    for index, parts in enumerate([{}, {_RELS: rels_xml(rel("rId1", "hyperlink", _URL))}]):
        parts["word/document.xml"] = field
        r = _scan(scanner, tmp_path, f"word{index}.docx", _office(tmp_path, parts))
        assert _points(r).get(_DOWNLOAD) == 35 and r["risk_score"] == 35


@pytest.mark.parametrize("formula,want", [
    (f'HYPERLINK("{_URL}", "link")', True),
    (f'hyperlink(&quot;{_URL}&quot;)', True),
    (f'HYPERLINK("https://docs.example.invalid", "{_URL}")', False),
    (f'CONCAT("HYPERLINK", "{_URL}")', False),
    (f'HYPERLINK("{_URL}"&amp;".txt")', False),
])
def test_sheet_hyperlink_requires_a_literal_target(scanner, tmp_path, formula, want):
    sheet = f"<worksheet><sheetData><row><c><f>{formula}</f></c></row></sheetData></worksheet>"
    data = _office(tmp_path, {"xl/worksheets/sheet1.xml": sheet.encode()})
    r = _scan(scanner, tmp_path, "memo.xlsx", data)
    assert (_DOWNLOAD in _points(r)) == want


def test_nested_office_link_is_not_dismissed_as_a_passive_chart(tmp_path):
    from detectors.document_objects import _can_act

    assert _can_act(_linked(tmp_path, "docx", _URL))


@pytest.mark.parametrize("suffix,want", [(".txt", False), ("/pack.rar", True)])
def test_pdf_checks_the_real_suffix_beyond_the_display_limit(scanner, tmp_path, suffix, want):
    prefix = "https://203.0.113.8/" if not want else "https://203.0.113.9/"
    target = prefix.ljust(2044, "a") + (".zip" if not want else "/dir") + suffix
    r = _scan(scanner, tmp_path, "links.pdf", _linked(tmp_path, "pdf", target))
    assert (_DOWNLOAD in _points(r)) == want


def test_ordinary_chart_link_does_not_expand_the_nested_scan(tmp_path):
    from detectors.document_objects import _can_act

    assert not _can_act(_linked(tmp_path, "docx", "https://charts.example.invalid/data.xlsx"))


def test_rtf_and_legacy_word_link_fields():
    from detectors.office_commands import in_rtf, in_word_stream

    field = f'HYPERLINK "{_URL}"'.encode()
    assert ("download-link", "") in list(in_word_stream(b"\x13" + field + b"\x14Label\x15"))
    assert ("download-link", "") in list(in_rtf(rb'{\rtf1{\field{\*\fldinst ' + field + rb'}{\fldrslt Label}}}'))


@pytest.mark.parametrize("suffix", [".sct", ".msc", ".appinstaller", ".jnlp", ".settingcontent-ms"])
def test_links_to_other_runnable_document_targets(scanner, tmp_path, suffix):
    r = _scan(scanner, tmp_path, "link.pdf", _linked(tmp_path, "pdf", "https://192.0.2.4/run" + suffix))
    assert _points(r).get(_DOWNLOAD) == 35


def test_nested_link_uses_parsed_attributes(tmp_path):
    from detectors.document_objects import _can_act

    links = rels_xml(rel("rId1", "hyperlink", _URL)).replace(b"hyperlink", b"hyperl&#105;nk")
    assert _can_act(_office(tmp_path, {_RELS: links}))


@pytest.mark.parametrize("padding", [0, 6000])
def test_worksheet_link_in_a_later_row_with_xml_escapes(scanner, tmp_path, padding):
    data = ("<worksheet><sheetData><row><c><v>" + "2" * padding + "</v></c></row>"
            f'<row><c><f>HYPERL&#73;NK("{_URL}")</f></c></row></sheetData></worksheet>')
    r = _scan(scanner, tmp_path, "workbook.xlsx", _office(tmp_path, {"xl/worksheets/main.xml": data.encode()}))
    assert _points(r).get(_DOWNLOAD) == 35
