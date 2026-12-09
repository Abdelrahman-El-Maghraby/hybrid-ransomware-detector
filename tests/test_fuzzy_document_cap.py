"""CR-6: TLSH on text measures its vocabulary and line shape, so two documents built
on one template match closely. In a document a fuzzy match alone is capped at Medium
(W_FUZZY_DOCUMENT_ALONE); with other hard evidence, or in a program, it keeps W_FUZZY."""

from detectors.scoring import ScoringMatrix
from detectors.signals import FuzzySignal, IntegritySignal, Signals, YaraSignal

FULL = dict(matched=True, families=["Acme.Locker"], best_confidence=1.0)


def _score(**sig):
    return ScoringMatrix().score(Signals(**sig))


def _points(res, name):
    return sum(c.points for c in res.contributions if c.indicator == name)


def test_a_document_with_only_a_fuzzy_match_is_medium():
    res = _score(fuzzy=FuzzySignal(**FULL), integrity=IntegritySignal(document=True))
    assert res.risk_score == 45 and res.verdict == "Medium"
    assert "document" in next(c.detail for c in res.contributions
                              if c.indicator == "fuzzy_family_match")


def test_a_program_keeps_the_full_weight():
    res = _score(fuzzy=FuzzySignal(**FULL), integrity=IntegritySignal(document=False))
    assert res.risk_score == 72


def test_other_hard_evidence_restores_the_full_weight():
    res = _score(fuzzy=FuzzySignal(**FULL), integrity=IntegritySignal(document=True),
                 yara=YaraSignal(matched=True, top_severity="low", rules=["X"]))
    assert _points(res, "fuzzy_family_match") == 72


def test_a_weaker_match_below_the_cap_is_unchanged():
    res = _score(fuzzy=FuzzySignal(matched=True, families=["F"], best_confidence=0.5),
                 integrity=IntegritySignal(document=True))
    assert res.risk_score == 36


def test_the_integrity_layer_marks_documents(tmp_path):
    from tests.helpers import make_docx, make_pdf
    from tests.test_ocr_text_layers import _scanner
    from tests.test_pe_analysis import make_pe
    s = _scanner(tmp_path)
    (tmp_path / "a.pdf").write_bytes(make_pdf("hello"))
    (tmp_path / "a.txt").write_text("plain words only\n" * 20)
    (tmp_path / "a.exe").write_bytes(make_pe(imports={"KERNEL32.dll": ["ExitProcess"]}))
    (tmp_path / "a.zip").write_bytes(b"PK\x05\x06" + bytes(18))
    make_docx(tmp_path / "a.docx")
    marks = {}
    for n in ("a.pdf", "a.txt", "a.docx", "a.exe", "a.zip"):
        marks[n] = s.scan_file(str(tmp_path / n))["scan_results"]["file_integrity"]["document"]
    assert marks == {"a.pdf": True, "a.txt": True, "a.docx": True, "a.exe": False,
                     "a.zip": False}
