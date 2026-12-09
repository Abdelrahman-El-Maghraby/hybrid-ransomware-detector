"""CR-7: content that is random bytes (a file encrypted by ransomware) is flagged and
its scan is complete: no Office parser can open ciphertext, and Office could not
open it either, so the macro parser's failure is not a gap. The macro error still
counts when the content really is an Office container."""

import os

from engine import completeness as C
from tests.helpers import make_docx
from tests.test_ocr_text_layers import _scanner


def test_random_bytes_behind_an_office_name_are_flagged_and_complete(tmp_path):
    s = _scanner(tmp_path)
    for name in ("budget.xlsx", "report.docx", "slides.pptm"):
        (tmp_path / name).write_bytes(os.urandom(40_000))
        report = s.scan_file(str(tmp_path / name))
        indicators = [c["indicator"] for c in report["score_breakdown"]["contributions"]]
        assert "encrypted_content" in indicators, name
        assert report["scan_status"] == "complete", (name, report["incomplete_reasons"])


def test_a_macro_error_on_real_office_content_is_still_partial(tmp_path, monkeypatch):
    from detectors import macro_analysis
    s = _scanner(tmp_path)
    doc = make_docx(tmp_path / "real.docm")

    def broken(path, *a, **k):
        raise RuntimeError("parser broke")

    monkeypatch.setattr(macro_analysis, "VBA_Parser", broken)
    report = s.scan_file(str(doc))
    reasons = [r for r in report["incomplete_reasons"] if r["layer"] == "macro"]
    assert report["scan_status"] != C.COMPLETE and reasons, report["incomplete_reasons"]
