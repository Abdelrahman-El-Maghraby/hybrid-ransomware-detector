"""Parser fixes from the 2026-11-30 audit: the embedded Outlook item budget, the
.msg attachment loop after the cap, hidden spreadsheet columns, and the Office
key-derivation cost. Small inputs only; nothing here allocates much memory."""

import time
import xml.etree.ElementTree as ET
from pathlib import Path

from detectors import embedded_content as EC
from detectors.mail_analyzer import MailAnalyzer
from detectors.prompt_guard import _S, _hidden_columns
from tests.msg_builder import build_msg, msg_tree


def test_an_embedded_item_keeps_to_the_attachment_budget(tmp_path):
    inner = msg_tree(subject="inner", attachments=tuple((f"f{i}.txt", b"x" * 10) for i in range(5)))
    path = build_msg(tmp_path / "outer.msg", subject="outer", attachments=(("item", inner),))
    res = MailAnalyzer(max_attachments=3).analyze(str(path))
    assert res.attachments_skipped == 2                 # 5 inner attachments, budget 3
    assert len(res.attachments) == 1                    # the rebuilt .eml itself


def test_storages_past_the_cap_are_counted_without_reading_them(tmp_path):
    """Same count as before the early stop: one skip per remaining storage."""
    path = build_msg(tmp_path / "many.msg", attachments=tuple((f"f{i}.txt", b"z") for i in range(8)))
    res = MailAnalyzer(max_attachments=3).analyze(str(path))
    assert len(res.attachments) == 3 and res.attachments_skipped == 5


def _sheet(cols):
    body = "".join(f'<col min="{lo}" max="{hi}" hidden="1"/>' for lo, hi in cols)
    return ET.fromstring(f'<worksheet xmlns="{_S[1:-1]}"><cols>{body}</cols></worksheet>')


def test_hidden_columns_stay_within_the_sheet():
    assert _hidden_columns(_sheet([(2, 4), (10, 10)])) == {2, 3, 4, 10}
    assert _hidden_columns(_sheet([(16383, 99999)])) == {16383, 16384}
    assert _hidden_columns(_sheet([(5, 3)])) == set()


def test_many_full_width_hidden_columns_stay_fast():
    sheet = _sheet([(1, 16384)] * 20000)                # 290 us each before: about 6 s
    t = time.monotonic()
    assert len(_hidden_columns(sheet)) == 16384
    assert time.monotonic() - t < 2


def test_an_absurd_key_derivation_cost_is_skipped(tmp_path, monkeypatch):
    class Office:
        info = {"spinValue": 2 ** 31 - 1}

        def __init__(self, fh):
            pass

        def load_key(self, password):
            raise AssertionError("must not derive a key")
    monkeypatch.setattr(EC, "MSOFFCRYPTO_AVAILABLE", True)
    monkeypatch.setattr(EC, "msoffcrypto", type("M", (), {"OfficeFile": Office}), raising=False)
    doc = tmp_path / "locked.docx"
    doc.write_bytes(b"\xd0\xcf\x11\xe0" + b"\0" * 508)
    res = EC.EmbeddedResult()
    EC.EmbeddedContentAnalyzer(sevenzip=lambda: None)._office(Path(doc), res, tmp_path, False)
    assert any("key derivation cost" in s for s in map(str, res.skipped))


def test_a_cut_script_is_reported_as_not_checked(tmp_path):
    """Audit D7: `truncated` was set but nothing read it, so the scan read complete."""
    from detectors.script_analysis import ScriptAnalyzer
    from engine import completeness
    p = tmp_path / "big.ps1"
    p.write_text("Write-Host hi\n" * 100)
    out = ScriptAnalyzer(max_read=200).analyze_file(str(p)).as_dict()
    assert out["truncated"] and "not analysed" in out["not_checked"]
    assert ("script", "script_analysis") in completeness._ANALYSIS_RESULTS
    assert "not_checked" not in ScriptAnalyzer().analyze_file(str(p)).as_dict()


def test_an_encrypted_member_past_the_listed_ones_still_locks():
    """Audit D10: as_dict lists 200 members; a locked 201st read partial, not locked."""
    from types import SimpleNamespace

    from engine import completeness as C
    ctx = SimpleNamespace(display="a.zip")
    plain = [{"name": f"f{i}.txt", "extracted": True} for i in range(200)]
    out = []
    C._archive_gaps({"archive": {"members": plain, "encrypted_unreadable": True}}, ctx, out)
    assert [r["status"] for r in out] == [C.LOCKED]
    out = []
    listed = plain[:199] + [{"name": "p.exe", "encrypted": True}]
    C._archive_gaps({"archive": {"members": listed, "encrypted_unreadable": True,
                                 "unreadable_members": 1}}, ctx, out)
    assert [r["status"] for r in out].count(C.LOCKED) == 1           # not reported twice
