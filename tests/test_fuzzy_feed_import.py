"""tools/import_fuzzy_feed.py: signatures from a MalwareBazaar CSV export. The
export here is written by the test in the same layout (a comment block, the
header as a comment, quoted values separated by ", "); its digests are of
random-byte "families", as in tests/test_fuzzy_db_tool.py."""

import hashlib
import json
import zipfile

import pytest

from detectors import FUZZY_AVAILABLE
from detectors.fuzzy_hash import FuzzyHasher, _tlsh
from tests.test_fuzzy_db_tool import family
from tools.import_fuzzy_feed import import_feed, main, rows

pytestmark = [pytest.mark.skipif(not FUZZY_AVAILABLE, reason="python-tlsh / ppdeep not installed"),
              pytest.mark.skipif(_tlsh is None, reason="no TLSH implementation")]

HEADER = ('"first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",'
          '"file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"')


def _row(data, fam, ftype="exe", seen="2026-11-02 10:00:00", tlsh=None, ssdeep=None):
    d = FuzzyHasher.hash_bytes(data)
    values = [seen, hashlib.sha256(data).hexdigest(), "0" * 32, "0" * 40, "someone",
              "x.exe", ftype, "application/x-dosexec", fam, "n/a", "n/a", "n/a",
              ssdeep if ssdeep is not None else d["ssdeep"],
              tlsh if tlsh is not None else d["tlsh"]]
    return ", ".join(f'"{v}"' for v in values)


def write_export(path, lines):
    path.write_text("\n".join(["#" * 64, "# MalwareBazaar recent additions (CSV)", "#",
                               f"# {HEADER}", *lines, "#" * 64, ""]), encoding="utf-8")
    return path


@pytest.fixture
def export(tmp_path):
    lock, conti = family(1, 3), family(2, 2)
    lines = [_row(lock[0], "LockBit"), _row(lock[1], "LockBit"),      # near-duplicates
             _row(lock[0], "LockBit"),                                # exact duplicate
             _row(conti[0], "Conti", ftype="dll"),
             _row(family(3, 1)[0], "n/a"),                            # no family label
             _row(family(4, 1)[0], "AgentTesla", ftype="doc"),
             _row(family(5, 1)[0], "LockBit", seen="2025-01-01 00:00:00"),
             _row(family(6, 1)[0], "LockBit", tlsh="T1nothex", ssdeep="garbage"),
             _row(family(7, 1)[0], "LockBit", tlsh="n/a", ssdeep="n/a")]
    return write_export(tmp_path / "recent.csv", lines)


def test_rows_read_the_commented_header():
    lines = ["# comment", f"# {HEADER}", '"2026-01-01", "' + "a" * 64 + '", "x"']
    assert list(rows(lines)) == []               # a short row is ignored, not misread
    with pytest.raises(ValueError):
        list(rows(["a,b,c", "1,2,3"]))


def test_filters_dedup_and_stats(export):
    db = import_feed(export, file_types=["exe", "dll"], since="2026-01-01")
    fams = sorted(s["family"] for s in db["signatures"])
    assert fams == ["Conti", "LockBit"]
    st = db["stats"]
    assert st["rows"] == 9 and st["duplicates"] == 1 and st["near_duplicates"] == 1
    assert st["no_family"] == 1 and st["malformed"] == 1 and st["no_digest"] == 1
    assert st["filtered"] == 2                   # the .doc row and the 2025 row
    assert all(len(s["sha256"]) == 64 and s["tlsh"].startswith("T1") for s in db["signatures"])
    only = import_feed(export, families=["conti"])
    assert [s["family"] for s in only["signatures"]] == ["Conti"]


def test_a_zipped_export_and_the_scanner_match(export, tmp_path):
    zipped = tmp_path / "recent.csv.zip"
    with zipfile.ZipFile(zipped, "w") as z:
        z.write(export, "recent.csv")
    out = tmp_path / "fuzzy.json"
    assert main([str(zipped), "--out", str(out), "--family", "LockBit"]) == 0
    hasher = FuzzyHasher(signature_db_path=str(out))
    d = FuzzyHasher.hash_bytes(family(1, 5)[4])          # a variant not in the export
    assert {m.family for m in hasher.match(d["tlsh"], d["ssdeep"])} == {"LockBit"}


def test_a_signature_matching_a_benign_file_is_dropped(export, tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "tool.dll").write_bytes(family(2, 4)[3])  # a lookalike of "Conti"
    out = tmp_path / "fuzzy.json"
    main([str(export), "--out", str(out), "--benign", str(benign)])
    db = json.loads(out.read_text())
    assert "Conti" not in {s["family"] for s in db["signatures"]}
    assert "tool.dll" not in out.read_text()
    local = json.loads((tmp_path / "fuzzy.json.benign-matches.local.json").read_text())
    assert local[0]["benign_file"] == "tool.dll"


def test_limit_merge_and_bad_input(export, tmp_path):
    db = import_feed(export, limit=1)
    assert len(db["signatures"]) == 1 and db["stats"]["over_limit"] >= 1
    prev = tmp_path / "prev.json"
    prev.write_text(json.dumps(db))
    merged = import_feed(export, merge=prev)
    assert merged["stats"]["duplicates"] >= 2
    not_csv = tmp_path / "notes.csv"
    not_csv.write_text("hello\nworld\n")
    assert main([str(not_csv), "--out", str(tmp_path / "o.json")]) == 2
    assert main([str(export), "--out", str(tmp_path / "o.json"), "--since", "May"]) == 2
