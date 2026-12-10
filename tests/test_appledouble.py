"""macOS `tar` and Finder's "Compress" add an AppleDouble member `._name` for each
file with extended attributes. Its bytes are metadata, not the named format, so
`._report.pdf` read as a disguised PDF (format mismatch, risk 15, Low) and
`._notes.txt` as unknown content (`unsupported`): a clean Mac-made archive was
reported Low or not fully inspected.

A member is taken as AppleDouble metadata only when both hold: its name starts
with `._`, and its bytes are a well-formed AppleDouble v2 file holding only
Finder info / extended attributes (entry 9) and an empty resource fork (entry 2).
The name alone never clears a file, and the generic layers still scan the bytes.
"""

import struct

import pytest

import RansomwareScanner as RS
from detectors.file_integrity import FileIntegrityAnalyzer, appledouble_metadata, detect_format
from tests.helpers import make_pdf
from tests.test_file_integrity import _pe_bytes
from tests.test_scanner_integration import _config
from tests.test_tar_gz_archives import tar_file

MAGIC = b"\x00\x05\x16\x07\x00\x02\x00\x00"


def appledouble(entries=None, finder=None, tail=b""):
    """Bytes laid out as macOS writes them (a real `._report.pdf` from `tar czf`):
    a 26-byte header, 12 bytes per entry, entry 9 (Finder info and extended
    attributes) then entry 2 (resource fork, empty)."""
    finder = finder if finder is not None else b"\x00" * 32 + b"ATTR" + b"\x00" * 129
    if entries is None:
        start = 26 + 12 * 2
        entries = [(9, start, len(finder)), (2, start + len(finder), 0)]
    head = MAGIC + b"Mac OS X        " + struct.pack(">H", len(entries))
    head += b"".join(struct.pack(">III", *e) for e in entries)
    return head + finder + tail


def test_real_layout_is_valid_metadata():
    data = appledouble()
    assert len(data) == 215                      # the size macOS wrote for this layout
    assert detect_format(data) == "appledouble"
    assert appledouble_metadata(data)


@pytest.mark.parametrize("data", [
    appledouble(tail=b"MZ" + b"\x00" * 64),                       # bytes after the entries
    appledouble(entries=[(9, 50, 165), (2, 215, 4096)]),          # resource fork past the end
    appledouble(entries=[(9, 50, 165), (1, 215, 0)]),             # data fork: a whole file
    appledouble(entries=[(9, 40, 165)]),                          # entry inside the header
    appledouble(entries=[]),                                      # no entries
    b"\x00\x05\x16\x07\x00\x01\x00\x00" + appledouble()[8:],      # version 1
])
def test_anything_else_is_not_metadata(data):
    assert not appledouble_metadata(data)


def _integrity(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return FileIntegrityAnalyzer().analyze_file(p, name=name)


@pytest.mark.parametrize("name", ["._report.pdf", "._photo.jpg", "._notes.txt"])
def test_mac_metadata_member_is_not_a_mismatch(tmp_path, name):
    res = _integrity(tmp_path, name, appledouble())
    assert res.detected_format == "appledouble"
    assert res.apple_metadata
    assert not res.format_mismatch and not res.encrypted_likely


def test_the_same_bytes_under_a_normal_name_stay_a_mismatch(tmp_path):
    res = _integrity(tmp_path, "report.pdf", appledouble())
    assert not res.apple_metadata and res.format_mismatch


def test_the_name_alone_clears_nothing(tmp_path):
    res = _integrity(tmp_path, "._report.pdf", b"\x13\x37" * 600)
    assert not res.apple_metadata and res.format_mismatch
    res = _integrity(tmp_path, "._invoice.pdf", _pe_bytes(4096))
    assert res.disguised_executable


# ---------------------------------------------------------- through scan_file
@pytest.fixture
def scanner(tmp_path):
    return RS.RansomwareScanner(_config(tmp_path))


def test_mac_made_archive_is_clean_and_complete(scanner, tmp_path):
    p = tar_file(tmp_path / "scan" / "mac.tar.gz",
                 {"report.pdf": make_pdf("hello"), "._report.pdf": appledouble(),
                  "notes.txt": b"Meeting notes: agenda and action items.\n",
                  "._notes.txt": appledouble()}, "w:gz")
    r = scanner.scan_file(str(p))
    assert r["verdict"] == "Clean" and r["risk_score"] == 0
    assert r["scan_status"] == "complete", r["incomplete_reasons"]


def test_a_program_named_like_mac_metadata_is_still_caught(scanner, tmp_path):
    p = tar_file(tmp_path / "scan" / "mac.tar.gz",
                 {"report.pdf": make_pdf("hello"), "._report.pdf": _pe_bytes(4096)}, "w:gz")
    r = scanner.scan_file(str(p))
    assert r["verdict"] in ("High", "Critical")


def test_damaged_metadata_member_is_still_reported(scanner, tmp_path):
    p = tar_file(tmp_path / "scan" / "mac.tar.gz",
                 {"notes.txt": b"Meeting notes.\n",
                  "._notes.txt": appledouble(tail=b"\x00" * 64)}, "w:gz")
    r = scanner.scan_file(str(p))
    assert r["scan_status"] == "unsupported"
