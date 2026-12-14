"""Partial / intermittent encryption with the header kept (detectors/partial_encryption.py).

Every "encrypted" file here is a harmless simulation: a benign file built by the
test, copied, with chunks XORed with random bytes after its first 4 KiB, in
pytest's temporary folder. No real ransomware, nothing outside tmp_path.
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Callable, List, Tuple

import pytest

from detectors import partial_encryption as pe
from detectors.cfb_writer import write_cfb
from detectors.file_integrity import FileIntegrityAnalyzer

A = FileIntegrityAnalyzer()
KEEP = 4096


def _xor(data: bytes, spans: List[Tuple[int, int]]) -> bytes:
    buf = bytearray(data)
    for a, b in spans:
        b = min(b, len(buf))
        if b > a:
            buf[a:b] = bytes(x ^ y for x, y in zip(buf[a:b], os.urandom(b - a)))
    return bytes(buf)


PATTERNS: List[Tuple[str, Callable[[int], List[Tuple[int, int]]]]] = [
    ("rest_after_4k", lambda n: [(KEEP, n)]),
    ("16k_every_64k", lambda n: [(o, o + 16384) for o in range(KEEP, n, 65536)]),
]


# ------------------------------------------------------------- benign builders
def _pdf(streams: List[bytes], encrypt: bool = False) -> bytes:
    out = io.BytesIO()
    out.write(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    for n, raw in enumerate(streams, start=1):
        body = zlib.compress(raw)
        out.write(b"%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n" % (n, len(body)))
        out.write(body + b"\nendstream\nendobj\n")
    trailer = b"/Encrypt 99 0 R " if encrypt else b""
    out.write(b"trailer\n<< /Size %d %s>>\n%%%%EOF\n" % (len(streams) + 1, trailer))
    return out.getvalue()


def _docx(random_member: int = 200_000) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        zf.writestr("word/document.xml", "<w:document>" + "<w:p>hello world</w:p>" * 20000
                    + "</w:document>")
        # Already-compressed media: random-looking but intact (CRC matches).
        zf.writestr("word/media/image1.png", os.urandom(random_member), zipfile.ZIP_STORED)
        zf.writestr("word/media/image2.bin", os.urandom(random_member))
    return buf.getvalue()


def _png(size: int = 256) -> bytes:
    pil = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    pil.frombytes("RGB", (size, size), os.urandom(size * size * 3)).save(buf, "PNG")
    return buf.getvalue()


def _jpeg(size: int = 512) -> bytes:
    pil = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    pil.frombytes("RGB", (size, size), os.urandom(size * size * 3)).save(buf, "JPEG",
                                                                       quality=95)
    return buf.getvalue()


def _doc(encrypted_flag: bool = False) -> bytes:
    flags = 0x0100 if encrypted_flag else 0
    fib = struct.pack("<HHHHHH", 0xA5EC, 0x00C1, 0, 0x0409, 0, flags).ljust(1472, b"\x00")
    text = ("Quarterly report. " * 4000).encode("cp1252")
    return write_cfb({"WordDocument": fib + text, "1Table": b"\x00" * 8192})


def _text() -> bytes:
    return ("date,amount,description\n" + "2026-01-01,100,coffee beans\n" * 8000).encode()


BENIGN = [("report.pdf", lambda: _pdf([os.urandom(300_000), b"BT /F1 12 Tf (hi) Tj ET" * 999])),
          ("letter.docx", _docx),
          ("photo.png", _png),
          ("photo.jpg", _jpeg),
          ("old.doc", _doc),
          ("ledger.csv", _text)]


@pytest.mark.parametrize("name,build", BENIGN)
def test_benign_files_with_random_looking_content_stay_clean(tmp_path: Path, name, build):
    path = tmp_path / name
    path.write_bytes(build())
    res = A.analyze_file(path)
    assert res.magic_ok in (True, None)
    assert not res.encrypted_likely, res.detail


@pytest.mark.parametrize("pattern,spans", PATTERNS, ids=[p[0] for p in PATTERNS])
@pytest.mark.parametrize("name,build", BENIGN)
def test_simulated_intermittent_encryption_with_header_kept_is_flagged(
        tmp_path: Path, name, build, pattern, spans):
    data = build()
    sim = _xor(data, spans(len(data)))
    assert sim[:KEEP] == data[:KEEP]          # the signature survives
    path = tmp_path / name
    path.write_bytes(sim)
    res = A.analyze_file(path)
    assert res.encrypted_likely, (pattern, res.detail)
    assert "Partial/intermittent encryption" in res.detail or "text file" in res.detail
    if name != "ledger.csv":
        assert res.magic_ok is True          # header intact; the new check found it


def test_whole_text_file_encrypted_is_flagged(tmp_path: Path):
    path = tmp_path / "notes.txt"
    path.write_bytes(os.urandom(50_000))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "text file" in res.detail


def test_password_protected_pdf_streams_give_no_verdict(tmp_path: Path):
    data = _pdf([os.urandom(300_000)], encrypt=True)
    start = data.index(b"stream\n") + 7
    end = data.index(b"endstream")
    sim = data[:start] + _xor(data[start:end], [(0, end - start)]) + data[end:]
    path = tmp_path / "locked.pdf"
    path.write_bytes(sim)
    assert not A.analyze_file(path).encrypted_likely


def test_word_document_encrypted_by_word_is_not_flagged(tmp_path: Path):
    """Word's own password encryption makes the WordDocument text random; its FIB
    says so, so only the OLE structure sectors stay checked."""
    for flagged, expected in ((True, False), (False, True)):
        data = _doc(encrypted_flag=flagged)
        start = data.index(b"Quarterly report.")
        sim = _xor(data, [(start, start + 60_000)])
        path = tmp_path / "secret.doc"
        path.write_bytes(sim)
        assert A.analyze_file(path).encrypted_likely is expected


def test_small_damaged_chunk_beside_random_data_is_not_encryption(tmp_path: Path):
    """A PNG whose 700-byte iCCP chunk fails its CRC, next to random IDAT data
    (Pillow ships such a test image): the random block is mostly intact data."""
    png = _png(40)
    ihdr_end = 8 + 25
    bad = b"iCCP" + os.urandom(700)
    chunk = struct.pack(">I", 700) + bad + struct.pack(">I", (zlib.crc32(bad) + 1) & 0xFFFFFFFF)
    path = tmp_path / "icc.png"
    path.write_bytes(png[:ihdr_end] + chunk + png[ihdr_end:])
    assert not A.analyze_file(path).encrypted_likely


def test_zip_with_many_small_members_is_checked_member_by_member(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for i in range(400):
            zf.writestr(f"icons/{i}.png", os.urandom(400))
    data = buf.getvalue()
    path = tmp_path / "icons.zip"
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely
    path.write_bytes(_xor(data, [(16384, 32768)]))
    assert A.analyze_file(path).encrypted_likely


def test_sample_offsets_cover_head_spread_and_tail():
    offs = pe.sample_offsets(10 * 1024 * 1024, 65536)
    assert offs[:16] == list(range(0, 65536, 4096))
    assert len(offs) == 16 + pe.SPREAD_BLOCKS + 1
    assert offs[-1] == 10 * 1024 * 1024 - pe.BLOCK
    assert all(o % 4096 == 0 for o in offs[:-1])
    assert pe.sample_offsets(3000, 3000) == [0]


def test_formats_without_a_verdict_are_left_alone(tmp_path: Path):
    pil = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    pil.frombytes("RGB", (300, 300), os.urandom(300 * 300 * 3)).save(buf, "GIF")
    path = tmp_path / "x.gif"
    path.write_bytes(_xor(buf.getvalue(), [(KEEP, len(buf.getvalue()))]))
    res = A.analyze_file(path)
    assert res.magic_ok is True and not res.encrypted_likely


def test_zip_naming_a_newer_zip_version_gives_no_verdict(tmp_path: Path, monkeypatch):
    """Python 3.9 raises NotImplementedError for a central directory that names a
    newer ZIP version (found by the fuzz test); that must not crash the scan."""
    path = tmp_path / "report.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>" * 50)
        zf.writestr("word/document.xml", "<w:document/>" * 50)
    data = bytearray(path.read_bytes())
    at = data.find(b"PK\x01\x02")
    data[at + 6:at + 8] = struct.pack("<H", 64)        # "version needed to extract" 6.4
    path.write_bytes(bytes(data))
    res = FileIntegrityAnalyzer().analyze_file(path)
    assert not res.encrypted_likely

    def refuse(*_a, **_k):
        raise NotImplementedError("zip file version 6.4")

    monkeypatch.setattr(pe.zipfile, "ZipFile", refuse)
    assert pe._zip_verdict(path, [(0, 4096)], len(data)) is None


def test_stored_media_before_a_small_intact_directory_is_not_partial(tmp_path: Path):
    """The last sampled block of a .docx whose last member is stored random
    media is random enough to pass, and also reaches into the small central
    directory after it. The directory parsed, so that is no verdict (about 1 in
    70 such files was flagged before)."""
    path = tmp_path / "photos.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/media/image1.png", os.urandom(300_000))
    size = path.stat().st_size
    with zipfile.ZipFile(path) as zf:
        assert size - zf.start_dir < 1024                  # a small directory
    assert pe._zip_verdict(path, [(size - 4096, size)], size) is None
