"""Partial / intermittent encryption with the header kept (detectors/partial_encryption.py).

Every "encrypted" file here is a harmless simulation: a benign file built by the
test, copied, with chunks XORed with random bytes after its first 4 KiB, in
pytest's temporary folder. No real ransomware, nothing outside tmp_path.
"""

from __future__ import annotations

import io
import os
import random
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Callable, List, Tuple

import pytest

from detectors import partial_encryption as pe
from detectors.cfb_writer import write_cfb
from detectors.file_integrity import FileIntegrityAnalyzer, looks_random

A = FileIntegrityAnalyzer()
KEEP = 4096


def _xor(data: bytes, spans: List[Tuple[int, int]]) -> bytes:
    """`data` with these spans encrypted. The key stream is the same in every run: with a new one each
    time, the smallest pattern below was missed by chance in 14 of 7,000 runs."""
    stream = random.Random(20261229)
    buf = bytearray(data)
    for a, b in spans:
        b = min(b, len(buf))
        if b > a:
            buf[a:b] = bytes(x ^ y for x, y in zip(buf[a:b], stream.randbytes(b - a)))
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


def _xlsx() -> bytes:
    """A workbook with a stored nested workbook (an embedded chart's data) and a
    stored thumbnail: the shape that hid the outer directory's loss before."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/worksheets/sheet1.xml", "<row><c><v>1</v></c></row>" * 3000)
        zf.writestr("xl/media/image1.png", os.urandom(40_000), zipfile.ZIP_STORED)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        zf.writestr("xl/worksheets/sheet1.xml", "<row><c><v>42</v></c></row>" * 9000)
        zf.writestr("xl/embeddings/Microsoft_Excel_Sheet1.xlsx", inner.getvalue(),
                    zipfile.ZIP_STORED)
        zf.writestr("docProps/thumbnail.jpeg", os.urandom(30_000), zipfile.ZIP_STORED)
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
    text = ("Quarterly report. " * 4000).encode("cp1252")
    fib = struct.pack("<HHHHHH", 0xA5EC, 0x00C1, 0, 0x0409, 0, flags).ljust(24, b"\x00")
    fib = (fib + struct.pack("<II", 1472, 1472 + len(text))).ljust(1472, b"\x00")   # fcMin, fcMac
    return write_cfb({"WordDocument": fib + text, "1Table": b"\x00" * 8192})


def _text() -> bytes:
    return ("date,amount,description\n" + "2026-01-01,100,coffee beans\n" * 8000).encode()


BENIGN = [("report.pdf", lambda: _pdf([os.urandom(300_000), b"BT /F1 12 Tf (hi) Tj ET" * 999])),
          ("letter.docx", _docx),
          ("book.xlsx", _xlsx),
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


def _png_with_chunk(body: bytes, crc_delta: int = 0, ctype: bytes = b"iCCP") -> bytes:
    """A PNG with one extra chunk after IHDR whose stored CRC is off by `crc_delta`."""
    png = _png(40)
    bad = ctype + body
    crc = (zlib.crc32(bad) + crc_delta) & 0xFFFFFFFF
    return png[:33] + struct.pack(">I", len(body)) + bad + struct.pack(">I", crc) + png[33:]


def test_a_png_chunk_with_one_flipped_bit_is_not_encryption(tmp_path: Path):
    """Pillow ships a PNG whose iCCP chunk had one bit edited: CRC-32 shows that
    one flipped bit explains the failure, so it is damage, not encryption."""
    body = bytearray(os.urandom(700))
    good = _png_with_chunk(bytes(body))
    at = good.index(bytes(body))
    data = bytearray(good)
    data[at + 350] ^= 0x10
    path = tmp_path / "icc.png"
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely


def test_a_png_chunk_failing_its_crc_in_many_bits_is_flagged(tmp_path: Path):
    path = tmp_path / "icc.png"
    path.write_bytes(_png_with_chunk(os.urandom(700), crc_delta=0x1234567))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "iCCP chunk" in res.detail, res.detail


@pytest.mark.parametrize("length", [16, 64, 256])
def test_a_tiny_chunk_in_compressed_png_data_is_found(tmp_path: Path, length: int):
    """Compressed image data of a simple picture does not look random, so the
    CRC alone decides: even 16 changed bytes are found."""
    pil = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    pil.new("RGB", (600, 600), (10, 120, 200)).save(buf, "PNG")
    data = buf.getvalue()
    at = data.index(b"IDAT") + 40
    path = tmp_path / "plain.png"
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely
    path.write_bytes(_xor(data, [(at, at + length)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "IDAT chunk" in res.detail, res.detail


def test_a_png_whose_chunks_all_fail_their_crc_is_not_judged():
    """A writer that stores wrong CRCs everywhere (Go ships such a test file)."""
    data = bytearray(_png(64))
    pos = 8
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        end = pos + 12 + length
        data[end - 4:end] = bytes(4)
        pos = end
    assert pe._png_verdict(bytes(data)) is None


def test_a_cut_off_png_is_not_judged():
    data = _png(256)
    at = len(data) // 2
    broken = _xor(data, [(at, at + 64)])
    assert pe._png_verdict(broken) is not None
    assert pe._png_verdict(broken[:len(broken) - 100]) is None


def test_a_cut_off_png_patched_with_a_short_tail_is_not_judged():
    """Pillow's broken_data_stream.png: the image data fails its CRC, IEND is
    gone and a few hundred stray bytes follow: a cut-off file, not encryption."""
    data = _png(256)
    iend = data.rindex(b"IEND") - 4
    idat = data.index(b"IDAT") - 4
    length = struct.unpack(">I", data[idat:idat + 4])[0]
    short = (data[:idat] + struct.pack(">I", length - 600) + data[idat + 4:iend - 600]
             + os.urandom(500))
    assert pe._png_verdict(short) is None


def test_a_png_whose_tail_and_iend_were_encrypted_is_flagged(tmp_path: Path):
    """Exactly one IEND's worth of bytes after the last chunk: an encrypted
    IEND, not a cut-off file."""
    data = _png(100)
    at = data.rindex(b"IEND") - 2000
    path = tmp_path / "tail.png"
    path.write_bytes(_xor(data, [(at, len(data))]))
    assert A.analyze_file(path).encrypted_likely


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
    assert pe._zip_verdict(path, [(0, 4096)], len(data), looks_random) is None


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
    assert pe._zip_verdict(path, [(size - 4096, size)], size, looks_random) is None


# ------------------------------------------------- ZIP judged by its structure
def _stored_docx(path: Path, media: int = 300_000) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document>" + "<w:p>hi</w:p>" * 500
                    + "</w:document>", zipfile.ZIP_DEFLATED)
        zf.writestr("word/media/image1.png", os.urandom(media))


def test_intact_documents_with_stored_random_media_are_never_partial(tmp_path: Path):
    """The false positive from the integration run (about 1 such .docx in 70):
    an intact container gives no verdict however its random bytes fall."""
    path = tmp_path / "photos.docx"
    for _ in range(150):
        _stored_docx(path)
        assert not A.analyze_file(path).encrypted_likely


def test_a_truncated_download_is_not_taken_for_encryption(tmp_path: Path):
    """The directory is missing because the file stops early, not because its
    bytes were replaced: the tail is intact media, so there is no verdict."""
    path = tmp_path / "cut.docx"
    _stored_docx(path)
    data = path.read_bytes()
    path.write_bytes(data[:len(data) - 60_000])
    assert not A.analyze_file(path).encrypted_likely


def test_a_stored_member_that_fails_its_crc_where_it_is_random_is_flagged(tmp_path: Path):
    path = tmp_path / "photos.docx"
    _stored_docx(path)
    data = path.read_bytes()
    with zipfile.ZipFile(path) as zf:
        media = zf.getinfo("word/media/image1.png")
    mid = media.header_offset + 100_000
    path.write_bytes(_xor(data, [(mid, mid + 16384)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely
    assert "CRC-32" in res.detail and "image1.png" in res.detail


def test_a_garbled_local_header_is_flagged(tmp_path: Path):
    path = tmp_path / "photos.docx"
    _stored_docx(path)
    data = path.read_bytes()
    with zipfile.ZipFile(path) as zf:
        start = zf.getinfo("word/media/image1.png").header_offset
    # random bytes over the header and the first 8 KiB of the member
    path.write_bytes(_xor(data, [(start, start + 8192 + 4096)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely
    assert "header" in res.detail or "CRC-32" in res.detail


def test_lost_outer_directory_is_not_hidden_by_a_nested_archive(tmp_path: Path):
    """zipfile finds the end record of a stored nested workbook once the outer
    one is encrypted; the outer archive must still be judged as broken."""
    data = _xlsx()
    path = tmp_path / "book.xlsx"
    tail = len(data) - 3000
    path.write_bytes(_xor(data, [(tail, len(data))]))
    res = A.analyze_file(path)
    assert res.encrypted_likely, res.detail


def test_a_password_protected_member_is_random_by_design(tmp_path: Path):
    """ZIP's own encryption (flag bit 0) makes a member random on purpose."""
    path = tmp_path / "locked.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("secret.bin", os.urandom(200_000))
    data = bytearray(path.read_bytes())
    # the last of the second marks: random data has one of its own once in 21,000 runs
    for flags in (data.find(b"PK\x03\x04") + 6, data.rfind(b"PK\x01\x02") + 8):
        data[flags] |= 0x1
    # the data no longer matches its CRC, as with real ZipCrypto
    data[200:4296] = os.urandom(4096)
    path.write_bytes(bytes(data))
    assert pe._zip_verdict(path, [(0, 4096), (4096, 8192)], len(data), looks_random) is None


class _Stream(io.RawIOBase):
    """A write-only stream that cannot seek, so zipfile writes data descriptors."""

    def __init__(self) -> None:
        self.data = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:  # type: ignore[override]
        self.data += b
        return len(b)


def test_a_streamed_zip_with_data_descriptors_is_still_judged(tmp_path: Path):
    out = _Stream()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:  # type: ignore[arg-type]
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("media/a.jpg", os.urandom(200_000))
    data = bytes(out.data)
    path = tmp_path / "streamed.docx"
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely
    for pattern, spans in PATTERNS:
        path.write_bytes(_xor(data, spans(len(data))))
        assert A.analyze_file(path).encrypted_likely, pattern


# ------------------------------------------- every member, bzip2 and LZMA (2026-12-14)
def _office(method: int = zipfile.ZIP_DEFLATED) -> bytes:
    """A document of many small compressed parts, as Word and Excel write them."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        for i in range(40):
            words = " ".join(os.urandom(4).hex() for _ in range(400))
            zf.writestr(f"word/part{i}.xml", f"<w:p>{words}</w:p>")
        zf.writestr("word/media/image1.jpg", os.urandom(60_000), zipfile.ZIP_STORED)
    return buf.getvalue()


def _ten_chunks_of_one_percent(n: int) -> List[Tuple[int, int]]:
    return [(max(KEEP, i * n // 10), i * n // 10 + n // 100) for i in range(10)]


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2,
                                    zipfile.ZIP_LZMA])
def test_small_chunks_between_the_samples_are_found(tmp_path: Path, method):
    """Ten chunks of 1 % each: most fall between the sampled blocks, but every
    member is checked, so each chunk that lands in a member is found."""
    data = _office(method)
    path = tmp_path / "small.docx"
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely
    for _ in range(5):
        path.write_bytes(_xor(data, _ten_chunks_of_one_percent(len(data))))
        res = A.analyze_file(path)
        assert res.encrypted_likely, res.detail


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_bzip2_and_lzma_members_are_judged_like_deflate(tmp_path: Path, method):
    data = _office(method)
    path = tmp_path / "packed.zip"
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely
    with zipfile.ZipFile(path) as zf:
        info = zf.getinfo("word/part20.xml")
    start = info.header_offset + 30 + len(info.orig_filename)
    path.write_bytes(_xor(data, [(start + 200, start + 1400)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "part20.xml" in res.detail, res.detail


def test_an_expanding_member_stops_at_its_recorded_size():
    """A member that inflates far past the size its directory records (a ZIP
    bomb) is stopped after one chunk, not inflated to the end."""
    body = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw = body.compress(b"\0" * (64 * 1024 * 1024)) + body.flush()
    with pytest.raises(pe._Broken, match="expands past"):
        pe._check_data(io.BytesIO(raw), 0, len(raw), 8, 0, 1000)


def test_a_zip_bomb_with_edited_sizes_is_not_called_encryption(tmp_path: Path):
    """Compressed zeros are not random, so damage there is not encryption."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"\0" * (8 * 1024 * 1024))
    data = bytearray(buf.getvalue())
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 24:cd + 28] = struct.pack("<I", 1000)       # recorded size: 1000 bytes
    path = tmp_path / "bomb.zip"
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely


def test_a_directory_garbled_by_a_small_chunk_is_found(tmp_path: Path):
    data = _office()
    cd = data.rfind(b"PK\x01\x02") - 2000
    path = tmp_path / "cd.docx"
    path.write_bytes(_xor(data, [(cd, cd + 1500)]))
    assert A.analyze_file(path).encrypted_likely


def test_a_directory_broken_without_random_bytes_is_not_encryption(tmp_path: Path):
    """Go's archive/zip test files with a wrong directory size or base: broken,
    but nothing random where they break."""
    data = bytearray(_office())
    eocd = data.rfind(b"PK\x05\x06")
    cd_size = struct.unpack("<I", data[eocd + 12:eocd + 16])[0]
    data[eocd + 12:eocd + 16] = struct.pack("<I", cd_size - 46)
    path = tmp_path / "baddirsz.zip"
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely


def test_a_lzma_member_with_corrupt_properties_is_damage():
    raw = b"\x09\x14\x05\x00" + b"\xff" * 5 + os.urandom(100)
    with pytest.raises(pe._Broken, match="LZMA properties"):
        pe._check_data(io.BytesIO(raw), 0, len(raw), 14, 0, 10)


# ------------------------------------------------ full PNG and JPEG passes (2026-12-14)
def test_a_small_chunk_anywhere_in_a_jpeg_is_found_by_the_full_walk(tmp_path: Path):
    """4 KiB of random bytes in the middle of the scan data: the whole image is
    walked, so the chunk is found wherever the sampled blocks fall."""
    data = _jpeg(1024)
    path = tmp_path / "photo.jpg"
    mid = len(data) // 2 + 777
    path.write_bytes(_xor(data, [(mid, mid + 4096)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "from offset" in res.detail, res.detail


def test_a_few_damaged_bytes_in_a_jpeg_are_not_encryption(tmp_path: Path):
    data = bytearray(_jpeg(512))
    for off in (len(data) // 3, len(data) // 2, 2 * len(data) // 3):
        data[off] ^= 0x5A
    path = tmp_path / "bitrot.jpg"
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely


def test_a_small_chunk_anywhere_in_a_png_is_found_by_the_full_pass(tmp_path: Path):
    """Every chunk's CRC is checked; a failing chunk counts when a 1 KiB window
    inside it is random, wherever the sampled blocks fall."""
    data = _png(1024)
    path = tmp_path / "image.png"
    for frac in (0.31, 0.57, 0.83):
        at = int(len(data) * frac)
        path.write_bytes(_xor(data, [(at, at + 2048)]))
        res = A.analyze_file(path)
        assert res.encrypted_likely and "fails its CRC" in res.detail, res.detail


def test_a_png_chunk_failing_its_crc_without_random_bytes_is_not_encryption(tmp_path: Path):
    pil = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    pil.new("RGB", (1024, 1024), (200, 30, 30)).save(buf, "PNG", compress_level=0)
    data = bytearray(buf.getvalue())
    at = len(data) // 2
    data[at:at + 4096] = bytes(4096)          # zeroed, not random: damage
    path = tmp_path / "zeroed.png"
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely


# ------------------------------------------------ full text and PDF passes (2026-12-14)
def _text(n: int = 300_000) -> bytes:
    line = b"2026-12-14,order,%06d,Cairo,shipped,ok\n"
    out = bytearray()
    i = 0
    while len(out) < n:
        out += line % i
        i += 1
    return bytes(out[:n])


def test_a_small_random_chunk_anywhere_in_a_text_file_is_found(tmp_path: Path):
    data = _text()
    path = tmp_path / "orders.csv"
    for frac in (0.23, 0.51, 0.77):
        at = int(len(data) * frac) + 333
        path.write_bytes(_xor(data, [(at, at + 2048)]))
        res = A.analyze_file(path)
        assert res.encrypted_likely and "text file" in res.detail, res.detail


def test_a_text_file_with_a_few_control_bytes_is_not_encryption(tmp_path: Path):
    data = bytearray(_text())
    for off in range(5000, len(data), 40_000):
        data[off] = 0x0C                      # form feeds, as in old logs
    path = tmp_path / "log.txt"
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely


def _text_pdf() -> bytes:
    """Six content streams that compress to about 30 KiB each."""
    return _pdf([b"BT /F1 12 Tf (%s) Tj ET\n" % os.urandom(24_000).hex().encode()
                 for _ in range(6)])


def test_a_small_chunk_inside_a_pdf_stream_is_found(tmp_path: Path):
    """Every FlateDecode stream is inflated, so a chunk inside one that the
    sampled blocks miss still breaks it."""
    data = _text_pdf()
    path = tmp_path / "report.pdf"
    at = data.find(b"stream\n", len(data) // 2) + 200
    path.write_bytes(_xor(data, [(at, at + 1024)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "PDF" in res.detail, res.detail


def test_random_bytes_over_the_end_of_a_pdf_stream_are_found(tmp_path: Path):
    """The chunk covers `endstream`, so the stream's own /Length says where the
    random bytes start."""
    data = _text_pdf()
    path = tmp_path / "report.pdf"
    end = data.find(b"endstream", len(data) // 2)
    path.write_bytes(_xor(data, [(end - 10, end + 2048)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely, res.detail


def _profile(points: int = 300) -> bytes:
    """A colour profile: 128 bytes of header, the list of its parts, one curve."""
    curve = b"curv" + bytes(4) + struct.pack(">I", points) + b"".join(
        struct.pack(">H", int(65535 * (i / points) ** 1.8)) for i in range(points))
    parts = struct.pack(">I4sII", 1, b"kTRC", 144, len(curve))
    head = struct.pack(">I", 144 + len(curve)) + bytes(32) + b"acsp" + bytes(88)
    return head + parts + curve + bytes(4)


def _with_a_wrong_checksum(data: bytes) -> bytes:
    end = data.index(b"\nendstream")
    return data[:end - 4] + b"\x40\x19\xfd\x66" + data[end:]


def test_a_colour_profile_with_a_wrong_checksum_is_whole(tmp_path: Path):
    """The PDF writer of Mac OS X 10.6 wrote such files (Stop.pdf of Apple's QTKit)."""
    path = tmp_path / "Stop.pdf"
    path.write_bytes(_with_a_wrong_checksum(_pdf([_profile()])))
    assert not A.analyze_file(path).encrypted_likely, A.analyze_file(path).detail


@pytest.mark.parametrize("content", [
    b"BT /F1 12 Tf (Total) Tj ET\n" * 60,
    _profile(5000),                                             # more room for a chunk that nobody sees
], ids=["text", "large profile"])
def test_any_other_stream_with_a_wrong_checksum_is_damaged(tmp_path: Path, content: bytes):
    """A small encrypted chunk can leave a stream that reads to its end."""
    path = tmp_path / "report.pdf"
    path.write_bytes(_with_a_wrong_checksum(_pdf([content])))
    assert A.analyze_file(path).encrypted_likely


@pytest.mark.parametrize("size", [16, 64, 256])
def test_a_colour_profile_with_an_encrypted_chunk_is_damaged(tmp_path: Path, size: int):
    whole, found = _pdf([_profile()]), 0
    start = whole.index(b"stream\n") + 7
    end = whole.index(b"\nendstream")
    path = tmp_path / "photo.pdf"
    for seed in range(40):
        rng = random.Random(seed)
        at = rng.randrange(start, end - size)
        path.write_bytes(whole[:at] + rng.randbytes(size) + whole[at + size:])
        found += A.analyze_file(path).encrypted_likely
    assert found >= 38, found


def test_a_checksum_missing_from_the_list_of_a_zip_is_no_damage(tmp_path: Path):
    """Adobe's packager leaves it out for one file of every .air package; the entry in
    front of the data has it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("mimetype", "application/vnd.adobe.air")
        z.writestr("META-INF/AIR/hash", random.Random(62).randbytes(32))
    data = buf.getvalue()
    crc = struct.pack("<I", zipfile.ZipFile(buf).getinfo("META-INF/AIR/hash").CRC)
    entry = data.rindex(crc)
    listed = data[:entry] + bytes(4) + data[entry + 4:]
    path = tmp_path / "container.air"
    path.write_bytes(listed)
    assert not A.analyze_file(path).encrypted_likely, A.analyze_file(path).detail
    path.write_bytes(listed.replace(crc, bytes(4)))            # neither place knows it
    assert A.analyze_file(path).encrypted_likely


def test_a_cut_off_pdf_is_not_encryption(tmp_path: Path):
    data = _text_pdf()
    path = tmp_path / "partial.pdf"
    path.write_bytes(data[: len(data) * 2 // 3])
    assert not A.analyze_file(path).encrypted_likely


def test_the_pdf_inflate_budget_stops_inflating(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(pe, "PDF_INFLATE_BUDGET", 0)
    data = _pdf([b"A" * 100_000])
    start = data.find(b"stream\n") + len(b"stream\n")
    end = data.find(b"endstream")
    assert pe._Inflate().check(data, start, end)[0] is None


def test_a_small_chunk_over_a_local_header_is_found(tmp_path: Path):
    """A local header that no longer reads as one (unknown method, control
    bytes in the name) with random bytes around it, even when the chunk is
    smaller than the header's member."""
    path = tmp_path / "photos.docx"
    _stored_docx(path)
    data = path.read_bytes()
    with zipfile.ZipFile(path) as zf:
        start = zf.getinfo("word/media/image1.png").header_offset
    path.write_bytes(_xor(data, [(start, start + 1536)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely, res.detail


def test_tiny_random_chunks_in_a_small_text_file_are_found(tmp_path: Path):
    """A 1% pattern on a 12 KB file leaves chunks of about 120 bytes, too small
    for a 1 KiB window; clusters of control bytes that are also invalid UTF-8
    are counted instead."""
    data = _text(12_000)
    n = len(data)
    spans = [(max(KEEP, i * n // 10), i * n // 10 + n // 100) for i in range(10)]
    path = tmp_path / "notes.txt"
    path.write_bytes(_xor(data, spans))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "text file" in res.detail, res.detail


def test_text_with_terminal_colour_codes_is_not_encryption(tmp_path: Path):
    """Escape codes are control bytes too, but they are valid UTF-8."""
    line = "\x1b[32m2026-12-14\x1b[0m \x1b[1;31mERROR\x1b[0m \x1b[33mdisk ¾ full\x1b[0m\n"
    path = tmp_path / "build.log"
    path.write_bytes((line * 600).encode("utf-8"))
    assert not A.analyze_file(path).encrypted_likely


def test_legacy_8bit_text_is_not_encryption(tmp_path: Path):
    """Latin-1 text is invalid UTF-8 but holds no control bytes."""
    path = tmp_path / "old.txt"
    path.write_bytes(("Café, crème brûlée, señor, Ærø.\n" * 900).encode("latin-1"))
    assert not A.analyze_file(path).encrypted_likely


def test_an_end_of_image_marker_formed_by_random_bytes_does_not_stop_the_walk(tmp_path: Path):
    """Random bytes form `FF D9` about once per 64 KiB; when that comes before
    the fourth bad byte pair, the walk used to stop there and the rest of the
    file read as camera metadata."""
    data = bytearray(_jpeg(1024))
    at = len(data) // 3
    data[at:at + 16384] = b"\xff\xd9" + os.urandom(16382)
    path = tmp_path / "photo.jpg"
    path.write_bytes(bytes(data))
    res = A.analyze_file(path)
    assert res.encrypted_likely, res.detail


def test_a_jpeg_with_an_appended_thumbnail_or_video_is_not_encryption(tmp_path: Path):
    photo = _jpeg(512)
    path = tmp_path / "motion.jpg"
    path.write_bytes(photo + _jpeg(128))
    assert not A.analyze_file(path).encrypted_likely
    path.write_bytes(photo + b"\x00\x00\x00\x18ftypmp42" + os.urandom(64_000))
    assert not A.analyze_file(path).encrypted_likely


# ---------------------------------------------------------------- small Office
def _tiny_xlsx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types>" + "<Default Extension='xml'/>" * 30 + "</Types>")
        zf.writestr("xl/workbook.xml", "<workbook>" + "<sheet name='s' sheetId='1'/>" * 60 + "</workbook>")
        zf.writestr("xl/worksheets/sheet1.xml", "<row><c><v>1</v></c></row>" * 400)
        zf.writestr("docProps/core.xml", "<cp:coreProperties>" + "<dc:title>t</dc:title>" * 40)
        zf.writestr("xl/styles.xml", "<styleSheet>" + "<font><sz val='11'/></font>" * 50)
    return buf.getvalue()


def test_a_tiny_chunk_in_a_small_compressed_member_is_found(tmp_path: Path):
    """Members under 1 KiB compressed have no 1 KiB window to test for
    randomness; a member that no longer inflates or fails its CRC counts at
    any size."""
    data = _tiny_xlsx()
    path = tmp_path / "small.xlsx"
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        info = zf.getinfo("xl/workbook.xml")
    assert info.compress_size < 1024
    start = info.header_offset + 30 + len(info.filename) + 20
    path.write_bytes(_xor(data, [(start, start + 64)]))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "workbook.xml" in res.detail, res.detail


def test_one_flipped_bit_in_a_small_stored_member_is_not_encryption(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("notes.txt", "meeting notes " * 40)
    data = bytearray(buf.getvalue())
    at = bytes(data).index(b"meeting notes") + 100
    path = tmp_path / "notes.docx"
    data[at] ^= 0x04
    path.write_bytes(bytes(data))
    assert not A.analyze_file(path).encrypted_likely
    data[at:at + 64] = os.urandom(64)
    path.write_bytes(bytes(data))
    assert A.analyze_file(path).encrypted_likely


# ------------------------------------------------------------------------- OLE
def _cfb(streams) -> bytes:
    return write_cfb(streams)


def _biff() -> bytes:
    records = [struct.pack("<HH", 0x0809, 16) + bytes(16)]
    for i in range(1500):
        body = struct.pack("<HHH", i, 0, 15) + struct.pack("<d", float(i))
        records.append(struct.pack("<HH", 0x0203, len(body)) + body)   # NUMBER
    records.append(struct.pack("<HH", 0x000A, 0))                       # EOF
    return b"".join(records)


def _ppt() -> bytes:
    atoms = b"".join(struct.pack("<HHI", 0, 4000, 24) + bytes(24) for _ in range(400))
    container = struct.pack("<HHI", 0x000F, 1000, len(atoms)) + atoms
    return container + struct.pack("<HHI", 0, 0x0FF5, 28) + bytes(28)


@pytest.mark.parametrize("build,name", [
    (lambda: _cfb({"Workbook": _biff()}), "book.xls"),
    (lambda: _cfb({"PowerPoint Document": _ppt(), "Current User": b"\x00" * 64}), "deck.ppt"),
    (lambda: _doc(), "report.doc"),
])
def test_a_tiny_chunk_anywhere_in_an_ole_file_structure_is_found(tmp_path: Path, build, name):
    """The whole compound file is checked, not sampled: FAT, directory, the
    Excel record chain, the PowerPoint record tree and Word's text (in 1 KiB
    windows, so a chunk in Word's text must be about 1 KiB to show)."""
    data = build()
    path = tmp_path / name
    path.write_bytes(data)
    assert not A.analyze_file(path).encrypted_likely, A.analyze_file(path).detail
    found = 0
    chunk = 1536 if name.endswith(".doc") else 64
    trials = list(range(KEEP, len(data) - chunk, max(64, (len(data) - KEEP) // 40)))
    for at in trials:
        path.write_bytes(_xor(data, [(at, at + chunk)]))
        found += A.analyze_file(path).encrypted_likely
    assert found >= len(trials) * 0.8, (found, len(trials))


def test_a_garbled_fat_sector_is_found():
    data = bytearray(_cfb({"Workbook": _biff()}))
    first_fat = struct.unpack("<I", data[76:80])[0]
    off = (first_fat + 1) * 512 + 100
    data[off:off + 16] = os.urandom(16)
    assert "FAT sector" in (pe._ole_damage(bytes(data), looks_random) or "")


def _table_in_front(data: bytes) -> bytes:
    """The same compound file with its sector table and the beginning of its directory in front, where Office
    writes them."""
    sectors = [data[at:at + 512] for at in range(512, len(data), 512)]
    head = list(struct.unpack("<128I", data[:512]))
    tables, directory = head[19:19 + head[11]], [head[12]]
    fat = struct.unpack(f"<{128 * len(tables)}I", b"".join(sectors[n] for n in tables))
    while fat[directory[-1]] < len(sectors):
        directory.append(fat[directory[-1]])
    front = [*tables, directory[0]]
    place = {old: new for new, old in enumerate(front + [n for n in range(len(sectors)) if n not in front])}
    for n in directory:
        entries = bytearray(sectors[n])
        for at in range(116, 512, 128):
            start, size = struct.unpack_from("<II", entries, at)
            if size >= 4096 or entries[at - 50] == 5:                   # the others are in the small stream
                struct.pack_into("<I", entries, at, place.get(start, start))
        sectors[n] = bytes(entries)
    moved = [0xFFFFFFFF] * len(fat)
    for old, new in place.items():
        moved[new] = place.get(fat[old], fat[old])
    for number, n in enumerate(tables):
        sectors[n] = struct.pack("<128I", *moved[128 * number:128 * number + 128])
    for at in (12, 15, *range(19, 19 + len(tables))):
        head[at] = place.get(head[at], head[at])
    return struct.pack("<128I", *head) + b"".join(sectors[old] for old in place)


def test_an_office_file_whose_end_is_missing_is_not_called_encrypted():
    """CR-108: the entries of its directory name others in the part that is missing. That is an interrupted
    download, and was reported as encryption by a program (70 points)."""
    parts = {f"Part {n:02d}": b"small" * 9 for n in range(30)}
    whole = _table_in_front(_cfb({"Workbook": _biff(), **parts}))
    for share in (100, 95, 80, 60, 40, 20):
        cut = bytearray(whole[:len(whole) * share // 100])
        assert pe._ole_damage(bytes(cut), looks_random) is None, share
        entry = 512 + 512 * struct.unpack("<I", whole[48:52])[0] + 64
        cut[entry:entry + 64] = os.urandom(2) + b"\xa7" + os.urandom(61)          # kind 0 is an unused entry
        assert "directory entry" in (pe._ole_damage(bytes(cut), looks_random) or ""), share


def test_ole_files_on_disk_stay_clean():
    assert pe._ole_damage(_cfb({"Workbook": _biff()}), looks_random) is None
    assert pe._ole_damage(_doc(encrypted_flag=True), looks_random) is None


def test_a_jpeg_segment_must_be_followed_by_a_marker():
    """A marker that random bytes formed is taken as a segment only when another
    marker follows it; an FF that starts a stuffed FF 00 pair is not one."""
    seg = b"\xff\xc1\x00\x06" + b"\x11" * 4                 # 8 bytes, ends at 8
    assert pe._jpeg_segment_end(seg + b"\xff\xc4\x00\x02", 0) == 8
    assert pe._jpeg_segment_end(seg + b"\xff\xff\xff\xda\x00", 0) == 8   # fill bytes
    assert pe._jpeg_segment_end(seg + b"\xff\xd9", 0) == 8                # end of image
    assert pe._jpeg_segment_end(seg + b"\xff\x00\x12", 0) is None         # stuffed byte
    assert pe._jpeg_segment_end(seg + b"\xff\xd3\x12", 0) is None         # restart marker
    assert pe._jpeg_segment_end(seg + b"\x12\xff\xc4", 0) is None


def test_a_random_marker_cannot_jump_over_a_random_chunk(tmp_path: Path):
    """CI found this about once in 500 runs: a random `FF Cx` pair whose length
    lands on a stuffed FF 00 further on was taken as a segment, and the walk
    jumped over the rest of the random bytes."""
    import random

    data = bytearray(_jpeg(1024))
    mid = len(data) // 2 + 777
    end = mid + 4096
    stuffed = data.find(b"\xff\x00", end + 64, mid + 60000)
    assert stuffed > 0
    noise = random.Random(5).randbytes(4096)
    for k in range(4096):
        data[mid + k] ^= noise[k]
    length = stuffed - (mid + 2)
    data[mid:mid + 4] = b"\xff\xc1" + length.to_bytes(2, "big")   # the jump, at the chunk's start
    path = tmp_path / "photo.jpg"
    path.write_bytes(bytes(data))
    res = A.analyze_file(path)
    assert res.encrypted_likely and "from offset" in res.detail, res.detail


def test_a_cut_off_ole_difat_sector_gives_no_crash():
    """Fuzz find (CI, PR #138): a DIFAT sector cut short by the end of the
    file made struct.unpack fail instead of the file counting as cut off."""
    import struct

    from detectors.partial_encryption import _ole_damage
    header = bytearray(512)
    header[0:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    header[24:34] = struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIII", header, 44, 0, 1, 0, 4096, 0xFFFFFFFE, 0, 0, 1)
    header[76:512] = b"\xff" * 436                          # no FAT sectors in the header
    data = bytes(header) + b"\xff" * 100                    # DIFAT sector 0: only 100 bytes
    assert _ole_damage(data, lambda b: False) is None


def test_an_ole_difat_chain_that_loops_ends_quickly():
    """Fuzz find (CI, PR #138): a DIFAT sector that names itself as the next
    one, with a huge DIFAT count, kept both OLE readers looping."""
    import struct
    import time

    from detectors.partial_encryption import _ole_damage, _ole_structure
    header = bytearray(512)
    header[0:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    header[24:34] = struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIII", header, 44, 0, 1, 0, 4096, 0xFFFFFFFE, 0, 0, 0xFFFFFFFF)
    header[76:512] = b"\xff" * 436
    difat = b"\xff" * 508 + struct.pack("<I", 0)          # next DIFAT sector: itself
    data = bytes(header) + difat + b"\0" * 512
    start = time.monotonic()
    _ole_structure(data)
    _ole_damage(data, lambda b: False)
    assert time.monotonic() - start < 2


@pytest.mark.parametrize("tail,damaged", [
    (b" \0\0ab\0" * 7, False),
    (b"\0" * 64, False),
    (random.Random(64).randbytes(43), True),
    (b"\0" * 2048, True),
], ids=["repeated", "padding", "random", "excessive"])
def test_profile_trailer_is_bounded_and_repetitive(tmp_path, tail, damaged):
    path = tmp_path / "image.pdf"
    path.write_bytes(_with_a_wrong_checksum(_pdf([_profile()[:-4] + tail])))
    assert A.analyze_file(path).encrypted_likely is damaged
