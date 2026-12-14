"""
Partial / intermittent encryption that keeps the file's header.

WHY THIS EXISTS
---------------
LockBit 3.0, BlackCat, Play and others save time by encrypting only parts of a
file: every Nth chunk, or everything after the first few kilobytes. When the
header survives, the format signature (`%PDF-`, `PK\\x03\\x04`, JPEG `FF D8`)
is still there, so `file_integrity` used to stop at "signature OK" and never
looked further. This module samples 4 KiB blocks across the whole file and asks,
for each block that is statistically random (`looks_random`, the same test the
integrity layer already uses), whether the file's own format allows random
bytes at that place.

WHY NOT "ANY RANDOM BLOCK"?
---------------------------
Compressed data is random-looking too: ZIP members, PDF Flate streams, PNG
IDAT, JPEG scan data. So a random block is only the *candidate*; the verdict
comes from the format's own structure at that place:

* text (.txt, .csv, .html, .eml, scripts, ...): text is never random.
* ZIP / Office Open XML: the member the block falls in must still decompress
  with a matching CRC, and the central directory must still be readable.
* PDF: random bytes outside every stream are impossible; inside a stream whose
  only filter is FlateDecode the stream must still inflate (skipped when the PDF
  is itself password-encrypted).
* PNG: the chunk the block falls in must still match its CRC.
* JPEG: entropy-coded data never holds `FF xx` with xx in 01..BF; random bytes
  hold about 15 such pairs per 4 KiB.
* OLE (.doc/.xls/.ppt/.msg): the FAT, DIFAT, MiniFAT and directory sectors are
  structure, never random, and neither is Word's WordDocument stream unless its
  FIB says Word encrypted or obfuscated it. Excel and PowerPoint streams can
  hold pictures, so a random block there gives no verdict.

GIF, BMP, WebP, 7z and RAR get no verdict here (no cheap per-block structure
check), and a block that only hits a stream or member this module cannot
verify (a JPEG inside a PDF, a stored member, ...) gives no verdict either.

Sampling: all 16 blocks of the first 64 KiB (already read), 32 blocks spread
evenly over the rest, and the last block. Encryption that touches only a few
small chunks between the sampled blocks is missed: this is a sampling check,
not a full read.
"""

from __future__ import annotations

import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import BinaryIO, Callable, Dict, List, Optional, Sequence, Set, Tuple

# Thresholds and budgets (new defaults, documented in docs/PARTIAL_ENCRYPTION.md).
BLOCK = 4 * 1024                  # size of one sampled block
SPREAD_BLOCKS = 32                # blocks spread evenly after the first 64 KiB
MAX_FULL_READ = 64 * 1024 * 1024  # PDF / PNG / OLE are read whole only up to this size
ZIP_CHECK_BUDGET = 64 * 1024 * 1024  # bytes of ZIP members decompressed per file
JPEG_MIN_BAD_MARKERS = 4          # FF xx pairs (xx in 01..BF) a random JPEG block must hold
MIN_OVERLAP = 1024                # random bytes a failing ZIP member / PNG chunk must hold

TEXT_EXTENSIONS = frozenset({
    ".txt", ".csv", ".tsv", ".log", ".md", ".json", ".xml", ".html", ".htm", ".svg",
    ".eml", ".rtf", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".bat",
    ".cmd", ".ini", ".cfg", ".yaml", ".yml", ".sql",
})
TEXT_FORMATS = frozenset({"text", "html", "xml", "mht", "rtf"})

Span = Tuple[int, int]          # [start, end) in the file


def _overlaps(a: Span, b: Span) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _covers(blocks: Sequence[Span], span: Span) -> bool:
    """At least MIN_OVERLAP random bytes fall inside `span`: a damaged small
    neighbour of a random block is not taken for encryption."""
    return any(min(b[1], span[1]) - max(b[0], span[0]) >= MIN_OVERLAP for b in blocks)


def sample_offsets(size: int, head_len: int) -> List[int]:
    """Start offsets of the blocks to test, in order, without repeats."""
    offsets = list(range(0, min(head_len, size), BLOCK))
    rest = size - head_len
    if rest > BLOCK:
        step = rest / SPREAD_BLOCKS
        offsets += [head_len + (int(i * step) // BLOCK) * BLOCK for i in range(SPREAD_BLOCKS)]
    if size > BLOCK:
        offsets.append(size - BLOCK)
    seen: Set[int] = set()
    return [o for o in offsets if not (o in seen or seen.add(o))]  # type: ignore[func-returns-value]


def random_blocks(fh: BinaryIO, size: int, head: bytes,
                  looks_random: Callable[[bytes], bool]) -> List[Span]:
    """The sampled blocks that look random, as file spans."""
    found: List[Span] = []
    for off in sample_offsets(size, len(head)):
        if off + BLOCK <= len(head):
            block = head[off:off + BLOCK]
        else:
            fh.seek(off)
            block = fh.read(BLOCK)
        if looks_random(block):
            found.append((off, off + len(block)))
    return found


# --------------------------------------------------------------------- ZIP
def _central_directory(path: Path, size: int) -> Optional[Span]:
    """Where the end-of-central-directory record says the directory is."""
    try:
        with path.open("rb") as fh:
            fh.seek(max(0, size - 65558))
            tail = fh.read()
    except OSError:
        return None
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or len(tail) - at < 22:
        return None
    cd_size, cd_offset = struct.unpack("<II", tail[at + 12:at + 20])
    start = size - len(tail) + at - cd_size
    return (start, start + cd_size) if 0 <= start < size and cd_size else None


def _zip_verdict(path: Path, blocks: Sequence[Span], size: int) -> Optional[str]:
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        # Central directory unreadable: encrypted if random bytes sit where it is.
        if any(b[1] >= size - BLOCK for b in blocks):
            return "the ZIP central directory at the end of the file is unreadable and random"
        cd = _central_directory(path, size)
        if cd and any(_overlaps(b, cd) for b in blocks):
            return "the ZIP central directory is unreadable and holds random bytes"
        return None
    except NotImplementedError:
        # Python 3.9 refuses a central directory that names a newer ZIP
        # version; the directory was readable, so there is no verdict.
        return None
    with zf:
        infos = sorted(zf.infolist(), key=lambda i: i.header_offset)
        if not infos:
            return None
        starts = [i.header_offset for i in infos]
        cd_start = getattr(zf, "start_dir", None)
        # zipfile parsed the directory, so only a block with MIN_OVERLAP random
        # bytes inside it counts: the last sampled block of a document whose
        # last member is stored media (random by nature) also takes in the few
        # hundred bytes of a small, intact directory.
        if isinstance(cd_start, int) and _covers(blocks, (cd_start, size)):
            return "random bytes where the ZIP central directory should be"
        budget = ZIP_CHECK_BUDGET
        for n, info in enumerate(infos):
            end = starts[n + 1] if n + 1 < len(starts) else (cd_start or size)
            span = (info.header_offset, end)
            # A member wholly inside a random block counts too (archives of
            # many small members); otherwise it must hold MIN_OVERLAP random bytes.
            if not (_covers(blocks, span)
                    or any(b[0] <= span[0] and span[1] <= b[1] for b in blocks)):
                continue
            if info.flag_bits & 0x1 or info.file_size > budget:
                continue                       # a password-protected member is random by design
            budget -= info.file_size
            try:
                with zf.open(info) as member:
                    while member.read(1024 * 1024):
                        pass
            except (zipfile.BadZipFile, zlib.error, EOFError, struct.error) as e:
                return f"ZIP member '{info.filename}' no longer decompresses ({type(e).__name__})"
            except (NotImplementedError, RuntimeError, OSError, ValueError):
                continue                       # unsupported method / password: no verdict
    return None


# --------------------------------------------------------------------- PDF
_STREAM = re.compile(rb"(?<!end)stream(?:\r\n|\n|\r)")
_FLATE_ONLY = re.compile(rb"/Filter\s*(?:/FlateDecode|\[\s*/FlateDecode\s*\])")


def _pdf_verdict(data: bytes, blocks: Sequence[Span]) -> Optional[str]:
    streams: List[Tuple[int, int, bool]] = []
    for m in _STREAM.finditer(data):
        end = data.find(b"endstream", m.end())
        if end < 0:
            end = len(data)
        dict_start = data.rfind(b"obj", max(0, m.start() - 4096), m.start())
        header = data[dict_start if dict_start >= 0 else max(0, m.start() - 4096):m.start()]
        streams.append((m.end(), end, bool(_FLATE_ONLY.search(header))))
    encrypted_pdf = b"/Encrypt" in data
    for b in blocks:
        inside = [s for s in streams if _overlaps(b, (s[0], s[1]))]
        if not inside:
            return f"random bytes outside every PDF stream at offset {b[0]:,}"
        if encrypted_pdf:
            continue
        for start, end, flate in inside:
            # Fully contained in one Flate stream: it must still inflate.
            if flate and start <= b[0] and b[1] <= end:
                try:
                    zlib.decompressobj().decompress(data[start:end])
                except zlib.error:
                    return f"a FlateDecode stream at offset {start:,} no longer inflates"
    return None


# --------------------------------------------------------------------- PNG
def _png_verdict(data: bytes, blocks: Sequence[Span]) -> Optional[str]:
    pos = 8
    while pos + 12 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        end = pos + 12 + length
        if end > len(data):
            return None                        # truncated file: no verdict
        if _covers(blocks, (pos + 8, end - 4)):
            crc = struct.unpack(">I", data[end - 4:end])[0]
            if zlib.crc32(data[pos + 4:end - 4]) & 0xFFFFFFFF != crc:
                return f"PNG {ctype.decode('latin-1', 'replace')} chunk at offset {pos:,} fails its CRC"
        if ctype == b"IEND":
            break
        pos = end
    return None


# -------------------------------------------------------------------- JPEG
def _jpeg_scan_start(head: bytes) -> Optional[int]:
    """Offset just after the first SOS segment header, from the first 64 KiB."""
    pos = 2
    while pos + 4 <= len(head):
        if head[pos] != 0xFF:
            return None
        marker = head[pos + 1]
        if marker == 0xFF:
            pos += 1
            continue
        length = struct.unpack(">H", head[pos + 2:pos + 4])[0]
        if marker == 0xDA:
            return pos + 2 + length
        pos += 2 + length
    return None


_BAD_MARKER = re.compile(rb"\xff[\x01-\xbf]")


def _jpeg_verdict(fh: BinaryIO, head: bytes, blocks: Sequence[Span],
                  image_end: Optional[int]) -> Optional[str]:
    scan = _jpeg_scan_start(head)
    if scan is None:
        return None
    for b in blocks:
        if b[0] < scan or (image_end is not None and b[1] > image_end):
            continue
        fh.seek(b[0])
        if len(_BAD_MARKER.findall(fh.read(b[1] - b[0]))) >= JPEG_MIN_BAD_MARKERS:
            return f"random bytes inside the JPEG image data at offset {b[0]:,}"
    return None


# --------------------------------------------------------------------- OLE
_ENDOFCHAIN = 0xFFFFFFFE


def _ole_structure(data: bytes) -> Optional[Tuple[int, Set[int]]]:
    """(sector size, sector numbers of FAT, DIFAT, MiniFAT and directory)."""
    if len(data) < 512:
        return None
    shift = struct.unpack("<H", data[30:32])[0]
    if shift not in (9, 12):
        return None
    ssz = 1 << shift
    n_fat, first_dir, _, _, first_mini, _, first_difat, n_difat = struct.unpack(
        "<IIIIIIII", data[44:76])
    fat_sectors = [s for s in struct.unpack("<109I", data[76:512]) if s < 0xFFFFFFFA]
    structural: Set[int] = set()
    difat, seen = first_difat, 0
    per = ssz // 4 - 1
    while difat < 0xFFFFFFFA and seen < n_difat + 1 and (difat + 2) * ssz <= len(data):
        structural.add(difat)
        off = (difat + 1) * ssz
        entries = struct.unpack(f"<{per + 1}I", data[off:off + ssz])
        fat_sectors += [s for s in entries[:per] if s < 0xFFFFFFFA]
        difat, seen = entries[per], seen + 1
    fat_sectors = fat_sectors[:n_fat] if n_fat else fat_sectors
    structural.update(fat_sectors)
    fat: List[int] = []
    for s in fat_sectors:
        off = (s + 1) * ssz
        if off + ssz > len(data):
            break
        fat += struct.unpack(f"<{ssz // 4}I", data[off:off + ssz])
    def chain(start: int) -> List[int]:
        out: List[int] = []
        s = start
        while s < len(fat) and s != _ENDOFCHAIN and len(out) < len(fat):
            out.append(s)
            s = fat[s]
        return out

    directory = chain(first_dir)
    structural.update(directory)
    structural.update(chain(first_mini))
    # Word's main stream (text and the FIB) is never random unless Word itself
    # encrypted or obfuscated the document, which the FIB says in its flags.
    for d in directory:
        off = (d + 1) * ssz
        for e in range(off, min(off + ssz, len(data)) - 127, 128):
            name_len = struct.unpack("<H", data[e + 64:e + 66])[0]
            name = data[e:e + max(0, min(name_len, 64) - 2)].decode("utf-16-le", "replace")
            start, size = struct.unpack("<II", data[e + 116:e + 124])
            if data[e + 66] == 2 and name == "WordDocument" and size >= 4096:
                sectors = chain(start)
                first = (sectors[0] + 1) * ssz if sectors else len(data)
                flags = data[first + 10:first + 12]
                if len(flags) == 2 and not struct.unpack("<H", flags)[0] & 0x8100:
                    structural.update(sectors)
    return ssz, structural


def _ole_verdict(data: bytes, blocks: Sequence[Span]) -> Optional[str]:
    parsed = _ole_structure(data)
    if parsed is None:
        return None
    ssz, structural = parsed
    for b in blocks:
        first, last = b[0] // ssz - 1, (b[1] - 1) // ssz - 1
        hit = [s for s in range(max(first, 0), last + 1) if s in structural]
        if hit:
            return f"random bytes in an OLE structure or Word text sector (sector {hit[0]})"
    return None


# ------------------------------------------------------------------ public
def check(path: Path, fmt: str, ext: str, size: int, head: bytes,
          looks_random: Callable[[bytes], bool],
          image_end: Callable[[bytes, str], Optional[int]]) -> Optional[str]:
    """A reason string when the file looks partly encrypted, else None."""
    text = fmt in TEXT_FORMATS and ext in TEXT_EXTENSIONS
    if not (text or fmt in ("zip", "pdf", "png", "jpeg", "ole")):
        return None
    try:
        with path.open("rb") as fh:
            blocks = random_blocks(fh, size, head, looks_random)
            if not blocks:
                return None
            if text:
                return f"random bytes inside a text file at offset {blocks[0][0]:,}"
            if fmt == "zip":
                return _zip_verdict(path, blocks, size)
            if fmt == "jpeg":
                end = None
                if size <= MAX_FULL_READ:
                    fh.seek(0)
                    end = image_end(fh.read(), "jpeg")
                return _jpeg_verdict(fh, head, blocks, end)
            if size > MAX_FULL_READ:
                return None
            fh.seek(0)
            data = fh.read()
    except OSError:
        return None
    verdicts: Dict[str, Callable[[bytes, Sequence[Span]], Optional[str]]] = {
        "pdf": _pdf_verdict, "png": _png_verdict, "ole": _ole_verdict}
    return verdicts[fmt](data, blocks)


def whole_text_encrypted(ext: str, fmt: str, head: bytes,
                         looks_encrypted: Callable[[bytes], bool]) -> bool:
    """A text-type file (not validated by signature) whose content is random."""
    return ext in TEXT_EXTENSIONS and fmt == "unknown" and looks_encrypted(head)


__all__ = ["check", "whole_text_encrypted", "sample_offsets", "TEXT_EXTENSIONS"]
