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

* text (.txt, .csv, .html, .eml, scripts, ...): text is never random. Files
  up to MAX_FULL_READ are read whole: a 1 KiB random window where control
  bytes are, or TEXT_MIN_CLUSTERS clusters of control bytes that are also
  invalid UTF-8 (chunks of about 50 bytes), with no other control bytes.
* ZIP / Office Open XML / OpenDocument: judged by the container's own
  structure, never by randomness alone. Every member (not only the sampled
  ones) must still decompress (stored, deflate, bzip2, LZMA) to the size and
  CRC-32 its directory entry records, and its local header must still name it.
  The CRC may also be the one in the local header: some packagers leave it out
  of the directory.
  A compressed member that no longer inflates or fails its CRC counts at any
  size (so a chunk inside a member under 1 KiB is found); a stored member
  counts where its bytes are random, or under 1 KiB unless one flipped bit or a
  zeroed sector explains it; a member that expands past its recorded size (a
  zip bomb) counts only where its bytes are random; a cut-off download gives
  no verdict. When the central directory breaks off, it counts only if every
  member up to it is intact and the bytes where it breaks are random.
* PDF: random bytes outside every stream are impossible; inside a stream whose
  only filter is FlateDecode the stream must still inflate (skipped when the PDF
  is itself password-encrypted; a colour profile that is whole may have a wrong
  checksum behind it). Files up to MAX_FULL_READ are checked whole:
  every such stream is inflated (within PDF_INFLATE_BUDGET), the object syntax
  between streams is looked at for random 1 KiB windows, and random bytes where
  a stream's direct /Length says it ends (over `endstream`) count too.
* PNG: every chunk's CRC is checked, whether or not anything looks random
  (compressed data of a simple image does not). A failure counts unless one
  flipped bit or a zeroed 512-byte sector explains it, no chunk passes at all
  (a writer that stores wrong CRCs), or the file was cut off (a chunk runs past
  the end, or IEND is missing and the image data inflates into valid rows but
  stops, or fewer than 1 KiB odd bytes follow the last chunk).
* JPEG: entropy-coded data never holds `FF xx` with xx in 01..BF; random bytes
  hold about one such pair per 343 bytes. Files up to MAX_FULL_READ are walked
  whole from the first scan to EOI, the rest by sampled blocks.
* OLE (.doc/.xls/.ppt/.msg): the whole compound-file structure is checked,
  not sampled: the header, every DIFAT, FAT and MiniFAT entry (a sector number
  inside the file or a special value), every directory entry, Excel's record
  chain, PowerPoint's record tree, Word's FIB and Word's text (between fcMin and
  fcMac, in 1 KiB windows, unless the FIB says Word encrypted or obfuscated
  it). Pictures and other stream data can be random, so they give no verdict.

GIF, BMP, WebP, 7z and RAR get no verdict here (no cheap per-block structure
check), and a block that only hits data this module cannot verify (a JPEG
inside a PDF, a picture inside an Office file, ...) gives no verdict either.

Sampling: all 16 blocks of the first 64 KiB (already read), 32 blocks spread
evenly over the rest, and the last block. ZIP members, PNG chunks, JPEG scan
data, text, PDF and the OLE structure are checked in full (within budgets).
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Sequence, Set, Tuple

# Thresholds and budgets (new defaults, documented in docs/PARTIAL_ENCRYPTION.md).
BLOCK = 4 * 1024                  # size of one sampled block
SPREAD_BLOCKS = 32                # blocks spread evenly after the first 64 KiB
MAX_FULL_READ = 64 * 1024 * 1024  # text / PDF / PNG / JPEG / OLE are read whole only up to this size
ZIP_CHECK_BUDGET = 64 * 1024 * 1024  # compressed bytes of ZIP members checked per file
ZIP_OUTPUT_BUDGET = 256 * 1024 * 1024  # decompressed bytes of ZIP members checked per file
PDF_INFLATE_BUDGET = 256 * 1024 * 1024  # decompressed bytes of PDF Flate streams per file
PROFILE_MAX = 8 * 1024                  # a colour profile whose checksum may be wrong; the known one has 1,300
SMALL_WINDOW = 1024               # bytes tested for randomness where a structure broke
RANDOM_SCAN_WINDOWS = 1024        # 1 KiB windows tested inside one failing member or PNG chunk
TEXT_CLUSTER_GAP = 48             # control bytes this close belong to one cluster in a text file
TEXT_CLUSTER_MIN_CONTROL = 4      # control bytes a random cluster in text must hold
TEXT_CLUSTER_MIN_INVALID = 3      # invalid UTF-8 sequences in and around that cluster
TEXT_MIN_CLUSTERS = 2             # random clusters a text file needs for a verdict
JPEG_MIN_BAD_MARKERS = 4          # FF xx pairs (xx in 01..BF) a random JPEG block must hold
OLE_SECTOR_SLACK = 4096   # OLE sector numbers may point this far past the end (cut-off files)
OLE_BAD_ENTRIES = 2   # FAT/MiniFAT entries pointing nowhere that make a sector count as garbled
_OLE_MANY_ENTRIES = 1 << 20   # no directory has so many
BIFF_MAX_RECORD = 8224   # longest Excel record data (BIFF8)
PNG_TAIL_MIN = 1024   # a PNG with no IEND must hold this much after its last chunk to be judged
PNG_BITFLIP_MAX_BYTES = 32 * 1024   # failing PNG chunks up to this size are tested for one flipped bit

TEXT_EXTENSIONS = frozenset({
    ".txt", ".csv", ".tsv", ".log", ".md", ".json", ".xml", ".html", ".htm", ".svg",
    ".eml", ".rtf", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".bat",
    ".cmd", ".ini", ".cfg", ".yaml", ".yml", ".sql",
})
TEXT_FORMATS = frozenset({"text", "html", "xml", "mht", "rtf"})

Span = Tuple[int, int]          # [start, end) in the file


def _overlaps(a: Span, b: Span) -> bool:
    return a[0] < b[1] and b[0] < a[1]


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
# A ZIP (and every Office Open XML / OpenDocument file) is judged by its own
# structure, never by how random its bytes look: compressed members and stored
# media are random by nature. Each member that a random block touches must
# still match the CRC-32 and size its directory entry records, its local header
# must still name it, and the directory must still parse. A random block alone
# never gives a verdict; a broken structure gives one only where a random block
# is (so a truncated or damaged download is not taken for encryption).
_LOCAL = struct.Struct("<4s5H3I2H")        # local file header, 30 bytes
_LOCAL_SIG = b"PK\x03\x04"
_CHUNK = 1024 * 1024


class _Broken(Exception):
    """A member that no longer matches its recorded CRC / size / header."""


def _hits(blocks: Sequence[Span], span: Span) -> bool:
    return span[1] > span[0] and any(_overlaps(b, span) for b in blocks)


_LZMA_EOS = 0x2                       # general-purpose flag: the LZMA stream ends with a marker
_METHODS = {0: "stored", 8: "deflate", 12: "bzip2", 14: "LZMA"}


def _lzma_decoder(fh: BinaryIO, csize: int) -> Tuple[Any, int]:
    """A raw LZMA1 decoder for a ZIP member (APPNOTE 5.8.8) and the bytes of
    its 4-byte version/size field and 5-byte properties."""
    hdr = fh.read(4)
    if len(hdr) < 4:
        raise _Broken("the member data is cut short")
    psize = struct.unpack("<H", hdr[2:4])[0]
    props = fh.read(psize)
    if psize != 5 or len(props) != 5 or 4 + psize > csize or props[0] >= 9 * 5 * 5:
        raise _Broken("its LZMA properties are corrupt")
    pb, rest = divmod(props[0], 45)
    lp, lc = divmod(rest, 9)
    dict_size = struct.unpack("<I", props[1:5])[0]
    try:
        dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
            "id": lzma.FILTER_LZMA1, "dict_size": min(max(dict_size, 4096), 1 << 30),
            "lc": lc, "lp": lp, "pb": pb}])
    except (lzma.LZMAError, ValueError):
        raise _Broken("its LZMA properties are corrupt") from None
    return dec, 4 + psize


def _feed(dec: Any, method: int, chunk: bytes, take: Callable[[bytes], None]) -> None:
    """Pass one chunk of member data through the decoder, _CHUNK bytes of
    output at a time."""
    if dec is None:
        take(chunk)
    elif method == 8:
        while chunk and not dec.eof:
            take(dec.decompress(chunk, _CHUNK))
            chunk = dec.unconsumed_tail
    elif not dec.eof:                      # bzip2 / LZMA: bytes after the end are ignored
        take(dec.decompress(chunk, _CHUNK))
        while not dec.eof and not dec.needs_input:
            take(dec.decompress(b"", _CHUNK))


def _finish(dec: Any, method: int, flags: int, take: Callable[[bytes], None]) -> None:
    """The stream must end where the directory says (deflate, bzip2, and LZMA
    when its flags promise an end marker)."""
    if method == 8:
        take(dec.flush())
    if method in (8, 12) or (method == 14 and flags & _LZMA_EOS):
        if not dec.eof:
            raise _Broken(f"its {_METHODS[method]} data does not end where the directory says")


def _check_data(fh: BinaryIO, start: int, csize: int, method: int, crc: int,
                usize: int, flags: int = 0, local_crc: Optional[int] = None) -> bool:
    """True when the member's data still decompresses to exactly `usize` bytes
    with CRC `crc` (the directory's) or `local_crc` (the local header's); False
    for a compression method this check cannot verify.
    Raises _Broken. Output is produced at most _CHUNK bytes at a time and never
    beyond `usize` + 1, so a member that expands far past its recorded size (a
    ZIP bomb) stops at once."""
    if method not in _METHODS:
        return False
    fh.seek(start)
    left, state = csize, [0, 0]                # bytes out, CRC so far

    def take(out: bytes) -> None:
        state[0] += len(out)
        if state[0] > usize:
            raise _Broken(f"it expands past the {usize:,} bytes the directory says")
        state[1] = zlib.crc32(out, state[1])

    try:
        dec: Any = None
        if method == 8:
            dec = zlib.decompressobj(-15)
        elif method == 12:
            dec = bz2.BZ2Decompressor()
        elif method == 14:
            dec, used = _lzma_decoder(fh, csize)
            left -= used
        while left > 0:
            chunk = fh.read(min(_CHUNK, left))
            if not chunk:
                raise _Broken("the member data is cut short")
            left -= len(chunk)
            _feed(dec, method, chunk, take)
        _finish(dec, method, flags, take)
    except _Broken:
        raise
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
        raise _Broken(f"its {_METHODS[method]} data is corrupt") from None
    if state[0] != usize:
        raise _Broken(f"it holds {state[0]:,} bytes, the directory says {usize:,}")
    if state[1] & 0xFFFFFFFF not in (crc, local_crc):
        raise _Broken("its CRC-32 does not match")
    return True


class _Zip:
    """What one ZIP check shares: the open file, its size, the sampled random
    blocks, the randomness test and what is left of the two budgets."""

    def __init__(self, fh: BinaryIO, size: int, blocks: Sequence[Span],
                 looks_random: Callable[[bytes], bool]) -> None:
        self.fh, self.size, self.blocks, self.looks_random = fh, size, blocks, looks_random
        self.read_left = ZIP_CHECK_BUDGET           # compressed bytes read
        self.out_left = ZIP_OUTPUT_BUDGET           # decompressed bytes produced

    def _window(self, offset: int, length: int) -> bool:
        if length < SMALL_WINDOW or offset < 0:
            return False
        self.fh.seek(offset)
        return self.looks_random(self.fh.read(length))

    def random_at(self, offset: int) -> bool:
        """Random bytes start at `offset`: a sampled random block is there, or the
        1 KiB from it looks random (a small encrypted chunk is enough)."""
        if _hits(self.blocks, (offset, offset + 1)):
            return True
        return self._window(offset, min(SMALL_WINDOW, self.size - offset))

    def random_inside(self, start: int, length: int, stride: int = SMALL_WINDOW) -> bool:
        """At least one 1 KiB window of [start, start + length) looks random, or
        the 1 KiB from `start` does for a smaller span. Windows start `stride`
        bytes apart (every one up to RANDOM_SCAN_WINDOWS, evenly spread beyond)."""
        if _hits(self.blocks, (start, start + length)):
            return True
        count = max(1, (length - SMALL_WINDOW) // stride + 1)
        step = max(1, count // RANDOM_SCAN_WINDOWS)
        for i in range(0, count, step):
            if self.random_at(start + i * stride):
                return True
        return False


def _member_verdict(z: _Zip, name: str, raw_name: bytes, header: int, csize: int,
                    method: int, crc: int, usize: int, flags: int) -> Optional[str]:
    """Every member is checked, not only the ones a sampled block lands in, so
    encryption of small chunks between the samples is still found."""
    fh = z.fh
    fh.seek(header)
    raw = fh.read(_LOCAL.size)
    if len(raw) < _LOCAL.size or raw[:4] != _LOCAL_SIG:
        if z.random_at(header) or (len(raw) == _LOCAL.size and raw.strip(b"\0")
                                   and _bits_changed(raw[:4], _LOCAL_SIG) > 1):
            return f"the local header of ZIP member '{name}' is garbled"
        return None
    local_crc, _csize, _usize, n_len, e_len = _LOCAL.unpack(raw)[6:]
    found = fh.read(n_len)
    if found != raw_name:
        if z.random_at(header) or (n_len == len(raw_name) and _bits_changed(found, raw_name) > 1
                                   and found.strip(b"\0")):
            return f"the local header of ZIP member '{name}' no longer names it"
        return None
    start = header + _LOCAL.size + n_len + e_len
    if flags & 0x1:
        return None                            # password-protected: random by design
    if start + csize > z.size:
        return None                            # the file stops early: truncated, not encrypted
    if csize > z.read_left or usize > z.out_left:
        return None                            # over budget: not checked
    z.read_left -= csize
    z.out_left -= usize
    try:
        _check_data(fh, start, csize, method, crc, usize, flags, local_crc)
    except _Broken as e:
        if not _member_damage_counts(z, start, csize, method, crc, str(e)):
            return None
        return f"ZIP member '{name}' is damaged ({_METHODS[method]}): {e}"
    return None


def _bits_changed(a: bytes, b: bytes) -> int:
    """Bits that differ between two byte strings (a length difference counts 8 a byte)."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b)) + 8 * abs(len(a) - len(b))


def _member_damage_counts(z: _Zip, start: int, csize: int, method: int, crc: int,
                          error: str) -> bool:
    """Whether a member that fails its check was encrypted rather than damaged.
    * A member that expands past its recorded size counts only where its bytes
      are random: a ZIP bomb of compressed zeros whose sizes were edited is not
      encryption.
    * Compressed data that no longer inflates or fails its CRC counts at any
      size, so an encrypted chunk inside a member under 1 KiB is found too;
      compressed data of real content is random by nature, so a random window
      was never a test that told the two apart.
    * A stored (uncompressed) member counts where its bytes are random, or for
      a member under 1 KiB, unless one flipped bit or a zeroed 512-byte sector
      explains the failure: a disk error in a stored text part."""
    if error.startswith("it expands past"):
        return z.random_inside(start, csize)
    if method != 0:
        return True
    if z.random_inside(start, csize):
        return True
    if csize >= SMALL_WINDOW:
        return False
    z.fh.seek(start)
    body = z.fh.read(csize)
    return not (_one_bit_error(body, crc) or _ZERO_SECTOR[:64] in body)


_TRUNCATED = "truncated"
_INTACT_TO_DIRECTORY = "intact"


_KNOWN_METHODS = frozenset({0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 18, 19, 93, 94, 95, 96, 97, 98, 99})
_NAME_CONTROL = re.compile(rb"[\x00-\x1f\x7f]")


def _plausible_header(method: int, raw_name: bytes, n_len: int, csize: int, size: int) -> bool:
    """A local header a ZIP writer could have written: a known method, a name
    of printable characters that is all there, a size not beyond 4 GiB."""
    return (method in _KNOWN_METHODS and 0 < n_len <= 4096 and len(raw_name) == n_len
            and not _NAME_CONTROL.search(raw_name) and csize < 0xFFFFFFFF)


def _walk_local_headers(z: _Zip) -> Optional[str]:
    """No readable directory: walk the local headers from the start instead.
    A reason; _TRUNCATED when an intact member runs past the end of the file (a
    cut-off download, not encryption); _INTACT_TO_DIRECTORY when every member
    passed and the walk reached the directory; or None."""
    fh, size = z.fh, z.size
    fh.seek(0)
    at = fh.read(65536).find(_LOCAL_SIG)
    while 0 <= at < size:
        fh.seek(at)
        raw = fh.read(_LOCAL.size)
        if len(raw) < _LOCAL.size or raw[:4] != _LOCAL_SIG:
            if raw[:4] == b"PK\x01\x02":
                return _INTACT_TO_DIRECTORY
            if raw[:4] in (b"PK\x05\x06", b"PK\x06\x06", b"PK\x07\x08"):
                return None                    # reached the end records / a descriptor
            if z.random_at(at):
                return "a ZIP local header is garbled and the directory is unreadable"
            return None
        _sig, _ver, flags, method, _t, _d, crc, csize, usize, n_len, e_len = _LOCAL.unpack(raw)
        if flags & 0x8 or csize == 0xFFFFFFFF:
            return None                        # sizes live elsewhere: cannot walk on
        raw_name = fh.read(n_len)
        if not _plausible_header(method, raw_name, n_len, csize, size):
            # Random bytes over a header give random sizes too: that is not a
            # cut-off download, whatever the recorded size says.
            if z.random_inside(at, min(size - at, 65536), SMALL_WINDOW // 4):
                return "a ZIP local header is garbled and the directory is unreadable"
            return None
        if at + _LOCAL.size + n_len + e_len + csize > size:
            return _TRUNCATED
        name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", "replace")
        verdict = _member_verdict(z, name, raw_name, at, csize, method, crc, usize, flags)
        if verdict:
            return verdict + " (and the directory is unreadable)"
        at += _LOCAL.size + n_len + e_len + csize
    return None


def _end_record(path: Path, size: int) -> Optional[Span]:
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
    cd_size, _cd_offset = struct.unpack("<II", tail[at + 12:at + 20])
    end = size - len(tail) + at
    start = end - cd_size
    return (start, end + 22) if 0 <= start < size else None


def _directory_break(z: _Zip) -> Optional[int]:
    """Read the central directory record by record, as the end record describes
    it. The offset where it stops making sense, or None when it reads cleanly
    (or cannot be judged: no end record, ZIP64)."""
    fh, size = z.fh, z.size
    fh.seek(max(0, size - 65558))
    base = fh.tell()
    tail = fh.read()
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or len(tail) - at < 22:
        return None
    total, cd_size, _cd_offset = struct.unpack("<HII", tail[at + 10:at + 20])
    if 0xFFFF in (total,) or 0xFFFFFFFF in (cd_size,):
        return None                            # ZIP64: sizes live in other records
    end = base + at
    pos = end - int(cd_size)
    if pos < 0:
        return end
    fh.seek(pos)
    cd = fh.read(cd_size)
    i = seen = 0
    while i < len(cd):
        if cd[i:i + 4] == b"PK\x05\x05":         # digital signature record
            break
        if cd[i:i + 4] != b"PK\x01\x02" or i + 46 > len(cd):
            return pos + i
        n, m, k = struct.unpack("<HHH", cd[i + 28:i + 34])
        i += 46 + n + m + k
        seen += 1
    if i > len(cd) or seen != total:
        return pos + min(i, len(cd))
    return None


def _unreadable_directory(path: Path, z: _Zip) -> Optional[str]:
    try:
        verdict = _walk_local_headers(z)
    except (OSError, ValueError, struct.error):
        verdict = None
    if verdict == _TRUNCATED:
        return None
    cd = _end_record(path, z.size)
    if verdict == _INTACT_TO_DIRECTORY:
        # Every member passed and the end record is still in place, so the file
        # is complete, yet its directory breaks off where random bytes start.
        where = _directory_break(z) if cd is not None else None
        # Directory records are never random, so a dense scan of the whole
        # directory finds a random chunk wherever it starts (a random record
        # length can make the break look later than the chunk).
        if where is not None and cd is not None and z.random_inside(
                cd[0], cd[1] - cd[0], SMALL_WINDOW // 4):
            return "the ZIP central directory breaks off where its bytes are random"
        verdict = None
    if verdict:
        return verdict
    # The directory and the records after it live at the end of the file.
    if (_hits(z.blocks, (z.size - 22, z.size)) or z.random_at(max(0, z.size - SMALL_WINDOW))
            or (cd and z.random_inside(cd[0], cd[1] - cd[0]))):
        return "the ZIP central directory is unreadable and its bytes are random"
    return None


def _zip_verdict(path: Path, blocks: Sequence[Span], size: int,
                 looks_random: Callable[[bytes], bool]) -> Optional[str]:
    try:
        zf = zipfile.ZipFile(path)
    except NotImplementedError:
        # Python 3.9 refuses a central directory that names a newer ZIP
        # version; the directory was readable, so there is no verdict.
        return None
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, struct.error):
        try:
            with path.open("rb") as fh:
                return _unreadable_directory(path, _Zip(fh, size, blocks, looks_random))
        except OSError:
            return None
    try:
        with zf, path.open("rb") as fh:
            z = _Zip(fh, size, blocks, looks_random)
            infos = sorted(zf.infolist(), key=lambda i: i.header_offset)
            fh.seek(0)
            first = fh.read(65536).find(_LOCAL_SIG)
            if infos and first >= 0 and infos[0].header_offset != first:
                # zipfile settled on the directory of an archive stored inside
                # this one (a nested .xlsx, a .jar): the outer directory is gone.
                return _unreadable_directory(path, z)
            cd = _end_record(path, size)
            for info in infos:
                if cd is not None and info.header_offset + _LOCAL.size > cd[0]:
                    continue                   # garbled directory entry: see below
                raw_name = info.orig_filename.encode(
                    "utf-8" if info.flag_bits & 0x800 else "cp437", "replace")
                verdict = _member_verdict(z, info.filename, raw_name, info.header_offset,
                                          info.compress_size, info.compress_type, info.CRC,
                                          info.file_size, info.flag_bits)
                if verdict:
                    return verdict
            # zipfile reads a directory with garbled entries as long as their
            # lengths fit; read it strictly, and judge the members on their own.
            if _directory_break(z) is not None:
                z.read_left, z.out_left = ZIP_CHECK_BUDGET, ZIP_OUTPUT_BUDGET
                return _unreadable_directory(path, z)
    except (OSError, ValueError, struct.error):
        return None
    return None


# --------------------------------------------------------------------- PDF
_STREAM = re.compile(rb"(?<!end)stream(?:\r\n|\n|\r)")
_LENGTH = re.compile(rb"/Length\s+(\d{1,10})(?!\d)(?!\s+\d+\s+R)")
_FLATE_ONLY = re.compile(rb"/Filter\s*(?:/FlateDecode|\[\s*/FlateDecode\s*\])")


def _whole_profile(packed: bytes) -> int:
    """The length of a colour profile that is whole although the checksum behind it is wrong, or 0.
    The PDF writer of Mac OS X 10.6 left such streams. Any other stream with a wrong checksum stays
    damaged: a small encrypted chunk can leave data that read to their end."""
    inner = zlib.decompressobj(-15)
    try:
        out = inner.decompress(packed[2:], PROFILE_MAX)
    except zlib.error:
        return 0
    if not inner.eof or len(inner.unused_data) < 4 or out[36:40] != b"acsp" or len(out) < 132:
        return 0
    size, parts = struct.unpack(">I", out[:4])[0], struct.unpack(">I", out[128:132])[0]
    table = out[132:132 + 12 * parts]
    # Some writers append a short, repeated padding pattern after the declared profile.
    # Do not excuse arbitrary extra data, even after a valid tag table.
    pad = out[size:]
    padding = len(pad) <= 4 or (len(pad) <= 64 and any(
        pad[period:] == pad[:-period] for period in range(1, min(16, len(pad) // 2) + 1)))
    whole = (size <= len(out) and padding and 0 < parts <= 100 and len(table) == 12 * parts
             and all(132 + len(table) <= at and at + length <= size
                     for _name, at, length in struct.iter_unpack(">4sII", table)))
    return len(out) if whole else 0


class _Inflate:
    """Inflates PDF FlateDecode streams within one output budget per file
    (PDF_INFLATE_BUDGET), so a deflate bomb costs bounded time."""

    def __init__(self) -> None:
        self.left = PDF_INFLATE_BUDGET

    def check(self, data: bytes, start: int, end: int) -> Tuple[Optional[bool], int]:
        """(True, real end) when the stream inflates to its end, (False, end)
        when it does not, (None, end) when the budget ran out first. The real
        end matters when random bytes overwrote the `endstream` keyword: the
        stream would otherwise stretch to the end of the file."""
        d = zlib.decompressobj()
        tail = data[start:end]
        try:
            while tail and not d.eof:
                if self.left <= 0:
                    return None, end
                out = d.decompress(tail, _CHUNK)
                self.left -= len(out)
                tail = d.unconsumed_tail
        except zlib.error:
            profile = _whole_profile(data[start:end])
            self.left -= profile
            return profile > 0, end
        return True, (end - len(d.unused_data) if d.eof else end)


def _pdf_verdict(data: bytes, blocks: Sequence[Span],
                 looks_random: Optional[Callable[[bytes], bool]] = None) -> Optional[str]:
    """A random sampled block outside every stream or inside a FlateDecode
    stream that no longer inflates; with `looks_random`, every FlateDecode
    stream is inflated and the object syntax between streams is looked at
    whole, so chunks between the sampled blocks count too."""
    inflate = _Inflate()
    encrypted_pdf = b"/Encrypt" in data
    streams: List[Tuple[int, int, bool]] = []
    broken: Optional[int] = None
    for m in _STREAM.finditer(data):
        end = data.find(b"endstream", m.end())
        if end < 0:
            end = len(data)
        dict_start = data.rfind(b"obj", max(0, m.start() - 4096), m.start())
        header = data[dict_start if dict_start >= 0 else max(0, m.start() - 4096):m.start()]
        if looks_random is not None:
            # Random bytes over `endstream`: the stream's own /Length says where
            # it ends, and a cut-off download stops before that point.
            n = _LENGTH.search(header)
            if n:
                stop = m.end() + int(n.group(1))
                if (stop + SMALL_WINDOW <= len(data)
                        and not data[stop:stop + 32].lstrip(b"\r\n \t").startswith(b"endstream")
                        and looks_random(data[stop:stop + SMALL_WINDOW])):
                    return (f"random bytes where the PDF stream at offset {m.end():,} "
                            "should end")
        flate = bool(_FLATE_ONLY.search(header)) and not encrypted_pdf
        if flate:
            ok, end = inflate.check(data, m.end(), end)
            if ok is False and broken is None:
                broken = m.end()
            flate = ok is False
        streams.append((m.end(), end, flate))     # flate: a stream that fails to inflate
    for b in blocks:
        inside = [s for s in streams if _overlaps(b, (s[0], s[1]))]
        if not inside:
            return f"random bytes outside every PDF stream at offset {b[0]:,}"
        for start, end, failed in inside:
            # Fully contained in one Flate stream: it must still inflate.
            if failed and start <= b[0] and b[1] <= end:
                return f"a FlateDecode stream at offset {start:,} no longer inflates"
    if looks_random is None:
        return None
    if broken is not None:
        # Every stream whose only filter is FlateDecode must inflate, not only
        # those a sampled block lands in.
        return f"a FlateDecode stream at offset {broken:,} no longer inflates"
    # Random bytes in the object syntax between streams.
    spans = [(a, b) for a, b, _failed in streams]
    at = _random_window_at_control_bytes(
        data, looks_random, lambda a, b: not any(_overlaps((a, b), s) for s in spans))
    return None if at is None else f"random bytes outside every PDF stream at offset {at:,}"


# --------------------------------------------------------------------- PNG
def _random_window_in(data: bytes, start: int, end: int,
                      looks_random: Callable[[bytes], bool]) -> bool:
    """Some SMALL_WINDOW-byte window wholly inside data[start:end] looks random
    (windows half a window apart, at most RANDOM_SCAN_WINDOWS of them)."""
    if end - start < SMALL_WINDOW:
        return False
    starts = range(start, end - SMALL_WINDOW + 1, SMALL_WINDOW // 2)
    step = max(1, len(starts) // RANDOM_SCAN_WINDOWS)
    return any(looks_random(data[o:o + SMALL_WINDOW]) for o in starts[::step])


_CONTROL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _random_window_at_control_bytes(data: bytes, looks_random: Callable[[bytes], bool],
                                    allowed: Callable[[int, int], bool] = lambda a, b: True
                                    ) -> Optional[int]:
    """Offset of a random SMALL_WINDOW window, looked for only where control
    bytes are: text and PDF object syntax hold none, random bytes hold one in
    ten. Each window starts just before such a byte (so a random chunk is
    tested from its start) and must satisfy `allowed`; at most
    RANDOM_SCAN_WINDOWS windows are tested."""
    tested, next_free = 0, -1
    for m in _CONTROL.finditer(data):
        at = m.start()
        if at < next_free:
            continue
        start = max(0, at - 16)
        end = start + SMALL_WINDOW
        next_free = at + SMALL_WINDOW // 4
        if end > len(data) or not allowed(start, end):
            continue
        if looks_random(data[start:end]):
            return start
        tested += 1
        if tested >= RANDOM_SCAN_WINDOWS:
            break
    return None


def _invalid_utf8(chunk: bytes) -> int:
    """Number of invalid UTF-8 sequences in `chunk`."""
    bad, i = 0, 0
    while i < len(chunk):
        try:
            chunk[i:].decode("utf-8")
            return bad
        except UnicodeDecodeError as e:
            bad += 1
            i += e.start + max(1, e.end - e.start)
    return bad


def _garbled_text_clusters(data: bytes) -> Optional[int]:
    """Offset of the first of at least TEXT_MIN_CLUSTERS clusters of control
    bytes that are also invalid UTF-8, in a text file whose other control bytes
    all belong to such clusters. This finds random chunks far smaller than a
    SMALL_WINDOW window (about 50 bytes), which a 1% pattern leaves in small
    files; text with escape codes or form feeds has valid UTF-8 there, and
    legacy 8-bit text has invalid UTF-8 but no control bytes."""
    clusters: List[Tuple[int, int, int]] = []
    start = last = -1
    count = 0
    for m in _CONTROL.finditer(data):
        at = m.start()
        if start >= 0 and at - last <= TEXT_CLUSTER_GAP:
            last, count = at, count + 1
            continue
        if start >= 0:
            clusters.append((start, last + 1, count))
        start = last = at
        count = 1
    if start >= 0:
        clusters.append((start, last + 1, count))
    hits: List[int] = []
    stray = 0
    for a, b, n in clusters:
        around = data[max(0, a - 8):b + 8]
        if n >= TEXT_CLUSTER_MIN_CONTROL and _invalid_utf8(around) >= TEXT_CLUSTER_MIN_INVALID:
            hits.append(a)
        else:
            stray += n
    if len(hits) >= TEXT_MIN_CLUSTERS and stray <= len(hits):
        return hits[0]
    return None


_PNG_TYPE = re.compile(rb"[A-Za-z]{4}")
_CRC_POLY = 0xEDB88320
_ZERO_SECTOR = bytes(512)


def _one_bit_error(body: bytes, stored: int) -> bool:
    """The CRC failure is explained by one flipped bit, in the stored CRC or in
    `body` (disk or transfer damage, not encryption). CRC-32 is linear: flipping
    the bit t positions before the end changes the CRC by the register value
    that a lone 1 bit reaches after t shifts, whatever the content."""
    diff = (zlib.crc32(body) ^ stored) & 0xFFFFFFFF
    if diff & (diff - 1) == 0:                 # one bit of the stored CRC (or none)
        return True
    if len(body) > PNG_BITFLIP_MAX_BYTES:
        return False
    reg = 1
    for _ in range(8 * len(body)):
        reg = (reg >> 1) ^ (_CRC_POLY if reg & 1 else 0)
        if reg == diff:
            return True
    return False


def _png_damage_not_encryption(body: bytes, stored: int) -> bool:
    """A failing chunk that one flipped bit explains, or that holds a disk
    sector's worth of zero bytes (lost sectors read back as zeros), is damage."""
    return _one_bit_error(body, stored) or _ZERO_SECTOR in body


def _png_header_bit_flip(data: bytes, pos: int) -> bool:
    """A garbled chunk header that one flipped bit of its 8 bytes explains: with
    that bit restored the type is four letters and the chunk passes its CRC."""
    for i in range(64):
        header = bytearray(data[pos:pos + 8])
        header[i // 8] ^= 1 << (i % 8)
        length, ctype = struct.unpack(">I4s", bytes(header))
        end = pos + 12 + length
        if (_PNG_TYPE.fullmatch(ctype) and end <= len(data)
                and zlib.crc32(ctype + data[pos + 8:end - 4]) & 0xFFFFFFFF
                == struct.unpack(">I", data[end - 4:end])[0]):
            return True
    return False


def _png_verdict(data: bytes) -> Optional[str]:
    """Every chunk's CRC-32 is checked, so even a few changed bytes are found.

    A PNG's chunk CRCs never fail by design, so a failure inside an otherwise
    well-formed file is tampering, unless it is a known kind of damage:
    * the file is cut off (a chunk runs past the end): an interrupted download;
    * no chunk passes its CRC: a writer that stores wrong CRCs everywhere;
    * one flipped bit explains the failure, or the chunk holds a zeroed
      512-byte sector: disk or transfer damage.
    A chunk header that is no longer a header (its type is not four letters)
    after intact chunks counts too, unless one flipped bit explains it. A file
    with no IEND whose image data inflates cleanly but stops early was cut off
    and is not judged either."""
    pos, intact, ended = 8, 0, False
    failed: Optional[str] = None
    idat: List[bytes] = []
    while pos + 12 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        name = ctype.decode("latin-1", "replace")
        if not _PNG_TYPE.fullmatch(ctype):
            if failed is None and (intact == 0 or _png_header_bit_flip(data, pos)):
                return None
            failed = failed or f"the PNG chunk header at offset {pos:,} is garbled"
            break
        end = pos + 12 + length
        if end > len(data):                    # runs past the end
            if failed is None:
                return None                    # cut off: no verdict
            break
        crc = struct.unpack(">I", data[end - 4:end])[0]
        body = data[pos + 4:end - 4]
        if ctype == b"IDAT":
            idat.append(body[4:])
        if zlib.crc32(body) & 0xFFFFFFFF == crc:
            intact += 1
        elif failed is None and not _png_damage_not_encryption(body, crc):
            failed = f"PNG {name} chunk at offset {pos:,} fails its CRC"
        if ctype == b"IEND":
            ended = True
            break
        pos = end
    # No IEND after a failure: either the end was encrypted too, or the file
    # was cut off and patched up (Pillow's broken_data_stream.png). The bytes
    # left where IEND should be tell them apart: exactly one IEND's worth
    # (12) is an encrypted IEND; a short odd tail, or image data that
    # inflates into well-formed rows and just stops, is a cut-off file.
    tail = len(data) - pos
    if failed and not ended and tail != 12 and (
            tail < PNG_TAIL_MIN or _png_stream_cut_short(data, b"".join(idat))):
        return None                            # cut off: no verdict
    return failed if intact else None


def _png_stream_cut_short(data: bytes, stream: bytes) -> bool:
    """The image data inflates without a single error into well-formed rows
    (every row starts with a valid filter byte) but stops before the last row:
    a file that was cut off and patched up. Random bytes in a deflate stream
    either break it or inflate into rows with invalid filter bytes."""
    if len(data) < 33 or data[12:16] != b"IHDR":
        return False
    width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB", data[16:29])
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour)
    if channels is None or interlace or not width or not height:
        return False
    row = 1 + (width * channels * depth + 7) // 8
    expected = row * height
    inflater = zlib.decompressobj()
    try:
        out = inflater.decompress(stream, expected + 1)
    except zlib.error:
        return False
    if inflater.eof or len(out) >= expected:
        return False
    return all(b <= 4 for b in out[::row])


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
        length = int(struct.unpack(">H", head[pos + 2:pos + 4])[0])
        if marker == 0xDA:
            return pos + 2 + length
        pos += 2 + length
    return None


_BAD_MARKER = re.compile(rb"\xff[\x01-\xbf]")


def _jpeg_segment_end(data: bytes, at: int) -> Optional[int]:
    """End of the marker segment at `at` when it is a plausible one: SOS with
    the length its component count gives, or any other segment followed by
    another marker. None for a marker that random bytes happened to form."""
    n = len(data)
    if at + 4 > n:
        return None
    length = int(struct.unpack(">H", data[at + 2:at + 4])[0])
    end = at + 2 + length
    if length < 2 or end > n:
        return None
    if data[at + 1] == 0xDA:                   # SOS: 6 + 2 * components
        return end if at + 4 < n and 1 <= data[at + 4] <= 4 and length == 6 + 2 * data[at + 4] else None
    # A real segment is followed by a marker (after any FF fill bytes). An FF
    # alone is not enough: entropy data is full of stuffed FF 00 pairs, and a
    # marker that random bytes formed could then jump over the rest of them.
    nxt = end
    while nxt + 1 < n and data[nxt] == 0xFF and data[nxt + 1] == 0xFF:
        nxt += 1
    if nxt + 1 < n and data[nxt] == 0xFF and data[nxt + 1] >= 0xC0 \
            and not 0xD0 <= data[nxt + 1] <= 0xD7:
        return end
    return None


# What may follow a real end of image: another JPEG (a thumbnail or MPF image),
# an appended archive or document, or a video (motion photos, `ftyp` at 4).
_TRAILER_MAGIC = (b"\xff\xd8", b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf", b"\x1f\x8b",
                  b"%PDF", b"\x89PNG", b"BZh", b"\xfd7zXZ")


def _fake_eoi(data: bytes, at: int,
              looks_random: Optional[Callable[[bytes], bool]]) -> bool:
    """An `FF D9` that random bytes formed: what follows is random and is not a
    file that a camera or editor appends."""
    tail = data[at + 2:at + 2 + SMALL_WINDOW]
    if looks_random is None or len(tail) < SMALL_WINDOW:
        return False
    if tail.startswith(_TRAILER_MAGIC) or tail[4:8] == b"ftyp":
        return False
    return looks_random(tail)


def _jpeg_bad_markers(data: bytes, pos: int,
                      looks_random: Optional[Callable[[bytes], bool]] = None
                      ) -> Tuple[int, int]:
    """Walk the image from the first scan to EOI, as a decoder would: entropy
    data, then each marker segment by its length. Returns (byte pairs no JPEG
    encoder writes inside entropy data, offset of the first one or -1): FF xx
    with xx in 01..BF, or a marker whose segment does not hold together.
    Random bytes hold about one FF 01..BF pair per 343 bytes."""
    bad, first, n = 0, -1, len(data)
    while pos < n:
        at = data.find(b"\xff", pos)
        if at < 0 or at + 1 >= n:
            break
        nxt = data[at + 1]
        if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
            pos = at + 1 if nxt == 0xFF else at + 2   # stuffing, restart, fill
            continue
        if nxt == 0xD9:
            if not _fake_eoi(data, at, looks_random):
                break                          # EOI: the image ends here
            pos = at + 2                       # random bytes formed it: walk on
            continue
        end = None if nxt <= 0xBF else _jpeg_segment_end(data, at)
        if end is None:
            bad += 1
            first = at if first < 0 else first
            pos = at + 2
        else:
            pos = end                          # DHT, DQT, SOS, DRI, APPn, COM ...
    return bad, first


def _jpeg_verdict(fh: BinaryIO, head: bytes, blocks: Sequence[Span],
                  image_end: Optional[int], size: int,
                  looks_random: Optional[Callable[[bytes], bool]] = None) -> Optional[str]:
    scan = _jpeg_scan_start(head)
    if scan is None:
        return None
    if size <= MAX_FULL_READ:
        # The whole image is walked, so small chunks between the samples count.
        # The walk stops at EOI itself, so it reads the whole file: a random
        # chunk can fool the end-of-image parser into an early end.
        fh.seek(0)
        bad, first = _jpeg_bad_markers(fh.read(), scan, looks_random)
        if bad >= JPEG_MIN_BAD_MARKERS:
            return (f"random bytes inside the JPEG image data from offset {first:,} "
                    f"({bad} byte pairs no JPEG encoder writes)")
    for b in blocks:
        if b[0] < scan or (image_end is not None and b[1] > image_end):
            continue
        fh.seek(b[0])
        if len(_BAD_MARKER.findall(fh.read(b[1] - b[0]))) >= JPEG_MIN_BAD_MARKERS:
            return f"random bytes inside the JPEG image data at offset {b[0]:,}"
    return None


# --------------------------------------------------------------------- OLE
_ENDOFCHAIN = 0xFFFFFFFE
_OLE_SPECIAL = 0xFFFFFFFC                 # DIFSECT, FATSECT, ENDOFCHAIN, FREESECT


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
        if difat in structural:
            break                               # the DIFAT chain loops back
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


def _ole_entries_bad(raw: bytes, limit: int) -> int:
    """FAT, DIFAT or MiniFAT entries in `raw` that point nowhere: neither a
    sector number below `limit` nor one of the four special values."""
    count = len(raw) // 4
    return sum(1 for v in struct.unpack(f"<{count}I", raw[:count * 4])
               if v >= limit and v < _OLE_SPECIAL)


def _ole_bad_directory_entry(entry: bytes, entries: int) -> bool:
    """A directory entry no compound-file writer could have written."""
    name_len, kind, colour = struct.unpack("<HBB", entry[64:68])
    if kind not in (0, 1, 2, 5):
        return True
    if kind == 0:
        return False                           # unused slot: writers leave anything
    left, right, child = struct.unpack("<III", entry[68:80])
    if name_len > 64 or name_len % 2 or colour > 1:
        return True
    return any(i >= entries and i != 0xFFFFFFFF for i in (left, right, child))


class _Cfb:
    """One compound file read whole: its sectors, FAT and directory, each
    checked as it is read. `damage` holds the first reason found."""

    def __init__(self, data: bytes, shift: int) -> None:
        self.data, self.ssz = data, 1 << shift
        self.sectors = (len(data) - 1) // self.ssz          # sectors after the header
        self.limit = self.sectors + OLE_SECTOR_SLACK
        self.fat: List[int] = []
        self.fat_sectors: List[int] = []
        self.streams: Dict[str, Tuple[int, int]] = {}
        self.root_size = 0
        self.damage: Optional[str] = None

    def sector(self, number: int) -> bytes:
        off = (number + 1) * self.ssz
        return self.data[off:off + self.ssz]

    def chain(self, start: int) -> List[int]:
        out: List[int] = []
        while start < len(self.fat) and start < self.sectors and len(out) < len(self.fat):
            out.append(start)
            start = self.fat[start]
        return out

    def length(self, start: int) -> Optional[int]:
        """How many sectors a chain has, with those that a cut-off file has lost. None: its end is lost too."""
        count = 0
        while start < len(self.fat) and count <= len(self.fat):
            count, start = count + 1, self.fat[start]
        return count if start >= _OLE_SPECIAL else None

    def read_fat(self, n_fat: int, first_difat: int, n_difat: int) -> None:
        if _ole_entries_bad(self.data[76:512], self.limit):
            self.damage = "the OLE header's sector list is garbled"
            return
        fat_sectors = [v for v in struct.unpack("<109I", self.data[76:512]) if v < _OLE_SPECIAL]
        difat, seen = first_difat, 0
        visited: Set[int] = set()
        while difat < _OLE_SPECIAL and seen <= n_difat and difat < self.sectors:
            if difat in visited:
                break                          # the DIFAT chain loops back
            visited.add(difat)
            raw = self.sector(difat)
            if len(raw) < self.ssz:
                break                          # past the end: a cut-off file
            if _ole_entries_bad(raw, self.limit):
                self.damage = f"OLE DIFAT sector {difat} is garbled"
                return
            entries = struct.unpack(f"<{self.ssz // 4}I", raw)
            fat_sectors += [v for v in entries[:-1] if v < _OLE_SPECIAL]
            difat, seen = entries[-1], seen + 1
        self.fat_sectors = fat_sectors[:n_fat] if n_fat else fat_sectors
        for number in self.fat_sectors:
            raw = self.sector(number)
            if len(raw) < self.ssz:
                break                          # past the end: a cut-off file
            if _ole_entries_bad(raw, self.limit) >= OLE_BAD_ENTRIES:
                self.damage = f"OLE FAT sector {number} is garbled"
                return
            self.fat += struct.unpack(f"<{self.ssz // 4}I", raw)

    def read_directory(self, first_dir: int) -> None:
        directory, length = self.chain(first_dir), self.length(first_dir)
        # An entry of a cut-off file may stand for one that is lost: then only a random number is too large.
        count = _OLE_MANY_ENTRIES if length is None else length * self.ssz // 128
        for index, number in enumerate(directory):
            raw = self.sector(number)
            for e in range(0, len(raw) - 127, 128):
                entry = raw[e:e + 128]
                if _ole_bad_directory_entry(entry, count):
                    self.damage = f"OLE directory entry {index * self.ssz // 128 + e // 128} is garbled"
                    return
                if index == 0 and e == 0:
                    self.root_size = struct.unpack("<I", entry[120:124])[0]
                name_len = min(struct.unpack("<H", entry[64:66])[0], 64)
                if entry[66] == 2 and name_len >= 2:
                    name = entry[:name_len - 2].decode("utf-16-le", "replace")
                    self.streams[name] = struct.unpack("<II", entry[116:124])

    def check_minifat(self, first_mini: int, n_mini: int) -> None:
        mini_limit = self.root_size // 64 + OLE_SECTOR_SLACK
        for number in self.chain(first_mini)[:n_mini or None]:
            if _ole_entries_bad(self.sector(number), mini_limit) >= OLE_BAD_ENTRIES:
                self.damage = f"OLE MiniFAT sector {number} is garbled"
                return

    def stream(self, name: str) -> Optional[bytes]:
        """A stream of at least 4 KiB (smaller ones live in the mini stream),
        or None when it is missing or cut off."""
        start, size = self.streams.get(name, (0, 0))
        if size < 4096:
            return None
        body = b"".join(self.sector(n) for n in self.chain(start))[:size]
        return body if len(body) == size else None


_ROOT_ENTRY = "Root Entry".encode("utf-16-le")


def _ole_root_entry_present(data: bytes) -> bool:
    """A root directory entry at the start of a 512-byte sector."""
    pos = data.find(_ROOT_ENTRY, 512)
    while pos != -1:
        if pos % 512 == 0:
            return True
        pos = data.find(_ROOT_ENTRY, pos + 1)
    return False


def _ole_damage(data: bytes, looks_random: Callable[[bytes], bool]) -> Optional[str]:
    """The whole compound-file structure is checked, not only the sectors a
    sampled block lands in: the header, every DIFAT, FAT and MiniFAT entry
    (each must be a sector number inside the file or a special value), every
    directory entry, the record chains of Excel and PowerPoint, and Word's
    text in 1 KiB windows. A few encrypted bytes anywhere in that structure
    are enough: random sector numbers point far outside any real file."""
    if len(data) < 512:
        return None
    order, shift, mini_shift = struct.unpack("<HHH", data[28:34])
    cutoff = struct.unpack("<I", data[56:60])[0]
    if order != 0xFFFE or shift not in (9, 12) or mini_shift != 6 or cutoff != 4096:
        # Only a header garbled over a structure that is otherwise there (a
        # root directory entry on a sector boundary) counts: a file that is
        # the signature and nothing readable after it (an unknown wrapper,
        # zeros, or a whole body that is random) gives no verdict here.
        if not data[8:76].strip(b"\0") or not _ole_root_entry_present(data):
            return None
        return "the OLE header fields are garbled"
    n_fat, first_dir, _, _, first_mini, n_mini, first_difat, n_difat = struct.unpack(
        "<IIIIIIII", data[44:76])
    cfb = _Cfb(data, shift)
    cfb.read_fat(n_fat, first_difat, n_difat)
    if cfb.damage is None:
        cfb.read_directory(first_dir)
    if cfb.damage is None:
        cfb.check_minifat(first_mini, n_mini)
    if cfb.damage is not None:
        return cfb.damage
    word = cfb.stream("WordDocument")
    if word is not None:
        return _word_text_damage(word, looks_random)
    for name in ("Workbook", "Book"):
        book = cfb.stream(name)
        if book is not None:
            return _biff_damage(book)
    slides = cfb.stream("PowerPoint Document")
    if slides is not None and "EncryptedSummary" not in cfb.streams:
        return _ppt_damage(slides)
    return None


def _biff_damage(book: bytes) -> Optional[str]:
    """An Excel workbook stream is a chain of records (type, length, data) that
    starts with BOF; every record header is walked. Encryption of the records
    themselves (FILEPASS) leaves the headers intact, random bytes do not."""
    if book[:2] not in (b"\x09\x08", b"\x09\x04", b"\x09\x02"):
        return "the Excel workbook stream no longer starts with a BOF record"
    pos, size = 0, len(book)
    while pos + 4 <= size:
        rtype, length = struct.unpack("<HH", book[pos:pos + 4])
        if rtype == 0 and length == 0 and not book[pos:].strip(b"\0"):
            return None                        # zero padding to the end
        if length > BIFF_MAX_RECORD or pos + 4 + length > size or not (
                rtype < 0x0900 or 0x1000 <= rtype < 0x1100):
            return f"Excel record header at stream offset {pos:,} is garbled"
        pos += 4 + length
    return None


def _ppt_damage(slides: bytes) -> Optional[str]:
    """A PowerPoint document stream is a tree of records (version, type,
    length); containers must be tiled exactly by their children. Every header
    is walked down to the atoms."""
    stack = [(0, len(slides), 0)]
    while stack:
        pos, end, depth = stack.pop()
        while pos < end:
            if pos + 8 > end:
                return f"PowerPoint record at stream offset {pos:,} is cut short"
            ver_inst, rtype, length = struct.unpack("<HHI", slides[pos:pos + 8])
            if not (1000 <= rtype < 12100 or 0xF000 <= rtype < 0xF200) or pos + 8 + length > end:
                return f"PowerPoint record header at stream offset {pos:,} is garbled"
            if ver_inst & 0xF == 0xF and depth < 32:
                stack.append((pos + 8, pos + 8 + length, depth + 1))
            pos += 8 + length
    return None


def _word_text_damage(stream: bytes, looks_random: Callable[[bytes], bool]) -> Optional[str]:
    """Word's main stream starts with the FIB (magic 0xA5EC) and holds the
    document's text between fcMin and fcMac. Text is never random unless Word
    itself encrypted or obfuscated the document, which the FIB says in its
    flags; the rest of the stream (pictures, fast-saved pieces) may be."""
    if len(stream) < 32:
        return None
    ident, _, _, _, _, flags = struct.unpack("<HHHHHH", stream[:12])
    if ident != 0xA5EC:
        return "Word's file information block is garbled"
    if flags & 0x8100:
        return None
    lo, hi = struct.unpack("<II", stream[24:32])
    hi = min(hi, len(stream))
    for at in range(lo, max(lo, hi - SMALL_WINDOW) + 1, SMALL_WINDOW // 2):
        window = stream[at:at + SMALL_WINDOW]
        if len(window) == SMALL_WINDOW and looks_random(window):
            return f"random bytes in Word's text at stream offset {at:,}"
    return None


def _ole_verdict(data: bytes, blocks: Sequence[Span],
                 looks_random: Callable[[bytes], bool]) -> Optional[str]:
    reason = _ole_damage(data, looks_random)
    if reason is not None:
        return reason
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
            if fmt == "zip":
                # Judged by structure: every member is checked even when no
                # sampled block looks random.
                return _zip_verdict(path, blocks, size, looks_random)
            if text:
                if blocks:
                    return f"random bytes inside a text file at offset {blocks[0][0]:,}"
                if size > MAX_FULL_READ:
                    return None
                # Text is never random: the whole file is looked at, so a chunk
                # between the sampled blocks is found too.
                fh.seek(0)
                whole = fh.read()
                at = _random_window_at_control_bytes(whole, looks_random)
                if at is None:
                    at = _garbled_text_clusters(whole)
                return None if at is None else f"random bytes inside a text file at offset {at:,}"
            if fmt == "png":
                # Every chunk's CRC is checked, whether or not a sampled block
                # looks random (compressed image data often does not).
                if size > MAX_FULL_READ:
                    return None
                fh.seek(0)
                return _png_verdict(fh.read())
            if not blocks and fmt not in ("jpeg", "pdf", "ole"):
                return None
            if fmt == "jpeg":
                end = None
                if size <= MAX_FULL_READ:
                    fh.seek(0)
                    end = image_end(fh.read(), "jpeg")
                return _jpeg_verdict(fh, head, blocks, end, size, looks_random)
            if size > MAX_FULL_READ:
                return None
            fh.seek(0)
            data = fh.read()
    except OSError:
        return None
    if fmt == "pdf":
        return _pdf_verdict(data, blocks, looks_random)
    return _ole_verdict(data, blocks, looks_random)


def whole_text_encrypted(ext: str, fmt: str, head: bytes,
                         looks_encrypted: Callable[[bytes], bool]) -> bool:
    """A text-type file (not validated by signature) whose content is random."""
    return ext in TEXT_EXTENSIONS and fmt == "unknown" and looks_encrypted(head)


__all__ = ["check", "whole_text_encrypted", "sample_offsets", "TEXT_EXTENSIONS"]
