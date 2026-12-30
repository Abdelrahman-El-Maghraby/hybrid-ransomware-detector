"""
Readers for macOS installer packages (.pkg) and disk images (.dmg).

WHY
---
On macOS, malware is shipped the way software is: as a disk image the user
opens and drags an app out of (Atomic/AMOS, Cuckoo and Poseidon stealers), or
as an installer package whose `preinstall` / `postinstall` scripts run as root
while the progress bar moves. Without these readers a .dmg or .pkg is one
opaque blob to the scanner.

PKG (pure Python, no external tool)
  A flat package is a XAR archive: a 28-byte header, a zlib-compressed XML
  table of contents, then a heap of (optionally compressed) files. Each
  component package inside holds `Scripts` (a gzip'd cpio archive with the
  install scripts) and `Payload` (a gzip'd or pbzx/xz cpio archive with the
  files that get installed). Both are unpacked, so install scripts and the
  binaries they drop are scanned like any archive member.

DMG (through 7-Zip)
  A UDIF disk image wraps a partition table and an HFS+ or APFS file system.
  Writing those parsers would be large; 7-Zip already reads all of them, so
  when a `7z` executable is present the image is listed (declared sizes are
  checked against the limits first), extracted, and each file-system image
  inside is opened one level further. Without 7-Zip the image is reported as
  not unpacked. Encrypted images ("encrcdsa") are reported as encrypted.

Every reader here works on bounded input: sizes are checked before data is
decompressed, and decompression stops at the caller's byte budget.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import struct
import subprocess
import threading
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable, Iterator, List, Optional, Tuple, cast

from core.tools import trusted_which

try:
    import defusedxml.ElementTree as _DET  # type: ignore
    DEFUSEDXML_AVAILABLE = True
except ImportError:                                      # pragma: no cover
    _DET = None
    DEFUSEDXML_AVAILABLE = False

XAR_MAGIC = b"xar!"
CPIO_ODC = b"070707"
CPIO_NEWC = (b"070701", b"070702")
PBZX_MAGIC = b"pbzx"
KOLY_MAGIC = b"koly"
DMG_ENCRYPTED_MAGICS = (b"encrcdsa", b"cdsaencr")
MAX_TOC = 16 * 1024 * 1024                  # compressed table-of-contents limit
FS_IMAGE_SUFFIXES = (".hfs", ".hfsx", ".apfs", ".img", ".fat", ".iso", ".ntfs", ".exfat")


class BudgetExceeded(Exception):
    """Decompressed data would pass the caller's byte budget."""


class TooManyEntries(BudgetExceeded):
    """More entries than the caller's member limit."""


class FormatError(Exception):
    """The bytes are not a well-formed package / image of the expected kind."""


class Truncated(FormatError):
    """L-D2: a compressed stream that ends before its end marker. `partial` is what
    it held up to the cut; the caller keeps it and reports the stream as cut."""

    def __init__(self, message: str, partial: bytes = b""):
        super().__init__(message)
        self.partial = partial


# --------------------------------------------------------------- decompression
def bounded_decompress(data: bytes, encoding: str, budget: int) -> bytes:
    """Decompress one XAR heap entry (or a whole stream) without passing `budget`."""
    enc = (encoding or "").lower()
    if not enc or "octet-stream" in enc:
        if len(data) > budget:
            raise BudgetExceeded()
        return data
    decoder: Any
    if "gzip" in enc or "zlib" in enc:
        decoder = zlib.decompressobj(zlib.MAX_WBITS | 32)                    # zlib/gzip
    elif "bzip2" in enc:
        decoder = bz2.BZ2Decompressor()
    elif "lzma" in enc or "xz" in enc:
        decoder = lzma.LZMADecompressor()
    else:
        raise FormatError(f"unknown encoding {encoding!r}")
    out = decoder.decompress(data, budget + 1)
    if len(out) > budget:
        raise BudgetExceeded()
    if not decoder.eof:                      # L-D2: the stream was cut before its end
        raise Truncated(f"{enc or 'compressed'} stream ends early", out)
    return out


def stream_decompress(data: bytes, budget: int) -> bytes:
    """A Scripts/Payload stream: gzip, pbzx (xz chunks), bzip2, xz, or plain cpio."""
    if data.startswith(PBZX_MAGIC):
        return pbzx_decompress(data, budget)
    if data[:2] == b"\x1f\x8b":
        return bounded_decompress(data, "application/x-gzip", budget)
    if data[:3] == b"BZh":
        return bounded_decompress(data, "application/x-bzip2", budget)
    if data[:6] == b"\xfd7zXZ\x00":
        return bounded_decompress(data, "application/x-xz", budget)
    if len(data) > budget:
        raise BudgetExceeded()
    return data


def pbzx_decompress(data: bytes, budget: int) -> bytes:
    """Apple's pbzx: 'pbzx', u64 flags, then chunks of (u64 flags, u64 length, data)."""
    if not data.startswith(PBZX_MAGIC) or len(data) < 12:
        raise FormatError("not a pbzx stream")
    pos, out = 12, bytearray()
    while pos + 16 <= len(data):
        _flags, length = struct.unpack(">QQ", data[pos:pos + 16])
        pos += 16
        chunk = data[pos:pos + length]
        if len(chunk) != length:
            raise FormatError("truncated pbzx chunk")
        pos += length
        try:
            part = (bounded_decompress(chunk, "xz", budget - len(out))
                    if chunk.startswith(b"\xfd7zXZ\x00") else chunk)
        except Truncated as e:
            raise Truncated("pbzx chunk ends early", bytes(out) + e.partial) from None
        out += part
        if len(out) > budget:
            raise BudgetExceeded()
    return bytes(out)


# ------------------------------------------------------------------------ cpio
@dataclass
class CpioEntry:
    name: str
    mode: int
    data: bytes

    @property
    def is_file(self) -> bool:
        return (self.mode & 0o170000) == 0o100000

    @property
    def is_link(self) -> bool:
        return (self.mode & 0o170000) == 0o120000

    @property
    def is_executable(self) -> bool:
        return self.is_file and bool(self.mode & 0o111)


def _cpio_int(field: bytes, base: int) -> int:
    # int() also accepts signs/whitespace, which are not valid unsigned CPIO
    # fields and could move the parser backwards. Keep malformed headers within
    # the parser's FormatError contract, including the NUL found by Atheris.
    digits = b"01234567" if base == 8 else b"0123456789abcdefABCDEF"
    if not field or any(byte not in digits for byte in field):
        raise FormatError("invalid cpio numeric field")
    return int(field, base)


def read_cpio(data: bytes, max_entries: int = 10_000) -> Iterator[CpioEntry]:
    """Entries of an odc ('070707', what pkgbuild writes) or newc cpio archive."""
    pos, n = 0, 0
    while pos + 6 <= len(data):
        magic = data[pos:pos + 6]
        if magic == CPIO_ODC:
            if pos + 76 > len(data):
                raise FormatError("truncated cpio header")
            h = data[pos:pos + 76]
            mode = _cpio_int(h[18:24], 8)
            namesize = _cpio_int(h[59:65], 8)
            filesize = _cpio_int(h[65:76], 8)
            name_start = pos + 76
            data_start = name_start + namesize
            nxt = data_start + filesize
        elif magic in CPIO_NEWC:
            if pos + 110 > len(data):
                raise FormatError("truncated cpio header")
            h = data[pos:pos + 110]
            mode = _cpio_int(h[14:22], 16)
            filesize = _cpio_int(h[54:62], 16)
            namesize = _cpio_int(h[94:102], 16)
            name_start = pos + 110
            data_start = (name_start + namesize + 3) & ~3
            nxt = (data_start + filesize + 3) & ~3
        else:
            raise FormatError("not a cpio archive")
        name = data[name_start:name_start + namesize].rstrip(b"\x00").decode("utf-8", "replace")
        if name == "TRAILER!!!":
            return
        if data_start + filesize > len(data):
            raise FormatError("truncated cpio member")
        n += 1
        if n > max_entries:
            raise TooManyEntries()
        yield CpioEntry(name[2:] if name.startswith("./") else name, mode,
                        data[data_start:data_start + filesize])
        pos = nxt
    # L-D2: every archive ends with a TRAILER!!! record; without it, it was cut
    raise FormatError("cpio archive ends without its trailer")


# ------------------------------------------------------------------------- XAR
@dataclass
class XarEntry:
    name: str                 # path inside the package, '/'-separated
    kind: str                 # file | directory | symlink | ...
    offset: int               # into the heap
    length: int               # stored (compressed) bytes
    size: int                 # extracted bytes
    encoding: str


def read_xar(path: Path) -> Tuple[List[XarEntry], int]:
    """Parse a XAR table of contents: (entries, absolute heap offset)."""
    if _DET is None:
        raise FormatError("defusedxml is needed to read the package's table of contents")
    with open(path, "rb") as fh:
        head = fh.read(28)
        if len(head) < 28 or head[:4] != XAR_MAGIC:
            raise FormatError("not a XAR archive")
        header_size, _version, toc_len, toc_size = struct.unpack(">HHQQ", head[4:24])
        if toc_len > MAX_TOC or toc_size > 8 * MAX_TOC:
            raise FormatError("table of contents too large")
        fh.seek(header_size)
        toc = bounded_decompress(fh.read(toc_len), "zlib", 8 * MAX_TOC)
    root = _DET.fromstring(toc)
    toc_el = root.find("toc")
    if toc_el is None:
        raise FormatError("no <toc>")
    entries: List[XarEntry] = []

    def walk(el, prefix: str) -> None:
        for f in el.findall("file"):
            name = (f.findtext("name") or "").strip()
            full = f"{prefix}{name}"
            kind = (f.findtext("type") or "file").strip()
            data = f.find("data")
            if data is not None:
                enc = data.find("encoding")
                entries.append(XarEntry(
                    full, kind,
                    _toc_int(data.findtext("offset")), _toc_int(data.findtext("length")),
                    _toc_int(data.findtext("size")),
                    enc.get("style", "") if enc is not None else ""))
            else:
                entries.append(XarEntry(full, kind, 0, 0, 0, ""))
            walk(f, full + "/")

    walk(toc_el, "")
    return entries, header_size + toc_len


def _toc_int(text: Optional[str]) -> int:
    """L-D1: a number from the table of contents; not a whole number >= 0 is a
    format error, not a ValueError or a negative read."""
    value = (text or "").strip() or "0"       # empty: 0, as before
    if not value.isdigit():
        raise FormatError(f"not a size or offset in the table of contents: {value[:20]!r}")
    return int(value)


def xar_read_entry(path: Path, heap: int, entry: XarEntry, budget: int) -> bytes:
    # L-D1: the table of contents says where an entry is; a range outside the
    # file is refused before anything is read (a read of that length could ask
    # for that much memory at once)
    if heap + entry.offset + entry.length > os.path.getsize(path):
        raise FormatError("package data outside the file")
    with open(path, "rb") as fh:
        fh.seek(heap + entry.offset)
        stored = fh.read(entry.length)
    if len(stored) != entry.length:
        raise FormatError("truncated package data")
    return bounded_decompress(stored, entry.encoding, budget)


def is_xar(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == XAR_MAGIC
    except OSError:
        return False


# ------------------------------------------------------------------------- DMG
def dmg_kind(path: Path) -> Optional[str]:
    """'udif' (koly trailer), 'encrypted', or None."""
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            head = fh.read(8)
            if head in DMG_ENCRYPTED_MAGICS:
                return "encrypted"
            if size >= 512:
                fh.seek(size - 512)
                tail = fh.read(512)
                if tail[:4] == KOLY_MAGIC:
                    return "udif"
                if tail[-8:] in DMG_ENCRYPTED_MAGICS:
                    return "encrypted"
    except OSError:
        return None
    return None


def sevenzip_tool() -> Optional[str]:
    """A 7-Zip command-line program, if one is installed."""
    for name in ("7zz", "7z", "7za"):
        found = trusted_which(name)
        if found:
            return found
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                     os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
            candidate = Path(base) / "7-Zip" / "7z.exe"
            if candidate.is_file():
                return str(candidate)
    return None


@dataclass
class ListedItem:
    path: str
    size: int
    is_dir: bool
    is_link: bool


class FaultyListing(FormatError):
    """A listing with faults, or of an archive in which 7-Zip found some. `items` are the files that it holds all
    the same: one odd entry must not hide the others (CR-101)."""

    def __init__(self, items: List[ListedItem], why: str = "7-Zip could not open the image, or found faults in it"):
        super().__init__(why)
        self.items = items


def sevenzip_list(tool: str, archive: Path, timeout: int = 60,
                  runner: Callable = subprocess.run, *, kind: str = "",
                  work_dir: Optional[Path] = None) -> List[ListedItem]:
    """`7z l -slt` parsed into items (raises FormatError if 7-Zip cannot open it, FaultyListing if it
    reports faults)."""
    if kind:
        if work_dir is None:
            raise ValueError("listing requires a private working directory")
        listing = SevenZipMember(tool, archive, None, work_dir, timeout, kind=kind)
        limit = 4 * 1024 * 1024
        try:
            output = listing.out.read(limit + 1)
        finally:
            ok = listing.close()
        if len(output) > limit:
            raise FaultyListing(_listed_items(output[:limit], strict=True)[0], "7-Zip listing exceeds the limit")
    else:
        proc = runner([tool, "l", "-slt", "-ba", "-y", "-p", str(archive)],
                      capture_output=True, timeout=timeout)
        output, ok = proc.stdout, proc.returncode == 0
    items, sound = _listed_items(output, strict=bool(kind))
    if not ok or not sound:
        raise FaultyListing(items)
    return items


def _listed_items(output: bytes, *, strict: bool) -> Tuple[List[ListedItem], bool]:
    """The files of a listing. `strict`: and whether it is sound. An entry that is not is left out."""
    items: List[ListedItem] = []
    block: dict[str, str] = {}
    sound = True
    for raw in output.decode("utf-8", "replace").splitlines() + [""]:
        line = raw.strip()
        if not line:
            attrs, size = block.get("Attributes", ""), block.get("Size", "")
            is_folder = block.get("Folder") == "+" or attrs.startswith("D")
            known = not strict or size.isdecimal() and len(size) <= 20 or is_folder and not size
            if strict and block and (not block.get("Path") or not known or len(items) >= 10_000):
                sound = False
                if len(items) >= 10_000:
                    break
            elif "Path" in block:
                items.append(ListedItem(
                    block["Path"], int(size or 0), is_folder,
                    bool(block.get("Symbolic Link")) or " -l" in attrs or attrs[:1] == "l"))
            block = {}
            continue
        key, sep, value = (raw if strict else line).partition(" = ")
        if strict and (not sep or key in block):
            sound = False                       # a name with a line break in it
        elif sep:
            block[key] = value
    return items, sound


class ProgramOutput:
    """What a program writes to its standard output. It runs in `work_dir` (an empty folder in the
    sandbox) and is killed after `timeout` seconds."""

    CHUNK = 64 * 1024
    strict = False

    def __init__(self, args: List[str], work_dir: Path, timeout: float = 120, popen: Optional[Callable] = None):
        self.proc = (popen or subprocess.Popen)(args,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, cwd=str(work_dir))
        self.out: IO[bytes] = cast(IO[bytes], self.proc.stdout)    # stdout=PIPE
        self.timed_out = False
        self._timer = threading.Timer(timeout, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self) -> None:
        self.timed_out = True
        self._kill()

    def _kill(self) -> None:
        try:
            self.proc.kill()
        except OSError:
            pass

    def chunks(self) -> Iterator[bytes]:
        return iter(lambda: self.out.read(self.CHUNK), b"")

    def close(self) -> bool:
        """Stop the process (a reader that stopped early closes the pipe); True when
        7-Zip finished normally (exit code 0, or 1 for warnings) in time."""
        self._timer.cancel()
        try:
            self.out.close()
        except OSError:
            pass
        try:
            code = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._kill()
            code = self.proc.wait()
        return (code == 0 or (code == 1 and not self.strict)) and not self.timed_out


class SevenZipMember(ProgramOutput):
    """One member's bytes from `7z e -so`: 7-Zip writes them to a pipe and never
    creates a file, so its own path and link handling is never relied on (RF-4).
    `-spd` makes the name literal (no wildcards) and `--` ends the switches, so a
    name starting with "-" is not read as one.
    The name None lists the archive, "" writes all members one after the other.

        member = SevenZipMember(tool, image, "Payload/a.pdf", work)
        try:
            for chunk in member.chunks(): ...
        finally:
            ok = member.close()
    """

    def __init__(self, tool: str, archive: Path, name: Optional[str], work_dir: Path,
                 timeout: float = 120, popen: Optional[Callable] = None, *, kind: str = ""):
        self.strict = bool(kind)
        args = [tool, "l", "-slt", "-ba"] if name is None else [tool, "e", "-so"]
        if kind:
            args.extend(["-t" + kind, "-sccUTF-8"])
        args.extend(["-y", "-p", "-spd", "-bd", "--", str(archive.absolute())])
        if name:
            args.append(name)
        super().__init__(args, work_dir, timeout, popen)


def sevenzip_read(tool: str, archive: Path, name: str, work_dir: Path, limit: int,
                  timeout: float = 120, popen: Optional[Callable] = None,
                  listed: Optional[int] = None) -> Optional[bytes]:
    """A member's bytes, or None when 7-Zip failed or it is larger than `limit`. `listed`: its size in an archive
    with faults, of which 7-Zip reports a failure for every member."""
    member = SevenZipMember(tool, archive, name, work_dir, timeout, popen)
    parts, size = [], 0
    try:
        for chunk in member.chunks():
            size += len(chunk)
            if size > limit:
                return None
            parts.append(chunk)
    finally:
        ok = member.close()
    return b"".join(parts) if ok or size == listed else None


def gzip_bytes(data: bytes) -> bytes:              # used by the package builder in tests
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()
