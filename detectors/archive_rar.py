"""What the programs that open RAR archives find in one (CR-101, CR-106).

rarfile stops where WinRAR goes on: behind a header with a wrong checksum, at a block of a kind that it does not
know, at a comment that is no text. WinRAR also finds an archive behind other data, and believes a second list of
the headers, made for quick opening, without comparing it. It writes what the list does not show: the NTFS streams
of a file, whose names could lead into any folder until version 7.13 (CVE-2025-8088). An archive can hold old
versions of a file. And 7-Zip writes a file whose size is not known, or whose rest is in a volume that is not here.

So `Look` walks the headers by the rules of UnRAR's source, and once more by those of 7-Zip where they differ. It
unpacks nothing. What rarfile does not see, or sees differently, is copied, still packed, into an archive of its
own under a number, and goes from there the way of every file, with the same limits, passwords and checks."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import struct
import zlib
from pathlib import Path
from typing import (
    Any,
    BinaryIO,
    Callable,
    Collection,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Set,
    Tuple,
)

_OLD, _NEW = b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"      # RAR 1.5 to 4; RAR 5 and later
_AHEAD = 4 * 1024 * 1024                  # so far WinRAR looks for the beginning
_BLOCKS = 200_000
_HEADERS = 64 * 1024 * 1024               # bytes of all headers; those of 200,000 files take 20 MiB
_KEYS = 200                               # each takes 0.1 s to compute
_LONG_NAME = 8192
_QUICK = 64 * 1024 * 1024
_SAME = 64 * 1024
_GOAL = 4096                              # of a link that is the content of its entry
BEGINNING = 16 * 1024 * 1024             # enough of a file whose end is not here
_CHUNK = 256 * 1024
_ENDLESS = 1 << 40
MAIN, FILE, SERVICE, LOCK, END = range(1, 6)                   # as RAR 5 counts them; 0: any other
_OLD_KINDS = {0x73: MAIN, 0x74: FILE, 0x7A: SERVICE, 0x7B: END}
_OLD_COMMENT, _OLD_SERVICE, _OLD_RECOVERY, _OLD_STREAM = 0x75, 0x77, 0x78, 0x105
_LOCATOR, _ENCRYPTION, _HASH, _VERSION, _LINK, _DATA = 1, 1, 2, 4, 5, 7   # the first one is of the main header
_FIELDS = struct.Struct("<IIBIIBBHI")     # of a RAR 4 file, behind the 7 bytes that all blocks have


class _Header(NamedTuple):
    kind: int
    flags: int
    own: bytes                            # everything behind the common fields
    extra: int                            # RAR 5: how many of the last bytes are records
    size: int                             # of the data that follow, as UnRAR counts them
    marked: int                           # the same as 7-Zip does: only a mark says that there are any
    length: int
    sound: Optional[bool]                 # does its checksum fit? None: that cannot be said


class Found(NamedTuple):
    """A file, a stream of one, or an old version."""
    name: str
    header: _Header
    last: _Header                         # of its last part, which has the checksum of the whole
    parts: Tuple[Tuple[str, int, int], ...]       # volume, place and size of the packed content
    size: Optional[int] = None            # None: it is what comes out
    plain: bool = False                   # rarfile reads it from the archive itself, if it finds it there
    hidden: bool = False                  # WinRAR does not show it as a file
    second: bool = False                  # only another way of reading the archive finds it
    unfinished: bool = False              # the rest is in a volume that is not here
    tail: int = 0                         # it began in a volume that is not here. 2: and goes on in another
    cut: bool = False                     # it has less content than it says
    encrypted: bool = False
    source: str = ""                      # it is only a copy of this file
    link: Optional[str] = None            # where a link points; "": that could not be read
    stored: bool = False                  # not compressed
    check: Optional[int] = None           # the checksum of its content (CRC-32), if there is one

    @property
    def packed(self) -> int:
        return sum(size for _, _, size in self.parts)


def _number(raw: bytes, at: int) -> Tuple[int, int]:
    """A number of RAR 5, seven bits a byte, and where it ends. UnRAR takes 0 when that is nowhere."""
    value = 0
    for shift in range(0, 64, 7):
        if at >= len(raw):
            break
        byte = raw[at]
        at += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, at
    return 0, at


def _packed(*numbers: int) -> bytes:
    out = bytearray()
    for value in numbers:
        while value > 127:
            out.append(value & 127 | 128)
            value >>= 7
        out.append(value)
    return bytes(out)


def _new_block(kind: int, body: bytes, extra: bytes = b"", size: int = 0) -> bytes:
    head = _packed(kind, bool(extra) | 2 * bool(size))
    head += (_packed(len(extra)) if extra else b"") + (_packed(size) if size else b"") + body + extra
    head = _packed(len(head)) + head
    return struct.pack("<I", zlib.crc32(head)) + head


def _old_block(kind: int, flags: int, body: bytes) -> bytes:
    head = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head


def _read_new(src: Any) -> Optional[_Header]:
    start = src.read(7)                   # the checksum, and the size in at most three bytes
    size, begin = _number(start, 4)
    if len(start) < 7 or not size or size < 7 - begin:
        return None
    head = start[4:] + src.read(size + begin - 7)
    if len(head) != size + begin - 4:
        return None
    kind, at = _number(head, begin - 4)
    flags, at = _number(head, at)
    extra = data = 0
    if flags & 1:
        extra, at = _number(head, at)
    if flags & 2:
        data, at = _number(head, at)
    if extra >= len(head) + 4:
        return None
    return _Header(kind if kind <= END else 0, flags, head[at:], extra, data, data, len(head) + 4,
                   zlib.crc32(head) == int.from_bytes(start[:4], "little"))


def _read_old(src: Any) -> Optional[_Header]:
    start = src.read(7)
    if len(start) < 7:
        return None
    checksum, number, flags, length = struct.unpack("<HBHH", start)
    own = src.read(length - 7) if length >= 7 else None
    if own is None or len(own) != length - 7:
        return None
    kind = _OLD_KINDS.get(number, 0)
    # UnRAR goes by the mark for data only in blocks that it does not know.
    mark = bool(flags & 0x8000)
    size = int.from_bytes(own[:4], "little")
    if kind in (FILE, SERVICE) and flags & 0x100:
        size |= int.from_bytes(own[25:29], "little") << 32
    marked = size * (kind == FILE or mark and kind not in (MAIN, END))
    size *= kind in (FILE, SERVICE) or number in (_OLD_SERVICE, _OLD_RECOVERY) or (
        mark and not kind and number != _OLD_COMMENT)
    sound = None                          # a comment inside a header is not in its checksum
    if kind in (FILE, SERVICE) and not flags & 8 or kind == MAIN and not flags & 2:
        sound = zlib.crc32(start[2:] + own) & 0xFFFF == checksum
    if kind == MAIN and flags & 0x80:
        kind = LOCK
    if number == _OLD_SERVICE and len(own) >= 19:
        _, sub, _, real, version, method, content, name = struct.unpack_from("<IHBIBBIH", own)
        if sub == _OLD_STREAM:            # a stream of RAR 2, written as RAR 3 does it
            words = own[19:19 + name].decode("utf-8", "replace").encode("utf-16-le")
            own = _FIELDS.pack(size, real, 2, content, 0, version, method, 3, 0) + b"STM" + words
            kind, flags = SERVICE, 0x8000
    return _Header(kind, flags, own, 0, size, marked, length, sound)


def _records(raw: bytes, service: bool = False) -> Dict[int, bytes]:
    """The records at the end of a RAR 5 header, up to the first that is none."""
    found: Dict[int, bytes] = {}
    at = 0
    while at < len(raw) - 1:
        size, begin = _number(raw, at)
        at = begin + size
        if not size or at > len(raw):
            break
        kind, body = _number(raw, begin)
        if service and kind == _DATA and at == len(raw) - 1:
            at += 1                       # RAR before 5.30 counted one byte too few
        found[kind] = raw[body:at]
    return found


def _text(raw: bytes) -> str:
    return raw.partition(b"\0")[0].decode("utf-8", "replace")


class _NewFile:
    """A file or service header of RAR 5."""
    salt = b""

    def __init__(self, header: _Header, _: Any = None) -> None:
        own = header.own
        self.what, at = _number(own, 0)
        self.real, at = _number(own, at)
        self.marks, at = _number(own, at)
        at += 4 * bool(self.what & 2)                          # when it was changed
        self.check = own[at:at + 4] if self.what & 4 else b""
        self.method, at = _number(own, at + len(self.check))
        self.system, at = _number(own, at)
        length, at = _number(own, at)
        name = own[at:at + length]
        first = len(own) - header.extra
        records = _records(own[first:], header.kind == SERVICE) if first >= at + len(name) else {}
        self.name = _text(name).rstrip("/")
        self.folder, self.solid, self.unknown = bool(self.what & 1), bool(self.method & 0x40), bool(self.what & 8)
        self.stored, self.windows = not self.method >> 7 & 7, not self.system
        self.version = 0
        if _VERSION in records:
            self.version = _number(records[_VERSION], _number(records[_VERSION], 0)[1])[0]
        self.stream = _text(records.get(_DATA, b"")) if header.kind == SERVICE and name == b"STM" else None
        self.lock = records.get(_ENCRYPTION, b"")
        self.encrypted = bool(self.lock)
        self.hash = records.get(_HASH, b"")
        self.leads, at = _number(records.get(_LINK, b""), 0)   # 1 to 3 a link, 4 a hard link, 5 a copy
        length, at = _number(records.get(_LINK, b""), _number(records.get(_LINK, b""), at)[1])
        goal = _text(records.get(_LINK, b"")[at:at + length])
        self.source = goal if self.leads in (4, 5) else ""
        self.link = goal if 1 <= self.leads <= 3 else None
        self.known = self.leads <= 5                           # to rarfile

    def readable(self) -> bool:
        """Is it encrypted in a way that is known, if it is?"""
        method, at = _number(self.lock, 0)
        flags, at = _number(self.lock, at)
        return not self.lock or not method and len(self.lock) >= at + 33 + 12 * (flags & 1)

    def pack(self, title: str, size: int, real: Optional[int], last: Any, solid: bool, source: str) -> bytes:
        check, extra = last.check if real == self.real else b"", b""
        kept = [(_ENCRYPTION, self.lock[:80])] if self.lock and self.readable() else []
        if check and len(last.hash) == 33 and not last.hash[0]:
            kept.append((_HASH, last.hash))
        if source:
            kept.append((_LINK, _packed(self.leads, 0, len(source)) + source.encode()))
        for kind, body in kept:
            extra += _packed(len(body) + 1, kind) + body
        marks, system = (self.marks, self.system) if self.stream is None else (0x20, 0)
        # Not every program unpacks a file that says its size is unknown, but all do if it says too much.
        return _new_block(FILE, _packed(4 * bool(check), _ENDLESS if real is None else real, marks) + check + _packed(
            self.method & ~0x40 | 0x40 * solid, system, len(title)) + title.encode(), extra, size)


class _OldFile:
    """The same of RAR 1.5 to 4."""
    source, lock, known = "", b"", True

    def __init__(self, header: _Header, library: Any) -> None:
        own, self.flags = header.own.ljust(_FIELDS.size, b"\0"), header.flags
        _, self.real, self.system, self.check, _, self.needs, self.method, length, self.marks = _FIELDS.unpack_from(own)
        at = _FIELDS.size + 8 * bool(self.flags & 0x100)
        self.high = own[at - 4:at] if self.flags & 0x100 else b""
        name, rest = own[at:at + length], own[at + length:]
        self.salt = b""
        if self.flags & 0x400:
            rest, self.salt = (rest[:-8], rest[-8:]) if header.kind == SERVICE else (rest[8:], rest[:8])
            self.salt = self.salt.ljust(8, b"\0")
        self.stream = None
        if header.kind == SERVICE and name == b"STM":
            self.stream = rest.decode("utf-16-le", "replace").partition("\0")[0]
        self.name, self.version = self._name(name[:_LONG_NAME], library).replace("\\", "/"), 0
        if self.flags & 0x800:
            self.name, _, number = self.name.rpartition(";")
            self.version = int(number) if number.isdecimal() and len(number) < 10 else 1
        self.folder = self.flags & 0xE0 == 0xE0 or self.needs < 20 and bool(self.marks & 0x10)
        self.solid, self.encrypted = bool(self.flags & 0x10), bool(self.flags & 4)
        self.unknown = self.real == 0xFFFFFFFF and self.high in (b"", b"\xff" * 4)
        self.real |= int.from_bytes(self.high, "little") << 32
        self.stored, self.windows = self.method == 0x30, self.system in (0, 2)
        self.link = "" if self.system == 3 and self.marks & 0xF000 == 0xA000 else None

    def _name(self, raw: bytes, library: Any) -> str:
        first, _, rest = raw.partition(b"\0")
        if self.flags & 0x200 and rest:
            coded = library.UnicodeFilename(first, rest)
            name = str(coded.decode())
            if not coded.failed:
                return name
        with_letters = first.decode("utf-8", "replace")
        return first.decode("cp1252", "replace") if "\ufffd" in with_letters else with_letters

    def readable(self) -> bool:
        return True

    def pack(self, title: str, size: int, real: Optional[int], last: Any, solid: bool, _: str) -> bytes:
        kept = self.flags & ~0x3A1B | 0x8100 | 0x10 * solid    # no comment, further times or old version
        marks, system = self.marks, self.system
        if self.stream is not None:       # that size of the dictionary means a folder
            marks, system, kept = 0x20, 2, kept & ~0xE0 | (kept & 0xE0) % 0xE0
        real = _ENDLESS if real is None else real
        return _old_block(0x74, kept, _FIELDS.pack(
            size & 0xFFFFFFFF, real & 0xFFFFFFFF, system, last.check, 0x5A21A000, self.needs, self.method, len(title),
            marks) + struct.pack("<II", size >> 32, real >> 32) + title.encode() + self.salt)


def find(src: BinaryIO) -> Tuple[int, bool]:
    """Where the archive begins in its file (-1: nowhere), and whether it is one of RAR 5."""
    src.seek(0)
    raw = src.read(len(_NEW))
    if not raw.startswith((_OLD, _NEW)):
        raw += src.read(_AHEAD)
    old, new = raw.find(_OLD), raw.find(_NEW)
    return (new, True) if new >= 0 and not 0 <= old < new else (old, False)


def _quick_copies(raw: bytes, place: int) -> Iterator[Tuple[int, bytes]]:
    """The copies of headers for quick opening, each with the place of the header that it stands for."""
    at = 0
    while at < len(raw):
        size, begin = _number(raw, at + 4)
        end = begin + size
        if not size or end > len(raw) or zlib.crc32(raw[at + 4:end]) != int.from_bytes(raw[at:at + 4], "little"):
            return
        back, here = _number(raw, _number(raw, begin)[1])
        size, here = _number(raw, here)
        yield (place - back) % (1 << 64), raw[here:here + size]
        at = end


class _Quick:
    """The archive as WinRAR reads it with such copies: what lies completely inside the next one comes from there."""

    def __init__(self, src: BinaryIO, copies: Iterator[Tuple[int, bytes]]) -> None:
        self.src, self.copies, self.at, self.place, self.copy = src, copies, 0, 0, b""

    def seek(self, at: int) -> None:
        self.at = at

    def read(self, size: int) -> bytes:
        while self.place + len(self.copy) <= self.at:
            following = next(self.copies, None)
            if following is None:
                break
            self.place, self.copy = following
        begin = self.at - self.place
        if 0 <= begin <= len(self.copy) - size:
            raw = self.copy[begin:begin + size]
        else:
            self.src.seek(self.at)
            raw = self.src.read(size)
        self.at += len(raw)
        return raw


class Look:
    """An archive with the volumes that follow it. `library` is rarfile, for what it does as well: old
    spellings of names, the name of the next volume and, with a password, encrypted headers."""

    def __init__(self, path: Path, library: Any, password: Optional[str] = None) -> None:
        self.volumes: List[str] = []
        self.found: List[Found] = []
        self.concealed: List[str] = []    # files and folders with Windows' mark for hidden ones
        self.new = False
        self.solid = False
        self.locked = False               # its names are encrypted, and the password is not known
        self.later = False                # its first file began in an earlier volume
        self.after = 0                    # where the last block of the first volume ends
        self.sound = True                 # nothing in it is damaged or missing
        self.safe = True                  # rarfile reads it without going astray
        self._library, self._password = library, password
        self._blocks, self._room, self._keys = _BLOCKS, _HEADERS, _KEYS
        self._streams: Set[Tuple[Any, ...]] = set()
        self._owner = ""
        self._volumes = self._numbered = False                 # what the main header says
        following = str(path)
        while following:
            self.volumes.append(following)
            following = self._volume(following)

    def _file(self, header: _Header) -> Any:
        return (_NewFile if self.new else _OldFile)(header, self._library)

    def _volume(self, volume: str) -> str:
        """Read one, and name the next if there is one."""
        with open(volume, "rb") as src:
            start, new = find(src)
            if start < 0 or len(self.volumes) > 1 and new != self.new:
                self.sound = self.safe = False
                return ""
            self.new, self.safe = new, self.safe and not start
            begin, end = start + len(_NEW if new else _OLD), os.fstat(src.fileno()).st_size
            unlock = None
            if self._password is not None:
                parser = self._library.RarFile(volume, errors="stop", part_only=True)._file_parser
                parser.setpassword(self._password)
                unlock = parser._decrypt_header
            main: Optional[Tuple[int, _Header, int]] = None
            seen: Dict[int, _Header] = {}
            more = promised = differ = False
            for at, header, data in self._walk(src, begin, end, unlock):
                seen[at] = header
                self.after = data + header.size if len(self.volumes) == 1 else self.after
                differ = differ or header.marked != header.size
                if header.kind in (FILE, SERVICE):
                    more = self._note(volume, header, data, end) or more
                elif header.kind == END:
                    promised = bool((_number(header.own, 0)[0] if new else header.flags) & 1)
                elif header.kind == MAIN:
                    self._main(header)
                    main = main or (at, header, data + header.size)
            if new and main and not self.locked and unlock is None:
                self._second_list(src, volume, end, main, seen)
            if differ:
                self._second(volume, self._walk(src, begin, end, unlock, by_mark=True), end, seen)
        if not (more or promised) or self.later:               # what follows a later volume belongs to the first one
            return ""
        with contextlib.suppress(Exception):                   # a name without a number has no successor
            following = str((self._library._next_newvol if self._numbered else self._library._next_oldvol)(volume))
            if os.path.isfile(following) and following not in self.volumes:
                return following
        self.sound = self.sound and (not promised or any(one.unfinished for one in self.found))
        return ""

    def _main(self, header: _Header) -> None:
        flags, at = _number(header.own, 0) if self.new else (header.flags, 0)
        self._volumes, self._numbered = bool(flags & 1), self.new or bool(flags & 0x10)
        self.solid = self.solid or bool(flags & (4 if self.new else 8))
        if len(self.volumes) == 1:
            number = _number(header.own, at)[0] if self.new and flags & 2 else 0
            self.later = self.later or number > 0 or not self.new and flags & 0x111 == 0x11

    def _walk(self, src: Any, at: int, end: int, unlock: Optional[Callable[[Any], Any]] = None,
              by_mark: bool = False) -> Iterator[Tuple[int, _Header, int]]:
        """Each block with its place and the place of its data."""
        read, locked, proved, last_key = _read_new if self.new else _read_old, False, False, b""
        while at < end:
            if not self._blocks or not self._keys or self._room < 0:
                self.sound = self.safe = False
                return
            self._blocks -= 1
            src.seek(at)
            header = None
            if locked and unlock:
                if not self.new:
                    key = src.read(8)
                    self._keys -= key != last_key
                    last_key = key
                    src.seek(at)
                try:
                    header = read(unlock(src))
                except Exception:         # rarfile and the library for the ciphers have errors of their own
                    header = None
                if header is None or header.sound is False:
                    self.sound = self.sound and not proved
                    self.locked = not proved
                    return
                proved = proved or bool(header.sound)
                self.locked = not proved
            else:
                header = read(src)
            if header is None:
                # In the number at its place rarfile searches for an end, byte by byte.
                self.sound, self.safe = False, self.safe and not self.new
                return
            self._room -= header.length
            data = src.tell() if locked else at + header.length
            self.sound = self.sound and header.sound is not False
            yield at, header, data
            if header.kind == END:
                return
            if header.kind == LOCK:
                self.locked, locked = True, True
                if unlock is None:
                    return
            size = header.marked if by_mark else header.size
            size -= (1 << 64) * (size >> 63 & 1)               # UnRAR counts with a sign
            if data + size <= at:
                self.sound = False
                return
            at = data + size
        self.sound = self.sound and at == end and not self.new

    def _second(self, volume: str, blocks: Iterator[Tuple[int, _Header, int]], end: int,
                seen: Dict[int, _Header]) -> None:
        """Another way of reading the archive: keep what only that one finds."""
        for at, header, data in blocks:
            if header.kind in (FILE, SERVICE):
                self._note(volume, header, data, end, second=True, known=header == seen.get(at))

    def _second_list(self, src: BinaryIO, volume: str, end: int, main: Tuple[int, _Header, int],
                     seen: Dict[int, _Header]) -> None:
        """WinRAR takes the headers from the list for quick opening, if there is one, and never compares them."""
        begin, header, following = main
        locator = _records(header.own[max(0, len(header.own) - header.extra):] if header.extra else b"").get(
            _LOCATOR, b"")
        flags, here = _number(locator, 0)
        offset = _number(locator, here)[0] if flags & 1 else 0
        at = (begin + offset) % (1 << 64)
        if not offset or at >= end:
            return
        src.seek(at)
        head = _read_new(src)
        if head is None or head.kind != SERVICE or _NewFile(head).name != "QO":
            return
        src.seek(at + head.length)
        size = _NewFile(head).real
        raw = src.read(min(size, _QUICK))
        for n, (place, copy) in enumerate(_quick_copies(raw, at)):
            if n >= _BLOCKS or size > _QUICK:
                self.sound = False
                return
            src.seek(min(place, end))
            if src.read(len(copy)) != copy:
                break
        else:
            return
        self._second(volume, self._walk(_Quick(src, _quick_copies(raw, at)), following, end), end, seen)

    def _note(self, volume: str, header: _Header, data: int, end: int, second: bool = False,
              known: bool = False) -> bool:
        """Keep a file, or a stream of the one before it. True: it goes on in another volume."""
        file = self._file(header)
        before, after = (8, 16) if self.new else (1, 2)
        goes_on = bool(header.flags & after)
        here = max(0, min(header.size, end - data))
        if header.kind == FILE:
            self.solid = self.solid or file.solid
            self.safe = self.safe and len(header.own) < _LONG_NAME
            self._owner = f"./{file.name}" if len(file.name) == 1 else file.name      # not a drive, as in UnRAR
            name = f"[VER]/{file.version}/{file.name}" if file.version else file.name
            if file.windows and file.marks & 2:
                self.concealed.append(name)
        elif file.stream is None:
            return False
        else:
            stream = file.stream if file.stream.startswith(":") else f":{file.stream}"
            name = self._owner + (stream[:-6] if stream.upper().endswith(":$DATA") else stream)
        if known or file.folder and header.kind == FILE:
            return goes_on
        one = Found(name, header, header, ((volume, data, here),), None, not second and header.kind == FILE
                    and file.known and not file.version, file.stream is not None or bool(file.version), second, goes_on,
                    0, header.size > here, file.encrypted, file.source, file.link)
        if header.flags & before:
            last = self.found[-1] if self.found else None
            if last and last.unfinished and last.name == name:
                self.found.pop()
                one = one._replace(header=last.header, parts=last.parts + one.parts, plain=last.plain)
            elif not self._volumes:
                one = one._replace(unfinished=True)
            elif len(self.volumes) == 1:
                self.later = True
                one = one._replace(unfinished=True, tail=1 + goes_on)
            else:
                self.sound = False
                return goes_on
        if file.stream is not None and not goes_on and here <= _SAME and not self._first(file, one):
            return goes_on
        if file.source and here:          # some programs write its own content, others that of the source
            self.found.append(one._replace(size=file.real))
            one = one._replace(second=True, plain=False, source="")
        self.found.append(self._judge(file, one))
        return goes_on

    @staticmethod
    def _judge(file: Any, one: Found) -> Found:
        """What comes out of it, and can rarfile read that by itself?"""
        whole = not one.unfinished and not one.cut
        size = file.real if whole and not file.unknown else None
        cut, link = one.cut, one.link
        if file.stored and not one.source:
            cut = cut or size is not None and size > one.packed
            size = one.packed if size is None else min(size, one.packed)
            if link == "" and not one.encrypted and one.packed <= _GOAL:
                link = _content(one.parts[0], _GOAL).decode("utf-8", "replace")
        check = int.from_bytes(file.check, "little") if isinstance(file.check, bytes) and file.check else file.check
        return one._replace(size=size, cut=cut, link=link, plain=one.plain and whole and size == file.real,
                            stored=file.stored, check=None if check == b"" else check)

    def _first(self, file: Any, one: Found) -> bool:
        """Every downloaded file has the same small note beside it. One of them is enough."""
        content = hashlib.sha256(_content(one.parts[0], _SAME)).digest()
        key = file.stream, file.real, file.method, file.lock or file.salt, content
        if key in self._streams:
            return False
        self._streams.add(key)
        return True

    def write(self, target: Path, wanted: Collection[int], limit: int) -> None:
        """Pack these files, each under its number, into an archive of `limit` bytes that every program reads.
        What does not fit is only named, and of one whose end is not here the beginning is enough."""
        numbers = {one.name: n for n, one in enumerate(self.found) if one.name and not one.source}
        chosen = set(wanted) | {numbers[self.found[n].source] for n in wanted if self.found[n].source in numbers}
        if self.solid:                    # each file needs those before it
            chosen |= {n for n, one in enumerate(self.found[:max(chosen, default=0)])
                       if one.header.kind == FILE and not one.second}
        with open(target, "wb") as out:
            out.write(_NEW + _new_block(MAIN, _packed(4 * self.solid)) if self.new
                      else _OLD + _old_block(0x73, 8 * self.solid, bytes(6)))
            for n in sorted(chosen, key=lambda n: (self.found[n].header.kind, self.found[n].second, n)):
                one = self.found[n]
                file, size, real = self._file(one.header), one.packed, one.size
                if one.unfinished:
                    size = min(size, BEGINNING)
                    real = None if real is None else min(real, size)
                if one.tail and not file.stored and not file.unknown:
                    real = file.real
                if not file.readable() or out.tell() + size > limit:
                    size = 0
                chain = self.solid and file.solid and one.header.kind == FILE and not one.second
                out.write(file.pack(str(n), size, real, self._file(one.last), chain, str(numbers.get(one.source, ""))))
                for volume, at, part in one.parts:
                    out.writelines(pieces([(volume, at, min(part, size))]))
                    size -= min(part, size)
            out.write(_new_block(END, b"\0") if self.new else _old_block(0x7B, 0x4000, b""))


def _content(part: Tuple[str, int, int], limit: int) -> bytes:
    with open(part[0], "rb") as src:
        src.seek(part[1])
        return src.read(min(part[2], limit))


def bsdtar(library: Any, other: Any = None) -> Any:
    """How to unpack with bsdtar, which is on every Mac. The library's own command has "--" where bsdtar expects
    the archive, so it never read one, and bsdtar takes the name of a file for a pattern. It knows no passwords:
    what has one is left to the `other` program."""
    setup = library.ToolSetup(library.BSDTAR_CONFIG)

    def command(password: Optional[str], archive: Any, name: Optional[str] = None) -> List[str]:
        if password is not None:
            if other is None:
                raise library.RarCannotExec("bsdtar does not support passwords")
            return list(other.open_cmdline(password, archive, name))
        wanted = [re.sub(r"[\\*?\[\]]", r"\\\g<0>", name)] if name else []
        return [library.BSDTAR_TOOL, "-x", "--to-stdout", "-f", str(archive), "--", *wanted]
    setup.open_cmdline = command
    return setup


def pieces(parts: Iterable[Tuple[str, int, int]]) -> Iterator[bytes]:
    """The packed content of a file."""
    for volume, at, size in parts:
        with open(volume, "rb") as src:
            src.seek(at)
            while size:
                piece = src.read(min(size, _CHUNK))
                if not piece:
                    break
                yield piece
                size -= len(piece)
