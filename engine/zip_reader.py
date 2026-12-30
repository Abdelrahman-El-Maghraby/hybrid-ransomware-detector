"""One reader for every ZIP file (CR-98): what the programs that open a file can find in it.

A ZIP file says almost everything twice. Each member has a header in front of its data, and an entry
in the directory behind the last one. Python's zipfile refuses a file whose two halves disagree.
7-Zip, bsdtar, unzip and macOS go by one half or the other and unpack the program all the same, so a
few changed bytes hid a whole archive or the macros of a document.

An ordinary file is still left to zipfile. From any other one, every member that a header or an entry
names is listed, under each of its names, and zipfile gets a directory without contradictions. The
file itself is only read, and nothing is written to the disk. The two halves can also agree on
something that the data disprove: "stored" for packed data, "encrypted" for plain ones.

Nor are the sizes and the checksum of a member a reason to refuse it: its content is given back up to
the first byte that cannot be unpacked, and the member counts as damaged.
"""

from __future__ import annotations

import bz2
import contextlib
import io
import lzma
import posixpath
import re
import struct
import unicodedata
import zipfile
import zlib
from bisect import bisect_right
from pathlib import Path
from typing import IO, Any, BinaryIO, Callable, Dict, Iterator, List, NamedTuple, Optional, Set, Tuple, Union

PathLike = Union[str, Path]
_HEADER, _ENTRY, _END = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"
_WIDE_END, _WIDE_LOCATOR = b"PK\x06\x06", b"PK\x06\x07"
_MARKS = re.compile(rb"PK(?:\x03\x04|\x01\x02|\x05\x06)")
_HEADERS = re.compile(rb"PK\x03\x04")
_DESCRIPTORS = re.compile(rb"PK\x07\x08")
_NAME_PARTS = re.compile(r"([./\\])")
_LOST = re.compile(r"[^ -~]|[?_]|#[UL][0-9a-f]{4}")      # stands for a letter that a character set does not have
_NOT_GIVEN = 0xFFFFFFFF             # "see the ZIP64 field"
_BLOCK = 1 << 20
_TAIL = 65_557                      # the end record and the longest comment
_DESCRIPTOR = 24                    # behind a member: its checksum and its sizes once more
_MAX_NAME = 1024                    # the last characters of a name
_MAX_DIRECTORY = 64 << 20
_MAX_MARKS = 65_536                 # where a header may begin
_MAX_CHECKED = 256 << 20            # read and unpacked only to see where the data of a member end
_ROOM = 8 << 20                     # for the records of a contradictory file: about 40,000 of each kind
_RECORD = 200                       # what each of them takes besides its name
_LOOK = 8                           # and one that is not kept
_READ_LIMIT = 32 << 20
_COPIES = 8                         # members of the same name that are read
_WORK = 1 << 30                     # one open file: read and unpacked, besides 256 times its size
# Stored, deflated, Deflate64, bzip2, LZMA, Zstandard, XZ, PPMd and WinZip's AES.
_METHODS = frozenset({0, 8, 9, 12, 14, 93, 95, 98, 99})
_UNPACKED_HERE = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA})
# No more than a few MiB can come out of so many packed bytes.
_PIECES = {zipfile.ZIP_STORED: 1 << 16, zipfile.ZIP_DEFLATED: 4096, zipfile.ZIP_BZIP2: 256, zipfile.ZIP_LZMA: 256}
_DAMAGE = (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, struct.error)


class _Source:
    """The bytes of the file. It is not mapped into memory: another program can shorten it."""

    def __init__(self, source: Union[PathLike, bytes]) -> None:
        self.file: BinaryIO = io.BytesIO(source) if isinstance(source, bytes) else open(source, "rb")
        self.size = self.file.seek(0, io.SEEK_END)
        self.left = _MAX_CHECKED        # what may still be read and unpacked only to check it

    def read(self, at: int, count: int) -> bytes:
        if not 0 <= at < self.size or count <= 0:
            return b""
        self.file.seek(at)
        return self.file.read(count)

    def marks(self, start: int, pattern: Any = _MARKS) -> Iterator[Tuple[int, bytes]]:
        """Where a header, an entry or an end record seems to begin."""
        count = 64
        while start < self.size:
            for mark in pattern.finditer(self.read(start, count + 3)):
                yield start + mark.start(), mark.group()
            start += count
            count = min(count * 4, _BLOCK)

    def ends(self) -> List[int]:
        """Where an end record seems to begin, as far as a program looks for it."""
        return [at for at, kind in self.marks(max(0, self.size - _TAIL)) if kind == _END]

    def deflated(self, start: int, stop: int) -> Optional[Tuple[int, int]]:
        """(where deflated data end that begin at `start`, the checksum of what comes out of them), or
        None if they do not end before `stop`."""
        tool, at, crc, count = zlib.decompressobj(-15), start, 0, 256
        with contextlib.suppress(zlib.error):
            while not tool.eof and self.left > 0:
                piece = tool.unconsumed_tail
                if not piece:
                    piece = self.read(at, min(count, stop - at))
                    at += len(piece)
                    self.left -= len(piece)
                    count = min(count * 16, 1 << 16)
                out = tool.decompress(piece, _BLOCK)
                self.left -= len(out)
                crc = zlib.crc32(out, crc)
                if not (piece or out):
                    break
        return (at - len(tool.unused_data), crc) if tool.eof else None

    def streamed(self, start: int) -> int:
        """Where stored data end whose size stands behind them, as programs write it that send a file
        at once: at the first place that looks like it, or at the end of the file."""
        stop = self.size
        for at, _ in self.marks(start, _DESCRIPTORS) if self.left > 0 else ():
            if self.read(at + 8, 4) == struct.pack("<I", (at - start) & 0xFFFFFFFF):
                stop = at
                break
        self.left -= stop - start
        return stop

    def checksum(self, start: int, stop: int) -> int:
        crc = 0
        while start < stop and self.left > 0:
            piece = self.read(start, min(_BLOCK, stop - start))
            if not piece:
                break
            crc = zlib.crc32(piece, crc)
            start += len(piece)
            self.left -= len(piece)
        return crc


class _Extra(NamedTuple):
    """What the extra field of a record says. Of several values of one kind a program takes the first
    or the last one, and some skip a name that does not belong to the name of the record."""
    size: int = 0
    wide: Tuple[bytes, ...] = ()    # ZIP64: the sizes and the offset
    names: Tuple[str, ...] = ()     # all names of the record, if it has one in Unicode
    aes: bytes = b""


class _Record(NamedTuple):
    """The header in front of a member, or its entry in the directory."""
    at: int
    stop: int                       # behind a header, the data of the member begin here
    made: int
    flags: int
    method: int
    stamp: int                      # time and date
    crc: int
    packed: int
    size: int
    attributes: int
    offset: int                     # of the header, as the entry gives it
    name: bytes
    extra: _Extra


class _Member(NamedTuple):
    """A member of an ordinary file."""
    at: int
    start: int                      # of its data
    stop: int
    method: int
    flags: int


class _End(NamedTuple):
    """An end record, or the ZIP64 record that belongs to it."""
    begin: int                      # the directory has to end here ...
    stop: int                       # ... and the file here
    size: int                       # of the directory
    start: int

    @property
    def base(self) -> int:
        """How many bytes stand in front of the first member."""
        return self.begin - self.size - self.start


class _Way(NamedTuple):
    """One way to read one member."""
    name: str
    start: int
    made: int
    flags: int
    method: int
    stamp: int
    crc: int
    packed: int
    size: int
    attributes: int
    extra: bytes


def _name(raw: bytes, marked: int) -> str:
    """macOS and Java write and read names in UTF-8, marked or not. Other programs take the letters
    of DOS for a name that is not marked."""
    raw = raw.partition(b"\0")[0][-4 * _MAX_NAME:]
    try:
        return raw.decode("utf-8")[-_MAX_NAME:]
    except UnicodeDecodeError:
        return raw.decode("utf-8" if marked else "cp437", "replace")[-_MAX_NAME:]


def _same_name(name: str, plain: str) -> bool:
    """Is `plain` this name without its Arabic, Greek or accented letters? No other letter may stand
    in its ending: that decides what the file is."""
    one, two = _NAME_PARTS.split(name), _NAME_PARTS.split(plain)
    return len(one) == len(two) and all(a == b or (not a.isascii() and (_LOST.search(b) or (
        n < len(one) - 1 and unicodedata.normalize("NFKD", a).encode("ascii", "ignore").decode() == b)))
        for n, (a, b) in enumerate(zip(one, two)))


def _extra(raw: bytes, name: bytes, marked: int) -> _Extra:
    if not raw:
        return _Extra()
    wide: List[bytes] = []
    names: List[bytes] = []
    fitting: List[bytes] = []
    aes, at, fits = b"", 0, b"\1" + struct.pack("<I", zlib.crc32(name))
    while at + 4 <= len(raw):
        kind, size = struct.unpack_from("<2H", raw, at)
        value = raw[at + 4:at + 4 + size]
        at += 4 + size
        if kind == 1:
            wide.append(value)
        elif kind == 0x7075 and value[5:]:
            names.append(value[5:])
            if value.startswith(fits):
                fitting.append(value[5:])
        elif kind == 0x9901 and size == len(value) == 7:
            aes = aes or struct.pack("<2H", kind, size) + value
    found = [_name(name, marked)] if names else []
    for value in dict.fromkeys(names[:1] + fitting[:1] + fitting[-1:] + names[-1:]):
        other = _name(value, 1)
        if found and _same_name(other, found[0]):
            del found[0]                # WinZip and Info-ZIP write both for a name with other letters
        found.append(other)
    return _Extra(len(raw), tuple(wide[:1] + wide[1:][-1:]), tuple(found), aes)


def _names(record: _Record) -> Tuple[str, ...]:
    """The name, and those in Unicode fields, which some programs take instead."""
    return record.extra.names or (_name(record.name, record.flags & 0x800),)


def _record(data: _Source, at: int, kind: bytes) -> Optional[_Record]:
    raw = data.read(at, 46 if kind == _ENTRY else 30)
    made = attributes = offset = comment = 0
    if not raw.startswith(kind):
        return None
    if kind == _ENTRY and len(raw) == 46:
        (made, _, flags, method, stamp, crc, packed, size, n, m, comment, _, _, attributes,
         offset) = struct.unpack("<4H4I5H2I", raw[4:])
    elif kind == _HEADER and len(raw) == 30:
        _, flags, method, stamp, crc, packed, size, n, m = struct.unpack("<3H4I2H", raw[4:])
    else:
        return None
    rest = data.read(at + len(raw), n + m) if at + len(raw) + n + m <= data.size else b""
    if len(rest) < n + m:
        return None
    extra = _extra(rest[n:], rest[:n], flags & 0x800)
    if _NOT_GIVEN in (size, packed, offset):
        wide = extra.wide[0] if extra.wide else b""
        numbers = []
        for number in (size, packed, offset):
            if number == _NOT_GIVEN and len(wide) >= 8:
                number, wide = int.from_bytes(wide[:8], "little"), wide[8:]
            numbers.append(number)
        size, packed, offset = numbers
    return _Record(at, at + len(raw) + n + m + comment, made, flags, method, stamp, crc, packed, size,
                   attributes, offset, rest[:n], extra)


def _ends(data: _Source, at: int) -> List[_End]:
    """What the end record says, and then what the ZIP64 record in front of it says. Windows also
    opens a file whose last two bytes are missing, the length of the comment (GootLoader, 2026)."""
    raw = data.read(at, 22)
    if len(raw) < 20:
        return []
    size, start, comment = struct.unpack("<2IH", raw[12:].ljust(10, b"\0"))
    found = [_End(at, at + 22 + comment, size, start)]
    wide = data.read(at - 76, 76)
    if wide.startswith(_WIDE_END) and wide[56:60] == _WIDE_LOCATOR:
        size, start = struct.unpack("<2Q", wide[40:56])
        found.append(_End(at - 76, at + 22 + comment, size, start))
    return found


def _wide_sizes(record: _Record) -> List[int]:
    """The sizes in the ZIP64 fields of a record that has more than one of them."""
    return [int.from_bytes(value[at:at + 8], "little") for value in record.extra.wide for at in (0, 8)
            ] if len(record.extra.wide) > 1 else []


def _likely(header: Optional[_Record]) -> bool:
    """Four bytes in packed data can look like a header; the rest of it hardly can."""
    return header is not None and header.method in _METHODS and bool(header.name)


def _likely_at(data: _Source, at: int) -> bool:
    raw = data.read(at, 30).ljust(30, b"\0")
    name, extra = struct.unpack("<2H", raw[26:])
    return raw[8] in _METHODS and not raw[9] and name > 0 and at + 30 + name + extra <= data.size


def _in_truth(data: _Source, said: Union[_Record, _Way], start: int) -> Optional[Tuple[int, int]]:
    """(the method, where the data end) of a member that is called stored and is packed (CVE-2026-0866),
    or that is called encrypted and is not; None if the data do not disprove what is `said`."""
    stop, locked = min(start + said.packed, data.size), said.flags & 1
    if said.method not in ((zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) if locked else (zipfile.ZIP_STORED,)):
        return None
    found = data.deflated(start, stop)
    if found and (stop == found[0] or said.crc == found[1] if locked else data.checksum(start, stop) != said.crc):
        return zipfile.ZIP_DEFLATED, found[0]
    if locked and said.packed == said.size and data.checksum(start, stop) == said.crc:
        return zipfile.ZIP_STORED, stop
    return None


# ----------------------------------------------------------------------- an ordinary file
def _agree(entry: _Record, header: _Record) -> bool:
    late = (0, _NOT_GIVEN) if header.flags & 8 else ()          # the sizes stand behind the data
    return (entry.name == header.name and entry.name[:1] not in (b"", b"\0") and entry.method == header.method
            and not (entry.flags | header.flags) & 0x2060
            and not (entry.flags ^ header.flags) & (1 if entry.name.isascii() else 0x801)
            and not (entry.extra.wide[1:] or header.extra.wide[1:])
            and (not (entry.extra.names or header.extra.names)
                 or (len(_names(entry)) == 1 and _names(entry) == _names(header)))
            and (header.packed == entry.packed or header.packed in late)
            and (header.size == entry.size or header.size in late)
            and (entry.method != zipfile.ZIP_STORED or bool(entry.flags & 1) or entry.packed == entry.size))


def _directory(data: _Source, end: _End) -> Optional[List[_Record]]:
    """The entries in the order of their members, if they fill the directory exactly."""
    found: List[_Record] = []
    at = end.begin - end.size
    while at < end.begin:
        entry = _record(data, at, _ENTRY)
        if entry is None:
            return None
        found.append(entry)
        at = entry.stop
    return sorted(found, key=lambda entry: entry.offset) if at == end.begin else None


def _holders(data: _Source, members: List[_Member]) -> Optional[Set[int]]:
    """The members in whose data the header of another one stands: an archive in the archive. That can
    be read there if the member is stored, or was packed although it could not get any smaller.
    None: a header stands in some other place."""
    places = [member.at for member in members]
    known, at, looked_at = set(places), 0, 0
    found: Set[int] = set()
    while True:
        for place, _ in data.marks(at, _HEADERS):
            if place not in known:
                looked_at += 1
                if looked_at > _MAX_MARKS or _likely_at(data, place):
                    break
        else:
            return found
        n = bisect_right(places, place) - 1
        if n < 0 or place >= members[n].stop or members[n].flags & 1 or not (
                members[n].method == zipfile.ZIP_DEFLATED or members[n].method == zipfile.ZIP_STORED
                and (not members[n].flags & 8 or data.streamed(members[n].start) == members[n].stop)):
            return None
        found.add(n)
        at = members[n].stop


def _ordinary(data: _Source) -> bool:
    """Does every program read this file in the same way? The end record at the end, the directory
    right before it, and the members one after the other, each with the header that its entry
    describes. Other data in front of the first member, between two of them or behind the end change
    nothing, as long as no header stands in them."""
    ends = [end for at in data.ends()[-1:] for end in _ends(data, at)]
    if not ends:
        return False
    first, end = ends[0], ends[-1]
    if (end.stop > data.size or end.base < 0 or end.size > _MAX_DIRECTORY
            or first.size not in (end.size, _NOT_GIVEN) or first.start not in (end.start, _NOT_GIVEN)
            or (len(ends) == 1 and data.read(first.begin - 20, 4) == _WIDE_LOCATOR)):
        return False
    entries = _directory(data, end)
    if entries is None:
        return False
    if end.base and (data.read(end.start, 4) == _ENTRY
                     or any(data.read(entry.offset, 4) == _HEADER for entry in entries)):
        return False                                            # for a program that does not add the base
    members: List[_Member] = []
    for entry in entries:
        header = _record(data, end.base + entry.offset, _HEADER)
        if header is None or not _agree(entry, header) or (members and header.at < members[-1].stop):
            return False
        if (entry.method == zipfile.ZIP_STORED or entry.flags & 1) and _in_truth(data, entry, header.stop):
            return False
        members.append(_Member(header.at, header.stop, header.stop + entry.packed, entry.method, header.flags))
    if members and end.base + end.start < members[-1].stop:
        return False
    holders = _holders(data, members) if data.left > 0 else None
    if holders is None:
        return False
    # A program that goes by the packed data alone must not get into such a member from one before it.
    # That is looked at as far as it can be; so much is never unpacked of one archive anyway.
    for n, member in enumerate(members[:max(holders, default=-1) + 1]):
        if member.method == zipfile.ZIP_DEFLATED and not member.flags & 1:
            found = data.deflated(member.start, member.stop)
            if data.left <= 0:
                break
            if not found or (n in holders and found[0] != member.stop):
                return False
    return True


# ----------------------------------------------------------------------- any other file
class _Search:
    """The records of a contradictory file: first the directories that an end record names, then the
    members one after the other, and at last everything else that looks like a record. A file can
    hold any number of them, and `more` says that not all were kept. `first`: the names that matter
    most. `listed`: an end record leads to a directory. `cut`: none does, or there are more records
    behind the end of the file that it names."""

    def __init__(self, data: _Source, first: Callable[[str], bool]) -> None:
        self.data, self.first = data, first
        self.entries: Dict[int, _Record] = {}
        self.headers: Dict[int, _Record] = {}
        self.places: List[int] = []
        self.bases = [0]
        self.more = False
        self.last = data.size           # where the file ends for the last end record with a directory
        self.room = _ROOM
        self._directories()
        self.listed = bool(self.entries)
        self.room = _ROOM
        self._sequence()
        self._others()
        self.cut = not self.listed or any(at >= self.last for at in self.places
                                          if at in self.entries or _likely(self.headers.get(at)))

    def _look(self, at: int, kind: bytes, least: int = 0) -> Optional[_Record]:
        known = self.entries if kind == _ENTRY else self.headers
        if at in known:
            return known[at]
        self.more = self.more or self.room < 0
        if self.room < least:
            return None
        record = _record(self.data, at, kind) if kind != _END else None
        length = len(record.name) + record.extra.size if record else 0
        if self.room < 0 and not (record and any(map(self.first, _names(record)))):
            self.room -= _LOOK + length // 8
            return record
        self.room -= _RECORD + length
        if record:
            known[at] = record
        return record

    def _directories(self) -> None:
        """Most programs take the last end record, some the last one that looks right to them. They
        show all of the directory, so it is followed to its end for the names that matter."""
        passed: Set[int] = set()        # some of the places from which the rest was seen already
        for end in (end for at in reversed(self.data.ends()[-256:]) for end in _ends(self.data, at)):
            for at in (end.start, end.begin - end.size):
                if len(self.bases) > 8 or self.data.read(at, 4) != _ENTRY:
                    continue
                if not self.entries:
                    self.last = end.stop
                if end.base not in self.bases:
                    self.bases.append(end.base)
                while at not in self.entries and at not in passed:
                    entry = self._look(at, _ENTRY, -_ROOM)
                    if entry is None:
                        break
                    if self.room < 0 and at % 64 == 0:
                        passed.add(at)
                    at = entry.stop

    def _sequence(self) -> None:
        """What a program finds that begins with the first header and goes on behind the data of
        each member, wherever these really end."""
        at, self.data.left = 0, _MAX_CHECKED
        while self.room >= -_ROOM:
            header = None
            for place, kind in self.data.marks(at, _HEADERS):
                header = self._look(place, kind, -_ROOM)
                if _likely(header) or self.room < -_ROOM:
                    break
            if header is None or not _likely(header):
                return
            at = header.stop
            if header.method == zipfile.ZIP_DEFLATED and not header.flags & 1 and self.data.left > 0:
                at = (self.data.deflated(at, self.data.size) or (at,))[0]
            elif header.packed == 0 and header.flags & 8:
                at = self.data.streamed(at)
            elif at + header.packed <= self.data.size:
                at += header.packed

    def _others(self) -> None:
        for at, kind in self.data.marks(0):
            if self.room < 0:
                self.more = True
                break
            self.places.append(at)
            self._look(at, kind)

    def _headers_of(self, entry: _Record) -> List[_Record]:
        """The headers that programs go to from this entry."""
        found = []
        for at in (base + entry.offset for base in self.bases):
            header = self.headers.get(at)
            if header is None and self.more and self.data.read(at, 4) == _HEADER:
                header = self._look(at, _HEADER)
            if header:
                found.append(header)
        return [header for header in found if header.name == entry.name] or found

    def _pairs(self) -> List[Tuple[Optional[_Record], List[Optional[_Record]]]]:
        """Each entry with its headers, and the headers that no entry leads to."""
        named: Dict[bytes, List[_Record]] = {}
        for header in reversed(list(self.headers.values())):
            named.setdefault(header.name, []).append(header)
        self.room = _ROOM
        pairs: List[Tuple[Optional[_Record], List[Optional[_Record]]]] = []
        listed: Set[int] = set()
        entries = list(self.entries.values())
        if self.more:                   # not every header was kept
            entries.sort(key=lambda entry: not any(map(self.first, _names(entry))))
        for entry in entries:
            there = self._headers_of(entry)
            if not there and named.get(entry.name):
                there = [named[entry.name].pop()]
            listed.update(header.at for header in there)
            pairs.append((entry, [*there] or [None]))
        return pairs + [(None, [header]) for at, header in self.headers.items() if at not in listed and _likely(header)]

    def _next(self, entry: Optional[_Record], header: Optional[_Record]) -> int:
        """Where the data behind this header end, if nothing says how many they are."""
        if header is None:
            return self.data.size
        if not entry and header.flags & 9 == 8 and header.method == zipfile.ZIP_STORED and not header.packed:
            stop = self.data.streamed(header.stop)
            if stop < self.data.size:
                return stop
        n = bisect_right(self.places, header.stop - 1)
        return self.places[n] if n < len(self.places) else self.data.size

    def ways(self) -> List[_Way]:
        """Every way to read every member. First comes one for each record, so that a few members that
        can be read in many ways leave room for all the others."""
        found: Dict[Tuple[str, int, int, int], _Way] = {}
        self.data.left = _MAX_CHECKED
        pairs, room = self._pairs(), _ROOM
        for brief in (True, False):
            for entry, there in pairs:
                for header in there[:1] if brief else there:
                    for way in _ways(entry, header, self._next(entry, header), self.data.size, brief):
                        room -= 0 if brief else _RECORD
                        if room < 0:
                            self.more = True
                            return list(found.values())
                        if found.setdefault((way.name, way.start, way.method, way.flags & 1), way) is not way:
                            continue
                        truth = _in_truth(self.data, way, way.start)
                        if truth:
                            found.setdefault((way.name, way.start, truth[0], 0), way._replace(
                                method=truth[0], flags=way.flags & ~1, packed=truth[1] - way.start))
        self.more = self.more or self.data.left <= 0
        return list(found.values())


def _ways(entry: Optional[_Record], header: Optional[_Record], stop: int, end: int, brief: bool) -> Iterator[_Way]:
    """What the two halves say about one member: all of it or, if `brief`, only one way for each half.
    `stop`: where the next record begins, `end`: the size of the file."""
    both = [record for record in (entry, header) if record]
    names = [name for name in dict.fromkeys(name for record in both for name in _names(record)) if name]
    start = header.stop if header else end
    crc = next((record.crc for record in both if record.crc), 0)
    aes = next((record.extra.aes for record in both if record.extra.aes), b"")
    wide = [size for record in both for size in _wide_sizes(record)]
    done = set()
    for record in both:
        method, locked = record.method, record.flags & 1
        if (method, locked) in done and not brief:
            continue
        done.add((method, locked))
        plain = method == zipfile.ZIP_STORED and not locked
        sizes = [one.size for one in both if one.size != _NOT_GIVEN]
        given = [one.packed for one in both] + (sizes + wide if plain else [])
        packed = max([size for size in given if 0 < size <= end - start], default=0)
        if not packed and (not plain or any(one.flags & 8 for one in both) or any(given)):
            packed = max(0, stop - start)
            if entry and packed <= _DESCRIPTOR:         # nothing else stands behind an empty member
                packed = 0
        for name in [name for name in _names(record)[:1] if name] if brief and names else names or ["(no name)"]:
            yield _Way(name, start, entry.made if entry else 0, record.flags & 0xB | 0x800, method,
                       record.stamp, record.crc if locked else crc, packed,
                       packed if plain else max(sizes, default=0), entry.attributes if entry else 0, aes)


class _Pieces(io.RawIOBase):
    """A file that consists of new records and of parts of the old file."""

    def __init__(self, data: _Source, pieces: List[Union[bytes, Tuple[int, int]]]) -> None:
        self._data, self._pieces, self._at, self._begin = data, pieces, 0, [0]
        for piece in pieces:
            self._begin.append(self._begin[-1] + (len(piece) if isinstance(piece, bytes) else piece[1]))

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._at = max(0, offset + (0, self._at, self._begin[-1])[whence])
        return self._at

    def readinto(self, buffer: Any) -> int:
        if self._at >= self._begin[-1]:
            return 0
        number = bisect_right(self._begin, self._at) - 1
        piece, skip = self._pieces[number], self._at - self._begin[number]
        count = min(len(buffer), self._begin[number + 1] - self._at)
        part = (piece[skip:skip + count] if isinstance(piece, bytes)
                else self._data.read(piece[0] + skip, count))
        buffer[:len(part)] = part
        self._at += len(part)
        return len(part)


def _put_together(data: _Source, ways: List[_Way]) -> Tuple[IO[bytes], Dict[int, int]]:
    """(a file with one header and one entry for each way; where the data of each header begin
    in the real file)"""
    pieces: List[Union[bytes, Tuple[int, int]]] = []
    starts: Dict[int, int] = {}
    entries, at = [], 0
    for way in ways:
        name = way.name.encode("utf-8", "replace")
        header = struct.pack("<4s3H4I2H", _HEADER, 45, way.flags, way.method, way.stamp, way.crc,
                             0, 0, len(name), 0) + name
        entries.append(struct.pack("<4s4H4I5H2I", _ENTRY, way.made, 45, way.flags, way.method, way.stamp,
                                   way.crc, _NOT_GIVEN, _NOT_GIVEN, len(name), 28 + len(way.extra), 0, 0, 0,
                                   way.attributes, _NOT_GIVEN)
                       + name + struct.pack("<2H3Q", 1, 24, way.size, way.packed, at) + way.extra)
        starts[at] = way.start
        pieces += [header, (way.start, way.packed)]
        at += len(header) + way.packed
    directory = b"".join(entries)
    pieces.append(directory + struct.pack("<4sQ2H2I4Q", _WIDE_END, 44, 45, 45, 0, 0, len(ways), len(ways),
                                          len(directory), at)
                  + struct.pack("<4sIQI", _WIDE_LOCATOR, 0, at + len(directory), 1)
                  + struct.pack("<4s4H2IH", _END, 0, 0, 0xFFFF, 0xFFFF, _NOT_GIVEN, _NOT_GIVEN, 0))
    return io.BufferedReader(_Pieces(data, pieces)), starts


# ----------------------------------------------------------------------- reading
class _Content(io.RawIOBase):
    """The unpacked bytes of one member, as far as they can be unpacked."""

    def __init__(self, reader: ZipReader, info: Any, start: int) -> None:
        self._reader, self._info, self._start, self._at = reader, info, start, start
        self._piece = _PIECES[info.compress_type]
        # Packed data say themselves where they end. A size that says otherwise can be a trick.
        self._stop = start + info.compress_size if info.compress_type == zipfile.ZIP_STORED else reader.data.size
        self._limit = info.file_size if info.compress_type == zipfile.ZIP_LZMA and not info.flag_bits & 2 else None
        self._tool = self._new_tool()
        self._ready = memoryview(b"")
        self._size = self._crc = 0
        self._done = False

    def _new_tool(self) -> Any:
        method = self._info.compress_type
        if method == zipfile.ZIP_DEFLATED:
            return zlib.decompressobj(-15)
        if method == zipfile.ZIP_BZIP2:
            return bz2.BZ2Decompressor()
        return zipfile.LZMADecompressor() if method == zipfile.ZIP_LZMA else None     # type: ignore[attr-defined]

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        while not self._ready and not self._done:
            self._ready = memoryview(self._more())
        count = min(len(buffer), len(self._ready))
        buffer[:count] = self._ready[:count]
        self._ready = self._ready[count:]
        return count

    def _more(self) -> bytes:
        # The work runs out when thousands of members all unpack the same bytes.
        piece = b"" if self._reader.work < 0 else self._reader.data.read(
            self._at, min(self._piece, self._stop - self._at))
        ended = self._reader.work >= 0
        if self._tool is None:
            out, self._done = piece, not piece
        else:
            try:
                out = self._tool.decompress(piece) if piece else b""
                self._done, ended = self._tool.eof or not piece, bool(piece)
            except _DAMAGE:
                out, self._done, ended = self._up_to_the_damage(piece), True, False
            if self._limit is not None and self._size + len(out) >= self._limit:
                out, self._done, ended = out[:self._limit - self._size], True, True
        self._at += len(piece)
        self._size += len(out)
        self._crc = zlib.crc32(out, self._crc)
        self._reader.work -= len(piece) + len(out)
        if self._done and not (ended and self._as_described()):
            rest = getattr(self._tool, "unused_data", b"")
            self._reader.damaged[self._info.header_offset] = self._at - self._start - len(rest)
        return out

    def _as_described(self) -> bool:
        size, crc = self._info.file_size, self._info.CRC
        return not (size or crc) or (self._size == size and crc in (0, self._crc))

    def _up_to_the_damage(self, piece: bytes) -> bytes:
        """What a program has written before it comes to the damage: once more, byte by byte."""
        tool, out = self._new_tool(), []
        for at in range(self._start, self._at, self._piece):
            tool.decompress(self._reader.data.read(at, self._piece))
        for i in range(len(piece)):
            try:
                out.append(tool.decompress(piece[i:i + 1]))
            except _DAMAGE:
                break
        return b"".join(out)


class ZipReader:
    """An open ZIP file, with what a reader needs of zipfile.ZipFile.

    `kind`: the class that lists the members and reads the encrypted ones. `first`: which names must
    not be missing from the list. `odd`: not an ordinary file, and zipfile alone could miss something
    in it. `listed`: it has a directory. `cut`: that is missing or damaged, so members can be missing
    too. `more`: it names too many to list them all."""

    def __init__(self, source: Union[PathLike, bytes], kind: Any = zipfile.ZipFile,
                 first: Callable[[str], bool] = lambda name: False) -> None:
        self.data = _Source(source)
        self.damaged: Dict[int, int] = {}       # header_offset -> how many packed bytes it has
        self.cut = self.more = False
        self.listed = True
        self.work = _WORK + 256 * self.data.size
        self.first_elements: Dict[int, Optional[str]] = {}      # both for office_parts
        self.room = 100 * 1024 * 1024         # what one check still reads of a document
        self._starts: Dict[int, int] = {}
        self._named: Dict[str, List[Any]] = {}
        self._zip: Any = None
        try:
            if _ordinary(self.data):
                try:
                    self._zip = kind(self.data.file)
                except Exception:           # each library has reasons and errors of its own
                    self._zip = None
            self.odd = self._zip is None
            if self.odd:
                search = _Search(self.data, first)
                ways, self.listed, self.cut, self.more = search.ways(), search.listed, search.cut, search.more
                if not ways:
                    raise zipfile.BadZipFile("File is not a zip file")
                file, self._starts = _put_together(self.data, ways)
                self._zip = kind(file)
            for info in self._zip.infolist():
                if b"up" in info.extra or not (info.flag_bits & 0x800 or info.filename.isascii()):
                    marked = info.flag_bits & 0x800
                    raw = info.orig_filename.encode("utf-8" if marked else "cp437", "replace")
                    info.filename = (_extra(info.extra, raw, marked).names or (_name(raw, marked),))[-1]
        except BaseException:
            self.data.file.close()
            raise

    def __enter__(self) -> ZipReader:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._zip.close()
        self.data.file.close()

    def infolist(self) -> List[Any]:
        return list(self._zip.infolist())

    def named(self, name: str) -> List[Any]:
        """The members with this name, spelled in any way."""
        if not self._named:
            for info in self._zip.infolist():
                self._named.setdefault(part_name(info), []).append(info)
        return self._named.get(name.lower(), [])

    @property
    def comment(self) -> bytes:
        return bytes(self._zip.comment)

    @property
    def start_dir(self) -> int:
        return int(self._zip.start_dir)

    def whole(self, info: Any) -> bool:
        """False once a member was read whose content does not fit its sizes and its checksum."""
        return info.header_offset not in self.damaged

    def open(self, info: Any, pwd: Optional[bytes] = None) -> IO[bytes]:
        if info.flag_bits & 1 or info.compress_type not in _UNPACKED_HERE:
            # The library checks these strictly: a wrong checksum is how a wrong password shows.
            opened: IO[bytes] = self._zip.open(info, pwd=pwd)
            return opened
        start = self._starts.get(info.header_offset)
        if start is None:
            header = _record(self.data, info.header_offset, _HEADER)
            if header is None:
                raise zipfile.BadZipFile("Bad magic number for file header")
            start = header.stop
        return io.BufferedReader(_Content(self, info, start), 1 << 16)

    def read(self, info: Any, limit: int = _READ_LIMIT) -> bytes:
        """The first `limit` bytes of the content, whatever size the file gives for it."""
        parts, left = [], limit
        with self.open(info) as content:
            while left > 0:
                part = content.read(min(left, _BLOCK))
                if not part:
                    break
                parts.append(part)
                left -= len(part)
        return b"".join(parts)

    def contents(self, name: str, limit: int = _READ_LIMIT) -> Iterator[bytes]:
        """What the members with this name hold, except for those that Office cannot read either."""
        for info in self.named(name)[:_COPIES]:
            try:
                data = self.read(info, limit)
            except Exception:               # encrypted, or packed in another way
                continue
            yield data


def part_name(info: Any) -> str:
    """How the name of a part is compared. Office knows no difference between A and a, and what other
    spellings it accepts is not known."""
    return posixpath.normpath(str(info.filename).replace("\\", "/").lower()).lstrip("/")


def is_folder(info: Any) -> bool:
    """A name that ends with a slash is a folder only if no data belong to it: Java starts the class
    "a/B.class/" as well."""
    return bool(info.is_dir()) and not info.file_size and info.compress_size <= 2


def is_package(path: PathLike) -> bool:
    """A document, or another package of the same kind: it says what its parts are."""
    try:
        with ZipReader(path) as archive:
            return bool(archive.named("[Content_Types].xml"))
    except Exception:                   # not a ZIP file, or nothing in it can be listed
        return False


def is_zip(path: PathLike) -> bool:
    """Would a program open this file as a ZIP file? macOS does so too if other data stand in front
    and the directory is missing."""
    try:
        with contextlib.suppress(zipfile.BadZipFile):       # raised before Python 3.14 for an odd end record
            if zipfile.is_zipfile(path):
                return True
        data = _Source(path)
    except OSError:
        return False
    try:
        looked_at = 0
        for at, kind in data.marks(0, _HEADERS):
            looked_at += 1
            if _likely(_record(data, at, kind)) or looked_at == _MAX_MARKS:
                return True
        return False
    except OSError:
        return False
    finally:
        data.file.close()
