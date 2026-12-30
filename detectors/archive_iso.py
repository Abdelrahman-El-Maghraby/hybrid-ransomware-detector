"""The files of a disc image (ISO 9660 and UDF), under the names that each system shows.

Libraries for discs are stricter than the systems that open one. They also make one file of two with one name,
give every file that begins at one place the size of the first, give a link no content, and leave out the names
for Unix if nothing announces them. Each of these hid a file that 7-Zip and bsdtar show (CR-101)."""
from __future__ import annotations

import os
import re
import struct
from bisect import bisect_right
from collections import deque
from pathlib import Path
from typing import BinaryIO, Callable, Deque, Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

SECTOR = 2048
MANY = 10_000                                   # files and folders of one list
_FIRST_VOLUME, _VOLUMES = 16, 64                # sectors that can say what is on the disc
_NAME_LISTS = 4                                 # volumes; an ordinary disc has two or three
# What is read of one volume at most, so that a disc made to keep a reader busy comes to an end: folders of
# ISO 9660, what lies outside them for Unix, folders of UDF, and single sectors of UDF.
_FOLDERS, _FURTHER, _UDF_FOLDERS, _UDF_SECTORS = 256 << 20, 4 << 20, 16 << 20, 48 << 20
_PIECES, _PIECES_OF_ONE = 200_000, 20_000
_LISTS_OF_ONE = 64                              # places where the list of the pieces of one file goes on
_LONGEST_ENTRY = 1 << 17                        # of a folder of UDF: twice as much as one can take
_JOLIET = (b"%/@", b"%/C", b"%/E")
_VERSION = re.compile(r"\.?;\d{1,5}$")
_FOLDER, _HIDDEN, _GOES_ON = 2, 1, 128          # marks of a record
_CONTRADICT = "its numbers contradict each other"
_LOST_FOLDER = "a folder of it could not be read"
_DAMAGED_FOLDER = "a folder of it is damaged"
_TOO_MANY = f"more than {MANY:,} files and folders"
Fault = Callable[[str], None]
Parts = Tuple[Tuple[int, int], ...]             # content: (place, length) of each piece; place -1: zeros


class File(NamedTuple):
    name: str
    parts: Parts = ()
    link: Optional[str] = None                  # where a link points; "": that could not be read
    hidden: bool = False
    odd: bool = False                           # systems do not agree on where its content lies

    @property
    def size(self) -> int:
        return sum(length for _, length in self.parts)


class Disc:
    """`lists`: the files of each list of names, the readable ones first: for Unix, for Windows (Joliet), and those
    of UDF. The `short` names of old systems, which cut an ending, are the last where a disc has no Joliet.
    `hidden`: folders. `faults`: why this may not be everything. `unread`: some UDF is of a kind not known here."""

    def __init__(self, path: Path):
        self.hidden: List[str] = []
        self.faults: List[str] = []
        unix: List[List[File]] = []
        bare: List[List[File]] = []             # the records are for Unix too, but hold no further names
        named: Dict[bool, List[List[File]]] = {True: [], False: []}
        with open(path, "rb") as f:
            image = _Image(f)
            volumes, has_udf = _volumes(image)
            if len(volumes) > _NAME_LISTS:
                self._fault("it has more lists of names than any ordinary disc")
            for volume in volumes[:_NAME_LISTS]:
                image.left = _FOLDERS
                iso = _Iso(image, volume, self._fault, self.hidden)
                named[iso.wide].append(iso.files)
                if iso.skip is not None:
                    longer = any(a.name != b.name for a, b in zip(iso.files, iso.unix))
                    (unix if longer else bare).append(iso.unix)
            udf = _udf_lists(image, self._fault, self.hidden) if has_udf else []
        self.unread = has_udf and (not udf or None in udf)
        self.short = not named[True]
        self.lists = unix + named[True] + [files for files in udf if files is not None] + bare
        self.lists += named[False] if self.short else []
        if not self.lists and not self.unread:
            self._fault("no list of its files was found")

    def _fault(self, why: str) -> None:
        if why not in self.faults:
            self.faults.append(why)


class _Unknown(Exception):
    """Something that is not where it should be, or of a kind that is not read here."""


class _Image:
    """The bytes of a disc. `left`: how many may still be read."""

    def __init__(self, f: BinaryIO):
        self.f, self.end, self.left = f, f.seek(0, os.SEEK_END), _FOLDERS

    def read(self, place: int, length: int) -> bytes:
        self.left -= length
        if self.left < 0 or place < 0:
            raise _Unknown
        self.f.seek(place)
        return self.f.read(length)

    def sector(self, n: int) -> bytes:
        return self.read(n * SECTOR, SECTOR)


def _volumes(image: _Image) -> Tuple[List[bytes], bool]:
    """The volumes of ISO 9660, each list of names once, and whether the disc has UDF."""
    found: Dict[Tuple[bytes, bytes], bytes] = {}
    udf, more = False, True
    for n in range(_FIRST_VOLUME, _FIRST_VOLUME + _VOLUMES):
        sector = image.sector(n)
        udf = udf or sector[1:6] in (b"NSR02", b"NSR03")
        more = more and sector[1:6] == b"CD001" and len(sector) == SECTOR and sector[0] != 255
        if more and sector[0] in (1, 2):
            found.setdefault((sector[88:91], sector[156:190]), sector)
    return list(found.values()), udf


def _add(parts: List[Tuple[int, int]], place: int, length: int) -> None:
    """A piece that goes on where the last one ended is the same piece."""
    if parts and (sum(parts[-1]) == place if place >= 0 <= parts[-1][0] else place == parts[-1][0]):
        parts[-1] = parts[-1][0], parts[-1][1] + length
    else:
        parts.append((place, length))


# ---------- ISO 9660
class _Unix(NamedTuple):
    """What the names for Unix (Rock Ridge) add to a record."""
    name: str = ""
    link: Optional[str] = None
    folder: Optional[int] = None                # the block of a folder that lies elsewhere on the disc


class _Iso:
    """The `files` of a volume, and the same under the names for `unix` if its records hold them too."""

    def __init__(self, image: _Image, volume: bytes, fault: Fault, hidden: List[str]):
        self.image, self.fault, self.hidden = image, fault, hidden
        self.wide = volume[88:91] in _JOLIET
        self.block = struct.unpack_from("<H", volume, 128)[0]
        if self.block not in (512, 1024, SECTOR):
            fault("its block size is unknown")
            self.block = SECTOR
        self.files: List[File] = []
        self.unix: List[File] = []
        self.skip: Optional[int] = None         # not None: it has names for Unix, behind so many bytes
        self.seen: Set[int] = set()             # folders
        self.read: Set[int] = set()             # sectors of them
        self.further, self.pieces = _FURTHER, 0
        place, size = self._numbers(volume[156:190])
        self.folders: Deque[Tuple[int, int, str, str]] = deque([(place * self.block, size, "", "")])
        while self.folders:
            place, size, path, unix_path = self.folders.popleft()
            if place not in self.seen:
                self.seen.add(place)
                try:
                    self._folder(place, size, path, unix_path)
                except _Unknown:
                    fault(_LOST_FOLDER)

    def _numbers(self, record: bytes) -> Tuple[int, int]:
        """Place and size. Each is written twice, for two kinds of processors. Systems read the first."""
        if record[2:6] != record[9:5:-1] or record[10:14] != record[17:13:-1]:
            self.fault(_CONTRADICT)
        return struct.unpack_from("<I", record, 2)[0], struct.unpack_from("<I", record, 10)[0]

    def _folder(self, place: int, size: int, path: str, unix_path: str) -> None:
        records = self._records(place, size)
        first = next(records, b"")
        if first[32:34] != b"\1\0":
            raise _Unknown
        if len(self.seen) == 1 and not self.wide:
            self.skip = _announced(_system_use(first))
        for record, parts in self._joined(records):
            if len(self.files) + len(self.seen) + len(self.folders) >= MANY:
                self.fault(_TOO_MANY)
                break
            raw, hidden = _identifier(record), bool(record[25] & _HIDDEN)
            known = _VERSION.sub("", raw.decode("utf-16-be" if self.wide else "utf-8", "replace"))
            more = _Unix() if self.skip is None else self._unix(_system_use(record)[self.skip:])
            name, unix_name = path + known, unix_path + (more.name or known)
            if record[25] & _FOLDER or more.folder is not None:
                if hidden:
                    self.hidden += {name, unix_name}
                start, size = parts[0] if more.folder is None else (more.folder * self.block, 0)
                # deep folders lie in this one, and what belongs there leads to them
                add = self.folders.append if known.upper() == "RR_MOVED" else self.folders.appendleft
                add((start, size, name + "/", unix_name + "/"))
                continue
            # an extended record before the content, or gaps in it: some systems skip them, others do not
            one = File(name, parts, None, hidden, bool(record[1] or record[26] and record[27]))
            self.files.append(one)
            self.unix.append(one._replace(name=unix_name, link=more.link))

    def _records(self, place: int, size: int) -> Iterator[bytes]:
        size = size or struct.unpack("<I", self.image.read(place + 10, 4).ljust(4, b"\0"))[0]   # it says its own too
        if size > self.image.end - place:
            self.fault(_LOST_FOLDER)
        for start in range(place, min(place + size, self.image.end), SECTOR):
            if start in self.read:              # part of another folder, and listed there
                self.fault(_DAMAGED_FOLDER)
                break
            self.read.add(start)
            sector, at = self.image.read(start, SECTOR), 0
            while at < len(sector) and sector[at]:
                record = sector[at:at + sector[at]]
                if len(record) < 34 or len(record) != sector[at] or 33 + record[32] > len(record):
                    self.fault(_DAMAGED_FOLDER)
                    break
                yield record
                at += len(record)

    def _joined(self, records: Iterator[bytes]) -> Iterator[Tuple[bytes, Parts]]:
        """The records without the folder above, a file in several pieces as one."""
        held: Optional[bytes] = None
        parts: List[Tuple[int, int]] = []
        for n, record in enumerate(records):
            if not n and record[32:34] == b"\1\1":
                continue
            self.pieces += 1
            if self.pieces > 2 * MANY:
                self.fault(_TOO_MANY)
                break
            start, size = self._numbers(record)
            goes_on = held is not None and _identifier(held) == _identifier(record)
            if held is not None and not goes_on:
                yield held, tuple(parts)
            if not goes_on:
                held, parts = record, []
            _add(parts, (start + record[1]) * self.block, size)
            if held is not None and not record[25] & _GOES_ON:
                yield held, tuple(parts)
                held = None
        if held is not None:
            yield held, tuple(parts)

    def _unix(self, area: bytes) -> _Unix:
        fields: Dict[bytes, List[bytes]] = {}
        places: Set[int] = set()
        further = _fields(area, fields)
        while further:                          # a long name goes on elsewhere, and there again
            start, at, length = struct.unpack("<I4xI4xI", further[:20])
            place, length = start * self.block + at, min(length, SECTOR)
            self.further -= max(length, 64)
            if place in places or len(places) == 16 or self.further < 0:
                self.fault("a name in it does not end")
                break
            places.add(place)
            further = _fields(self.image.read(place, length), fields)
        name = b"".join(part[1:] for part in fields.get(b"NM", []) if part[:1] and not part[0] & 6)
        mode = [struct.unpack_from("<I", part)[0] for part in fields.get(b"PX", []) if len(part) >= 4]
        link = _target(fields.get(b"SL", [])) if mode and mode[0] & 0o170000 == 0o120000 else None
        moved = [struct.unpack_from("<I", part)[0] for part in fields.get(b"CL", []) if len(part) >= 4]
        return _Unix(name.decode("utf-8", "replace"), link, moved[0] if moved else None)


def _identifier(record: bytes) -> bytes:
    return record[33:33 + record[32]]


def _system_use(record: bytes) -> bytes:
    return record[33 + record[32] + (record[32] + 1) % 2:]


def _announced(area: bytes) -> Optional[int]:
    """How many bytes stand before the names for Unix in each record. None: the disc has none."""
    for at in (0, 14):                          # 14: a disc of the extended architecture
        if area[at:at + 6] == b"SP\7\1\xbe\xef":
            return area[at + 6] if len(area) > at + 6 else 0
    return None


def _fields(area: bytes, fields: Dict[bytes, List[bytes]]) -> bytes:
    """Add what stands in `area` to `fields`; returns where it goes on, if it does."""
    at, further = 0, b""
    while at + 4 <= len(area) and 4 <= area[at + 2] <= len(area) - at:
        kind, content = area[at:at + 2], area[at + 4:at + area[at + 2]]
        at += area[at + 2]
        if kind == b"ST":
            break
        if kind == b"CE" and len(content) >= 24:
            further = content
        elif len(fields.setdefault(kind, [])) < 256:
            fields[kind].append(content)
    return further


def _target(areas: List[bytes]) -> str:
    """The path that a link holds, piece by piece."""
    out, joined = "", True
    for area in areas:
        at = 1
        while at + 2 <= len(area):
            mark, length = area[at], area[at + 1]
            piece = "/" if mark & 8 else ".." if mark & 4 else "." if mark & 2 else \
                area[at + 2:at + 2 + length].decode("utf-8", "replace")
            out += piece if joined else "/" + piece
            joined = bool(mark & 1) or piece == "/"
            at += 2 + length
    return out


# ---------- UDF (ECMA-167)
def _udf_lists(image: _Image, fault: Fault, hidden: List[str]) -> List[Optional[List[File]]]:
    """The files of each volume that one of the anchors names (it should be the same one). None: not read."""
    last, volumes = image.end // SECTOR - 1, {}
    for n in (256, last - 256, last):
        anchor = image.sector(max(0, n))
        if _tag(anchor) == 2:
            volumes[anchor[16:24]] = struct.unpack_from("<II", anchor, 16)
    out: List[Optional[List[File]]] = []
    for size, place in volumes.values():
        image.left = _UDF_SECTORS + _UDF_FOLDERS
        try:
            out.append(_Udf(image, place, size, fault, hidden).files())
        except (_Unknown, struct.error, IndexError):
            out.append(None)
    return out


class _Area:
    """A partition: where its blocks lie."""

    def __init__(self, pieces: List[Tuple[int, int]]):
        self.first, self.begins, self.count = [first for first, _ in pieces], [], 0
        for _, count in pieces:
            self.begins.append(self.count)
            self.count += count

    def at(self, block: int) -> Tuple[int, int]:
        """The sector of a block, and how many blocks follow it there, itself included."""
        if block >= self.count:
            raise _Unknown
        n = bisect_right(self.begins, block) - 1
        end = self.begins[n + 1] if n + 1 < len(self.begins) else self.count
        return self.first[n] + block - self.begins[n], end - block


class _Udf:
    """A UDF volume, with the `areas` that it uses."""

    def __init__(self, image: _Image, place: int, size: int, fault: Fault, hidden: List[str]):
        self.image, self.fault, self.hidden = image, fault, hidden
        self.pieces, self.further, self.folders = 0, 0, _UDF_FOLDERS
        partitions: Dict[int, Tuple[int, int]] = {}
        volume = b""
        for n in range(place, place + min(size // SECTOR, _VOLUMES)):
            sector = image.sector(n)
            if _tag(sector) == 8:
                break
            if _tag(sector) == 5:
                number, where = struct.unpack_from("<H", sector, 22)[0], struct.unpack_from("<II", sector, 188)
                if partitions.setdefault(number, where) != where:
                    fault(_CONTRADICT)
            elif _tag(sector) == 6:
                if volume and sector[212:] != volume[212:]:
                    fault(_CONTRADICT)
                volume = volume or sector
        if struct.unpack_from("<I", volume, 212)[0] != SECTOR:
            raise _Unknown
        self.root = struct.unpack_from("<IH", volume, 252)
        self.areas: List[_Area] = []
        at = 440
        for _ in range(struct.unpack_from("<I", volume, 268)[0]):
            plain = volume[at:at + 2] == b"\1\6"
            if not plain and (volume[at:at + 2], volume[at + 5:at + 28]) != (b"\2\x40", b"*UDF Metadata Partition"):
                raise _Unknown                  # a kind that moves its sectors about
            number = struct.unpack_from("<H", volume, at + (4 if plain else 38))[0]
            self.areas.append(_Area([partitions.get(number, (0, 0))]))
            if not plain:                       # its sectors are the content of a file
                content = self._entry(len(self.areas) - 1, struct.unpack_from("<I", volume, at + 40)[0])[1]
                self.areas[-1] = _Area([(where // SECTOR, length // SECTOR) for where, length in content])
            at += volume[at + 1]

    def files(self) -> List[File]:
        start = self.image.sector(self.areas[self.root[1]].at(self.root[0])[0])
        if _tag(start) != 256:
            raise _Unknown
        block, ref = struct.unpack_from("<IH", start, 404)
        out: List[File] = []
        folders: Deque[Tuple[Parts, str]] = deque([(self._entry(ref, block)[1], "")])
        seen: Set[Parts] = set()
        while folders:
            parts, path = folders.popleft()
            if parts in seen:
                continue
            seen.add(parts)
            for name, hidden, ref, block in self._records(parts):
                if len(out) + len(seen) + len(folders) >= MANY:
                    self.fault(_TOO_MANY)
                    break
                try:
                    is_folder, content, whole = self._entry(ref, block)
                except (_Unknown, struct.error, IndexError):
                    self.fault("a file of it could not be found")
                    is_folder, content, whole = False, (), True
                if not is_folder:
                    out.append(File(path + name, content, None, hidden, not whole))
                    continue
                if not whole:
                    self.fault(_DAMAGED_FOLDER)
                folders.append((content, path + name + "/"))
                if hidden:
                    self.hidden.append(path + name)
        return out

    def _entry(self, ref: int, block: int) -> Tuple[bool, Parts, bool]:
        """Whether it is a folder, where the content of a file or folder lies, and whether that is all of it."""
        sector = self.areas[ref].at(block)[0]
        raw = self.image.sector(sector)
        start = {261: 176, 266: 216}.get(_tag(raw), 0)
        if not start or raw[20:22] != b"\4\0":
            raise _Unknown
        size = struct.unpack_from("<Q", raw, 56)[0]
        before, length = struct.unpack_from("<II", raw, start - 8)
        start, kind = start + before, raw[34] & 7
        if kind == 3:                           # the content stands here
            return raw[27] == 4, ((sector * SECTOR + start, min(size, length)),), size <= length
        if kind == 2:
            raise _Unknown
        parts = self._pieces(raw[start:start + length], 16 if kind else 8, ref, size)
        return raw[27] == 4, parts, sum(count for _, count in parts) == size

    def _pieces(self, area: bytes, step: int, ref: int, left: int) -> Parts:
        parts: List[Tuple[int, int]] = []
        lists: Set[int] = set()
        while left and len(area) >= step and len(parts) < _PIECES_OF_ONE and self.pieces < _PIECES:
            length, block = struct.unpack_from("<II", area)
            of = struct.unpack_from("<H", area, 8)[0] if step == 16 else ref
            how, length, area = length >> 30, min(left, length & 0x3FFFFFFF), area[step:]
            if not length:
                break
            if how == 3:                        # the list goes on there
                sector = self.areas[of].at(block)[0]
                self.further += 1
                if sector in lists or len(lists) == _LISTS_OF_ONE or self.further > MANY:
                    break
                lists.add(sector)
                more = self.image.sector(sector)
                area = more[24:24 + struct.unpack_from("<I", more, 20)[0]] if _tag(more) == 258 else b""
                continue
            left -= length
            if how:                             # nothing was ever written there
                _add(parts, -1, length)
            while length and not how and self.pieces < _PIECES:
                sector, blocks = self.areas[of].at(block)
                run = min(length, blocks * SECTOR)
                _add(parts, sector * SECTOR, run)
                length, block = length - run, block + blocks
                self.pieces += 1
        return tuple(parts)

    def _records(self, parts: Parts) -> Iterator[Tuple[str, bool, int, int]]:
        """The name, the mark for hidden ones and the place of each entry of a folder."""
        source, data, at, more = self._content(parts), b"", 0, True
        while True:
            while more and len(data) - at < _LONGEST_ENTRY:
                piece = next(source, b"")
                data, at, more = data[at:] + piece, 0, bool(piece)
            if len(data) - at < 38:
                break
            mark, length = data[at + 18], data[at + 19]
            block, ref = struct.unpack_from("<IH", data, at + 24)
            start = at + 38 + struct.unpack_from("<H", data, at + 36)[0]
            if _tag(data[at:at + 2]) != 257 or start + length > len(data):
                self.fault(_DAMAGED_FOLDER)
                break
            raw = data[start:start + length]
            at = (start + length + 3) & ~3
            if not mark & 12:                   # neither deleted nor the folder above
                yield raw[1:].decode("utf-16-be" if raw[:1] == b"\x10" else "latin-1", "replace"), bool(mark & 1), ref, block


    def _content(self, parts: Parts) -> Iterator[bytes]:
        """The content of a folder, no more of it than is asked for."""
        for place, length in parts:
            for at in range(0, length, _LONGEST_ENTRY):
                size = min(_LONGEST_ENTRY, length - at)
                self.folders -= size
                piece = b"" if self.folders < 0 else self.image.read(place + at, size) if place >= 0 else bytes(size)
                if len(piece) < size:
                    self.fault(_LOST_FOLDER)
                    return
                yield piece


def _tag(raw: bytes) -> int:
    """What kind of descriptor of UDF this is."""
    return raw[0] | raw[1] << 8 if len(raw) > 1 else 0
