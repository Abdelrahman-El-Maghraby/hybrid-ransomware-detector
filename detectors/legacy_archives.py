"""ACE archives, and cabinets (.cab) for 7-Zip. The other parts of a set are never opened."""

from __future__ import annotations

import shutil
import struct
import zlib
from typing import BinaryIO, Iterator, NamedTuple, Union

_MAX_ENTRIES = 10_000
_MAX_HEADERS = 4 * 1024 * 1024
_CABINET_HEAD = 256 * 1024           # more than 7-Zip reads of the names in front
PART_OF_A_SET = "a part of a multi-volume archive, the other parts are not opened"


class AceFile(NamedTuple):
    name: str
    size: int
    packed: int
    offset: int
    checksum: int
    encrypted: bool
    method: int


def _integer(block: Union[bytes, bytearray], start: int, width: int) -> int:
    if len(block) < start + width:
        raise ValueError("short archive header")
    return int.from_bytes(block[start:start + width], "little")


def _header(source: BinaryIO) -> bytes:
    prefix = source.read(4)
    if not prefix:
        return b""
    length = _integer(prefix, 2, 2)
    body = source.read(length)
    if len(body) != length or length < 3 or (~zlib.crc32(body) & 0xffff) != _integer(prefix, 0, 2):
        raise ValueError("damaged ACE header")
    return body


def usual_cabinet(header: bytes, length: int) -> bool:
    """Is this the header of one whole cabinet, as 7-Zip wants it?"""
    unused, version, flags = header[4:8] + header[12:16] + header[20:24], header[24:26], _integer(header, 30, 2)
    return not any(unused) and version == b"\3\1" and flags in (0, 4) and _integer(header, 8, 4) >= length


def plain_cabinet(source: BinaryIO, length: int, copy: BinaryIO) -> None:
    """A copy with the usual value in each field that other programs do not look at (`tar` of Windows and macOS),
    and without the names of the other parts of a set: 7-Zip opens a file of that name (CR-126)."""
    source.seek(0)
    head = bytearray(source.read(_CABINET_HEAD))
    flags = head[30] & 7
    head[4:16] = struct.pack("<III", 0, max(length, _integer(head, 8, 4)), 0)
    head[20:26] = b"\0\0\0\0\3\1"
    head[30:32] = bytes([flags, 0])
    at = 40 + _integer(head, 36, 2) if flags & 4 else 36
    for _ in range(2 * (flags & 1) + (flags & 2)):
        end = head.find(b"\0", at)
        if end < 0:
            raise ValueError("damaged archive header")
        head[at:end] = b"_" * (end - at)
        at = end + 1
    copy.write(head)
    shutil.copyfileobj(source, copy)


def ace_files(source: BinaryIO, length: int) -> Iterator[AceFile]:
    main = _header(source)
    if len(main) < 26 or main[0] or main[3:10] != b"**ACE**" or _integer(main, 1, 2) & 1:
        raise ValueError("invalid ACE archive")
    overhead = len(main)
    for index in range(_MAX_ENTRIES + 1):
        header = _header(source)
        if not header and _integer(main, 1, 2) & 0x800:
            raise ValueError(PART_OF_A_SET)
        if not header:
            return
        overhead += len(header)
        if index >= _MAX_ENTRIES or overhead > _MAX_HEADERS:
            raise ValueError("ACE directory exceeds the listing limit")
        flags, offset = _integer(header, 1, 2), source.tell()
        width = 8 if flags & 4 else 4
        packed = _integer(header, 3, width) if flags & 1 else 0
        if offset + packed > length:
            raise ValueError("short ACE record")
        if header[0] not in (1, 3):                      # data for repairs
            source.seek(offset + packed)
            continue
        size, fields = _integer(header, 3 + width, width), 3 + 2 * width
        count = _integer(header, fields + 18, 2)
        name = header[fields + 20:fields + 20 + count]
        if not flags & 1 or not count or len(name) != count:
            raise ValueError("short ACE record")
        directory = _integer(header, fields + 4, 4) & 0x10
        if not directory or size or packed:
            yield AceFile(name.decode("cp437"), size, packed, offset, _integer(header, fields + 8, 4),
                          bool(flags & 0x4000), header[fields + 12])
        source.seek(offset + packed)


def ace_chunks(source: BinaryIO, entry: AceFile) -> Iterator[bytes]:
    if entry.encrypted or entry.method or entry.size != entry.packed:
        raise ValueError("ACE member requires a decompressor or a password")
    source.seek(entry.offset)
    left, checksum = entry.size, 0
    while left:
        data = source.read(min(left, 65536))
        if not data:
            raise ValueError("short ACE member")
        checksum = zlib.crc32(data, checksum)
        left -= len(data)
        yield data
    if (~checksum & 0xffffffff) != entry.checksum:
        raise ValueError("ACE member checksum mismatch")
