"""Bounded ACE directory and stored-data reader. Never follow volume names."""

from __future__ import annotations

import zlib
from typing import BinaryIO, Iterator, NamedTuple

_MAX_ENTRIES = 10_000
_MAX_HEADERS = 4 * 1024 * 1024


class AceFile(NamedTuple):
    name: str
    size: int
    packed: int
    offset: int
    checksum: int
    encrypted: bool
    method: int


def _integer(block: bytes, start: int, width: int) -> int:
    if len(block) < start + width:
        raise ValueError("short ACE header")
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


def ace_files(source: BinaryIO, length: int) -> Iterator[AceFile]:
    main = _header(source)
    if len(main) < 26 or main[0] or main[3:10] != b"**ACE**" or _integer(main, 1, 2) & 0x801:
        raise ValueError("invalid or multi-volume ACE archive")
    overhead = len(main)
    for index in range(_MAX_ENTRIES + 1):
        header = _header(source)
        if not header:
            return
        overhead += len(header)
        if index >= _MAX_ENTRIES or overhead > _MAX_HEADERS:
            raise ValueError("ACE directory exceeds the listing limit")
        flags = _integer(header, 1, 2)
        if header[0] not in (1, 3) or not flags & 1 or flags & 0x3000:
            raise ValueError("unsupported ACE record or multi-volume member")
        width = 8 if flags & 4 else 4
        packed, size = _integer(header, 3, width), _integer(header, 3 + width, width)
        fields = 3 + 2 * width
        count = _integer(header, fields + 18, 2)
        name = header[fields + 20:fields + 20 + count]
        offset = source.tell()
        if not count or len(name) != count or offset + packed > length:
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
