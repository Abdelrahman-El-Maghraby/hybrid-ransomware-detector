"""Bounded, read-only views of standalone virtual disks (CR-75).

Only bytes in this file can supply a sector. Never mount a disk, replay a log,
look up a parent or pass a virtual disk to an external disk driver.
"""

from __future__ import annotations

import os
import zlib
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, NamedTuple, Optional, Tuple
from uuid import UUID

_MIB = 1 << 20
_CHUNK = 65536
_BAT = UUID("2dc27766-f623-4200-9d64-115e9bfd4a08").bytes_le
_META = UUID("8b7ca206-4790-4b9a-b8fe-575f050f886e").bytes_le
_PARAMETERS = UUID("caa16737-fa36-4d43-b3b6-33f0aa44e76b").bytes_le
_SIZE = UUID("2fa54224-cd1b-4876-b211-5dbed83bf4b8").bytes_le
_LOGICAL = UUID("8141bf1d-a96f-4709-ba47-f233a8faab5f").bytes_le
_PHYSICAL = UUID("cda348c7-445d-4471-9cc9-e9885251c556").bytes_le
_DISK_ID = UUID("beca12ab-b2e6-4523-93ef-c309e000c746").bytes_le
_PARENT = UUID("a8d35f2d-b30b-454d-abf7-d3d84834ab0c").bytes_le


class DiskError(ValueError):
    """Unsupported or incomplete disk, with a fixed reason safe for reports."""


class Volume(NamedTuple):
    kind: str
    offset: int
    size: int


def disk_kind(path: Path) -> Optional[str]:
    with path.open("rb") as src:
        signature = src.read(8)
        if path.suffix.lower() == ".vhdx":
            return "vhdx" if signature == b"vhdxfile" else None
        if signature == b"conectix":
            return "vhd"
        if os.fstat(src.fileno()).st_size >= 512:
            src.seek(-512, os.SEEK_END)
            if src.read(8) == b"conectix":
                return "vhd"
    return None


def _require(ok: bool, reason: str = "invalid virtual disk metadata") -> None:
    if not ok:
        raise DiskError(reason)


def _read(source: BinaryIO, offset: int, size: int) -> bytes:
    _require(offset >= 0 and 0 <= size <= _CHUNK)
    source.seek(offset)
    data = source.read(size)
    _require(len(data) == size, "truncated virtual disk")
    return data


def _check_size(size: int, budget: int) -> None:
    _require(size >= 512 and size % 512 == 0)
    _require(size <= budget, "logical disk exceeds the remaining scan budget")


def _vhd_header(raw: bytes, magic: bytes, at: int) -> None:
    checksum = int.from_bytes(raw[at:at+4], "big")
    _require(raw.startswith(magic) and (checksum + sum(raw[:at]) + sum(raw[at+4:])) == 0xffffffff)


def _vhd(source: BinaryIO, length: int, budget: int) -> Tuple[int, int, List[int]]:
    footer = _read(source, length - 512, 512)
    _vhd_header(footer, b"conectix", 64)
    size = int.from_bytes(footer[48:56], "big")
    _check_size(size, budget)
    kind = int.from_bytes(footer[60:64], "big")
    if kind == 2:
        _require(length == size + 512 and footer[16:24] == b"\xff" * 8)
        return size, size, [0]
    _require(kind == 3, "differencing or unsupported VHD, no parent opened")
    _require(_read(source, 0, 512) == footer, "inconsistent VHD footer copies")
    offset = int.from_bytes(footer[16:24], "big")
    _require(512 <= offset <= length - 1536 and offset % 512 == 0)
    header = _read(source, offset, 1024)
    _vhd_header(header, b"cxsparse", 36)
    _require(not any(header[40:56] + header[576:768]), "VHD contains parent references")
    table = int.from_bytes(header[16:24], "big")
    count = int.from_bytes(header[28:32], "big")
    block = int.from_bytes(header[32:36], "big")
    _require(512 * 1024 <= block <= 256 * _MIB and (block & (block - 1)) == 0)
    needed = (size + block - 1) // block
    _require(needed <= count and table >= offset + 1024 and table + count * 4 <= length - 512)
    bitmap = ((block // 512 + 4095) // 4096) * 512
    positions = []
    for i in range(needed):
        sector = int.from_bytes(_read(source, table + 4 * i, 4), "big")
        if sector == 0xffffffff:
            positions.append(-1)
        else:
            start = sector * 512
            _require(start >= table + count * 4 and start + bitmap + block <= length - 512)
            # A standalone dynamic VHD allocates whole blocks. Partial bitmaps
            # require different sector semantics and are not treated as complete.
            sectors = min(block, size - i * block) // 512
            bits = _read(source, start, bitmap)
            _require(all(bits[n // 8] & (128 >> (n % 8)) for n in range(sectors)),
                     "unsupported VHD sector bitmap")
            positions.append(start + bitmap)
    allocated = sorted(p for p in positions if p >= 0)
    _require(all(a + block + bitmap <= b for a, b in zip(allocated, allocated[1:])),
             "overlapping VHD blocks")
    return size, block, positions


def _crc_word(value: int) -> int:
    for _ in range(8):
        value = (value >> 1) ^ (0x82f63b78 if value & 1 else 0)
    return value


_CRC32C = tuple(_crc_word(n) for n in range(256))


def _valid(block: bytes, tag: bytes) -> bool:
    if not block.startswith(tag):
        return False
    crc = 0xffffffff
    for b in block[:4] + bytes(4) + block[8:]:
        crc = _CRC32C[(crc ^ b) & 255] ^ (crc >> 8)
    return crc ^ 0xffffffff == int.from_bytes(block[4:8], "little")


def _le(data: bytes, start: int, width: int = 4) -> int:
    _require(start + width <= len(data))
    return int.from_bytes(data[start:start + width], "little")


def _regions(source: BinaryIO, length: int) -> Dict[bytes, Tuple[int, int]]:
    headers = [_read(source, n * _CHUNK, 4096) for n in (1, 2)]
    valid = [h for h in headers if _valid(h, b"head")]
    _require(bool(valid), "VHDX header checksum failed")
    head = max(valid, key=lambda data: _le(data, 8, 8))
    _require(sum(h[8:16] == head[8:16] for h in valid) == 1, "ambiguous VHDX headers")
    _require(_le(head, 66, 2) == 1 and not any(head[48:64]), "VHDX needs log replay or a different version")
    log, log_size = _le(head, 72, 8), _le(head, 68)
    _require(log >= _MIB and log % _MIB == 0 and log_size >= _MIB
             and log_size % _MIB == 0 and log + log_size <= length)
    tables = [_read(source, n * _CHUNK, _CHUNK) for n in (3, 4)]
    _require(tables[0] == tables[1] and _valid(tables[0], b"regi"), "inconsistent VHDX directories")
    table = tables[0]
    count = _le(table, 8)
    _require(count <= 2047)
    regions: Dict[bytes, Tuple[int, int]] = {b"log": (log, log_size)}
    for i in range(count):
        pos = 16 + 32 * i
        tag = table[pos:pos+16]
        start, size = _le(table, pos+16, 8), _le(table, pos+24)
        _require(tag in (_BAT, _META) or not _le(table, pos+28) & 1, "unknown required VHDX region")
        _require(tag not in regions and start >= _MIB and start % _MIB == 0 and size % _MIB == 0
                 and size >= _MIB and start + size <= length)
        regions[tag] = start, size
    _require(_BAT in regions and _META in regions)
    spans = sorted(regions.values())
    _require(all(a + size <= b for (a, size), (b, _) in zip(spans, spans[1:])), "overlapping VHDX regions")
    return regions


def _parameters(source: BinaryIO, region: Tuple[int, int]) -> Tuple[int, int]:
    base, span = region
    meta = _read(source, base, _CHUNK)
    count = _le(meta, 10, 2)
    _require(meta.startswith(b"metadata") and count <= 2047)
    values = {}
    sizes = {_PARAMETERS: 8, _LOGICAL: 4, _PHYSICAL: 4, _SIZE: 8, _DISK_ID: 16}
    for n in range(count):
        pos = 32 + n * 32
        tag = meta[pos:pos+16]
        rel, size = _le(meta, pos+16), _le(meta, pos+20)
        _require(tag != _PARENT, "VHDX parent locator, no related files opened")
        if tag not in sizes:
            _require(not _le(meta, pos+24) & 4, "unknown required VHDX metadata")
            continue
        _require(tag not in values and _CHUNK <= rel and rel + size <= span and size == sizes[tag])
        values[tag] = _read(source, base + rel, size)
    _require(values.keys() == sizes.keys())
    _require(_le(values[_PARAMETERS], 4) in (0, 1), "VHDX with a parent or unsupported parameters")
    _require(_le(values[_LOGICAL], 0) == 512, "unsupported VHDX logical sector size")
    return _le(values[_SIZE], 0, 8), _le(values[_PARAMETERS], 0)


def _vhdx(source: BinaryIO, length: int, budget: int) -> Tuple[int, int, List[int]]:
    _require(_read(source, 0, 8) == b"vhdxfile")
    regions = _regions(source, length)
    size, block = _parameters(source, regions[_META])
    _check_size(size, budget)
    _require(_MIB <= block <= 256 * _MIB and (block & (block - 1)) == 0)
    table, room = regions[_BAT]
    positions = []
    per_chunk = (1 << 32) // block  # a 1 MiB bitmap describes this many 512-byte sector blocks
    for i in range((size + block - 1) // block):
        rel = (i + i // per_chunk) * 8
        _require(rel + 8 <= room)
        entry = _le(_read(source, table + rel, 8), 0, 8)
        state = entry & 7
        _require(state in (0, 2, 6) and not entry & 0xffff8, "unsupported VHDX block state")
        if state != 6:
            positions.append(-1)
            continue
        start = entry & ~(_MIB - 1)
        _require(start >= _MIB and start + block <= length)
        _require(all(start >= base + span or start + block <= base for base, span in regions.values()),
                 "VHDX data overlaps a reserved region")
        positions.append(start)
    allocated = sorted(p for p in positions if p >= 0)
    _require(all(a + block <= b for a, b in zip(allocated, allocated[1:])), "overlapping VHDX blocks")
    return size, block, positions


def _copy(source: BinaryIO, dest: BinaryIO, start: int, count: int) -> None:
    while count:
        n = min(_CHUNK, count)
        dest.write(bytes(n) if start < 0 else _read(source, start, n))
        if start >= 0:
            start += n
        count -= n


def disk_copy(archive: Path, kind: str, target: Path, budget: int) -> int:
    """Write only the bounded logical sectors into a private temporary file."""
    with archive.open("rb") as src:
        length = os.fstat(src.fileno()).st_size
        reader = _vhd if kind == "vhd" else _vhdx
        size, block, positions = reader(src, length, budget)
        with target.open("xb") as dst:
            for index, offset in enumerate(positions):
                _copy(src, dst, offset, min(block, size - index * block))
    return size


def _filesystem(sector: bytes) -> str:
    if sector[510:512] == b"\x55\xaa":
        if sector[3:11] == b"NTFS    ":
            return "ntfs"
        if sector[54:62] in (b"FAT12   ", b"FAT16   ") or sector[82:90] == b"FAT32   ":
            return "fat"
    return ""


def _gpt(source: BinaryIO, length: int) -> Iterator[Tuple[int, int]]:
    header = _read(source, 512, 512)
    used = _le(header, 12)
    _require(header.startswith(b"EFI PART") and 92 <= used <= 512 and _le(header, 24, 8) == 1)
    crc = zlib.crc32(header[:16] + bytes(4) + header[20:used])
    _require(crc == _le(header, 16), "invalid GPT header checksum")
    first, last = _le(header, 40, 8), _le(header, 48, 8)
    start = _le(header, 72, 8)
    count, stride = _le(header, 80), _le(header, 84)
    _require(2 <= start < first <= last < length // 512)
    _require(1 <= count <= 256 and stride in (128, 256) and count * stride <= (first - start) * 512)
    table = _read(source, start * 512, count * stride)
    _require(zlib.crc32(table) == _le(header, 88), "invalid GPT directory checksum")
    for pos in range(0, len(table), stride):
        if any(table[pos:pos+16]):
            low, high = _le(table, pos+32, 8), _le(table, pos+40, 8)
            _require(first <= low <= high <= last)
            yield low * 512, (high - low + 1) * 512


def _partitions(source: BinaryIO, size: int, sector: bytes) -> Iterator[Tuple[int, int]]:
    _require(sector[-2:] == b"\x55\xaa", "unrecognised disk filesystem")
    positions = [i for i in range(446, 510, 16) if sector[i+4]]
    if any(sector[i+4] == 0xee for i in positions):
        _require(len(positions) == 1, "hybrid partition table not supported")
        yield from _gpt(source, size)
        return
    for pos in positions:
        _require(sector[pos+4] not in (5, 15, 0x85), "extended partitions are not followed")
        yield _le(sector, pos+8) * 512, _le(sector, pos+12) * 512


def volumes(disk: Path, size: int) -> Iterator[Volume]:
    """Unpartitioned volumes, primary MBR partitions or the checked primary GPT."""
    with disk.open("rb") as src:
        first = _read(src, 0, 512)
        fmt = _filesystem(first)
        if fmt:
            yield Volume(fmt, 0, size)
            return
        ranges: List[Tuple[int, int]] = []
        for start, span in _partitions(src, size, first):
            _require(start >= 512 and span > 0 and start + span <= size, "invalid partition bounds")
            _require(all(start >= end or start + span <= lo for lo, end in ranges), "overlapping partitions")
            ranges.append((start, start + span))
        _require(bool(ranges), "no readable disk filesystem")
        for start, end in ranges:
            yield Volume(_filesystem(_read(src, start, 512)), start, end - start)


def partition_copy(disk: Path, volume: Volume, target: Path) -> None:
    with disk.open("rb") as src, target.open("xb") as dst:
        _copy(src, dst, volume.offset, volume.size)
