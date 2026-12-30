"""Bounded, read-only views of standalone virtual disks (CR-75, CR-124).

Only bytes in this file can supply a sector. Never mount a disk, replay a log,
look up a parent or pass a virtual disk to an external disk driver.
A fault costs the part that it stands in, not the whole disk: `Disk.faults`
says what was not read.
"""

from __future__ import annotations

import os
import struct
import sys
import zlib
from array import array
from bisect import bisect_left
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, NamedTuple, Optional, Tuple
from uuid import UUID

_MIB = 1 << 20
_LARGEST = 64 << 40                         # no format allows more. Only what the file holds is copied
_TABLE = 16 * _MIB                          # so much is read of a list of blocks
_CHUNK = 65536
_DRIVES = 64                                # volumes that are read in one disk
_EXTENDED = (5, 15, 0x85)
_BAT = UUID("2dc27766-f623-4200-9d64-115e9bfd4a08").bytes_le
_META = UUID("8b7ca206-4790-4b9a-b8fe-575f050f886e").bytes_le
_PARAMETERS = UUID("caa16737-fa36-4d43-b3b6-33f0aa44e76b").bytes_le
_SIZE = UUID("2fa54224-cd1b-4876-b211-5dbed83bf4b8").bytes_le
_LOGICAL = UUID("8141bf1d-a96f-4709-ba47-f233a8faab5f").bytes_le
_KNOWN = {_PARAMETERS: 8, _SIZE: 8, _LOGICAL: 4,
          UUID("cda348c7-445d-4471-9cc9-e9885251c556").bytes_le: 4,           # physical sector size
          UUID("beca12ab-b2e6-4523-93ef-c309e000c746").bytes_le: 16}          # the name of the disk
_PARENT = UUID("a8d35f2d-b30b-454d-abf7-d3d84834ab0c").bytes_le
_RESERVED = UUID("e3c9e316-0b5c-4db8-817d-f92df00215ae").bytes_le             # Windows keeps no files there


class DiskError(ValueError):
    """Unsupported or incomplete disk, with a fixed reason safe for reports."""


class Volume(NamedTuple):
    kind: str
    offset: int
    size: int


def _require(ok: bool, reason: str = "invalid virtual disk metadata") -> None:
    if not ok:
        raise DiskError(reason)


def _read(source: BinaryIO, offset: int, size: int) -> bytes:
    _require(offset >= 0 and 0 <= size <= _TABLE)
    source.seek(offset)
    data = source.read(size)
    _require(len(data) == size, "truncated virtual disk")
    return data


def _sparse(target: BinaryIO) -> bool:
    """May the file have gaps? Windows fills them with zeros unless it is told not to."""
    if sys.platform == "win32":
        import ctypes
        import msvcrt
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(target.fileno()))
        return bool(ctypes.windll.kernel32.DeviceIoControl(
            handle, 0x900C4, None, 0, None, 0, ctypes.byref(ctypes.c_ulong()), None))
    return True


class Disk:
    """The sectors of a virtual disk. What the file does not hold is read as zeros."""

    def __init__(self, source: BinaryIO, size: int, block: int, sector: int = 512):
        _require(512 <= size <= _LARGEST)
        self.source, self.size, self.block, self.sector = source, size, block, sector
        self.length = os.fstat(source.fileno()).st_size
        self.blocks = (size + block - 1) // block
        self.order = array("Q")              # the blocks with data, from the first to the last ...
        self.places = array("Q")             # ... and where each of them begins in the file
        self.faults: List[str] = []

    def fault(self, reason: str) -> None:
        if reason not in self.faults:
            self.faults.append(reason)

    def add(self, index: int, start: int) -> None:
        end = start + min(self.block, self.size - index * self.block)
        if end > self.length:
            self.fault("a part of the disk is missing in the file")
        if start < self.length:
            self.order.append(index)
            self.places.append(start)

    def _held(self, offset: int, count: int) -> Iterator[Tuple[int, int, int]]:
        """What the file holds of a range: the place in the range, the place in the file and the size."""
        end = offset + count
        for i in range(bisect_left(self.order, offset // self.block), len(self.order)):
            begin = self.order[i] * self.block
            if begin >= end:
                break
            low, high = max(begin, offset), min(begin + self.block, end)
            yield low - offset, self.places[i] + low - begin, high - low

    def read(self, offset: int, count: int) -> bytes:
        data = bytearray(count)
        for at, start, size in self._held(offset, count):
            self.source.seek(start)
            part = self.source.read(size)
            data[at:at + len(part)] = part
        return bytes(data)

    def held(self, volume: Volume) -> int:
        """How much of a volume the file holds, to the size of a block."""
        first = bisect_left(self.order, volume.offset // self.block)
        last = bisect_left(self.order, (volume.offset + volume.size + self.block - 1) // self.block)
        return min(volume.size, (last - first) * self.block)

    def copy(self, volume: Volume, target: Path) -> None:
        """Write one volume into a private temporary file, with the first sector as 7-Zip wants it."""
        try:
            with target.open("xb") as dst:
                _require(_sparse(dst) or volume.size <= 1 << 30, "no room for a copy of the disk")
                for at, start, size in self._held(volume.offset, volume.size):
                    dst.seek(at)
                    self.source.seek(start)
                    for left in range(size, 0, -_CHUNK):
                        dst.write(self.source.read(min(_CHUNK, left)))
                dst.seek(0)
                dst.write(_plain(self.read(volume.offset, 512), volume.kind))
                if dst.seek(0, os.SEEK_END) < volume.size:      # `truncate` writes all the zeros on Windows
                    dst.seek(volume.size - 1)
                    dst.write(b"\0")
        except OSError as exc:
            raise DiskError("no room for a copy of the disk") from exc


def disk_kind(path: Path) -> Optional[str]:
    with path.open("rb") as src:
        signature = src.read(8)
        if signature == b"vhdxfile":
            return "vhdx"
        if signature == b"conectix":
            return "vhd"
        if os.fstat(src.fileno()).st_size >= 512:
            src.seek(-512, os.SEEK_END)
            if src.read(8) == b"conectix":
                return "vhd"
    return None


def _sound(raw: bytes, magic: bytes, at: int) -> bool:
    checksum = int.from_bytes(raw[at:at+4], "big")
    return raw.startswith(magic) and (checksum + sum(raw[:at]) + sum(raw[at+4:])) == 0xffffffff


def _vhd(source: BinaryIO, length: int) -> Disk:
    # The footer stands at the end. The copy at the beginning of a growing disk is for a damaged one.
    found = [f for f in (_read(source, at, 512) for at in (length - 512, 0)) if _sound(f, b"conectix", 64)]
    _require(bool(found), "the footer of the VHD is damaged")
    footer = found[0]
    size, kind = int.from_bytes(footer[48:56], "big"), int.from_bytes(footer[60:64], "big")
    if kind == 2:
        disk = Disk(source, size, max(_MIB, size))
        disk.add(0, 0)
        return disk
    _require(kind == 3, "differencing or unsupported VHD, no parent opened")
    header = _read(source, int.from_bytes(footer[16:24], "big"), 1024)
    _require(_sound(header, b"cxsparse", 36), "the header of the VHD is damaged")
    table, block = int.from_bytes(header[16:24], "big"), int.from_bytes(header[32:36], "big")
    _require(512 * 1024 <= block <= 256 * _MIB and (block & (block - 1)) == 0)
    bitmap = ((block // 512 + 4095) // 4096) * 512
    disk = Disk(source, size, block)
    if any(f[48:64] != footer[48:64] for f in found):
        disk.fault("the two footers of the VHD differ")
    for index, place in enumerate(_table(disk, "I", table, int.from_bytes(header[28:32], "big"), "big")):
        if place != 0xffffffff:
            disk.add(index, place * 512 + bitmap)
    return disk


def _table(disk: Disk, form: str, start: int, count: int, order: str) -> array[int]:
    """The list of blocks, as far as it stands in the file."""
    rows = array(form)
    room = min(count * rows.itemsize, max(0, disk.length - start), _TABLE)
    rows.frombytes(_read(disk.source, start, room // rows.itemsize * rows.itemsize))
    if order != sys.byteorder:
        rows.byteswap()
    if len(rows) < disk.blocks:
        disk.fault("the list of blocks is too short")
    return rows[:disk.blocks] if form == "I" else rows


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


def _regions(source: BinaryIO, faults: List[str]) -> Dict[bytes, Tuple[int, int]]:
    headers = [_read(source, n * _CHUNK, 4096) for n in (1, 2)]
    valid = [h for h in headers if _valid(h, b"head")]
    _require(bool(valid), "VHDX header checksum failed")
    head = max(valid, key=lambda data: _le(data, 8, 8))
    _require(sum(h[8:16] == head[8:16] for h in valid) == 1, "ambiguous VHDX headers")
    _require(_le(head, 66, 2) == 1, "unsupported VHDX version")
    if any(head[48:64]):
        faults.append("the VHDX has a log with changes, which is not replayed")
    tables = [t for t in (_read(source, n * _CHUNK, _CHUNK) for n in (3, 4)) if _valid(t, b"regi")]
    _require(bool(tables), "both VHDX directories are damaged")
    if any(t != tables[0] for t in tables):
        faults.append("the VHDX has two different directories")
    count = _le(tables[0], 8)
    _require(count <= 2047)
    regions: Dict[bytes, Tuple[int, int]] = {}
    for pos in range(16, 16 + 32 * count, 32):
        tag = tables[0][pos:pos+16]
        if tag in (_BAT, _META):
            _require(tag not in regions)
            regions[tag] = _le(tables[0], pos+16, 8), _le(tables[0], pos+24)
        else:
            _require(not _le(tables[0], pos+28) & 1, "unknown required VHDX region")
    _require(len(regions) == 2)
    return regions


def _vhdx(source: BinaryIO, length: int) -> Disk:
    faults: List[str] = []
    regions = _regions(source, faults)
    base, _ = regions[_META]
    meta = _read(source, base, _CHUNK)
    count = _le(meta, 10, 2)
    _require(meta.startswith(b"metadata") and count <= 2047)
    values = {}
    for pos in range(32, 32 + 32 * count, 32):
        tag, size = meta[pos:pos+16], _le(meta, pos+20)
        if tag in _KNOWN:
            _require(tag not in values and size == _KNOWN[tag])
            values[tag] = _read(source, base + _le(meta, pos+16), size)
        else:
            _require(tag == _PARENT or not _le(meta, pos+24) & 4, "unknown required VHDX metadata")
    _require(values.keys() >= {_PARAMETERS, _SIZE, _LOGICAL})
    _require(not _le(values[_PARAMETERS], 4) & 2, "VHDX with a parent, no related files opened")
    block, sector = _le(values[_PARAMETERS], 0), _le(values[_LOGICAL], 0)
    _require(_MIB <= block <= 256 * _MIB and (block & (block - 1)) == 0 and sector in (512, 4096))
    disk = Disk(source, _le(values[_SIZE], 0, 8), block, sector)
    disk.faults += faults
    step = (sector << 23) // block + 1       # the last entry of so many is about the sectors of a parent
    table, room = regions[_BAT]
    for index, entry in enumerate(_table(disk, "Q", table, room // 8, "little")):
        number = index - index // step
        if number >= disk.blocks:
            break
        if index % step == step - 1 or entry & 7 not in (4, 5, 6, 7):
            continue
        if entry & 7 != 6:
            disk.fault("unsupported VHDX block state")
        disk.add(number, entry >> 20 << 20)
    return disk


def open_disk(source: BinaryIO, kind: str) -> Disk:
    return (_vhd if kind == "vhd" else _vhdx)(source, os.fstat(source.fileno()).st_size)


def _volume(disk: Disk, start: int) -> Optional[Volume]:
    """The filesystem that begins here, by what the drivers of Windows look at. The one for FAT asks neither for
    the name of the format nor for the last two bytes (FatIsBootSectorFat in the published source of fastfat).
    The size is the one that the volume gives, because a wrong one in the partition table would cut it."""
    boot = disk.read(start, 512)
    size, cluster, reserved, tables, roots, small, media, span = struct.unpack_from("<HBHBHHBH", boot, 11)
    large, wide, _, version = struct.unpack_from("<IIHH", boot, 32)
    if boot[3:11] == b"EXFAT   ":
        return Volume("exfat", start, disk.size - start)
    if boot[3:11] == b"NTFS    ":
        kind, count = "ntfs", _le(boot, 40, 8) + 1
    elif (boot[0] in (0xe9, 0xeb, 0x49) and size in (512, 1024, 2048, 4096)
          and cluster and not cluster & (cluster - 1) and reserved and tables and (small or large)
          and (roots if span else wide and not version) and (media == 0xf0 or media >= 0xf8)):
        kind, count = "fat", small or large
    else:
        return None
    return Volume(kind, start, max(512, min(count * size, disk.size - start)))


def _plain(sector: bytes, kind: str) -> bytes:
    """The first sector of a volume with the usual values where Windows does not look, but 7-Zip does."""
    data = bytearray(sector)
    data[510:512] = b"\x55\xaa"
    if kind == "ntfs":
        data[:3], data[21], data[36:40] = b"\xeb\x52\x90", 0xf8, b"\x80\0\x80\0"
    elif data[22:24] == bytes(2):
        data[:3], data[52:64] = b"\xeb\x58\x90", bytes(12)
    else:
        data[:3] = b"\xeb\x3c\x90"
    return bytes(data)


def _gpt(disk: Disk) -> Iterator[int]:
    """Where the partitions begin, by the directory in front, or by its copy at the end if that one is damaged."""
    for at in (disk.sector, disk.size - disk.sector):
        header = disk.read(at, 512)
        used, count, stride = _le(header, 12), _le(header, 80), _le(header, 84)
        if (not header.startswith(b"EFI PART") or not 92 <= used <= 512 or not 0 < count * stride <= _MIB
                or stride % 128 or zlib.crc32(header[:16] + bytes(4) + header[20:used]) != _le(header, 16)):
            continue
        table = disk.read(_le(header, 72, 8) * disk.sector, count * stride)
        if zlib.crc32(table) != _le(header, 88):
            continue
        for pos in range(0, len(table), stride):
            if table[pos:pos+16] not in (bytes(16), _RESERVED):
                yield _le(table, pos+32, 8) * disk.sector
        return
    disk.fault("both GPT directories are damaged")


def _entries(disk: Disk, at: int) -> Iterator[Tuple[int, int]]:
    """The kind and the start of each partition in a table of the old form."""
    sector = disk.read(at, 512)
    if sector[510:512] == b"\x55\xaa":
        for pos in range(446, 510, 16):
            if sector[pos+4]:
                yield sector[pos+4], _le(sector, pos+8) * disk.sector


def _partitions(disk: Disk) -> Iterator[int]:
    for kind, start in _entries(disk, 0):
        if kind == 0xee:
            yield from _gpt(disk)
        elif kind not in _EXTENDED:
            yield start
        else:                                # each table names one drive and the place of the next table
            here: Optional[int] = start
            for _ in range(_DRIVES):
                if here is None:
                    break
                table, here = here, None
                for inner, place in _entries(disk, table):
                    if inner in _EXTENDED:
                        here = start + place
                    else:
                        yield table + place


def volumes(disk: Disk) -> Iterator[Volume]:
    """The disk as one volume, its partitions, or both if its first sector can be read in both ways."""
    whole = _volume(disk, 0)
    if whole:
        yield whole
    seen, found = {0}, 0
    for start in _partitions(disk):
        if start in seen:
            continue
        seen.add(start)
        volume = _volume(disk, start)
        if volume and found < _DRIVES:
            found += 1
            yield volume
        elif not whole:
            disk.fault("unsupported partition filesystem")
    _require(bool(whole) or len(seen) > 1, "unrecognised disk filesystem")
