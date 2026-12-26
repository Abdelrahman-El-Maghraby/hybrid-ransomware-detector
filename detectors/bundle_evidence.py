"""Bounded package evidence for an extracted, thin, 64-bit Mach-O application.

A pair of files with the expected names says nothing about the executable. Require
the two special slots of its embedded SHA-256 CodeDirectory and each code page
to match. This checks internal consistency only. It does not authenticate the
author, grant trust or skip scanning. Unsupported layouts keep the finding.

See Apple's TN3126 and xnu/osfmk/kern/cs_blobs.h.
"""
from __future__ import annotations

import hashlib
import os
import struct
from typing import BinaryIO

_MAX_METADATA = 64 * 1024
_MAX_CODE = 64 * 1024 * 1024
_MAX_DIRECTORY = 1024 * 1024


def _metadata(path: str) -> bytes:
    with open(path, "rb") as stream:
        data = stream.read(_MAX_METADATA + 1)
    if not data.strip() or len(data) > _MAX_METADATA:
        return b""
    return hashlib.sha256(data).digest()


def _command(stream: BinaryIO, size: int) -> int:
    """Offset of the LC_CODE_SIGNATURE occupying the tail, or zero."""
    magic, kind, count, length = struct.unpack("<I8xIII8x", stream.read(32))
    if magic != 0xfeedfacf or kind != 2 or count > 512 or length > _MAX_METADATA:
        return 0
    commands = stream.read(length)
    pos = 0
    for _ in range(count):
        command, step = struct.unpack_from("<II", commands, pos)
        if step < 8 or pos + step > length:
            return 0
        if command == 0x1d and step == 16:
            start: int
            start, span = struct.unpack_from("<II", commands, pos + 8)
            if start >= 32 + length and start + span == size:
                return start
            return 0
        pos += step
    return 0


def _directory(stream: BinaryIO, start: int, span: int) -> bytes:
    stream.seek(start)
    magic, size, count = struct.unpack(">III", stream.read(12))
    if magic != 0xfade0cc0 or size > span or not 1 <= count <= 64:
        return b""
    for _ in range(count):
        slot, offset = struct.unpack(">II", stream.read(8))
        if slot != 0:
            continue
        if offset < 12 + 8 * count or offset + 44 > size:
            return b""
        stream.seek(start + offset)
        head = stream.read(8)
        magic, length = struct.unpack(">II", head)
        if magic != 0xfade0c02 or offset + length > size or not 44 <= length <= _MAX_DIRECTORY:
            return b""
        return head + stream.read(length - 8)
    return b""


def bundle_matches(program: str, info: str, resources: str) -> bool:
    try:
        with open(program, "rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if not 32 <= size <= _MAX_CODE:
                return False
            start = _command(stream, size)
            if not start:
                return False
            cd = _directory(stream, start, size - start)
            if len(cd) < 44 or cd[36:38] != b"\x20\x02" or cd[39] not in (12, 14):
                return False
            first, special, count, limit = struct.unpack_from(">I4xIII", cd, 16)
            page = 1 << cd[39]
            if (special < 3 or first < 44 + special * 32 or first + count * 32 > len(cd)
                    or limit != start or count != (start + page - 1) // page):
                return False
            if cd[first-32:first] != _metadata(info) or cd[first-96:first-64] != _metadata(resources):
                return False
            stream.seek(0)
            for pos in range(0, start, page):
                block = stream.read(min(page, start - pos))
                if hashlib.sha256(block).digest() != cd[first:first+32]:
                    return False
                first += 32
            return True
    except (OSError, struct.error):
        return False
