"""Minimal writer for RAR 2.9 (RAR 4.x) test archives with STORED members.

Creating RAR archives needs WinRAR, which is not free software, so the tests
write the format themselves. Stored (method 0x30) members are a legal RAR
archive that every reader (rarfile, 7-Zip, unrar, unar, bsdtar) accepts, and
they let a test choose any member name, content, host OS and mode bits.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Container, Iterable, Tuple

MARKER = b"Rar!\x1a\x07\x00"
_HOST_WIN, _HOST_UNIX = 2, 3
_LONG_BLOCK, _UNICODE, _FOLDER = 0x8000, 0x0200, 0x00E0


def _block(head_type: int, flags: int, body: bytes) -> bytes:
    size = 7 + len(body)
    after_crc = struct.pack("<BHH", head_type, flags, size) + body
    return struct.pack("<H", zlib.crc32(after_crc) & 0xFFFF) + after_crc


def _file(name: str, data: bytes, mode: int, hidden: bool = False, packed: bool = False) -> bytes:
    folder = name.endswith("/")
    name = name.rstrip("/")
    raw = name.encode("utf-8")
    flags = _LONG_BLOCK | (_FOLDER if folder else 0)
    try:
        raw.decode("ascii")
    except UnicodeDecodeError:
        # RAR's "unicode" names: a byte form, NUL, then RAR's packed UTF-16
        # (accepted by rarfile, 7-Zip and unar).
        flags |= _UNICODE
        raw = name.encode("utf-8") + b"\x00" + _rar_unicode(name)
    host = _HOST_UNIX if mode else _HOST_WIN
    attr = mode or (0x10 if folder else 0x20) | (2 if hidden else 0)     # as Windows numbers them
    body = struct.pack("<IIBIIBBHI", len(data), len(data), host, zlib.crc32(data),
                       0x5A210000, 20, 0x33 if packed else 0x30, len(raw), attr) + raw
    return _block(0x74, flags, body) + data


def _rar_unicode(name: str) -> bytes:
    """RAR's compressed UTF-16 name encoding, using only the 'two bytes' opcode."""
    out = bytearray([0])                               # high byte (unused by opcode 2)
    units = name.encode("utf-16-le")
    pairs = [units[i:i + 2] for i in range(0, len(units), 2)]
    for start in range(0, len(pairs), 4):
        group = pairs[start:start + 4]
        flag = 0
        for j in range(len(group)):
            flag |= 2 << (6 - 2 * j)                   # opcode 2: low byte, high byte
        out.append(flag)
        for pair in group:
            out += pair
    return bytes(out)


def build_rar(path: Path, members: Iterable[Tuple[str, bytes]] = (),
              unix_modes: dict = None, hidden: Container[str] = (), packed: Container[str] = ()) -> Path:
    """`members` are (name, data), a folder ends in a slash; `unix_modes` maps a name to
    its st_mode (e.g. 0o120777 makes the entry a symbolic link whose data is the link
    target); Windows does not show the `hidden` ones; the `packed` ones are said to be
    compressed (they are not, so nothing can read them)."""
    unix_modes = unix_modes or {}
    out = bytearray(MARKER)
    out += _block(0x73, 0, b"\x00" * 6)                # main archive header
    for name, data in members:
        out += _file(name, data, unix_modes.get(name, 0), name in hidden, name in packed)
    out += _block(0x7B, 0x4000, b"")                   # end of archive
    path = Path(path)
    path.write_bytes(bytes(out))
    return path


# ---------- multi-volume sets (name.part1.rar, name.part2.rar, ...)
_MAIN_VOLUME, _MAIN_NEWNUMBERING, _MAIN_FIRSTVOLUME = 0x0001, 0x0010, 0x0100
_SPLIT_BEFORE, _SPLIT_AFTER = 0x01, 0x02
_END_NEXT_VOLUME = 0x0001

# One piece of a member inside one volume: (name, the bytes in this volume,
# the whole file, continues from the previous volume, continues in the next).
Piece = Tuple[str, bytes, bytes, bool, bool]


def whole(name: str, data: bytes) -> Piece:
    """A member that starts and ends inside one volume."""
    return (name, data, data, False, False)


def split(name: str, data: bytes, parts: int) -> list:
    """`data` cut into `parts` pieces, one for each of consecutive volumes."""
    step = -(-len(data) // parts)
    chunks = [data[i:i + step] for i in range(0, len(data), step)]
    return [(name, c, data, i > 0, i < len(chunks) - 1) for i, c in enumerate(chunks)]


def _piece(piece: Piece) -> bytes:
    name, chunk, data, before, after = piece
    raw = name.encode("utf-8")
    flags = _LONG_BLOCK | (_SPLIT_BEFORE if before else 0) | (_SPLIT_AFTER if after else 0)
    # RAR 4 stores the CRC of the whole file in its last piece, of the piece elsewhere.
    crc = zlib.crc32(chunk if after else data)
    body = struct.pack("<IIBIIBBHI", len(chunk), len(data), _HOST_WIN, crc,
                       0x5A210000, 20, 0x30, len(raw), 0x20) + raw
    return _block(0x74, flags, body) + chunk


def build_volumes(folder: Path, stem: str, volumes: Iterable[Iterable[Piece]]) -> list:
    """Writes `stem`.part1.rar, .part2.rar, ...: `volumes` lists the pieces of
    each volume in order. Returns the paths."""
    volumes = [list(v) for v in volumes]
    paths = []
    for i, pieces in enumerate(volumes):
        first, last = i == 0, i == len(volumes) - 1
        main = _MAIN_VOLUME | _MAIN_NEWNUMBERING | (_MAIN_FIRSTVOLUME if first else 0)
        out = bytearray(MARKER) + _block(0x73, main, b"\x00" * 6)
        for piece in pieces:
            out += _piece(piece)
        out += _block(0x7B, 0x4000 | (0 if last else _END_NEXT_VOLUME), b"")
        path = Path(folder) / f"{stem}.part{i + 1}.rar"
        path.write_bytes(bytes(out))
        paths.append(path)
    return paths
