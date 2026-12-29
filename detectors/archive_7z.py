"""The members of a 7z archive as plain files, each named by its number in the list (CR-100, CR-101).

py7zr unpacks by name and believes what the list says about a member. A link mark makes it write a real link,
a folder mark nothing at all; one wrong checksum, one name that this system cannot write or one damaged block
ends the archive for all the others. Other programs unpack the rest. So each member is renamed to its number
and loses its marks before anything is written, and what comes out is compared with its size and its checksum
here.

A 7-Zip program knows more methods (BCJ2, ARM64, Swap2). It writes all contents into one pipe, never to a file;
the sizes in the list say where each of them begins."""

from __future__ import annotations

import contextlib
import os
import zlib
from pathlib import Path
from typing import Any, Collection, Dict, List, NamedTuple, Optional, Tuple

from .macos_packages import SevenZipMember

_CHUNK = 64 * 1024
_ENCRYPTION = b"\x06\xf1\x07\x01"


class Said(NamedTuple):
    """What the list says about a member."""
    size: int
    checksum: Optional[int] = None
    locked: bool = False                  # encrypted; one archive can hold both kinds


def said(member: Any) -> Said:
    return Said(int(member.uncompressed or 0), member.crc32, member.folder is not None
                and any(coder["method"] == _ENCRYPTION for coder in member.folder.coders))


def _checksum(path: Path) -> int:
    crc = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            crc = zlib.crc32(chunk, crc)
    return crc


def unpack(archive: Path, password: Optional[str], members: List[Said], wanted: Collection[int],
           folder: Path) -> Dict[int, bool]:
    """Write these members to FOLDER/NUMBER. Returns those that came out in their full size, and for each
    whether it fits its checksum. A wrong password can give the full size too: then only that tells."""
    import py7zr
    with contextlib.suppress(Exception), py7zr.SevenZipFile(archive, password=password) as z:
        for n, info in enumerate(z.files.files_list):
            for mark in ("attributes", "digest", "lastwritetime"):
                info.pop(mark, None)
            info["filename"] = str(n)
        streams = z.header.main_streams
        for block in streams.unpackinfo.folders if streams else ():
            block.crc = None
        z.password_protected = False          # a thread for each block: a damaged one stops only itself
        z.extract(path=folder, targets={str(n) for n in wanted})
    fits = {}
    for n in wanted:
        size, checksum, locked = members[n]
        path = folder / str(n)
        if path.is_file() and path.stat().st_size == size:
            right = _checksum(path) == checksum if checksum is not None else not locked
            if right or not locked:
                fits[n] = right
    return fits


def stream(tool: str, archive: Path, members: List[Said], wanted: Collection[int], folder: Path, work: Path,
           limit: int) -> Tuple[Dict[int, bool], int]:
    """The same through a 7-Zip program, as far as `limit` bytes; also returns how many were read. What does
    not fit its checksum may be anything (a damaged block moves all that follows) and is left out."""
    fits: Dict[int, bool] = {}
    unproven: List[int] = []
    read, buffer, last = 0, b"", max(wanted, default=-1)
    member = SevenZipMember(tool, archive, "", work, kind="7z")
    try:
        chunks = member.chunks()
        for n, (size, checksum, _) in enumerate(members):
            if n > last and not unproven or read + size > limit:
                break
            left, crc = size, 0
            with open(folder / str(n) if n in wanted else os.devnull, "wb") as out:
                while left:
                    buffer = buffer or next(chunks, b"")
                    if not buffer:
                        break
                    piece, buffer = buffer[:left], buffer[left:]
                    out.write(piece)
                    crc, left = zlib.crc32(piece, crc), left - len(piece)
            read += size - left
            if left:
                break
            if n in wanted and checksum is None and size:
                unproven.append(n)
            elif n in wanted and (not size or crc == checksum):
                fits[n] = True
        else:                                 # to the last byte, and 7-Zip has nothing to say against it
            whole = not buffer and not next(chunks, b"")
            if member.close() and whole:
                fits.update(dict.fromkeys(unproven, True))
    finally:
        member.close()
    return fits, read
