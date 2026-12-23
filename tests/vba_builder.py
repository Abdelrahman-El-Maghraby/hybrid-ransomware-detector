"""Office files with macros, built from the text of the macros (MS-OVBA, MS-CFB).

`project(modules)` is what Office stores as vbaProject.bin: the list of the modules and the
packed source of each. The compiled half of a module is left empty, as programs other than
Office leave it. Nothing here compiles or runs a macro."""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Dict, Tuple

from detectors.cfb_writer import write_cfb

_TYPES = '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'


def packed(data: bytes) -> bytes:
    """The compression of MS-OVBA 2.4.1: blocks of 4,096 bytes, repeats as references."""
    out = bytearray(b"\x01")
    for start in range(0, len(data), 4096):
        block, body, at = data[start:start + 4096], bytearray(), 0
        while at < len(block):
            flags, mark = 0, len(body)
            body.append(0)
            for bit in range(8):
                if at >= len(block):
                    break
                offset, length = _repeat(block, at)
                if length < 3:
                    body.append(block[at])
                    at += 1
                    continue
                width = max(4, (at - 1).bit_length())
                body += struct.pack("<H", (offset - 1) << (16 - width) | (length - 3))
                flags |= 1 << bit
                at += length
            body[mark] = flags
        if len(body) >= 4096:
            out += struct.pack("<H", 0x3FFF) + block.ljust(4096, b"\0")
        else:
            out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)


def _repeat(block: bytes, at: int) -> Tuple[int, int]:
    """(distance, length) of the longest earlier text that is repeated at `at`."""
    longest = min(len(block) - at, (0xFFFF >> max(4, (max(at, 1) - 1).bit_length())) + 3)
    found, length = 0, 0
    while length < longest:
        place = block.rfind(block[at:at + length + 1], 0, at + length)
        if place < 0:
            break
        found, length = at - place, length + 1
    return found, length


def _record(number: int, data: bytes) -> bytes:
    return struct.pack("<HL", number, len(data)) + data


def project(modules: Dict[str, str], codepage: int = 1252) -> bytes:
    """A vbaProject.bin with these modules ({name: source})."""
    word, number = struct.Struct("<H").pack, struct.Struct("<L").pack
    codec = f"cp{codepage}"
    listed = b"".join([
        _record(0x01, number(1)), _record(0x02, number(0x409)), _record(0x14, number(0x409)),
        _record(0x03, word(codepage)), _record(0x04, b"VBAProject"), _record(0x05, b""),
        _record(0x40, b""), _record(0x06, b""), _record(0x3D, b""), _record(0x07, number(0)),
        _record(0x08, number(0)), struct.pack("<HLLH", 0x09, 4, 1, 1), _record(0x0C, b""),
        _record(0x3C, b""), _record(0x0F, word(len(modules))), _record(0x13, word(0xFFFF))])
    streams: Dict[str, bytes] = {"_VBA_PROJECT": b"\xcc\x61\xff\xff\x00\x00\x00"}
    for name, source in modules.items():
        listed += b"".join([
            _record(0x19, name.encode(codec)), _record(0x47, name.encode("utf-16-le")),
            _record(0x1A, name.encode(codec)), _record(0x32, name.encode("utf-16-le")),
            _record(0x1C, b""), _record(0x48, b""), _record(0x31, number(0)),
            _record(0x1E, number(0)), _record(0x2C, word(0xFFFF)), _record(0x21, b""),
            _record(0x2B, b"")])
        text = f'Attribute VB_Name = "{name}"\n{source}'.replace("\n", "\r\n")
        streams[name] = packed(text.encode(codec))
    streams["dir"] = packed(listed + _record(0x10, b""))
    names = "".join(f"Module={name}\r\n" for name in modules)
    return write_cfb({"PROJECT": f'ID="{{0}}"\r\n{names}Name="VBAProject"\r\n'.encode(codec),
                      "VBA": streams})


def office_file(modules: Dict[str, str], folder: str = "xl", codepage: int = 1252) -> bytes:
    """A workbook (`folder` "xl"), document ("word") or presentation ("ppt") with macros."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _TYPES)
        z.writestr(f"{folder}/vbaProject.bin", project(modules, codepage))
    return out.getvalue()
