"""Reading OLE objects: the file that Word, Excel or Outlook packed inside another file.

Shared by the mail analyser (objects in a .msg) and the document analyser (objects in
Office and RTF files). `ole` is an open olefile.OleFileIO; nothing is executed.
"""

from __future__ import annotations

import struct
from pathlib import PurePosixPath
from typing import Dict, Iterable, List, Optional, Tuple

from .cfb_writer import MAX_TREE_BYTES, write_cfb
from .container_extractor import EXECUTABLE_EXTENSIONS, windows_name

DOCUMENT_STREAMS = (("WordDocument", ".doc"), ("Workbook", ".xls"), ("Book", ".xls"),
                    ("PowerPoint Document", ".ppt"))
_PROGID_EXTENSIONS = {
    "word.document.12": ".docx", "word.documentmacroenabled.12": ".docm",
    "excel.sheet.12": ".xlsx", "excel.sheetmacroenabled.12": ".xlsm",
    "excel.sheetbinarymacroenabled.12": ".xlsb",
    "powerpoint.show.12": ".pptx", "powerpoint.showmacroenabled.12": ".pptm",
}


def stream_names(ole, storage: str) -> List[List[str]]:
    """Every stream path below `storage` ("" for the whole file), relative to it."""
    prefix = storage.split("/") if storage else []
    return [entry[len(prefix):] for entry in ole.listdir(streams=True, storages=False)
            if len(entry) > len(prefix) and entry[:len(prefix)] == prefix]


def what_runs(names: Iterable[str]) -> str:
    """Of the names an object gives its file, the one that starts something, else the first.
    (An honest object gives the same name everywhere.)"""
    found = [windows_name(n.replace("\\", "/").rsplit("/", 1)[-1]) for n in names]
    found = [n for n in found if n]
    return next((n for n in found if PurePosixPath(n).suffix.lower() in EXECUTABLE_EXTENSIONS),
                found[0] if found else "")


def _wide_names(raw: bytes, pos: int) -> List[str]:
    """The same names again in UTF-16, which newer versions of Windows write after the data."""
    names: List[str] = []
    while len(names) < 3 and pos + 4 <= len(raw):
        end = pos + 4 + 2 * struct.unpack_from("<I", raw, pos)[0]
        if end > min(len(raw), pos + 4 + 2048):
            break
        names.append(raw[pos + 4:end].decode("utf-16-le", "replace").split("\0")[0])
        pos = end
    return names


def parse_ole10native(raw: bytes) -> Optional[Tuple[str, str, bytes]]:
    """Decode a Packager "\\x01Ole10Native" stream: (label, real file name, data).

    The label is what the document shows under the icon; the file name (from
    the temp / source path) is what actually runs when it is double-clicked.
    """
    def cstr(pos: int) -> Tuple[str, int]:
        end = raw.index(b"\x00", pos)
        return raw[pos:end].decode("latin-1"), end + 1
    try:
        pos = 4 + 2                                    # total size, type (2)
        label, pos = cstr(pos)
        src_path, pos = cstr(pos)
        pos += 4                                       # flags (0x0000, 0x0003)
        temp_len = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        temp_path = raw[pos:pos + temp_len].split(b"\x00")[0].decode("latin-1")
        pos += temp_len
        size = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
    except (ValueError, struct.error):
        return None
    data = raw[pos:pos + size]
    if len(data) != size:
        return None
    real = what_runs([temp_path, src_path, label, *_wide_names(raw, pos + size)])
    return label, real or "packaged-object.bin", data


def compobj_progid(raw: Optional[bytes]) -> str:
    """The ProgID recorded in a "\\x01CompObj" stream ('' if unreadable)."""
    if not raw:
        return ""
    try:
        pos = 28                                       # CompObjHeader
        n = struct.unpack_from("<I", raw, pos)[0]      # AnsiUserType
        pos += 4 + n
        marker = struct.unpack_from("<I", raw, pos)[0] # AnsiClipboardFormat
        pos += 4
        if marker in (0xFFFFFFFF, 0xFFFFFFFE):
            pos += 4
        elif marker:
            pos += marker
        n = struct.unpack_from("<I", raw, pos)[0]      # ProgID
        if not 0 < n < 256:
            return ""
        return raw[pos + 4:pos + 4 + n].split(b"\x00")[0].decode("latin-1")
    except struct.error:
        return ""


def object_payload(ole, obj: str, title: str) -> Optional[Tuple[str, bytes]]:
    """The file inside an OLE object as (file name, bytes), or None. `obj` is its storage."""
    parts = obj.split("/") if obj else []

    def stream(name: str) -> Optional[bytes]:
        path = parts + [name]
        return ole.openstream(path).read() if ole.exists("/".join(path)) else None

    stem = PurePosixPath(title.replace("\\", "/")).stem or "embedded-object"
    native = stream("\x01Ole10Native")
    if native is not None:
        decoded = parse_ole10native(native)
        if decoded is not None:
            _label, real, data = decoded
            return real, data
    progid = compobj_progid(stream("\x01CompObj")).lower()
    package = stream("Package")                        # an embedded OOXML file
    if package is not None:
        ext = _PROGID_EXTENSIONS.get(progid) or (".zip" if package[:2] == b"PK" else ".bin")
        return stem + ext, package
    contents = stream("CONTENTS")                      # e.g. an embedded PDF
    if contents is not None:
        return stem + (".pdf" if contents.lstrip()[:5] == b"%PDF-" else ".bin"), contents
    names = stream_names(ole, obj)
    top = {n[0] for n in names if len(n) == 1}
    for marker, ext in DOCUMENT_STREAMS:
        if marker in top:
            # A legacy Office document is itself a storage: repack it as a
            # standalone compound file so the macro and YARA layers can read it.
            tree: Dict = {}
            total = 0
            for rel in names:
                data = ole.openstream(parts + rel).read()
                total += len(data)
                if total > MAX_TREE_BYTES:
                    return None
                node = tree
                for d in rel[:-1]:
                    node = node.setdefault(d, {})
                node[rel[-1]] = data
            try:
                return stem + ext, write_cfb(tree)
            except ValueError:
                return None
    return None
