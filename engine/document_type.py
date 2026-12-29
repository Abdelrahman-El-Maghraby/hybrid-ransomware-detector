"""Which document a file is. What it holds counts, not what it is called (CR-113).

Word opens a file called .doc, .rtf or .wbk by what is in it. The checks for documents went by the ending,
so a new name was enough to switch them off.
"""

from __future__ import annotations

import html
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Union

from .office_types import COMPOUND, ZIPPED
from .zip_reader import ZipReader, is_zip, part_name

try:
    import olefile
except ImportError:
    olefile = None

PathLike = Union[str, os.PathLike[str]]
_MAX_TYPES = 4 * 1024 * 1024
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# [Content_Types].xml says what the main part of a document is
_MAIN = re.compile(r"(wordprocessingml|ms-word|spreadsheetml|ms-excel|presentationml|ms-powerpoint|ms-visio)\.[\w.]*main")
_ENDINGS = {"wordprocessingml": ".docx", "ms-word": ".docx", "spreadsheetml": ".xlsx", "ms-excel": ".xlsx",
            "presentationml": ".pptx", "ms-powerpoint": ".pptx", "ms-visio": ".vsdm"}
# Another program opens a file with one of these endings, whatever is in it: the checks for that one stay.
_OTHER_PROGRAMS = frozenset((".pdf .html .htm .shtml .shtm .xhtml .xht .hta .svg .eml .msg "
                             ".png .jpg .jpeg .gif .bmp .webp").split())
_FOLDERS = {"word": ".docx", "xl": ".xlsx", "ppt": ".pptx", "visio": ".vsdm"}
_STREAMS = {"worddocument": ".doc", "workbook": ".xls", "book": ".xls", "powerpoint document": ".ppt"}


def document_ending(path: PathLike) -> str:
    """The ending that the checks for documents go by: the one of the document that the file holds, or its own."""
    own = Path(str(path).rstrip(". ")).suffix.lower()          # Windows leaves out dots and spaces there
    if own in _OTHER_PROGRAMS:
        return own
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
            state = os.fstat(fh.fileno())
    except OSError:
        return own
    if own in ZIPPED and (head.startswith(b"PK") or is_zip(Path(path))):
        return own
    if head.lstrip()[:4].lower() == b"{\\rt":
        return ".rtf"
    if head.startswith(b"ID;P"):             # Excel also opens a .csv that begins so as a SYLK workbook
        return ".slk"
    known = COMPOUND | ZIPPED if head.startswith(_OLE_MAGIC) else ZIPPED
    if own not in known and head.startswith((_OLE_MAGIC, b"PK")):
        return _held(str(path), state.st_mtime_ns, state.st_size) or own
    return own


@lru_cache(maxsize=64)
def _held(path: str, _changed: int, _size: int) -> str:
    """The ending of the Office document in an OLE file or a ZIP file, '' if it is none."""
    try:
        with open(path, "rb") as fh:
            if fh.read(2) == b"PK":
                with ZipReader(path) as archive:
                    types = list(archive.contents("[Content_Types].xml", _MAX_TYPES))
                    folders = {part_name(info).split("/", 1)[0] for info in archive.infolist()} if types else ()
                said = b"".join(types).replace(b"\0", b"").decode("latin-1")
                main = _MAIN.search(html.unescape(said).lower())
                return _ENDINGS[main[1]] if main else next((_FOLDERS[f] for f in _FOLDERS if f in folders), "")
        with olefile.OleFileIO(path) as ole:
            names = [[name.lower() for name in entry] for entry in ole.listdir()]
        streams = [_STREAMS[entry[0]] for entry in names if len(entry) == 1 and entry[0] in _STREAMS]
        macros = any(entry[-2:] == ["vba", "_vba_project"] and len(entry) < 4 for entry in names)
        return (streams or [".doc" if macros else ""])[0]     # macros of a program that has no checks of its own
    except Exception:           # it cannot be listed, or olefile is missing
        return ""
