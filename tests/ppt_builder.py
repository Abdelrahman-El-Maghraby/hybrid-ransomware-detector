"""Minimal writer for binary PowerPoint (.ppt, [MS-PPT]) test files.

PowerPoint 97-2003 files cannot be written by any Python library, so the tests
build the few records the hidden-slide check reads: a DocumentContainer with
its SlideListWithText, one SlideContainer per slide (with a
SlideShowSlideInfoAtom holding the hidden flag and a text atom standing in for
a text box), and the UserEditAtom / PersistDirectoryAtom chain that the
"Current User" stream points at. `edits` appends incremental saves, the way
PowerPoint's fast save does.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import List, Sequence, Tuple

from detectors.cfb_writer import write_cfb

Slide = Tuple[str, bool, str]          # (placeholder text, hidden, text-box text)


def _rec(rtype: int, body: bytes, instance: int = 0, container: bool = False) -> bytes:
    return struct.pack("<HHI", (instance << 4) | (0xF if container else 0), rtype,
                       len(body)) + body


def _chars(text: str) -> bytes:
    return _rec(0x0FA0, text.encode("utf-16-le"))


def _slide(hidden: bool, box: str) -> bytes:
    info = struct.pack("<IIBBH", 0, 0, 0, 0, 0x0004 if hidden else 0) + b"\x00" * 4
    body = _rec(0x03EF, b"\x00" * 24) + _rec(0x03F9, info)
    if box:
        drawing = _rec(0xF00D, _chars(box), container=True)       # OfficeArtClientTextbox
        body += _rec(0x040C, drawing, container=True)              # DrawingContainer
    return _rec(0x03EE, body, container=True)


def _document(slides: Sequence[Slide], first_slide_ref: int) -> bytes:
    lst = b""
    for i, (title, _hidden, _box) in enumerate(slides):
        lst += _rec(0x03F3, struct.pack("<IIIII", first_slide_ref + i, 0, 1, 256 + i, 0))
        lst += _rec(0x0F9F, struct.pack("<I", 0))                  # TextHeaderAtom
        if title:
            lst += _chars(title)
    body = _rec(0x03E9, b"\x00" * 40) + _rec(0x0FF0, lst, instance=0, container=True)
    return _rec(0x03E8, body, container=True)


def _persist_dir(entries: List[Tuple[int, List[int]]]) -> bytes:
    body = b""
    for first, offsets in entries:
        body += struct.pack("<I", first | (len(offsets) << 20))
        body += b"".join(struct.pack("<I", o) for o in offsets)
    return _rec(0x1772, body)


def _user_edit(last_edit: int, persist_dir: int, doc_ref: int, max_id: int) -> bytes:
    return _rec(0x0FF5, struct.pack("<IHBBIIIIHH", 0, 0, 0, 3, last_edit, persist_dir,
                                    doc_ref, max_id, 0, 0))


def build_ppt(path: Path, slides: Sequence[Slide],
              edits: Sequence[Sequence[Slide]] = ()) -> Path:
    """`slides` is the first save; each item of `edits` is a later save that
    replaces every slide (same count) with new versions."""
    stream = bytearray()
    doc_ref, first = 1, 2
    offsets = [len(stream)]
    stream += _document(slides, first)
    for _t, hidden, box in slides:
        offsets.append(len(stream))
        stream += _slide(hidden, box)
    persist_at = len(stream)
    stream += _persist_dir([(doc_ref, offsets)])
    edit_at = len(stream)
    stream += _user_edit(0, persist_at, doc_ref, first + len(slides))
    for version in edits:
        slide_offsets = []
        doc_at = len(stream)
        stream += _document(version, first)
        for _t, hidden, box in version:
            slide_offsets.append(len(stream))
            stream += _slide(hidden, box)
        persist_at = len(stream)
        stream += _persist_dir([(doc_ref, [doc_at] + slide_offsets)])
        previous, edit_at = edit_at, len(stream)
        stream += _user_edit(previous, persist_at, doc_ref, first + len(version))
    user = _rec(0x0FF6, struct.pack("<IIIHHBBH", 20, 0xE391C05F, edit_at, 0, 0, 0, 0, 0))
    Path(path).write_bytes(write_cfb({"Current User": user,
                                      "PowerPoint Document": bytes(stream)}))
    return Path(path)
