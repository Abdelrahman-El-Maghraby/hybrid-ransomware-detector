"""The parts of an Office document, found by what they are.

Office goes from one part to the next through lists of links, so a part can have any name in any folder.
Its first element says what it is: a document, a header, a slide, a workbook."""

from __future__ import annotations

import html
import posixpath
import re
import xml.etree.ElementTree as ElementTree  # see parse()
from typing import Any, Container, Dict, Iterator, List, Optional, Tuple
from urllib.parse import unquote

from .zip_reader import ZipReader, part_name

try:
    import defusedxml.ElementTree as _DET
except ImportError:
    _DET = None

_BEGINNING = (4 * 1024, 60 * 1024)    # where the first element of a part is looked for
_MAX_TYPES = 4 * 1024 * 1024
_MACRO_SHEET = re.compile(r"vnd\.ms-excel\.(?:intl)?macrosheet|/relationships/xl(?:intl)?macrosheet", re.I)
_TYPE = re.compile(r"<(?:[\w.-]+:)?(?:Override|Default)\s[^<>]*>")
_VALUE = re.compile(r"""\b(\w+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_PAGES = {"text/html": ".html", "application/xhtml+xml": ".html", "message/rfc822": ".mht", "text/plain": ".txt"}

# The parts with text that a reader of the document sees
TEXT = frozenset("document hdr ftr footnotes endnotes comments sst worksheet sld".split())
_LINES = frozenset(("p", "si", "is"))             # a paragraph, a text of a workbook
_SIGNS = {"tab": "\t", "ptab": "\t", "br": "\n", "cr": "\n", "noBreakHyphen": "-"}


class _Stop(Exception):
    """The parser has seen enough: the first element, or a DOCTYPE."""


class _First:
    def start(self, tag: str, _attributes: Dict[str, str]) -> None:
        raise _Stop(tag.rsplit("}", 1)[-1])

    def doctype(self, *_: Any) -> None:
        raise _Stop


class _Tree(ElementTree.TreeBuilder):
    def doctype(self, *_: Any) -> None:
        raise _Stop


def parse(data: bytes) -> Any:
    """The first element of a part with all that is in it. Entities, which can grow without end or name a
    file to be read, are declared in a DOCTYPE. Only a part with one needs the careful parser, which takes
    four times as long."""
    try:
        return ElementTree.fromstring(data, ElementTree.XMLParser(target=_Tree()))  # nosec B314  # noqa: S314
    except _Stop:
        return _DET.fromstring(data)


def read_part(z: ZipReader, info: Any, limit: int) -> Optional[bytes]:
    """None: the part is over the limit, or together with the others over what is read of one document."""
    room = min(limit, z.room)
    data = z.read(info, room + 1)
    z.room = max(0, z.room - len(data))
    return data if len(data) <= room else None


def _first_element(z: ZipReader, info: Any) -> Optional[str]:
    """The name of the first element of a part, '' if it is no XML. None: it cannot be told."""
    parser = ElementTree.XMLParser(target=_First())  # nosec B314  # noqa: S314
    try:
        with z.open(info) as content:
            for size in _BEGINNING if z.room else ():
                data = content.read(size)
                z.room = max(0, z.room - len(data))
                parser.feed(data)
                if not data:
                    parser.close()        # that was all, and no element in it
    except _Stop as stop:
        return str(stop.args[0]) if stop.args else None
    except SyntaxError:
        return None if part_name(info).endswith(".xml") else ""
    except Exception:                     # encrypted, or packed in another way
        return None
    return None                           # it comes later


def parts_by_kind(z: ZipReader, kinds: Container[str]) -> Iterator[Tuple[str, Any]]:
    """(first element, part) of the parts that begin with one of these elements. '' as the element: it
    cannot be told, so the part has to be read."""
    for info in z.infolist():
        if info.header_offset not in z.first_elements:
            z.first_elements[info.header_offset] = _first_element(z, info)
        kind = z.first_elements[info.header_offset]
        if kind is None or kind in kinds:
            yield kind or "", info


def macro_sheets(z: ZipReader) -> List[str]:
    """The Excel 4.0 macro sheets of a workbook."""
    found = [info.filename for info in z.infolist() if part_name(info).startswith("xl/macrosheets/")]
    found.extend(info.filename for kind, info in parts_by_kind(z, ("macrosheet",)) if kind)
    if not found:                         # the sheets of an .xlsb file are not XML
        links = (read_part(z, info, _MAX_TYPES) or b"" for info in z.infolist() if part_name(info).endswith(".rels"))
        if any(_MACRO_SHEET.search(html.unescape(text)) for text in (_types(z), *map(_text, links))):
            found.append("a macro sheet (by the lists of types and links)")
    return list(dict.fromkeys(found))


def _text(data: bytes) -> str:
    return data.replace(b"\0", b"").decode("latin-1")


def _types(z: ZipReader) -> str:
    return _text(b"".join(z.contents("[Content_Types].xml", _MAX_TYPES)))


def imported_pages(z: ZipReader) -> Dict[str, str]:
    """part -> ending of the web pages, web archives and texts that Word reads into a document."""
    pages: Dict[str, str] = {}             # by the name of a part, or by ".ending" for all that have it
    for tag in _TYPE.finditer(_types(z)):
        said = {name.lower(): html.unescape(one or two) for name, one, two in _VALUE.findall(tag[0])}
        ending = _PAGES.get(said.get("contenttype", "").split(";")[0].strip().lower())
        if ending:
            part = unquote(said.get("partname", "")).lower().lstrip("/")
            pages[part or "." + unquote(said.get("extension", "")).lower()] = ending
    found = {}
    for name in map(part_name, z.infolist()) if pages else ():
        ending = pages.get(name) or pages.get(posixpath.splitext(name)[1])
        if ending:
            found[name] = ending
    return found


def text_pieces(root: Any) -> Iterator[str]:
    """The text of a part in its order, with a line for each paragraph. A word can be cut into several
    pieces, and a text box stands inside the paragraph that it belongs to."""
    todo: List[Any] = [root]
    fresh = True                          # at the beginning of a line
    while todo:
        item = todo.pop()
        name = "" if isinstance(item, str) else str(item.tag).rsplit("}", 1)[-1]
        piece = item if isinstance(item, str) else item.text or "" if name == "t" else _SIGNS.get(name, "")
        if name in _LINES:
            piece = "" if fresh else "\n"
            todo.append("\n")
        if piece:
            fresh = piece.endswith("\n")
            yield piece
        if name and not name.endswith("Pr"):                     # the look of a paragraph, no text of it
            todo.extend(reversed(item))
