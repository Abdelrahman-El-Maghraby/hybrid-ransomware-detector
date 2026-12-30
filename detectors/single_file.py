"""The macros and objects of an Office document that is one text (CR-113).

Word and Excel also save a document as a web page in one file (MHTML) or as XML, with its OLE files in
base64. olevba looks for them only where the page is written as Office writes it: the word `version`
once more at the beginning or a small `mime` was enough, and a document that Word opens held "no macro".
Here the data themselves are looked for, wherever they stand.
"""

from __future__ import annotations

import binascii
import io
import logging
import re
import string
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple
from xml.sax.saxutils import quoteattr

try:
    import defusedxml.ElementTree as _DET
except ImportError:
    _DET = None

logger = logging.getLogger("RansomwareScanner.single_file")

MAX_READ = 64 * 1024 * 1024           # of the text, and of what its parts unpack to together
MAX_FILES = 100
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_PACKED = b"ActiveMim"                # how Office packs an OLE file for such a page, less its last letter
_TRIES = 20


_FLAT = "{http://schemas.microsoft.com/office/2006/xmlPackage}"
_WORD_2003 = "{http://schemas.microsoft.com/office/word/2003/wordml}"
_WORD = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_RELATIONS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
MAX_XML = 20 * 1024 * 1024
_ROOT = re.compile(rb"<(?:[\w.\-]+:)?(?:wordDocument|package)[\s>/]")
_NAMED = re.compile(rb"<\?xml[^>]{0,200}?\bencoding\s*=\s*[\"']([\w\-]{1,40})[^>]{0,200}>")
# Encodings that Windows reads and the XML reader of Python does not.
_FAR_EAST = frozenset("shift_jis gb2312 gbk gb18030 big5 euc-jp euc-kr ks_c_5601-1987 iso-2022-jp iso-2022-kr utf-7".split())


def _spelled(data: bytes) -> bytes:
    """`data` in base64. A reader leaves out whatever is no letter of it."""
    letters = binascii.b2a_base64(data, newline=False)
    return rb"[^A-Za-z0-9+/=]*".join(re.escape(letters[i:i + 1]) for i in range(len(letters)))


def _quoted(data: bytes) -> bytes:
    """`data` as it is, or with some of its letters as =41."""
    return rb"(?:=[ \t]*\r?\n)*".join(b"(?:%c|=%02X|=%02x)" % (c, c, c) for c in data)


_IN_BASE64 = re.compile(_spelled(_PACKED) + b"|" + _spelled(_OLE_MAGIC + b"\0"))
_AS_TEXT = re.compile(_quoted(_PACKED))
_END = re.compile(rb"\n[ \t]*--|</")     # the next part of the page, or the end of the element
_NO_LETTERS = bytes(set(range(256)) - set(string.ascii_letters.encode() + string.digits.encode() + b"+/"))


def ole_files(data: bytes) -> Tuple[List[bytes], bool]:
    """(the OLE files in the text, whether that is all of them)."""
    found: List[bytes] = []
    whole, left, work = len(data) <= MAX_READ, MAX_READ, 4 * MAX_READ
    for cost, part in _parts(data[:MAX_READ]):
        work -= cost
        ole = part if part.startswith(_OLE_MAGIC) else _unpacked(part, max(left, 0) + 1)
        if ole and ole not in found:
            left -= len(ole)
            found.append(ole)
        if left < 0 or work < 0 or len(found) > MAX_FILES:
            return found[:MAX_FILES], False
    return found, whole


def _parts(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """(how much was read for it, what it holds) of each place where an OLE file can begin."""
    if _begins_like_xml(data) and _DET is not None:
        yield from _in_xml(data)
    for match in _IN_BASE64.finditer(data):
        end = _END.search(data, match.end())
        text = data[match.start():end.start() if end else len(data)]
        yield len(text), _decoded(text)
    for match in _AS_TEXT.finditer(data):
        rest = data[match.start():]
        yield len(rest), rest
        yield len(rest), binascii.a2b_qp(rest)


def _begins_like_xml(data: bytes) -> bool:
    return data[:4096].lstrip(b"\xef\xbb\xbf\xff\xfe\0\r\n\t ").startswith(b"<")


def _in_xml(data: bytes) -> Iterator[Tuple[int, bytes]]:
    try:
        for _, element in _DET.iterparse(io.BytesIO(data)):
            text = (element.text or "").encode("ascii", "ignore")
            if _IN_BASE64.match(text.lstrip()):
                yield len(text), _decoded(text)
            element.clear()
    except Exception as e:            # Word refuses such a text as well
        logger.debug("No XML to its end: %s", e)


def is_xml(path: Path) -> bool:
    """Whether the file is a document of Office in one XML text."""
    if _DET is None:
        return False
    try:
        with open(path, "rb") as fh:
            return next(_DET.iterparse(fh, events=("start",)))[1].tag in (_FLAT + "package", _WORD_2003 + "wordDocument")
    except Exception:                 # no XML, or one that this reader refuses: entities of its own, another encoding
        with open(path, "rb") as fh:
            data = fh.read(MAX_READ).replace(b"\0", b"")
        return _begins_like_xml(data) and _ROOT.search(data) is not None


def package(data: bytes) -> Tuple[str, bytes]:
    """(name, content) of the ZIP document that such a text stands for: every check can read that one."""
    named = _NAMED.match(data, len(data) - len(data.lstrip()))
    if named and named[1].decode().lower() in _FAR_EAST:
        data = data[named.end():].decode(named[1].decode(), "replace").encode()
    root = _DET.fromstring(data)
    parts = _flat_parts(root) if root.tag.startswith(_FLAT) else _parts_of_2003(root)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in parts.items():
            z.writestr(name, content)
    return "document.pptx" if any(name.startswith("ppt/") for name in parts) else "document.docx", out.getvalue()


def _flat_parts(root: Any) -> Dict[str, bytes]:
    parts: Dict[str, bytes] = {}
    kinds: List[str] = []
    for part in root.iter(_FLAT + "part"):
        name = part.get(_FLAT + "name", "").lstrip("/")
        name = f"{len(parts)}/{name}" if name in parts else name       # both are read
        kinds.append(f"<Override PartName={quoteattr('/' + name)} "
                     f"ContentType={quoteattr(part.get(_FLAT + 'contentType', ''))}/>")
        parts[name] = b"".join(_decoded((held.text or "").encode()) if held.tag == _FLAT + "binaryData"
                               else b"".join(map(_DET.tostring, held)) for held in part)
    return {**parts, "[Content_Types].xml": _types(kinds)}


def _types(kinds: List[str]) -> bytes:
    return ('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            + "".join(kinds) + "</Types>").encode()


def _parts_of_2003(root: Any) -> Dict[str, bytes]:
    """Word 2003 writes the text with the same words in another namespace."""
    links, parts = [], {}
    for number, element in enumerate(root.iter()):
        if element.tag == _WORD_2003 + "attachedTemplate":
            links.append(f'<Relationship Type="{_RELATIONS}/attachedTemplate" TargetMode="External" '
                         f"Target={quoteattr(element.get(_WORD_2003 + 'val', ''))}/>")
        if element.tag == _WORD_2003 + "binData":
            name = element.get(_WORD_2003 + "name", "").rsplit("/", 1)[-1]
            content = _decoded((element.text or "").encode())
            parts[f"word/media/{number}{name}"] = _unpacked(content, MAX_READ) or content
            element.text = ""
        element.tag = element.tag.replace(_WORD_2003, _WORD)
        for key in [key for key in element.attrib if key.startswith(_WORD_2003)]:
            element.set(key.replace(_WORD_2003, _WORD), element.attrib.pop(key))
    root.tag = _WORD + "document"
    kind = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    return {**parts, "word/document.xml": _DET.tostring(root),
            "word/_rels/settings.xml.rels": f"<Relationships>{''.join(links)}</Relationships>".encode(),
            "[Content_Types].xml": _types([f'<Override PartName="/word/document.xml" ContentType="{kind}"/>'])}


def _decoded(text: bytes) -> bytes:
    text = text.translate(None, _NO_LETTERS)
    return binascii.a2b_base64(text[:len(text) // 4 * 4])


def _unpacked(part: bytes, limit: int) -> bytes:
    """The OLE file in a packed part. Its place stands in the header; if not, it is looked for."""
    if len(part) < 0x34:
        return b""
    places = [struct.unpack_from("<H", part, 0x1E)[0] + 46, 0x32, 0x22A]
    places += [m.start() for m, _ in zip(re.finditer(rb"x[\x01\x5e\x9c\xda]", part), range(_TRIES))]
    for at in dict.fromkeys(places):
        try:
            data = zlib.decompressobj().decompress(part[at:], limit)
        except zlib.error:
            continue
        if data.startswith(_OLE_MAGIC):
            return data
    return b""
