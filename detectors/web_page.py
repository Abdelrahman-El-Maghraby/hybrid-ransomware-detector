r"""A web page as a browser shows it. (CR-118)

The web check, the text and the hidden text all get a page from here, in UTF-8: one with two bytes a letter, one
with Japanese shift sequences (a browser drops them, so they can stand inside any word), or one that a browser saved
as a web archive. `written` finds the pages that a script writes or a frame holds, as far as their text stands in the
file: \u003c, \x3c, %3c, base64, lists of character numbers, srcdoc. Short texts of these kinds, such as a command for the
clipboard, are read too. `read` joins both. Nothing is run.
"""

from __future__ import annotations

import binascii
import contextlib
import email
import html
import re
from functools import lru_cache
from itertools import chain
from pathlib import Path
from typing import Iterator, List, Match, Tuple, Union

SAVED = frozenset({".mht", ".mhtml"})
HTML = frozenset({".html", ".htm", ".shtml", ".shtm", ".xhtml", ".xht", ".hta"})
DRAWINGS = frozenset({".svg"})
ENDINGS = HTML | DRAWINGS | SAVED

_WIDE = ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"<\0?\0", "utf-16-le"), (b"\0<\0?", "utf-16-be"))
_SHIFT = re.compile(rb"\x1b(?:\([BIJ]|\$[@B])")
_SAVED = re.compile(rb"\s{0,64}(?:From|Subject|Date|MIME-Version|Snapshot-Content-Location|(?:Content|X)-[\w-]{1,64}):", re.I)
_PAGES = frozenset({"text/html", "application/xhtml+xml", "image/svg+xml"})

_ESCAPED = re.compile(rb"(?:\\u[0-9a-f]{4})+|(?:%u[0-9a-f]{4})+|(?:\\x[0-9a-f]{2})+|(?:%[0-9a-f]{2})+|\\u\{[0-9a-f]{1,6}\}", re.I)
_JOINED = re.compile(rb"""["'`]\s*\+\s*["'`]""")
_BASE64 = re.compile(rb"""(?:["'`]|base64,)([a-z0-9+/\s\\]{16,}={0,2})["'`]""", re.I)
_BREAKS = re.compile(rb"\\[nrt]|[\s\\]")
_NUMBERS = re.compile(rb"[\[(]\s*((?:(?:0x[0-9a-f]{2}|\d{1,3})\s*,\s*){15,}(?:0x[0-9a-f]{2}|\d{1,3}))", re.I)
_FRAME = re.compile(rb"""\bsrcdoc\s*=\s*(?:"([^"]{8,})"|'([^']{8,})')""", re.I)
_TAG = re.compile(rb"<\s*(?:!doctype|html|head|body|meta|title|style|form|input|script|iframe|object|embed|div|span|table|center"
                  rb"|svg|img|h[1-6]\s*>|p\s*>|b\s*>|br\s*/?>|a\s[^<>]{0,200}href)", re.I)
_PRINTED = bytes(range(32, 127)) + b"\t\n\r"
_DEPTH = 3                                  # a page in a page in a page
_MAX_WRITTEN = 40 * 1024 * 1024


def ending(path: Union[str, Path]) -> str:
    """Windows leaves out the dots and spaces at the end of a name."""
    return Path(str(path).rstrip(". ")).suffix.lower()


def shown(raw: bytes) -> bytes:
    """The page in UTF-8. What can be read in two ways is there twice, so that neither hides the other."""
    if not _SAVED.match(raw):
        return _letters(raw)
    parts = [part.get_payload(decode=True) for part in email.message_from_bytes(raw).walk()
             if part.get_content_type() in _PAGES]
    return b"\n".join([_letters(part) for part in parts if isinstance(part, bytes)] + [raw])


def _letters(raw: bytes) -> bytes:
    for mark, name in _WIDE:
        if raw.startswith(mark):
            return raw.decode(name, "replace").encode("utf-8", "replace")
    if _SHIFT.search(raw):
        return raw + b"\n" + raw.decode("iso2022_jp_ext", "replace").encode("utf-8", "replace")
    return raw


def _line(data: bytes) -> bool:
    """A text that a page can show or copy, such as a command: Windows takes none of more than 8,191 letters."""
    return 16 <= len(data) < 8192 and not data.translate(None, _PRINTED)


@lru_cache(maxsize=4)                       # several layers ask for the same page, or for its beginning
def read(raw: bytes) -> Tuple[bytes, bool]:
    """The page with the pages in it, and whether these are all of them."""
    page = shown(raw)
    inner, whole = written(page)
    return b"\n".join([page, *inner]), whole


def written(page: bytes) -> Tuple[List[bytes], bool]:
    """The pages in a page, and whether these are all of them."""
    found: List[bytes] = []
    seen, last, room = {page}, [page], _MAX_WRITTEN
    for _ in range(_DEPTH):
        deeper: List[bytes] = []
        for inner in chain.from_iterable(map(_inner, last)):
            if inner in seen:
                continue
            room -= len(inner)
            if room < 0:
                return found + deeper, False
            seen.add(inner)
            deeper.append(inner)
        found += deeper
        last = deeper
    return found, True


def _inner(text: bytes) -> Iterator[bytes]:
    flat = _ESCAPED.sub(_plain, _JOINED.sub(b"", text))
    if flat != text:
        yield flat
    for m in _BASE64.finditer(flat):
        with contextlib.suppress(binascii.Error):       # a length that no base64 text has
            data = binascii.a2b_base64(_BREAKS.sub(b"", m[1]))
            if _TAG.search(data):
                yield _letters(data)
            elif _line(data):
                yield b'"' + data + b'"'
    for m in _NUMBERS.finditer(flat):
        numbers = [int(n, 16 if n[:2] in (b"0x", b"0X") else 10) for n in map(bytes.strip, m[1].split(b","))]
        data = bytes(n for n in numbers if n < 256)
        if _TAG.search(data) or _line(data):
            yield b'"' + data + b'"'
    for m in _FRAME.finditer(flat):
        yield html.unescape((m[1] or m[2]).decode("utf-8", "replace")).encode("utf-8", "replace")


def _plain(m: Match[bytes]) -> bytes:
    run = m[0].lower()
    if run.startswith(b"\\u{"):
        return chr(min(int(run[3:-1], 16), 0x10FFFF)).encode("utf-8", "replace")
    signs = bytes.fromhex(run.translate(None, b"\\%ux").decode())
    return signs.decode("utf-16-be", "replace").encode("utf-8", "replace") if run[1:2] == b"u" else signs
