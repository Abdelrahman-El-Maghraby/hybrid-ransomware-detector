r"""Commands that an Office document starts without a macro (CR-46).

* A DDE field (Word, RTF) or link (Excel) names a program that Office starts to "talk" to:
  `DDEAUTO c:\\windows\\system32\\cmd.exe "/k ..."`. The field may be cut into many runs, or
  built by the fields inside it: character codes (QUOTE 99 109 100), bookmarks (SET, REF).
  In a sheet that is one text it is a formula: `=cmd|'/c ...'!A1`.
* A ribbon (customUI) whose macro is an address: Office loads a document from there.
* A slide whose link or picture runs a command when it is clicked or touched.
* A picture or a text included from a bare address: Windows sends a password hash there.

DDE to Excel, Word or a price feed is ordinary and is not reported. Everything is read in
one pass, and nothing is started.
"""

from __future__ import annotations

import csv
import html
import io
import re
from typing import Dict, Generator, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import unquote

from .launch_targets import command_in, download_link, reaches_out
from .rtf_objects import TOKEN

MAX_FIELD = 8192              # characters of one field
MAX_DEPTH = 64                # Word itself stops at 20 fields inside each other
MAX_NAMES = 2000              # bookmarks that are remembered
MAX_LINKS = 50_000            # links that one text holds
MAX_LIST = 5 * 1024 * 1024    # characters of a list that is taken apart into its cells

BEGIN, RESULT, END = "\x13", "\x14", "\x15"         # as the binary Word format marks them
HIDDEN = "\x1a"               # what a field inside another one gives, when that is not known

Event = Tuple[str, str]       # command, server or download-link and its evidence; unread and what

# ----------------------------------------------------------------------- XML parts
# One way to read each byte: a `<?...?>` ends at its first "?>" (a lazy `.*?` tried every later
# one as well, which doubled the time with each further `<?...?>`).
_ROOT = re.compile(rb"\A(?:<\?(?:[^?]|\?(?!>))*\?>|\s)*<(?:[\w.\-]+:)?([\w.\-]+)")
_READ = frozenset({b"document", b"hdr", b"ftr", b"footnotes", b"endnotes", b"comments",
                   b"glossaryDocument", b"externalLink", b"customUI", b"sld", b"sldLayout",
                   b"sldMaster"})
_FORMULA = re.compile(rb"<(?:[\w.\-]+:)?f(?:\s[^<>]{0,500})?>([^<]{1,8192})<")
_LINK_FORMULA = re.compile(r'\A\s*=?\s{0,32}HYPERLINK\s*\(\s*"([^"]{1,8192})"\s*[,;)]', re.I)
_PIECE = re.compile(
    rb"<(?:[\w.\-]+:)?(?:fldChar\b[^<>]{0,500}?\bfldCharType\s*=\s*[\"'](\w+)"
    rb"|instrText\b[^<>]{0,500}>([^<]*)"
    rb"|fldSimple\b[^<>]{0,500}?\binstr\s*=\s*(?:\"([^\"<]*)|'([^'<]*)))")
_DDE_LINK = re.compile(r"<(?:[\w.\-]+:)?ddeLink\b([^<>]{0,16384})")
_DDE_SAYS = re.compile(r"\bdde(Service|Topic)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_RIBBON = re.compile(r"\b(?:on|get|load)[A-Z]\w{1,40}\s*=\s*[\"']((?:https?:|file:)?[\\/]{2}[^\"'\s]{3,2000})")
_SLIDE_RUNS = re.compile(r"<(?:[\w.\-]+:)?hlink(?:Click|MouseOver|Hover)\b([^<>]{0,4096})")
_LINK_ID = re.compile(r"(?<=[\w.\-]):id\s*=\s*[\"']([^\"']{1,200})")
_RELATION = re.compile(r"<(?:[\w.\-]+:)?Relationship\b([^<>]{0,16384})")
_RELATION_SAYS = re.compile(r"\b(Id|Target)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
# The first record of a binary external link (.xlsb): BrtBeginSupBook, kind 1 = DDE.
_XLSB_LINK = re.compile(rb"\xe8\x02[\x80-\xff]{0,3}[\0-\x7f]\x01\0")


def is_worth_reading(head: bytes, *, more: bool = False) -> bool:
    """Whether a part can hold a command, by its first bytes. A part that hides its first
    element behind a long comment is read as well."""
    text = head.replace(b"\0", b"").lstrip(b"\xef\xbb\xbf\xff\xfe \t\r\n")
    if text[:1] != b"<":
        return _XLSB_LINK.match(head) is not None
    root = _ROOT.match(_without_comments(text))
    if root is not None and root.group(1) == b"worksheet":
        # A short, complete sheet can be ruled out. A prefix cannot rule out later rows.
        return more or _FORMULA.search(_without_comments(text)) is not None
    return root is None or root.group(1) in _READ


def in_part(data: bytes, relations: bytes = b"") -> Iterator[Event]:
    """The commands in one part of an OOXML document. `relations`: its .rels part."""
    if _XLSB_LINK.match(data):
        yield from _xlsb_link(data)
        return
    xml = _without_comments(data.replace(b"\0", b""))            # UTF-16: the marks are ASCII
    if b"worksheet" in xml and (b"&#" in xml or re.search(rb"hyperlink", xml, re.I)):
        for formula in _FORMULA.finditer(xml):
            link = _LINK_FORMULA.match(html.unescape(_text(formula.group(1))))
            if link and download_link(link.group(1)):
                yield "download-link", ""
                break
    if b"instrText" in xml or b"fldSimple" in xml:
        yield from in_fields(_xml_pieces(xml))
    if b"ddeLink" in xml:
        for link in _DDE_LINK.finditer(_text(xml)):
            says = _attributes(_DDE_SAYS, link.group(1))
            yield from _dde(says.get("Service", ""), says.get("Topic", ""))
    if b"customUI" in xml:
        for address in _RIBBON.finditer(_text(xml)):
            yield "server", html.unescape(address.group(1))
    if b"ppaction://program" in xml:
        yield from _slide(_text(xml), _text(relations.replace(b"\0", b"")))


def _text(xml: bytes) -> str:
    return xml.decode("utf-8", "replace")


def _attributes(pattern: re.Pattern[str], element: str) -> Dict[str, str]:
    return {m[1]: html.unescape(m[2] or m[3] or "") for m in pattern.finditer(element)}


def _without_comments(xml: bytes) -> bytes:
    """Word joins the letters on both sides of a comment."""
    if b"<!" not in xml:
        return xml
    first, *rest = xml.split(b"<!--")
    plain = first + b"".join(piece.partition(b"-->")[2] for piece in rest)
    return plain.replace(b"<![CDATA[", b"").replace(b"]]>", b"")


def _xml_pieces(xml: bytes) -> Iterator[str]:
    marks = {b"begin": BEGIN, b"separate": RESULT, b"end": END}
    for m in _PIECE.finditer(xml):
        state, text, simple, simple2 = m.groups()
        if state is not None:
            yield marks.get(state, "")
        elif text is not None:
            yield html.unescape(_text(text))
        else:
            yield from (BEGIN, html.unescape(_text(simple or simple2 or b"")), END)


def _xlsb_link(data: bytes) -> Iterator[Event]:
    m = _XLSB_LINK.match(data)
    at = m.end() if m else len(data)
    says = []
    for _ in range(2):                    # the program, then what it is told
        size = int.from_bytes(data[at:at + 4], "little")
        size = 0 if size == 0xFFFFFFFF else size
        says.append(data[at + 4:at + 4 + 2 * min(size, MAX_FIELD)].decode("utf-16-le", "replace"))
        at += 4 + 2 * size
    yield from _dde(*says)


def _slide(xml: str, relations: str) -> Iterator[Event]:
    """Action > Run program: the command line is the target of the link."""
    targets = {}
    for relation in _RELATION.finditer(relations):
        says = _attributes(_RELATION_SAYS, relation.group(1))
        targets[says.get("Id", "")] = unquote(says.get("Target", ""))
    for link in _SLIDE_RUNS.finditer(xml):
        wanted = _LINK_ID.search(link.group(1))
        if wanted and "ppaction://program" in link.group(1):
            target = targets.get(wanted.group(1), "")
            if command_in(target, any_program=False) or reaches_out(target, by_itself=False):
                yield "command", target


# ----------------------------------------------------------------------- legacy files
_SUPBOOK = re.compile(rb"\xae\x01..\0\0([\x01-\xff])\0([\0\x01])", re.S)
_MARKED = re.compile(rb"[\x13-\x15]|[^\x13-\x15]+")


def in_word_stream(data: bytes) -> Iterator[Event]:
    """The fields of a legacy .doc: 8-bit or UTF-16 text with fields between marks."""
    data = data.replace(b"\0", b"")
    if re.search(rb"dde|include|import|hyperlink", data, re.I):
        yield from in_fields(m.group().decode("latin-1") for m in _MARKED.finditer(data))


def in_workbook_stream(data: bytes) -> Iterator[Event]:
    """The DDE links of a legacy .xls (SupBook records that have no sheets)."""
    for m in _SUPBOOK.finditer(data):
        size, wide = m.group(1)[0], m.group(2) == b"\x01"
        raw = data[m.end():m.end() + size * (2 if wide else 1)]
        service, found, topic = raw.decode("utf-16-le" if wide else "latin-1", "replace").partition("\x03")
        if found:
            yield from _dde(service, topic)


# ----------------------------------------------------------------------- a sheet that is one text
# From one |' the search goes on to the next odd quote, so it reads a text once, however many there are.
_LINK = re.compile(rf"\|\s{{0,8}}(?:'((?:[^'\r\n]|''){{0,{MAX_FIELD}}})'\s{{0,8}}|([\w.]{{1,255}}))!")
_BEFORE_A_NAME = re.compile(r"[\s'\"=+\-*/^(,;&<>|@]")
# One word needs no quotes, but then the text must be a formula.
_WORD = re.compile(r"[=+\-@(,;&*/^<>]\s{0,8}[\w.]{1,255}\|\s{0,8}[\w.]{1,255}!")
_SIGN = re.compile(r"([=+\-@(,;&*/^<>])\s{0,8}[\w.]+\Z")
_BEGINS = re.compile(r"""(?:["'>\n]|;E|\A)\s{0,8}[=+\-@]""")
_SHOWN = re.compile(r"""(?:\A|[,;\t\r\n"])\s{0,8}'[=+\-@][^,;\t\r\n"]{0,250}\Z""")    # an apostrophe in front of a formula
_FORMULA_SIGNS = ("=", "+", "-", "@")
_TAG = re.compile(r"<[^<>]*>")


def in_sheet(text: str) -> Iterator[Event]:
    """The DDE formulas of a list, a SYLK file, an XML or HTML table: program|'what it is told'!cell."""
    text = html.unescape(text).lstrip("\ufeff")
    if text.startswith("ID;"):                # SYLK writes a formula without its sign: ;Ecmd|...
        yield from _links(text.replace(";E", ";E="))
    elif "<" in text:
        yield from _links(text)
        yield from _links(" ".join(_TAG.sub("", text).split()))
    else:
        yield from _links(text, listed=True)
        if _WORD.search(text):
            yield from _links(_calculated(text))


def _links(text: str, listed: bool = False) -> Iterator[Event]:
    for number, link in enumerate(_LINK.finditer(text)):
        if number == MAX_LINKS:
            yield "unread", f"links after the first {MAX_LINKS:,} not checked"
            break
        before = text[max(0, link.start() - 260):link.start()].rstrip()
        if link[2] and (listed or not _in_formula(before)):
            continue
        if listed and text[:4].lower() != "sep=" and _SHOWN.search(text, max(0, link.start() - 300), link.start()):
            continue
        quoted = before[-1:] == "'"
        yield from _dde(before[:-1].rpartition("'")[2] if quoted else _BEFORE_A_NAME.split(before)[-1], link[2] or link[1])


def _in_formula(before: str) -> bool:
    sign = _SIGN.search(before)
    return bool(sign and (sign[1] in "=+-@(" or _BEGINS.search(before)))


def _calculated(text: str) -> str:
    """The cells of a list that Excel calculates: they begin with a sign. The same letters inside a
    longer text or behind an apostrophe are only shown. What separates the cells is a setting of
    Windows or the first line, `sep=#`."""
    if len(text) > MAX_LIST:
        return text
    cells: List[str] = []
    for mark in {",", ";", "\t", text[4:5] if text[:4].lower() == "sep=" else ","} - {"\r", "\n", '"', ""}:
        try:
            for row in csv.reader(io.StringIO(text, newline=""), delimiter=mark, skipinitialspace=True):
                cells.extend(cell for cell in row if "|" in cell and cell.lstrip()[:1] in _FORMULA_SIGNS)
        except csv.Error:                     # a cell of more than 131,072 characters: it cannot be told
            return text
    return "\n".join(cells)


# ----------------------------------------------------------------------- RTF
_FIELD_CODE = re.compile(rb"\\fldinst(?![A-Za-z])(?:-?\d+)? ?")
_TEMPLATE = re.compile(rb"(?<!\\)(?:\\\\)*\\template(?![A-Za-z])(?:-?\d+)? ?")
_RTF_CHARACTERS = {b"tab": " ", b"par": " ", b"line": " ", b"ldblquote": '"', b"rdblquote": '"',
                   b"lquote": "'", b"rquote": "'"}
_RTF_SYMBOLS = {b"\\\\": "\\", b"\\{": "{", b"\\}": "}", b"\\~": " ", b"\\_": "-"}


def in_rtf(data: bytes) -> Iterator[Event]:
    """The fields of an RTF document."""
    yield from in_fields(_rtf_pieces(data))


def _rtf_pieces(data: bytes) -> Iterator[str]:
    """The field codes of an RTF text as text between marks. What a field shows is not read,
    except that a field inside it is found like any other."""
    start = _FIELD_CODE.search(data)
    while start is not None:
        yield BEGIN
        at = yield from _field_code(data, start.end())
        yield END
        start = _FIELD_CODE.search(data, at)


def rtf_templates(data: bytes) -> Iterator[str]:
    """The addresses of attached templates. A real group wrote each letter as an escape (\\u-65432?)."""
    starts = [found.end() for found in _TEMPLATE.finditer(data)]
    end = 0
    for at, following in zip(starts, starts[1:] + [len(data)]):
        inside = at < end
        if not inside:
            whole, end = _group(data, at)
            yield whole
        if inside or end > following:                            # one stands inside the other
            yield "".join(_field_code(data[at:following], 0))


def _group(data: bytes, at: int) -> Tuple[str, int]:
    pieces, reader = [], _field_code(data, at)
    while True:
        try:
            pieces.append(next(reader))
        except StopIteration as stop:
            return "".join(pieces), stop.value


def _field_code(data: bytes, at: int) -> Generator[str, None, int]:    # returns where it ends
    depth = 0                             # groups open here
    inner: List[int] = []                 # the group of each field inside this one
    ignored: Optional[int] = None         # the depth whose text belongs to something else
    star = False                          # \* : a reader skips the group if the word is unknown
    fallback, skip = 1, 0                 # characters after \uN for readers without Unicode
    while at < len(data):
        token = TOKEN.match(data, at)
        if token is None:                 # not possible: every byte starts a token
            break
        at = token.end()
        brace, word, number = token.groups()
        text, starred, star = token.group(), star, token.group() == b"\\*"
        if brace == b"{":
            depth += 1
        elif brace:
            if ignored == depth:
                ignored = None
            if inner and inner[-1] == depth:
                inner.pop()
                yield END
            if depth == 0:
                break
            depth -= 1
        elif word == b"fldinst":
            inner.append(depth - 1)
            yield BEGIN
        elif word == b"fldrslt":
            yield RESULT if inner else ""
        elif word == b"uc":
            fallback = int(number or 1)
        elif word == b"bin":
            at += max(0, int(number or 0))       # so many bytes of something else
        elif starred and ignored is None:
            ignored = depth
        elif ignored is None and not star:
            shown, skip = _characters(text, word, number, skip)
            if word == b"u":
                skip = fallback
            yield shown
    return at


def _characters(text: bytes, word: Optional[bytes], number: Optional[bytes],
                skip: int) -> Tuple[str, int]:
    """What one token writes, and how many characters are still to be left out."""
    if word == b"u":
        return chr(int(number or 0) % 0x10000), 0
    if word:
        return _RTF_CHARACTERS.get(word, ""), skip
    if text[:2] == b"\\'":
        if skip:
            return "", skip - 1
        try:
            return bytes.fromhex(text[2:].decode("latin-1")).decode("latin-1"), 0
        except ValueError:
            return "", 0
    if text[:1] == b"\\":
        return _RTF_SYMBOLS.get(text, ""), 0
    text = text.replace(b"\r", b"").replace(b"\n", b"")
    return text[skip:].decode("latin-1"), max(0, skip - len(text))


# ----------------------------------------------------------------------- fields
_DDE = re.compile(r"\A\s*\"?DDE(?:AUTO)?(?!\w)\s*(.*)", re.I | re.S)
_FIRST = re.compile(r"\A\s*(?:\"([^\"]*)\"?|(\S+))")
_INCLUDE = re.compile(r"\A\s*(?:INCLUDEPICTURE|INCLUDETEXT|IMPORT)\s+\"?([^\"\s]+)", re.I)
_HYPERLINK = re.compile(r'\A\s*HYPERLINK\s+(?:"([^"]+)"|([^\s"]+))', re.I)
_QUOTE = re.compile(r"\A\s*QUOTE\s+(.*)", re.I | re.S)
_CODE = re.compile(r"0[xX][0-9a-fA-F]{1,6}|[0-9]{1,7}")
_SET = re.compile(r"\A\s*SET\s+(\w{1,64})\s+(.*)", re.I | re.S)
_NAME = re.compile(r"\A\s*(?:REF\s+)?\"?(\w{1,64})\"?\s*(?:\\.*)?\Z", re.I | re.S)
_UPWARDS = re.compile(r"\.\.[\\/]")
_CURLY = {0x201C: '"', 0x201D: '"'}


class _Field:
    def __init__(self) -> None:
        self.parts: List[str] = []
        self.size = 0
        self.shows = False                # past its code: what follows is what it shows

    def add(self, text: str) -> None:
        if not self.shows and self.size < MAX_FIELD:
            self.parts.append(text[:MAX_FIELD])
            self.size += len(text)

    def text(self) -> str:
        return "".join(self.parts).translate(_CURLY)


def in_fields(pieces: Iterable[str]) -> Iterator[Event]:
    """What the fields of a text start or reach for. A field ends before the one around it,
    so its value is known when that one needs it."""
    names: Dict[str, str] = {}
    fields: List[_Field] = []
    for piece in pieces:
        if piece == BEGIN:
            fields.append(_Field())
            if len(fields) > MAX_DEPTH:
                del fields[0]
        elif not fields:
            continue
        elif piece == RESULT:
            fields[-1].shows = True
        elif piece == END:
            text = fields.pop().text()
            yield from _field(text)
            value = _value(text, names)
            if fields:
                fields[-1].add(value)
        else:
            fields[-1].add(piece)
    for left_open in fields:
        yield from _field(left_open.text())


def _value(text: str, names: Dict[str, str]) -> str:
    """What the field around this one gets from it."""
    quote = _QUOTE.match(text)
    if quote:
        words = quote.group(1).split()
        if any(_CODE.fullmatch(word) for word in words):
            return "".join(_character(word) for word in words)
        return quote.group(1).strip('" ')
    given = _SET.match(text)
    if given:
        if len(names) < MAX_NAMES:
            names[given.group(1).lower()] = given.group(2).strip('" ')
        return ""
    name = _NAME.match(text)
    return names.get(name.group(1).lower(), HIDDEN) if name else HIDDEN


def _character(word: str) -> str:
    if not _CODE.fullmatch(word):
        return word.strip('"')
    code = int(word, 16) if word[:2].lower() == "0x" else int(word)
    return chr(code) if code < 0x110000 else ""


def _field(text: str) -> Iterator[Event]:
    link = _HYPERLINK.match(text)
    if link and download_link(link.group(1) or link.group(2)):
        yield "download-link", ""
        return
    dde = _DDE.match(text)
    if dde:
        said = dde.group(1).replace("\\\\", "\\")
        first = _FIRST.match(said)
        if first:
            yield from _dde(first.group(1) or first.group(2) or "", said[first.end():])
        return
    include = _INCLUDE.match(text)
    if include:
        target = include.group(1).replace("\\\\", "\\")
        if reaches_out(target, by_itself=False):
            yield "server", target


def _dde(program: str, told: str) -> Iterator[Event]:
    """Nobody writes the name of an ordinary DDE server with codes, so a program that only
    Word can put together counts. `..\\` climbs from the folder of Office to a command."""
    if HIDDEN in program or command_in(program) or (_UPWARDS.search(told) and command_in(told)):
        text = f"{program} {told}".replace(HIDDEN, "(put together by other fields)")
        yield "command", " ".join(text.split())
