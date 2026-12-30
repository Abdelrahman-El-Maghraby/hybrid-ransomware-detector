"""The source and the compiled part of a macro project, read within limits (CR-115).

Both are packed and grow without an end: a document of 900 bytes gave olevba 8 MB of source (28 s),
one of 1,200 bytes gave pcodedmp 108 MB of text (18 s), and one of 7 MB, whose 500 entries name the
same stream, was read for 3.5 s. So there are limits, and each module has its own share of them: one
that grows pushes no other out. Office can run the compiled part without the source, so a module
counts as read only when both were. A scan that could not read one is not complete.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import math
import re
import threading
from itertools import islice
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

MAX_MODULE = 1024 * 1024              # source of one module; the largest of 1,134 ordinary ones has 224 KB
MAX_SOURCE = 1024 * 1024              # source that is searched in one document, small modules first
MAX_LINES = 256 * 1024                # lines with a telling word, from the sources that are longer
MAX_TEXT = 16 * 1024 * 1024           # bytes that one step unpacks
MAX_READS = 64 * 1024 * 1024          # bytes that one step reads, and four times the document
MAX_COMPILED = 4 * 1024 * 1024        # characters of the disassembly; the longest ordinary one has 552,022
MAX_MODULES = 1000
MAX_PLACES = 4                        # sources in one stream; ordinary modules have one

_CHUNK = 4096
_SOURCE = re.compile(rb"\x01.[0-?\xb0-\xbf]\0Attribut[^e]", re.I | re.S)      # how a packed source begins
_NO_MODULE = re.compile(r"(?:dir|_VBA_PROJECT|__SRP_\w+)\Z", re.I)
_VBA6 = 0x6B                          # older versions keep their lines elsewhere
_NO_LINE = "Unrecognized opcode"      # what pcodedmp writes in the place of the rest of a line
_TELLING = re.compile(
    r"\b(?:auto_?(?:open|exec|new|close|exit)|(?:document|workbook)_?(?:open|new|activate|close|beforeclose)"
    r"|shell(?:executea?)?|createobject|getobject|callbyname|run|exec(?:uteexcel4macro)?|powershell|wscript|cmd|mshta"
    r"|urldownloadtofilea?|winexec|macscript|create(?:process|thread|userthread)|virtualalloc(?:ex)?)\b", re.I)

pcodedmp: Any = None                  # see `connect`


class Macros(NamedTuple):
    sources: List[Tuple[str, str]]    # (stream, source); Excel 4 macros have the stream "xlm_macro"
    forms: List[str]                  # the texts of the forms
    compiled: str                     # what Office compiled, as text: that is what it runs
    problem: str                      # what was not read


class _Project(NamedTuple):           # what the disassembler has to know
    versions: bytes                   # the stream _VBA_PROJECT
    names: List[Any]
    wide: bool                        # of an Office with 64 bits
    codec: str
    whole: bool                       # were all names read?


class _Module(NamedTuple):
    name: str
    data: bytes
    project: Optional[_Project]       # None when its `dir` cannot be read


class _Enough(BaseException):
    """A limit is reached. Both libraries catch every Exception and would go on."""


class _Text(io.StringIO):
    def __init__(self, limit: float) -> None:
        super().__init__()
        self.limit = limit

    def write(self, text: str) -> int:
        if self.tell() > self.limit:
            raise _Enough
        return super().write(text)


class _Work(threading.local):
    """What is left for the document of this thread. For pcodedmp it stands in the place of `sys`: its
    errors go to sys.stderr, which all threads share."""

    def __init__(self) -> None:
        self.text = self.reads = math.inf
        self.given: Dict[bytes, bool] = {}           # the sources olevba asked for: were they whole?
        self.codec = "latin-1"
        self.stdout = self.stderr = _Text(MAX_COMPILED)


_work = _Work()
_lock = threading.Lock()


def connect() -> Any:
    """olevba's parser. Both libraries get the functions of this module in the place of their own."""
    global pcodedmp
    import oletools.olevba as olevba
    from pcodedmp import pcodedmp as library
    olevba.decompress_stream = library.decompress_stream = unpack
    library.sys, library.decode = _work, _decoded
    pcodedmp = library
    return olevba.VBA_Parser


def _decoded(text: bytes) -> str:
    """pcodedmp keeps the code page in a variable that all threads share."""
    try:
        return text.decode(_work.codec, "replace")
    except LookupError:
        return text.decode("latin-1")


# ----------------------------------------------------------------------- limits
@contextlib.contextmanager
def _limits(parser: Any) -> Iterator[None]:
    size = sum(project.ole_file._filesize for project in _projects(parser))
    _work.text, _work.reads = MAX_TEXT, MAX_READS + 4 * size
    try:
        yield
    finally:
        _work.text = _work.reads = math.inf


def _counted(whole: Callable[..., Any]) -> Callable[..., Any]:
    """olefile's way to open a stream. The entries of a document can share one, so the size of the file
    is no limit."""
    def opened(*args: Any, **options: Any) -> Any:
        if _work.reads <= 0:
            raise _Enough
        stream = whole(*args, **options)
        _work.reads -= stream.seek(0, io.SEEK_END)
        stream.seek(0)
        return stream
    return opened


# ----------------------------------------------------------------------- the packed source
def unpack(packed: bytes) -> bytes:
    """What can be read of a compressed container. olevba's own function has no limit."""
    text, whole = _unpacked(bytes(packed), MAX_MODULE)
    _work.text -= len(text)
    _work.reads -= len(packed)                      # olevba copies the rest of a stream for each place in it
    if _work.text < 0 or _work.reads < 0:
        raise _Enough
    if not text:
        raise ValueError("no packed source")
    _work.given[_digest(packed)] = whole
    return text


def _digest(packed: bytes) -> bytes:
    return hashlib.sha256(packed).digest()


def _unpacked(packed: bytes, most: int) -> Tuple[bytes, bool]:
    """(the text of a container of MS-OVBA 2.4.1, as far as `most` allows; whether that is all). What Office
    does with a part that breaks a rule is not known: the text goes on after it and does not count as whole."""
    out, at, whole, used = bytearray(), 1, True, 0
    while packed[:1] == b"\x01" and at + 2 < len(packed) and used < most:
        header = int.from_bytes(packed[at:at + 2], "little")
        marked = header >> 12 & 7 == 3
        if not (marked or out):
            break                                             # no source begins here
        part, begin = packed[at + 2:at + (header & 0x0FFF) + 3], len(out)
        at += (header & 0x0FFF) + 3
        if header & 0x8000:
            whole &= _part(part, out)
        else:
            out += part
        size = len(out) - begin
        whole &= marked and size <= _CHUNK
        used += max(size, 64)                                 # empty parts take time as well
    return bytes(out), whole and at == len(packed)


def _part(part: bytes, out: bytearray) -> bool:
    """One part: each byte of flags says which of the next eight items are copies. False when a copy begins
    in front of the part; in front of the text it finds spaces."""
    begin, at, whole = len(out), 0, True
    while at < len(part):
        flags = part[at]
        at += 1
        for bit in range(8):
            if at >= len(part):
                break
            if not flags >> bit & 1:
                out.append(part[at])
                at += 1
                continue
            token = int.from_bytes(part[at:at + 2], "little")
            at += 2
            width = max((len(out) - begin - 1).bit_length(), 4)
            back, length = (token >> 16 - width) + 1, (token & 0xFFFF >> width) + 3
            whole &= back <= len(out) - begin
            out += (out[-back:].rjust(back) * (length // back + 1))[:length]
    return whole and at == len(part)


# ----------------------------------------------------------------------- the document
def present(parser: Any) -> Tuple[bool, str]:
    """(whether the document has VBA macros, why that is not sure). To be called first."""
    parser.disable_pcode = True                     # olevba would disassemble the document again, without a limit
    for project in _projects(parser):
        project.disable_pcode = True
        project.ole_file._open = _counted(project.ole_file._open)
    try:
        with _limits(parser):
            return bool(parser.detect_vba_macros()), ""
    except _Enough:                                             # olevba looks into every stream
        return any(project.find_vba_projects() for project in _projects(parser)), "streams not searched for macros"


def read(parser: Any) -> Macros:
    """All that the macros of a document hold."""
    modules, left_out = _modules(parser)
    sources, whole = _sources(parser, modules)
    compiled, listed = _compiled(modules)
    forms: List[str] = []
    with contextlib.suppress(_Enough, Exception), _limits(parser):
        for _file, _stream, text in parser.extract_form_strings():
            forms.append(text)
    room, lines, long = MAX_SOURCE, MAX_LINES, 0
    for length, n in sorted((len(source), n) for n, (_stream, source) in enumerate(sources)):
        room -= length
        if room < 0:
            long += 1
            sources[n] = sources[n][0], _telling(sources[n][1], lines)
            lines -= len(sources[n][1])
    problems = {"no macro module found": not (modules or left_out)}
    missed = left_out + sum(not (source and lines) for source, lines in zip(whole, listed))
    problems[f"{missed} of {left_out + len(modules)} macro modules not read to the end"] = bool(missed)
    problems[f"{long} of {len(sources)} macro sources too long, only searched for some words"] = bool(long)
    return Macros(sources, forms, compiled, "; ".join(problem for problem, is_one in problems.items() if is_one))


def _telling(source: str, most: int) -> str:
    """The lines with a word that starts something. Remarks in front of it push a macro behind each limit."""
    lines, end = [], 0
    for word in _TELLING.finditer(source):
        if word.start() < end:
            continue                                                # this line is there already
        begin = max(0, word.start() - 500)
        begin = max(begin, source.rfind("\n", begin, word.start()) + 1)
        end = source.find("\n", word.end(), word.end() + 500)
        end = end if end >= 0 else word.end() + 500
        most -= end - begin
        if most < 0:
            break
        lines.append(source[begin:end])
    return "\n".join(lines)


def _projects(parser: Any) -> List[Any]:
    return [parser] if parser.ole_file else [part for part in parser.ole_subfiles or () if part.ole_file]


def _modules(parser: Any) -> Tuple[List[_Module], int]:
    """(each stream that can hold a module, whatever the project says about it; how many are left out)."""
    entries = sorted((entry.size, n, project, folder, entry) for n, project in enumerate(_projects(parser))
                     for folder, entry in _streams(project.ole_file)
                     if folder[-1:] and folder[-1].upper() == "VBA" and not _NO_MODULE.match(entry.name))
    modules: List[_Module] = []
    projects: Dict[Tuple[int, str], Optional[_Project]] = {}
    with contextlib.suppress(_Enough), _limits(parser):
        for _size, n, project, folder, entry in entries[:MAX_MODULES]:
            with contextlib.suppress(Exception):                # a damaged stream
                data = project.ole_file._open(entry.isectStart, entry.size).read()
                place = n, "/".join(folder)
                if place not in projects:
                    projects[place] = _project(project, folder)
                modules.append(_Module("/".join([*folder, entry.name]), data, projects[place]))
    return modules, len(entries) - len(modules)


def _streams(ole: Any) -> Iterator[Tuple[List[str], Any]]:
    """(folder, entry) of each stream. By their names two of them can be the same for olefile."""
    folders: List[Tuple[List[str], Any]] = [([], ole.root)]
    while folders:
        path, folder = folders.pop()
        for entry in folder.kids:
            if entry.entry_type == 2:
                yield path, entry
            else:
                folders.append(([*path, entry.name], entry))


def _project(project: Any, folder: List[str]) -> Optional[_Project]:
    errors = _work.stderr = _Text(MAX_COMPILED)
    with contextlib.suppress(_Enough, Exception), _lock:
        pcodedmp.codec = "latin-1"                              # it would keep that of the document before
        _list, _names, wide = pcodedmp.processDir(project, [*folder, "dir"], _Lines, output_file=errors)
        versions = project.ole_file.openstream([*folder, "_VBA_PROJECT"]).read()
        names = pcodedmp.getTheIdentifiers(versions)
        whole = versions[:2] == b"\xcc\x61" and not errors.tell()          # without this mark there are no names
        return _Project(versions, names, wide, pcodedmp.codec, whole)
    return None


def _sources(parser: Any, modules: List[_Module]) -> Tuple[List[Tuple[str, str]], List[bool]]:
    """((stream, source) of each source, for each module whether its source was read to the end). olevba reads
    where the project says that a source is. It can say something else than what the streams hold."""
    found: List[Tuple[str, str]] = []
    given = _work.given = {}
    with contextlib.suppress(_Enough, Exception), _limits(parser):      # a damaged stream ends it
        for _file, stream, _name, code in parser.extract_macros():
            if code:
                found.append((stream, code))
    places = [[mark.start() for mark in islice(_SOURCE.finditer(module.data), MAX_PLACES)] for module in modules]
    share = MAX_TEXT // max(1, sum(map(len, places)))
    whole = []
    for module, begins in zip(modules, places):
        read = 0 < len(begins) < MAX_PLACES
        for begin in begins:
            packed = module.data[begin:]
            digest = _digest(packed)
            if not given.get(digest):                           # olevba did not get it, or not to the end
                text, whole_one = _unpacked(packed, share)
                if digest not in given or len(text) > MAX_MODULE:
                    found.append((module.name, text.decode("latin-1")))
                given[digest] = whole_one
            read = read and given[digest]
        whole.append(read)
    _work.given = {}
    return found, whole


# ----------------------------------------------------------------------- the compiled part
class _Lines:                                                   # the arguments of pcodedmp
    disasmOnly = True
    verbose = False


def _compiled(modules: List[_Module]) -> Tuple[str, List[bool]]:
    """(the disassembly, for each module whether nothing is missing in it)."""
    size = sum(len(module.data) for module in modules)
    texts, listed = [], []
    for module in modules:
        share = MAX_COMPILED * max(len(module.data) / max(1, size), 1 / len(modules))
        text, errors, known = _Text(share), _Text(share), module.project
        done = False
        if known:
            _work.stderr, _work.codec = errors, known.codec
            with contextlib.suppress(_Enough, Exception):
                pcodedmp.pcodeDump(module.data, known.versions, b"", known.names, known.wide, _Lines, output_file=text)
                done = known.whole and not errors.tell() and _has_lines(module.data, known.versions)
        texts.append(text.getvalue())
        done = done and _NO_LINE not in texts[-1]
        listed.append(done or _SOURCE.match(module.data) is not None)       # nothing but the source
    return "\n".join(texts), listed


def _has_lines(data: bytes, versions: bytes) -> bool:
    """Is the table of compiled lines, which can be empty, where Office and pcodedmp look for it?"""
    def number(raw: bytes) -> int:                              # documents of old Macs turn the bytes around
        return int.from_bytes(raw, "big" if int.from_bytes(data[2:4], "little") > 0xFF else "little")
    at = number(data[0x19:0x1D]) + 0x3C
    return number(versions[2:4]) < _VBA6 or number(data[at:at + 2]) == 0xCAFE
