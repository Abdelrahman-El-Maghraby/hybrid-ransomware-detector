"""What is packed inside a document: Office (OOXML and legacy), RTF and PDF (CR-42 to 46).

WHY THIS EXISTS
---------------
A document can carry any file. Word, Excel and PowerPoint pack it as an OLE object behind
an icon, an RTF file as hexadecimal text, a PDF as an attachment. The reader sees
"invoice.pdf" under the icon, double-clicks, and a program runs: no macro, no link, nothing
in the text. The same objects carry exploits: an Equation Editor object that holds code
instead of an equation (CVE-2017-11882, still common), or a link that Office loads from a
server when the document opens (CVE-2017-0199). And a document can start a command without
any object: see office_commands.py and pdf_objects.py.

WHAT IS DONE (nothing is executed, no link is followed)
-------------------------------------------------------
Every packed file is handed back with the name that runs and the name shown under the icon,
so the caller can scan it like any other file. The part of the document that holds it can
have any name: the first bytes decide. A nested Office document is handed back only when it
can do something (macros, objects, a template from a server); every chart carries a plain
workbook. Everything is bounded: the parts, the objects, and the bytes kept.
"""

from __future__ import annotations

import contextlib
import io
import logging
import re
import struct
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator, List, Tuple

from engine.document_type import document_ending
from engine.office_parts import imported_pages, macro_sheets
from engine.office_types import ANY_KIND, OFFICE, ZIPPED
from engine.zip_reader import ZipReader, is_zip, part_name

from . import single_file
from .container_extractor import EXECUTABLE_EXTENSIONS, visible_name, windows_name
from .file_integrity import detect_format
from .launch_targets import DOCUMENT_TARGETS
from .office_commands import (
    Event,
    in_part,
    in_rtf,
    in_sheet,
    in_word_stream,
    in_workbook_stream,
    is_worth_reading,
)
from .ole_objects import compobj_progid, object_payload, parse_ole10native, stream_names, what_runs
from .pdf_objects import attached_files, what_it_does, worth_reading
from .pdf_reader import MAX_READ, begins_later, needs_password, pdf_documents
from .relationship_scanner import RelationshipScanner
from .rtf_objects import OLE_MAGIC, ole1_object, rtf_objects

try:
    import olefile
except ImportError:  # pragma: no cover
    olefile = None

logger = logging.getLogger(__name__)

MAX_FILE = 30 * 1024 * 1024
MAX_TOTAL = 200 * 1024 * 1024     # packed files kept for the scan, together
MAX_OBJECTS = 200                 # objects or attached files looked at in one document
MAX_PARTS = 50_000                # parts of an OOXML package whose first bytes are read
MAX_TYPES = 4 * 1024 * 1024       # the list of content types in such a package
MAX_LISTED = 20                   # commands or addresses named in the report

# Installation manuals do carry scripts for an administrator, so those weigh less.
SCRIPTS = frozenset({".bat", ".cmd", ".ps1", ".psm1", ".sh", ".command", ".reg"})
# A saved link (.url) is judged by its own scan.
PROGRAMS = (EXECUTABLE_EXTENSIONS - SCRIPTS - {".url"}) | DOCUMENT_TARGETS
_PROGRAM_FORMATS = frozenset({"pe", "elf", "macho", "lnk"})

_OFFICE_TYPE = re.compile(rb"openxmlformats-officedocument|vnd\.ms-(?:word|excel|powerpoint|visio|office)")
_NESTED_ACTIVE = re.compile(r"vbaproject\.bin$|/macrosheets/|/embeddings/|/externallinks/|^customui/")
_NESTED_REMOTE = re.compile(rb"/(?:attachedTemplate|oleObject|frame|subDocument)\b")

_EQUATION = "0002CE02-0000-0000-C000-000000000046"
_EQUATION_MARKS = (b"equation.3", b"4571756174696f6e2e33", b"02ce020000000000c000000000000046")
# An equation is a 28-byte header and then records. The Equation Editor copies a font name
# (record 8) and the sizes of a matrix (record 5) into fixed space without a check; an
# exploit puts that record first, before any character.
_EQUATION_EXPLOIT = re.compile(
    rb"\A.{28}\x03.{4}(?:[\x01\x0a-\x0e]|\x04..|\x08..[^\0]{0,39}\0)*"
    rb"(?:\x08..[^\0]{40}|\x05...(?:[\x21-\xff].|.[\x21-\xff]))", re.S)


def _guid(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


_URL_MONIKER = _guid("79EAC9E0-BAF9-11CE-8C82-00AA004BA90B")
_EXPLOIT_MONIKERS = {
    _guid("06290BD3-48AA-11D2-8432-006008C3FBFC"): "a script that runs when Office opens it (CVE-2017-8570)",
    _guid("ECABB0C7-7F19-11D2-978E-0000F8757E2A"): "a SOAP address that Office compiles (CVE-2017-8759)"}
_UTF16_ADDRESS = re.compile(rb"(?:[\x21-\x7e]\0){4,2048}")
_PACKAGES = frozenset({
    "0003000C-0000-0000-C000-000000000046", "0003000D-0000-0000-C000-000000000046",
    "0003000E-0000-0000-C000-000000000046", "00022601-0000-0000-C000-000000000046",
    "00022602-0000-0000-C000-000000000046", "00022603-0000-0000-C000-000000000046",
    "00020C01-0000-0000-C000-000000000046", "F20DA720-C02F-11CE-927B-0800095AE340"})
# Controls with old memory bugs. A form in a workbook may use them; a text document does not.
_RTF_CONTROLS = frozenset({
    "BDD1F04B-858B-11D1-B16A-00C0F0283628", "996BF5E0-8044-4650-ADEB-0B013914E99C",
    "C74190B6-8589-11D1-B16A-00C0F0283628", "9181DC5F-E07D-418A-ACA6-8EEA1ECB8E9E",
    "1EFB6596-857C-11D1-B16A-00C0F0283628", "66833FE6-8583-11D1-B16A-00C0F0283628"})
_OBJECT_STREAMS = frozenset({"\x01ole10native", "package", "contents", "equation native", "\x01ole",
                             "\x01compobj", "worddocument", "workbook", "book"})
_PPT_OBJECT = struct.pack("<H", 0x1011)     # ExOleObjStg: an OLE file, usually compressed


@dataclass
class PackedFile:
    name: str                 # what runs
    data: bytes
    shown_as: str = ""        # the name under the icon, when it claims another type

    @property
    def kind(self) -> str:
        """'program', 'script', or '' for something a double click only shows."""
        ext = PurePosixPath(windows_name(self.name)).suffix.lower()
        if ext in PROGRAMS or detect_format(self.data[:4096]) in _PROGRAM_FORMATS:
            return "program"
        if ext in SCRIPTS:
            return "program" if self.shown_as else "script"
        return ""


@dataclass
class DocumentObjects:
    files: List[PackedFile] = field(default_factory=list)
    exploits: List[str] = field(default_factory=list)
    remote: List[str] = field(default_factory=list)     # addresses it loads something from
    commands: List[str] = field(default_factory=list)   # what it starts
    opens_file: bool = False                            # a script opens the attached file
    skipped: List[str] = field(default_factory=list)
    kept: int = 0
    text_read: int = 0
    download_link: bool = False

    def note(self, events: Iterable[Event]) -> None:
        """What a document starts, requests or links to."""
        for kind, text in events:
            if kind == "download-link":
                self.download_link = True
                continue
            if kind == "unread":
                self.skipped.append(text)
                continue
            known = self.commands if kind == "command" else self.remote
            text = visible_name(text)
            if text not in known and len(known) < MAX_LISTED:
                known.append(text)

    def room_for(self, name: str, size: int) -> bool:
        """False, and a note, for a file over the limits."""
        if size > MAX_FILE:
            self.skipped.append(f"{visible_name(name)}: larger than {MAX_FILE // (1024 * 1024)} MB")
        elif self.kept + size > MAX_TOTAL or len(self.files) >= MAX_OBJECTS:
            self.skipped.append(f"{visible_name(name)}: over the limit for files packed in one document")
        else:
            return True
        return False

    def add(self, name: str, data: bytes, label: str = "") -> None:
        if not self.room_for(name, len(data)):
            return
        self.kept += len(data)
        label = visible_name(label.replace("\\", "/").rsplit("/", 1)[-1])
        other = PurePosixPath(label).suffix.lower() != PurePosixPath(name).suffix.lower()
        self.files.append(PackedFile(name, data, label if label and other else ""))


# ----------------------------------------------------------------------- which documents
def document_kind(path: Path, head: bytes) -> str:
    """'office-document', 'rtf-document' or 'pdf-document' for a document that may have
    something packed inside, '' for any other file. Cheap: every scanned file comes here."""
    if head.startswith(OLE_MAGIC) and olefile is not None:
        with olefile.OleFileIO(str(path)) as ole:
            objects = _storages(ole) or any(map(ole.exists, (
                "\x01Ole10Native", "PowerPoint Document", "WordDocument", "Workbook", "Book")))
            return "office-document" if objects else ""
    if head.startswith(b"PK\x03\x04") or (path.suffix.lower() in ZIPPED and is_zip(path)):
        with ZipReader(path) as z:
            return "office-document" if next(_office_parts(z), None) else ""
    if _is_rtf(head):
        data = _read(path)
        return "rtf-document" if b"\\objdata" in data or b"\\fldinst" in data else ""
    ending = document_ending(path)
    if ending in OFFICE | ANY_KIND or ending == ".csv" and head.lstrip()[:1] == b"<":       # a table named .csv
        data = _read(path)
        if single_file.is_xml(path) or single_file.ole_files(data)[0] or next(in_sheet(_plain(data)), None):
            return "office-document"
    return pdf_kind(path) if b"%PDF-" in head[:1024] else ""


def pdf_kind(path: Path) -> str:
    return "pdf-document" if path.stat().st_size > MAX_READ or worth_reading(_read(path)) else ""


def also_pdf(path: Path) -> str:
    """The same for a file named .pdf whose first bytes belong to another kind."""
    return pdf_kind(path) if begins_later(path) else ""


def document_objects(path: Path, kind: str) -> DocumentObjects:
    out = DocumentObjects()
    with _whatever_was_found(out):
        if kind == "rtf-document":
            _rtf(_read(path), out)
            if path.stat().st_size > MAX_READ:
                out.skipped.append(f"objects after the first {MAX_READ // (1024 * 1024)} MB not read")
        elif kind == "pdf-document":
            _pdf(path, out)
        elif olefile is not None and olefile.isOleFile(str(path)):    # it can have a ZIP file behind its end
            with olefile.OleFileIO(str(path)) as ole:
                with _whatever_was_found(out):
                    _ole(ole, "document", out, whole=b"")
                _ppt(ole, out)
        elif is_zip(path):
            with ZipReader(path) as z:
                _ooxml(z, out)
        elif single_file.is_xml(path):
            if path.stat().st_size > single_file.MAX_XML:
                out.skipped.append(f"XML document over {single_file.MAX_XML >> 20} MB not read")
            else:
                out.add(*single_file.package(_read(path)))
        else:
            data = _read(path)
            out.note(in_sheet(_plain(data)))
            for ole in single_file.ole_files(data)[0]:
                _ole_bytes(ole, "document", out)
    return out


def _plain(data: bytes) -> str:
    return data.replace(b"\0", b"").lstrip(b"\xef\xbb\xbf\xff\xfe").decode("latin-1")


@contextlib.contextmanager
def _whatever_was_found(out: DocumentObjects) -> Iterator[None]:
    """An error ends a reading; what it found before stays."""
    try:
        yield
    except Exception as e:
        logger.debug("Document not read to its end: %s", e)
        out.skipped.append(f"could not be parsed completely ({type(e).__name__})")


def _is_rtf(head: bytes) -> bool:
    return head.lstrip()[:4].lower() == b"{\\rt"


def _read(path: Path) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(MAX_READ)


# ----------------------------------------------------------------------- Office, OOXML
def _is_office(z: ZipReader) -> bool:
    """Not a .nupkg, .msix or .vsix file. Their list of content types is never too long to read."""
    lists = [types for types in z.contents("[Content_Types].xml", MAX_TYPES + 1)
             if len(types) > MAX_TYPES or _OFFICE_TYPE.search(types.replace(b"\0", b"").lower())]
    return bool(lists) or len(z.named("[Content_Types].xml")) > 8


def _office_parts(z: ZipReader) -> Iterator[Tuple[Any, bytes, str]]:
    """(part, first bytes, ending) of the parts that hold a file or can hold a command, whatever
    their name. `ending`: of a page that Word reads into the document."""
    if not _is_office(z):
        return
    pages = imported_pages(z)
    for info in z.infolist()[:MAX_PARTS]:
        try:
            head, more = _first_bytes(z, info)
        except Exception:                 # encrypted, or packed in a way Office cannot read
            continue
        ending = pages.get(part_name(info), "")
        if ending or _holds_a_file(head) or is_worth_reading(head, more=more):
            yield info, head, ending


def _first_bytes(z: ZipReader, info: Any) -> Tuple[bytes, bool]:
    """(the first bytes of a part, whether more follow). The size that the file gives can be a trick."""
    head = z.read(info, 4097)
    return head[:4096], len(head) > 4096


def _holds_a_file(head: bytes) -> bool:
    return (head.startswith((OLE_MAGIC, b"PK\x03\x04")) or _is_rtf(head)
            or detect_format(head) in _PROGRAM_FORMATS)


def _ooxml(z: ZipReader, out: DocumentObjects) -> None:
    if z.more or len(z.infolist()) > MAX_PARTS:
        out.skipped.append(f"objects after the first {MAX_PARTS:,} parts not read")
    for info, head, ending in _office_parts(z):
        base = PurePosixPath(info.filename).name
        if not base.lower().endswith(ending):
            base += ending
        if not ending and not _holds_a_file(head):
            _text_part(z, info, out)
            continue
        if not out.room_for(base, 0):
            continue
        data = z.read(info, MAX_FILE + 1)
        if not out.room_for(base, len(data)):
            continue
        if not z.whole(info):
            out.skipped.append(f"{visible_name(base)}: damaged, checked only as far as it can be read")
        if head.startswith(OLE_MAGIC):
            _ole_bytes(data, base, out)
        elif not head.startswith(b"PK") or _can_act(data):
            out.add(base, data)


def _text_part(z: ZipReader, info: Any, out: DocumentObjects) -> None:
    """The commands in the text, the notes, a slide, a link or the ribbon of a document."""
    part = PurePosixPath(part_name(info))
    room = max(0, min(MAX_READ, MAX_TOTAL - out.text_read))
    data = z.read(info, room + 1)         # one byte more shows that it goes on
    if len(data) > room:
        out.skipped.append(f"{part.name}: too large, commands in it not read completely")
    if not room:
        return
    data = data[:room]
    out.text_read += len(data)
    relations = b""
    if b"ppaction://program" in data:
        relations = b"".join(z.contents(str(part.parent / "_rels" / f"{part.name}.rels"), 4 * 1024 * 1024))
    out.note(in_part(data, relations))


def _can_act(data: bytes) -> bool:
    """A nested Office document with macros, objects, commands or a part from a server. The
    plain workbook behind a chart has none of them."""
    try:
        with ZipReader(data) as z:
            parts = z.infolist()
            if (z.odd or len(parts) > MAX_PARTS or not z.named("[Content_Types].xml")
                    or any(_NESTED_ACTIVE.search(part_name(info)) for info in parts)
                    or macro_sheets(z) or imported_pages(z)):
                return True               # an ordinary ZIP archive is unpacked like any other
            left = MAX_READ
            for info in parts:
                head, more = _first_bytes(z, info)
                if _holds_a_file(head):               # macros too, whatever their part is called
                    return True
                if info.filename.lower().endswith(".rels"):
                    limit = min(left, 2 * 1024 * 1024)
                    raw = z.read(info, limit + 1)
                    left -= len(raw)
                    rels = raw.replace(b"\0", b"")
                    if len(raw) > limit or (_NESTED_REMOTE.search(rels) and b"External" in rels):
                        return True
                    if next(RelationshipScanner.in_part(info.filename, raw), None):
                        return True
                elif is_worth_reading(head, more=more):
                    text = z.read(info, left + 1)
                    left -= len(text)
                    if left <= 0 or next(in_part(text), None):
                        return True
                if not z.whole(info):
                    return True
            return False
    except Exception:
        return True                       # not readable here: let the full scan judge it


# ----------------------------------------------------------------------- OLE objects
def _storages(ole: Any) -> List[List[str]]:
    """The storages that look like an object (the root is the document itself)."""
    found: List[List[str]] = []
    for entry in ole.listdir(streams=True, storages=False):
        if len(entry) > 1 and entry[-1].lower() in _OBJECT_STREAMS and entry[:-1] not in found:
            found.append(entry[:-1])
            if len(found) >= MAX_OBJECTS:
                break
    return found


def _ole_bytes(data: bytes, where: str, out: DocumentObjects) -> None:
    if olefile is None:
        out.skipped.append(f"{where}: install olefile to read it")
        return
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            _ole(ole, where, out, whole=data)
    except Exception as e:
        out.skipped.append(f"{where}: object could not be read ({type(e).__name__})")


def _ole(ole: Any, where: str, out: DocumentObjects, whole: bytes) -> None:
    """Every object of a compound file. `whole` holds its bytes when the file itself is an
    object, and is empty for the document that is being scanned."""
    for storage in [[], *_storages(ole)]:
        name = visible_name("/".join([where, *storage[-1:]]))
        try:
            _ole_object(ole, storage, name, out, whole)
        except Exception as e:
            out.skipped.append(f"{name}: object could not be read ({type(e).__name__})")


def _ole_object(ole: Any, storage: List[str], where: str, out: DocumentObjects,
                whole: bytes) -> None:
    def stream(name: str) -> bytes:
        path = [*storage, name]
        return ole.openstream(path).read() if ole.exists("/".join(path)) else b""

    clsid = ((ole.getclsid("/".join(storage)) if storage else ole.root.clsid) or "").upper()
    progid = compobj_progid(stream("\x01CompObj")).lower()
    native = stream("\x01Ole10Native")
    if clsid == _EQUATION or progid.startswith("equation.3"):
        _equation(stream("Equation Native"), native, where, out)
        return
    _link(stream("\x01Ole"), out)
    out.note(in_word_stream(stream("WordDocument")))
    out.note(in_workbook_stream(stream("Workbook") or stream("Book")))
    if native:
        decoded = parse_ole10native(native)
        if decoded is not None:
            out.add(decoded[1], decoded[2], decoded[0])
        elif progid.startswith("package") or clsid in _PACKAGES:
            out.skipped.append(f"{where}: the packed file is damaged")
        return
    if storage or whole:                  # never the scanned document itself
        _nested(ole, storage, where, out, whole)


def _nested(ole: Any, storage: List[str], where: str, out: DocumentObjects, whole: bytes) -> None:
    """A document inside the object: kept when it can do something."""
    payload = object_payload(ole, "/".join(storage), where)
    if payload is None:
        return
    name, data = payload
    ext = PurePosixPath(name).suffix
    if ext in (".doc", ".xls", ".ppt"):
        if any("vba" in n.lower() or n.lower() == "macros"
               for entry in stream_names(ole, "/".join(storage)) for n in entry):
            out.add(name, data if storage else whole)
    elif ext != ".bin" and (not data.startswith(b"PK") or _can_act(data)):  # .bin: settings of a control
        out.add(name, data)


def _equation(equation: bytes, native: bytes, where: str, out: DocumentObjects) -> None:
    body = equation or native[4:]
    if _EQUATION_EXPLOIT.search(body):
        out.exploits.append(f"{where}: an equation made to overflow the Equation Editor (CVE-2017-11882)")
    elif native and not equation and not body.startswith(b"\x1c\0"):
        out.exploits.append(f"{where}: an Equation Editor object that does not hold an equation")


def _link(data: bytes, out: DocumentObjects) -> None:
    """What Office loads when it updates a linked object."""
    out.exploits.extend(f"a linked object that starts {what}" for mark, what in _EXPLOIT_MONIKERS.items()
                        if mark in data)
    at = data.find(_URL_MONIKER)
    while at >= 0 and len(out.remote) < MAX_OBJECTS:
        address = _UTF16_ADDRESS.search(data, at + 16, at + 16 + 4096 + 8)
        text = address.group().decode("utf-16-le") if address else ""
        if text and text not in out.remote:
            out.remote.append(text)
        at = data.find(_URL_MONIKER, at + 16)


def _ppt(ole: Any, out: DocumentObjects) -> None:
    """Objects of a legacy presentation are records inside its main stream."""
    if not ole.exists("PowerPoint Document"):
        return
    data = ole.openstream("PowerPoint Document").read()
    at = tried = 0
    while tried < MAX_OBJECTS:
        at = data.find(_PPT_OBJECT, at) + 2           # just after the record type
        if at < 2 or at + 4 > len(data):
            return
        start, size = at + 4, struct.unpack_from("<I", data, at)[0]
        if not 16 < size <= len(data) - start:
            continue
        if data.startswith(OLE_MAGIC, start):
            body = data[start:start + size]
        elif data[start + 4:start + 6] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
            tried += 1
            try:
                body = zlib.decompressobj().decompress(data[start + 4:start + size], MAX_FILE)
            except zlib.error:
                continue
        else:
            continue
        if body.startswith(OLE_MAGIC):
            tried += 1
            _ole_bytes(body, "presentation object", out)


# ----------------------------------------------------------------------- RTF
def _rtf(data: bytes, out: DocumentObjects) -> None:
    out.note(in_rtf(data))
    plain = data.lower()
    hidden = not any(mark in plain for mark in _EQUATION_MARKS)
    for n, raw in enumerate(rtf_objects(data, MAX_OBJECTS), 1):
        where = f"RTF object {n}"
        cls, inner = ole1_object(raw) or ("", raw)
        at = inner.find(OLE_MAGIC)
        if cls == "package" and at < 0:
            decoded = parse_ole10native(b"\0\0\0\0" + inner)
            if decoded is None:
                out.skipped.append(f"{where}: the packed file is damaged")
            else:
                out.add(decoded[1], decoded[2], decoded[0])
            continue
        if cls.startswith("equation.3") or _guid(_EQUATION) in raw:
            if hidden:
                out.exploits.append(f"{where}: an Equation Editor object, written so that a search does not find it")
                continue
            if at < 0:
                _equation(inner, b"", where, out)
        if cls.startswith("otkloadr") or _root_class(inner[max(at, 0):]) in _RTF_CONTROLS:
            out.exploits.append(f"{where}: a control that text documents do not use and exploits do")
        if cls == "ole2link":
            _link(raw, out)
        if at >= 0:
            _ole_bytes(inner[at:], where, out)


def _root_class(data: bytes) -> str:
    if not data.startswith(OLE_MAGIC) or olefile is None:
        return ""
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            return str(ole.root.clsid or "").upper()
    except Exception:
        return ""


# ----------------------------------------------------------------------- PDF
def _pdf(path: Path, out: DocumentObjects) -> None:
    if path.stat().st_size > MAX_READ:
        out.skipped.append(f"larger than {MAX_READ // (1024 * 1024)} MB: not searched for a second document")
    with open(path, "rb") as fh:
        for reader in pdf_documents(fh):
            for read in (_pdf_actions, _pdf_files) if not needs_password(reader) else ():
                with _whatever_was_found(out):
                    read(reader, out)
    out.skipped[:] = dict.fromkeys(out.skipped)           # two documents of one file can have the same damage


def _pdf_files(reader: Any, out: DocumentObjects) -> None:
    known = {(file.name, file.data) for file in out.files}
    for names, stream in attached_files(reader):
        name = what_runs(names) or "attached-file"
        if len(out.files) + len(out.skipped) >= MAX_OBJECTS or out.kept >= MAX_TOTAL:
            out.skipped.append(f"attached files after the first {len(out.files)} not read")
            return
        try:
            data = stream.get_data()
            if (name, data) not in known:
                out.add(name, data, names[0] if names else "")
        except Exception as e:
            out.skipped.append(f"{visible_name(name)}: could not be read ({type(e).__name__})")


def _pdf_actions(reader: Any, out: DocumentObjects) -> None:
    for kind, text in what_it_does(reader):
        if kind == "opens-file":
            out.opens_file = True
        elif kind != "exploit":
            out.note([(kind, text)])
        elif text not in out.exploits:
            out.exploits.append(text)
