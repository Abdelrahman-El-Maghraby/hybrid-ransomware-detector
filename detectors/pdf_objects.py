"""The files attached to a PDF document (CR-43), and what the document does (CR-45).

A PDF can carry any file: in the document's own list, as an associated file, or behind a
paper-clip note on a page. It can also act: when it is opened, when a page is shown, or on
a click it may start a program, load something from a server (Windows then sends the user's
password hash there), or open its own attachment with a line of JavaScript.

pypdf reads the structure; the walk is bounded and stands a document whose lists point back
at themselves. Not read: scripts inside XFA forms.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Iterator, List, Set, Tuple

from .container_extractor import EXECUTABLE_EXTENSIONS, windows_name

MAX_NODES = 2000              # of a name tree or a chain of actions
MAX_PAGES = 200               # whose notes and actions are looked at
MAX_SCRIPT = 1024 * 1024


def _name(text: str) -> bytes:
    """A pattern for a PDF name; any letter may be written as #xx."""
    return b"/" + b"".join(b"(?:%c|#%02x|#%02X)" % (c, c, c) for c in text.encode()) + rb"(?![\w#])"


# These are plain words in the file unless the document keeps its dictionaries in compressed
# object streams. /EF: a file specification with a file.
_WORTH_READING = re.compile(b"|".join([
    *map(_name, ("EF", "ObjStm", "Launch", "GoToR", "GoToE", "SubmitForm", "ImportData", "JS")),
    _name("URI") + rb"\s*\((?:file:)?[\\/]{2}"]))                      # a link to a share

COMMANDS = frozenset({
    "cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil",
    "bitsadmin", "msiexec", "forfiles", "wmic", "bash", "sh", "osascript", "curl", "explorer"})
_SERVER = re.compile(r"(?:file:)?[\\/]{2}[^\\/?.]", re.I)               # \\host, file://host; not file:///C:
_BARE_HOST = re.compile(r"(?:file:)?[\\/]{2}(?:\d{1,3}(?:\.\d{1,3}){3}(?![\w.])|[^\\/]*@)", re.I)
# exportDataObject({cName: "x", nLaunch: 2}) saves an attachment and opens it.
_OPENS_ATTACHMENT = re.compile(
    r"exportDataObject\s*\([^)]{0,500}?(?:nLaunch[\"']?\s*:\s*[12]|,\s*[12]\s*\))")
_SCRIPT_SERVER = re.compile(r"[\"']((?:\\\\){2}[\w.\-]{3,253}(?:@\w{1,8}){0,2}\\\\)")   # "\\\\host\\"
_MEMORY_SPRAY = re.compile(r"unescape[^;]{0,200}(?:%u[0-9a-fA-F]{4}){8}")


def worth_reading(data: bytes) -> bool:
    return _WORTH_READING.search(data) is not None


def open_pdf(fh: Any) -> Any:
    """A reader, or None for a document that needs a password (completeness says so)."""
    from pypdf import PdfReader
    reader = PdfReader(fh, strict=False)
    return None if reader.is_encrypted and not reader.decrypt("") else reader


def attached_files(reader: Any) -> Iterator[Tuple[List[str], Any]]:
    """(its names, stream) of every attached file."""
    seen: Set[int] = set()
    root = as_dict(reader.trailer.get("/Root"))
    names = as_dict(as_dict(root.get("/Names")).get("/EmbeddedFiles"))
    for spec in name_tree(names):
        yield from _file_of(spec, seen)
    for spec in as_list(root.get("/AF")):
        yield from _file_of(spec, seen)
    for page in reader.pages[:MAX_PAGES]:
        for note in map(as_dict, as_list(page.get("/Annots"))):
            if note.get("/Subtype") == "/FileAttachment":
                yield from _file_of(note.get("/FS"), seen)


def what_it_does(reader: Any) -> Iterator[Tuple[str, str]]:
    """('command', 'server', 'opens-file' or 'exploit', its text) for each action that matters."""
    for action, by_itself in _actions(reader):
        kind = action.get("/S")
        if kind == "/Launch":
            system = as_dict(action.get("/Win") or action.get("/Unix") or action.get("/Mac"))
            target = _target(system.get("/F") or action.get("/F"))
            words = _text(system.get("/P"))
            if words or _runs(target) or _reaches_out(target, by_itself):
                yield "command", f"{target} {words}".strip()
        elif kind in ("/GoToR", "/GoToE", "/SubmitForm", "/ImportData", "/URI"):
            target = _target(action.get("/URI") or action.get("/F"))
            if _reaches_out(target, by_itself):
                yield "server", target
        elif kind == "/JavaScript":
            yield from _script(_text(action.get("/JS")), by_itself)


def _script(text: str, by_itself: bool) -> Iterator[Tuple[str, str]]:
    if _OPENS_ATTACHMENT.search(text):
        yield "opens-file", "JavaScript saves an attached file and opens it"
    if _MEMORY_SPRAY.search(text):
        yield "exploit", "JavaScript that fills the memory of the reader with code"
    server = _SCRIPT_SERVER.search(text) if by_itself else None
    if server:
        yield "server", server.group(1).replace("\\\\", "\\")


def _runs(target: str) -> bool:
    """A program, a script or a command of the system."""
    name = PurePosixPath(windows_name(target.replace("\\", "/")))
    return name.suffix.lower() in EXECUTABLE_EXTENSIONS or name.name.lower() in COMMANDS


def _reaches_out(target: str, by_itself: bool) -> bool:
    """A Windows share. A link to the company's file server is ordinary until the document
    follows it by itself; one to a bare address or a web server is not."""
    return bool(_SERVER.match(target)) and (by_itself or bool(_BARE_HOST.match(target)))


def _actions(reader: Any) -> Iterator[Tuple[Any, bool]]:
    """(action, whether it runs without a click), chains included."""
    seen: Set[int] = set()
    for first, by_itself in _first_actions(reader):
        todo = [first]
        while todo and len(seen) < 10 * MAX_NODES:
            action = as_dict(todo.pop())
            if not action or id(action) in seen:
                continue
            seen.add(id(action))
            yield action, by_itself
            following = resolved(action.get("/Next"))
            todo.extend(following if isinstance(following, list) else [following])


def _first_actions(reader: Any) -> Iterator[Tuple[Any, bool]]:
    root = as_dict(reader.trailer.get("/Root"))
    yield root.get("/OpenAction"), True
    for action in [*as_dict(root.get("/AA")).values(),
                   *name_tree(as_dict(root.get("/Names")).get("/JavaScript"))]:
        yield action, True
    for page in reader.pages[:MAX_PAGES]:
        for action in as_dict(page.get("/AA")).values():
            yield action, True
        for note in map(as_dict, as_list(page.get("/Annots"))):
            yield note.get("/A"), False
            for event, action in as_dict(note.get("/AA")).items():
                yield action, event not in ("/D", "/U")          # the mouse button


def _target(spec: Any) -> str:
    spec = resolved(spec)
    if isinstance(spec, dict):
        spec = resolved(spec.get("/UF") or spec.get("/F") or "")
    return str(spec or "")[:2048]


def _text(value: Any) -> str:
    value = resolved(value)
    data = value.get_data() if hasattr(value, "get_data") else value
    if isinstance(data, bytes):
        data = data[:MAX_SCRIPT]
        return str(data.decode("utf-16" if data[:2] in (b"\xfe\xff", b"\xff\xfe") else "latin-1", "replace"))
    return str(value or "")[:MAX_SCRIPT]


def name_tree(node: Any) -> Iterator[Any]:
    """The values of a name tree."""
    todo: List[Any] = [node]
    seen: Set[int] = set()
    while todo and len(seen) < MAX_NODES:
        node = as_dict(todo.pop())
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield from as_list(node.get("/Names"))[1::2]
        todo.extend(as_list(node.get("/Kids")))


def _file_of(spec: Any, seen: Set[int]) -> Iterator[Tuple[List[str], Any]]:
    spec = as_dict(spec)
    files = as_dict(spec.get("/EF"))
    stream = resolved(files.get("/UF") or files.get("/F"))
    if id(spec) in seen or not hasattr(stream, "get_data"):
        return
    seen.add(id(spec))
    yield [str(spec[key]) for key in ("/UF", "/F") if key in spec], stream


def resolved(value: Any) -> Any:
    return value.get_object() if hasattr(value, "get_object") else value


def as_dict(value: Any) -> Any:
    value = resolved(value)
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> List[Any]:
    value = resolved(value)
    return list(value) if isinstance(value, list) else []
