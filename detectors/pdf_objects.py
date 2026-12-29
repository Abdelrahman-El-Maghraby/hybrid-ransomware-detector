"""The files attached to a PDF document (CR-43), and what the document does (CR-45).

A PDF can carry any file: in the document's own list, as an associated file, or behind a
paper-clip note on a page. It can also act: when it is opened, when a page is shown, or on
a click it may start a program, load something from a server (Windows then sends the user's
password hash there), or open its own attachment with a line of JavaScript.

pypdf reads the structure (see pdf_reader.py); the walk is bounded and stands a document whose
lists point back at themselves.
"""

from __future__ import annotations

import html
import re
from typing import Any, Iterable, Iterator, List, Set, Tuple

from .launch_targets import LINK_LIMIT, download_link, reaches_out, runs
from .pdf_reader import all_of, as_dict, as_list, name_pattern, resolved, root_of

MAX_NODES = 20_000            # of a tree: pages, names, bookmarks, form fields, and the lists that hold them
MAX_ACTIONS = 50_000          # notes and names without one are counted too
MAX_SCRIPT = 1024 * 1024


class TooManyEntries(ValueError):
    """The document has more pages, notes or actions than are read."""


# These are plain words in the file unless the document keeps its dictionaries in compressed
# object streams. /EF: a file specification with a file.
_WORTH_READING = re.compile(b"|".join(map(name_pattern, (
    "EF", "ObjStm", "Launch", "GoToR", "GoToE", "SubmitForm", "ImportData", "JS", "URI", "XFA"))))

# exportDataObject({cName: "x", nLaunch: 2}) saves an attachment and opens it.
_OPENS_ATTACHMENT = re.compile(
    r"exportDataObject\s*\([^)]{0,500}?(?:nLaunch[\"']?\s*:\s*[12]|,\s*[12]\s*\))")
_SCRIPT_SERVER = re.compile(r"[\"']((?:\\\\){2}[\w.\-]{3,253}(?:@\w{1,8}){0,2}\\\\)")   # "\\\\host\\"
_XML_SERVER = re.compile(r"[\"'](\\\\[\w.\-]{3,253}(?:@\w{1,8}){0,2}\\)")              # "\\host\ in a form
_MEMORY_SPRAY = re.compile(r"unescape[^;]{0,200}(?:%u[0-9a-fA-F]{4}){8}")


def worth_reading(data: bytes) -> bool:
    return _WORTH_READING.search(data) is not None


def attached_files(reader: Any) -> Iterator[Tuple[List[str], Any]]:
    """(its names, stream) of every attached file."""
    root = root_of(reader)
    seen: Set[Tuple[int, int]] = set()
    names = as_dict(as_dict(root.get("/Names")).get("/EmbeddedFiles"))
    notes = (note.get("/FS") for note in _notes(root) if note.get("/Subtype") == "/FileAttachment")
    for spec in all_of(name_tree(names), as_list(root.get("/AF")), notes):
        yield from _file_of(spec, seen)


def what_it_does(reader: Any) -> Iterator[Tuple[str, str]]:
    """Actions and evidence. A download link carries no URL into the report."""
    for action, by_itself in _actions(reader):
        kind = resolved(action.get("/S"))
        if kind == "/Launch":
            system = as_dict(action.get("/Win") or action.get("/Unix") or action.get("/Mac"))
            target = _target(system.get("/F") or action.get("/F"))
            words = _text(system.get("/P"))
            if words or runs(target) or reaches_out(target, by_itself):
                yield "command", f"{target} {words}".strip()
        elif kind in ("/GoToR", "/GoToE", "/SubmitForm", "/ImportData", "/URI"):
            # A shortened display value can invent a file suffix or hide the real one.
            target = _target(action.get("/URI") or action.get("/F"), LINK_LIMIT + 1)
            if reaches_out(target, by_itself):
                yield "server", target[:2048]
            elif kind == "/URI" and download_link(target):
                yield "download-link", ""
        elif kind in ("/JavaScript", "/Rendition"):
            yield from _script(_text(action.get("/JS")), by_itself)
    # A form in XML (XFA): one stream, or a list of names and streams. Its events come by themselves.
    form = resolved(as_dict(root_of(reader).get("/AcroForm")).get("/XFA"))
    for part in form[1::2] if isinstance(form, list) else [form]:
        words = html.unescape(_text(part))
        yield from _script(words, True)
        server = _XML_SERVER.search(words)
        if server:
            yield "server", server.group(1)


def _script(text: str, by_itself: bool) -> Iterator[Tuple[str, str]]:
    if _OPENS_ATTACHMENT.search(text):
        yield "opens-file", "JavaScript saves an attached file and opens it"
    if _MEMORY_SPRAY.search(text):
        yield "exploit", "JavaScript that fills the memory of the reader with code"
    server = _SCRIPT_SERVER.search(text) if by_itself else None
    if server:
        yield "server", server.group(1).replace("\\\\", "\\")


def _actions(reader: Any) -> Iterator[Tuple[Any, bool]]:
    """(action, whether it runs without a click), chains included."""
    seen: Set[Tuple[int, bool]] = set()
    for number, (first, by_itself) in enumerate(_first_actions(root_of(reader))):
        todo = [first]
        while todo:
            if max(number, len(seen)) >= MAX_ACTIONS:
                raise TooManyEntries
            action = as_dict(todo.pop())
            if not action or (id(action), by_itself) in seen:
                continue
            seen.add((id(action), by_itself))
            yield action, by_itself
            following = resolved(action.get("/Next"))
            todo.extend(following if isinstance(following, list) else [following])


def _first_actions(root: Any) -> Iterator[Tuple[Any, bool]]:
    yield root.get("/OpenAction"), True
    yield from all_of(
        ((action, True) for action in as_dict(root.get("/AA")).values()),
        ((action, True) for action in name_tree(as_dict(root.get("/Names")).get("/JavaScript"))),
        ((action, True) for page in _pages(root) for action in as_dict(page.get("/AA")).values()),
        ((bookmark.get("/A"), False) for bookmark in _tree(root.get("/Outlines"), "/First", "/Next")),
        # a form field need not be on a page itself
        (action for mark in _tree(root.get("/AcroForm"), "/Fields", "/Kids") for action in _of_mark(mark)),
        (action for note in _notes(root) for action in _of_mark(note)))


def _of_mark(mark: Any) -> Iterator[Tuple[Any, bool]]:
    """The actions of a note on a page or of a form field."""
    yield mark.get("/A"), False
    for event, action in as_dict(mark.get("/AA")).items():
        yield action, event not in ("/D", "/U")                  # the mouse button


def _pages(root: Any) -> Iterator[Any]:
    return _tree(root.get("/Pages"), "/Kids")


def _notes(root: Any) -> Iterator[Any]:
    return map(as_dict, _limited(as_list(page.get("/Annots")) for page in _pages(root)))


def _limited(lists: Iterable[List[Any]]) -> Iterator[Any]:
    """The entries of all lists. Many parts of a document can share one long list."""
    count = 0
    for entries in lists:
        count += len(entries)
        if count > MAX_ACTIONS:
            raise TooManyEntries
        yield from entries


def _target(spec: Any, limit: int = 2048) -> str:
    spec = resolved(spec)
    if isinstance(spec, dict):
        spec = resolved(spec.get("/UF") or spec.get("/F") or "")
    return str(spec or "")[:limit]


def _text(value: Any) -> str:
    value = resolved(value)
    data = value.get_data() if hasattr(value, "get_data") else value
    if isinstance(data, bytes):
        data = data[:MAX_SCRIPT]
        return str(data.decode("utf-16" if data[:2] in (b"\xfe\xff", b"\xff\xfe") else "latin-1", "replace"))
    return str(value or "")[:MAX_SCRIPT]


def name_tree(node: Any) -> Iterator[Any]:
    """The values of a name tree."""
    return _limited(as_list(part.get("/Names"))[1::2] for part in _tree(node, "/Kids"))


def _tree(node: Any, *links: str) -> Iterator[Any]:
    """Every dictionary the links lead to, the first one included, in their order."""
    todo: List[Any] = [node]
    seen: Set[int] = set()
    while todo:
        node = resolved(todo.pop())
        if not node or not isinstance(node, (dict, list)) or id(node) in seen:
            continue
        if len(seen) >= MAX_NODES:
            raise TooManyEntries
        seen.add(id(node))
        if isinstance(node, list):
            todo.extend(reversed(node))
        else:
            yield node
            todo.extend(node.get(link) for link in reversed(links))


def _file_of(spec: Any, seen: Set[Tuple[int, int]]) -> Iterator[Tuple[List[str], Any]]:
    """Each system can have a name and a file of its own."""
    spec = as_dict(spec)
    names = [str(spec[key]) for key in ("/UF", "/F", "/DOS", "/Mac", "/Unix") if key in spec]
    for stream in map(resolved, as_dict(spec.get("/EF")).values()):
        if hasattr(stream, "get_data") and (id(spec), id(stream)) not in seen:
            seen.add((id(spec), id(stream)))
            yield names, stream
