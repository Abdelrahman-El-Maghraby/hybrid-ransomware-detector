"""Opens a PDF the way programs do (CR-110). Every layer reads a PDF through this module.

A PDF names its objects in a table at its end. Programs also open a document whose table is missing or wrong: they
search the file for the objects. They open a document that begins behind other bytes, and one of two documents in a
file. And they do not agree: of two versions of an object Chrome, macOS and poppler can each show another one, so a file
can show a harmless page to a scanner and a different one to a person. `pdf_documents` gives a reader for each document
that one of them would show. Their rules were measured with harmless drawings (docs/VERIFICATION_MATRIX.md, CR-110).
An ordinary file has one reading: of 894 none has a second document or two versions that programs could mix up.
"""

from __future__ import annotations

import io
import re
from bisect import bisect
from functools import cache, partial
from itertools import islice
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, Iterable, Iterator, List, Optional, Tuple, TypeVar

HEADER = b"%PDF-"
MAX_READ = 64 * 1024 * 1024
MAX_OBJECTS = 500_000
MAX_TRAILERS = 100
_TRAILER_SIZE = 64 * 1024
MAX_READINGS = 3              # of all pages that a layer reads, in case of many documents in one file
_PIECE = 1024 * 1024
_SPACE = rb"[\0\t\n\f\r ]"
_OBJECT = re.compile(rb"(\d{1,10})" + _SPACE + rb"+(\d{1,5})" + _SPACE + rb"+obj")

T = TypeVar("T")
_Place = Tuple[Any, ...]      # (generation, offset), or (-1, number, index) of an object inside a compressed one
_Choice = Dict[int, _Place]   # by number; under -1 and -2 what the trailer names


def name_pattern(text: str) -> bytes:
    """A pattern for a PDF name; any letter may be written as #xx."""
    return b"/" + b"".join(b"(?:%c|#%02x|#%02X)" % (c, c, c) for c in text.encode()) + rb"(?![\w#])"


_COMPRESSED = re.compile(name_pattern("ObjStm"))
_TABLE = re.compile(name_pattern("XRef"))
_OLDER_TABLE = re.compile(name_pattern("Prev"))
_TRAILER_WORD = re.compile(rb"trailer(?![^\0\t\n\f\r <%])")
_BODY = re.compile(rb"(?:trailer|\d{1,20}" + _SPACE + rb"+\d{1,20}" + _SPACE + rb"+obj)(?:" + _SPACE + rb"|%[^\r\n]*)*")
_TRAILER = {key: re.compile(name_pattern(key[1:]) + _SPACE + rb"*(\d{0,10})") for key in ("/Root", "/Encrypt")}


def begins_later(path: Path) -> bool:
    """Whether a file named .pdf holds a document behind other bytes. Its ending sends it to a PDF program; most of
    them look for the header in the first KiB, macOS in the whole file."""
    if path.suffix.lower() != ".pdf":
        return False
    with open(path, "rb") as fh:
        piece = fh.read(1024)
        if piece.startswith(HEADER):
            return False
        while piece and HEADER not in piece:
            more = fh.read(_PIECE)
            piece = piece[1 - len(HEADER):] + more if more else b""
        return bool(piece)


def pdf_documents(fh: BinaryIO) -> Iterator[Any]:
    """A reader for every document in a file, the usual one first. The error of one that cannot be read comes last.
    A file over the limit is read by its own table only."""
    data = fh.read(MAX_READ + 1)
    if len(data) > MAX_READ:
        reader = _reader_class()(fh)
        root_of(reader)
        yield reader
        return
    headers = [m.start() for m in re.finditer(HEADER, data)] or [0]
    first, last, end = headers[0], headers[-1], len(data)
    second = headers[1] if len(headers) > 1 else end
    # places in a table are counted from the start of the file, or from the header of the document
    parts = [(0, end), (first, end), (last, end)]
    if any(pattern.search(data, first, second) for pattern in (_TRAILER_WORD, _TABLE)):
        parts.append((first, second))         # without a trailer it is no document: the second one is attached to it
    known: List[_Choice] = []

    def is_new(choice: _Choice, start: int) -> bool:
        choice = {number: (*place[:-1], place[-1] + start) if number >= 0 <= place[0] else place
                  for number, place in choice.items()}
        if any(choice.items() <= other.items() for other in known):
            return False
        known.append(choice)
        return True

    yield from all_of(*(_versions(data[start:stop], start in headers, partial(is_new, start=start))
                        for start, stop in dict.fromkeys(parts)))


def pdf_pages(fh: BinaryIO, limit: int, note: Callable[[str], Any]) -> Tuple[List[Tuple[int, Any]], int]:
    """(number, page) of the first pages of every document in a file, and how many pages the longest one has. `note` is
    told when one of the documents cannot be read; when none can, that is an error."""
    pages: List[Tuple[int, Any]] = []
    longest, error = -1, None
    documents = pdf_documents(fh)
    while True:
        try:
            every = next(documents).pages
            longest = max(longest, len(every))
            pages.extend(enumerate(every[:limit], start=1))
        except StopIteration:
            break
        except Exception as e:
            error = error or e
    if error and longest < 0:
        raise error
    if error:
        note(f"another version of the document could not be read ({type(error).__name__})")
    if len(pages) > MAX_READINGS * limit:
        note(f"several documents in one file: only the first {MAX_READINGS * limit} of {len(pages)} pages were read")
    return pages[:MAX_READINGS * limit], longest


def needs_password(reader: Any) -> bool:
    return bool(reader.is_encrypted and not reader.decrypt(""))


def root_of(reader: Any) -> Any:
    """The catalog. pypdf searches for it when the trailer does not lead to one, and fails when it stands in the
    trailer itself."""
    root = as_dict(reader.trailer.get("/Root"))
    return root if "/Pages" in root else reader.root_object


def _versions(data: bytes, searched: bool, is_new: Callable[[_Choice], bool]) -> Iterator[Any]:
    """The document by its table, then the ones that programs find by a search for the objects."""
    objects = [(m.start(), int(m[1]), int(m[2])) for m in islice(_OBJECT.finditer(data), MAX_OBJECTS + 1)]
    # pypdf takes the first object of a number that no table names; in a search the last one of the
    # highest generation counts
    unnamed: _Choice = {number: (generation, at) for at, number, generation in reversed(objects)}
    last: _Choice = {}
    for at, number, generation in objects:
        last[number] = max(last.get(number, (0, 0)), (generation, at))
    usual: Any = None
    for texts in (_tables(data), _damaged_tables(data)):
        for words in texts:
            reader = _by_table(words)
            if reader is None:
                continue
            named, oldest, trailer = {**unnamed, **_named(reader)}, _named(reader, min), _trailer(reader)
            reader.take(named)
            table = {**_by_number(reader, named), **trailer}
            if is_new(table):
                yield reader
            usual = usual or (reader, table)
            for choice in ({**named, **trailer}, {**named, **oldest, **trailer}):
                if is_new(choice):
                    yield _follow(_reader_class()(io.BytesIO(words)), choice)
        if usual:
            break
    if len(objects) > MAX_OBJECTS:
        raise ValueError(f"more than {MAX_OBJECTS:,} objects")
    if not searched:
        return
    trailers = _trailers(data, objects)
    words = data + b"\nstartxref\n0\n%%EOF\n"
    if usual and last.items() <= usual[1].items() and _has_one_trailer(usual[0], data):
        reader = usual[0]
    else:
        reader = _reader_class()(io.BytesIO(words), last, trailers)
    held, error = _held(reader, data, objects, last)
    # A number that is there plain and in a compressed object: poppler takes the compressed one, macOS the plain one,
    # Chrome the later one.
    later = {n: last[n] for n in held.keys() & last.keys() if last[n][1] > last[held[n][1]][1]}
    for choice in ({**last, **held}, {**held, **last}, {**last, **held, **later}):
        choice.update(_trailer(reader))
        if is_new(choice):
            try:
                found = _checked(_follow(_reader_class()(io.BytesIO(words), choice, trailers), choice))
            except Exception as e:
                error = error or e
                continue
            yield found
    if error:
        raise error


def _tables(data: bytes) -> Iterator[bytes]:
    """The file as pypdf needs it to read its table: up to the last end mark. And whole when a place of a table comes
    after the mark: programs look for the place, not for the mark."""
    mark, place = data.rfind(b"%%EOF"), data.rfind(b"startxref")
    if mark >= 0:
        yield data[:mark] + b"\n%%EOF\n"
    if place > mark:
        yield data + b"\n%%EOF\n"


def _damaged_tables(data: bytes) -> Iterator[bytes]:
    """Without the older tables, which poppler leaves out when they cannot be read."""
    for text in _tables(data):
        yield _OLDER_TABLE.sub(lambda m: b"/" + b"x" * (len(m[0]) - 1), text)


def _around(name: Any, data: bytes, objects: List[Tuple[int, int, int]]) -> List[Tuple[int, int, int]]:
    """The objects that hold this name."""
    before = (bisect(objects, (m.start(),)) for m in name.finditer(data))
    return list(dict.fromkeys(objects[i - 1] for i in before if i))


def _trailers(data: bytes, objects: List[Tuple[int, int, int]]) -> List[bytes]:
    """The words of the last trailers, plain ones and tables in a stream."""
    places = [m.start() for m in _TRAILER_WORD.finditer(data)] + [at for at, *_ in _around(_TABLE, data, objects)]
    begins = [match.end() for match in (_BODY.match(data, at) for at in sorted(places)[-MAX_TRAILERS:]) if match]
    return [data[at:at + _TRAILER_SIZE].partition(b"stream")[0] for at in begins]


@cache
def _reader_class() -> Any:
    from pypdf import PdfReader
    from pypdf.generic import IndirectObject, NullObject, read_object

    class Reader(PdfReader):
        """Reads the table of a file; when `choice` is given, these objects and trailers. It finds an object by its
        number, as Chrome does, whatever generation number a reference names."""

        def __init__(self, stream: BinaryIO, choice: Optional[_Choice] = None, trailers: Iterable[bytes] = ()) -> None:
            self.choice, self.trailers, self.rebuilt = choice, trailers, False
            self.generations: Dict[int, int] = {}
            self.left = stream.seek(0, 2) + _PIECE
            super().__init__(stream, strict=False)

        def take(self, choice: _Choice) -> None:
            self.resolved_objects.clear()
            self.xref, self.xref_objStm, self.xref_free_entry = {}, {}, {}
            for number, place in choice.items():
                if number >= 0 and place[0] == -1:
                    self.xref_objStm[number] = place[1:]
                elif number >= 0:
                    self.xref.setdefault(place[0], {})[number] = place[1]
            self.generations = {number: max(0, place[0]) for number, place in choice.items() if number >= 0}

        def get_object(self, indirect_reference: Any) -> Any:
            number = getattr(indirect_reference, "idnum", indirect_reference)
            wanted = getattr(indirect_reference, "generation", 0)
            generation = self.generations.get(number, wanted)
            if self.generations and number not in self.generations:
                return NullObject()               # pypdf would search the file for each of them
            if self.left < 0:                     # objects that reach over each other, to be read again and again
                raise ValueError("its objects are longer than the file")
            is_new = (generation, number) not in self.resolved_objects
            try:
                return super().get_object(indirect_reference if generation == wanted
                                          else IndirectObject(number, generation, self))
            finally:
                place = self.xref.get(generation, {}).get(number)
                if is_new and place is not None:
                    self.left -= max(0, self.stream.tell() - place)

        def _rebuild_xref_table(self, stream: Any) -> None:
            """pypdf comes here when the table cannot be read."""
            self.rebuilt = True
            self.take(self.choice or {})
            for words in self.trailers:
                try:
                    found: Any = read_object(io.BytesIO(words), self)
                    self.trailer.update({key: found.raw_get(key) for key in ("/Root", "/Encrypt", "/ID", "/Size")
                                         if key in found})
                except Exception:
                    continue

    return Reader


def _by_table(data: bytes) -> Any:
    """A reader, or None when the document has no table that can be read."""
    try:
        reader = _reader_class()(io.BytesIO(data))
        if reader.rebuilt:
            return None
        reader.generations = {number: max(0, place[0]) for number, place in _named(reader).items()}
        return _checked(reader)
    except Exception:
        return None


def _checked(reader: Any) -> Any:
    """The reader, or an error when it leads to no document. One that needs a password cannot be looked at."""
    if not needs_password(reader):
        root_of(reader)
    return reader


def _named(reader: Any, pick: Callable[..., Any] = max) -> _Choice:
    """The places of the objects as the table of a reader gives them."""
    named: _Choice = {}
    for generation, table in reader.xref.items():
        for number, at in table.items():
            named[number] = pick(named.get(number, (generation, at)), (generation, at))
    named.update((number, (-1, *place)) for number, place in reader.xref_objStm.items())
    return named


def _trailer(reader: Any) -> _Choice:
    """What leads to the document, without the numbers that pypdf gives its readers."""
    return {-i: (re.sub(r"IndirectObject\((\d+), (\d+), \d+\)", r"\1 \2 R", repr(reader.trailer.raw_get(key))),)
            for i, key in enumerate(_TRAILER, start=1) if key in reader.trailer}


def _has_one_trailer(reader: Any, data: bytes) -> bool:
    for key, pattern in _TRAILER.items():
        here = getattr(reader.trailer.raw_get(key), "idnum", None) if key in reader.trailer else None
        if any(not number or int(number) != here for number in pattern.findall(data)):
            return False
    return True


def _entries(reader: Any, holder: int) -> Tuple[List[Tuple[int, int]], bytes]:
    """(number, offset) of each object in a compressed one, and its bytes."""
    stream = reader.get_object(holder)
    words, first = stream.get_data(), int(stream["/First"])
    count = 2 * max(0, min(int(stream["/N"]), MAX_OBJECTS + 1))
    head = [int(word) for word in words[:first].split(None, count)[:count]]
    return [(number, first + at) for number, at in zip(head[::2], head[1::2])], words


def _held(reader: Any, data: bytes, objects: List[Tuple[int, int, int]],
          last: _Choice) -> Tuple[_Choice, Optional[Exception]]:
    """The objects in all compressed ones; of several with one number the last. And the first error."""
    held: _Choice = {}
    error: Optional[Exception] = None
    if needs_password(reader):
        return held, error
    for at, number, generation in _around(_COMPRESSED, data, objects):
        if last[number] != (generation, at):
            continue
        try:
            held.update((n, (-1, number, i)) for i, (n, _at) in enumerate(_entries(reader, number)[0]))
        except Exception as e:
            error = error or e
        if len(held) > MAX_OBJECTS:
            return held, ValueError(f"more than {MAX_OBJECTS:,} objects")
    return held, error


def _by_number(reader: Any, choice: _Choice) -> _Choice:
    """The same, but as pypdf and macOS read a compressed object: they take the first entry with the number, and not
    the one at the place that the table names, as Chrome and poppler do."""
    firsts: Dict[int, Dict[int, int]] = {}
    out = dict(choice)
    for number, place in choice.items():
        if place[0] == -1:
            if place[1] not in firsts:
                try:
                    entries = _entries(reader, place[1])[0]
                except Exception:
                    entries = []
                firsts[place[1]] = {n: i for i, (n, _at) in reversed(list(enumerate(entries)))}
            out[number] = (-1, place[1], firsts[place[1]].get(number, place[2]))
    return out


def _follow(reader: Any, choice: _Choice) -> Any:
    """Make a new reader take these objects, also one that is not the first with its number in a compressed object."""
    from pypdf.generic import read_object
    reader.take(choice)
    for number, place in _by_number(reader, choice).items():
        if place != choice[number]:
            entries, words = _entries(reader, place[1])
            if choice[number][2] < len(entries):
                at = io.BytesIO(words)
                at.seek(entries[choice[number][2]][1])
                reader.cache_indirect_object(0, number, read_object(at, reader))
    return reader


def all_of(*sources: Iterable[T]) -> Iterator[T]:
    """What all of them give. One that cannot be read does not hide the others: its error comes last."""
    error: Optional[Exception] = None
    for source in sources:
        try:
            yield from source
        except Exception as e:
            error = error or e
    if error:
        raise error


def resolved(value: Any) -> Any:
    return value.get_object() if hasattr(value, "get_object") else value


def as_dict(value: Any) -> Any:
    value = resolved(value)
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> List[Any]:
    value = resolved(value)
    return list(value) if isinstance(value, list) else []
