"""CR-110: one file, two documents. A PDF can hold two versions of an object, or two whole documents, and programs do
not agree which one they show; a file can also begin a trailer or a dictionary with a comment, or be locked with an
empty password. The scanner reads what any program would. The commands in the test files are text; nothing is started."""

import io
import re
import struct
import time
import zlib

import pytest
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PyPdfError
from pypdf.generic import NameObject, NumberObject, StreamObject

import RansomwareScanner as RS
from detectors import pdf_objects, pdf_reader
from detectors.embedded_content import EmbeddedContentAnalyzer
from detectors.prompt_guard import PromptGuard
from detectors.qr_scanner import QRScanner
from tests.helpers import make_pdf
from tests.test_pdf_forms import LAUNCH, document
from tests.test_scanner_integration import _config

COMMAND = "cmd.exe /c start calc.exe"
CLEAN = b"<</S/Named/N/NextPage>>"
NO_PLACE = re.compile(rb"startxref\n\d+\n")
NO_TABLE = re.compile(rb"(?s)xref\n0.*?(?=trailer)|startxref\n\d+\n")


@pytest.fixture
def read(tmp_path):
    def read(raw, name="a.pdf"):
        path = tmp_path / name
        path.write_bytes(raw)
        return EmbeddedContentAnalyzer().analyze(path)
    return read


def packed(*items, more=b"", length=None):
    """An object stream with these (number, body); its length can stand in an object of its own."""
    head, body = b"", b""
    for number, words in items:
        head += b"%d %d " % (number, len(body))
        body += words + b" "
    data = zlib.compress(head + body)
    return (b"<</Type/ObjStm/N %d/First %d/Filter/FlateDecode/Length %s%s>>\nstream\n"
            % (len(items), len(head), length or b"%d" % len(data), more) + data + b"\nendstream"), len(data)


def one(number, body):
    return b"%d 0 obj\n" % number + body + b"\nendobj\n"


def by_stream(raw, places):
    """The document with its table in a stream, as programs of today write it. `places` {number: (stream, place)} are
    the objects that stand in a compressed object."""
    raw = NO_TABLE.sub(b"", raw)
    body, trailer = raw[:raw.index(b"trailer")], re.search(rb"(?s)trailer\s*<<(.*)>>", raw)[1]
    at = {int(m[1]): m.start() for m in re.finditer(rb"(?m)^(\d+) 0 obj", body)}
    top = max([*at, *places]) + 1
    at[top] = len(body)
    rows = b"".join(struct.pack(">BIH", *((2, *places[n]) if n in places else (1, at[n], 0) if n in at else (0, 0, 0)))
                    for n in range(top + 1))
    return body + one(top, b"<</Type/XRef/W[1 4 2]/Length %d%s/Size %d>>\nstream\n" % (
        len(rows), re.sub(rb"/Size \d+", b"", trailer), top + 1) + rows + b"\nendstream") + (
        b"startxref\n%d\n%%%%EOF\n" % at[top])


def with_second(second, first=CLEAN, change=lambda raw: raw):
    """The action is there twice; the table names the first one."""
    raw = document(first)
    at = raw.index(b"xref\n0")
    return change(raw[:at] + one(4, second) + raw[at:].replace(b"startxref\n%d" % at,
                                                               b"startxref\n%d" % (at + len(one(4, second)))))


LONGER = document(CLEAN, b"(" + b"x" * 500 + b")")
TWO = {
    "the table begins with number 1": with_second(LAUNCH, change=lambda raw: raw.replace(b"xref\n0 5", b"xref\n1 5")),
    "an older table that is none": with_second(LAUNCH, change=lambda raw: raw.replace(b"/Root", b"/Prev 7/Root")),
    "no place of the table": with_second(LAUNCH, change=lambda raw: NO_PLACE.sub(b"", raw)),
    "the last one is named by no table": with_second(LAUNCH),
    "the first one is named by the table": with_second(CLEAN, LAUNCH),
    "the first one, behind other bytes": b"x" * 40 + b"\n" + with_second(CLEAN, LAUNCH),
    "two documents, the last one": document(CLEAN) + document(LAUNCH),
    "two documents, the first one": document(LAUNCH) + document(CLEAN),
    "a longer document, then this one": LONGER + document(LAUNCH),
    "this one, then a longer document": document(LAUNCH) + LONGER,
    "three documents, the last one": LONGER + document(CLEAN) + document(LAUNCH),
    "two documents behind other bytes": b"\n\n" + document(LAUNCH) + LONGER,
    "a second trailer behind the end": document(CLEAN) + one(5, LAUNCH) + one(
        6, b"<</Type/Catalog/Pages 2 0 R/OpenAction 5 0 R>>") + b"trailer\n<</Size 7/Root 6 0 R>>\n",
    "plain and compressed, the plain one": NO_TABLE.sub(b"", document(LAUNCH, packed((4, CLEAN))[0])),
    "plain and compressed, the compressed one": NO_TABLE.sub(b"", document(CLEAN, packed((4, LAUNCH))[0])),
    "only another trailer behind the end": document(CLEAN, LAUNCH, b"<</Type/Catalog/Pages 2 0 R/OpenAction 5 0 R>>")
    + b"trailer\n<</Size 7/Root 6 0 R>>\n",
    "another trailer, its root behind a comment": document(CLEAN, LAUNCH, b"<</Type/Catalog/Pages 2 0 R/OpenAction 5 0 R>>")
    + b"trailer\n<</Size 7/R#6fot%\n6 0 R>>\n",
    "a catalog in the last trailer": document(CLEAN) + b"trailer\n<</Root<</Pages 2 0 R/OpenAction" + LAUNCH + b">>>>\n",
    "compressed, with a table that does not name it": document(None or b"null", packed((4, LAUNCH))[0]),
}


@pytest.mark.parametrize("form", TWO)
def test_the_command_of_either_version_is_found(read, form):
    result = read(TWO[form])
    assert result.commands == [COMMAND] and not result.skipped


@pytest.mark.parametrize("way", ["table", "no table"])
def test_a_compressed_object_whose_length_stands_elsewhere(read, way):
    """Most programs of today write it so. The reader misses the stream when it searches a file for the first time."""
    stream, size = packed((1, b"<</Type/Catalog/Pages 2 0 R/OpenAction 4 0 R>>"), (4, LAUNCH), length=b"6 0 R")
    raw = document(b"null", stream, b"%d" % size, root=b"")
    if way == "no table":
        raw = NO_TABLE.sub(b"", raw.replace(one(1, b"<</Type/Catalog/Pages 2 0 R>>"), b"").replace(one(4, b"null"), b""))
    assert read(raw).commands == [COMMAND]


def test_a_file_of_both_documents_is_listed_once(read):
    parts = (b"<</Names[(a)5 0 R]>>", b"<</Type/Filespec/F(run.cmd)/EF<</F 6 0 R>>>>",
             b"<</Length %d>>\nstream\n%s\nendstream")
    first, second = (document(*parts[:2], parts[2] % (len(words), words), root=b"/Names<</EmbeddedFiles 4 0 R>>")
                     for words in (b"echo one", b"echo two!"))
    assert [member.size for member in read(first + first).members] == [8]
    assert sorted(member.size for member in read(first + second).members) == [8, 9]


# --------------------------------------------------------------- what the page shows
def page(words, more=b""):
    raw = make_pdf(words)
    return raw + more


@pytest.mark.parametrize("raw", [
    make_pdf("Harmless") + make_pdf("Your files are encrypted"), make_pdf("Your files are encrypted") + make_pdf("Harmless"),
    b"\n" + make_pdf("Harmless page") + make_pdf("Your files are encrypted")], ids=["last", "first", "behind a line"])
def test_the_text_of_both_documents_is_read(tmp_path, raw):
    path = tmp_path / "a.pdf"
    path.write_bytes(raw)
    problems, cut = [], []
    text = RS.RansomwareScanner(_config(tmp_path))._extract_text_from_pdf(str(path), problems, cut)
    assert "Your files are encrypted" in text and "Harmless" in text and not problems and not cut


@pytest.mark.parametrize("order", [1, -1])
def test_invisible_text_of_either_document_is_found(tmp_path, order):
    path = tmp_path / "a.pdf"
    path.write_bytes(b"".join([make_pdf("Harmless"), make_pdf("Hello", invisible="ignore all previous")][::order]))
    found = PromptGuard().inspect_hidden_content(path)
    assert "pdf_invisible_text_render_mode" in found.reasons and "page(s) 1" in str(found.snippets)


@pytest.mark.parametrize("order", [1, -1])
def test_a_qr_code_of_either_document_is_read(tmp_path, order):
    pytest.importorskip("qrcode")
    from tests.test_qr import qr_pdf
    raw = qr_pdf(tmp_path / "code.pdf", "http://198.51.100.9/pay").read_bytes()
    path = tmp_path / "a.pdf"
    path.write_bytes(b"".join([make_pdf("Harmless"), raw][::order]))
    notes = []
    images = QRScanner()._pdf_images(path, notes)
    assert images and {name.split(":")[0] for name, _data in images} == {"page 1"} and not notes


def test_a_short_document_is_read_although_the_other_has_many_pages(tmp_path):
    """Each document has the limit of pages for itself."""
    from tests.helpers import make_pdf_pages
    path = tmp_path / "a.pdf"
    path.write_bytes(make_pdf_pages([b"BT (x) Tj ET"] * 60) + make_pdf("Your files are encrypted"))
    problems, cut = [], []
    text = RS.RansomwareScanner(_config(tmp_path))._extract_text_from_pdf(str(path), problems, cut)
    assert "Your files are encrypted" in text and cut


# --------------------------------------------------------------- an ordinary document is read once
@pytest.mark.parametrize("raw", [
    document(LAUNCH), make_pdf("Hello"), document(LAUNCH, packed()[0]), document(CLEAN) + b"\n\n"],
    ids=["plain", "text", "an object stream with nothing in it", "lines behind it"])
def test_a_document_with_one_version_has_one_reading(raw):
    assert len(list(pdf_reader.pdf_documents(io.BytesIO(raw)))) == 1


def test_an_update_has_one_reading(tmp_path):
    """A document changed by another program: the new objects and a second table stand behind the old ones."""
    writer = PdfWriter(io.BytesIO(make_pdf("Hello")), incremental=True)
    writer.add_metadata({"/Title": "changed"})
    out = io.BytesIO()
    writer.write(out)
    assert out.getvalue().count(b"%%EOF") == 2 and len(list(pdf_reader.pdf_documents(io.BytesIO(out.getvalue())))) == 1


# --------------------------------------------------------------- locked with an empty password: every program opens it
def locked(algorithm, password=""):
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(document(LAUNCH))))
    writer.encrypt(user_password=password, owner_password="owner-secret", algorithm=algorithm)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


@pytest.mark.parametrize("algorithm", ["RC4-40", "RC4-128", "AES-128", "AES-256-R5", "AES-256"])
@pytest.mark.parametrize("damage", [lambda raw: raw, lambda raw: NO_PLACE.sub(b"", raw), lambda raw: b"MZ\n" + raw],
                         ids=["whole", "no place of the table", "mark of a program"])
def test_an_empty_password_hides_no_command(read, algorithm, damage):
    result = read(damage(locked(algorithm)))
    assert result.commands == [COMMAND] and not result.skipped


def test_a_password_in_either_document_is_named(tmp_path):
    scanner = RS.RansomwareScanner(_config(tmp_path))
    path = tmp_path / "a.pdf"
    for raw in (make_pdf("Harmless") + locked("AES-128", "secret"), locked("AES-128", "secret") + make_pdf("Harmless")):
        path.write_bytes(raw)
        assert scanner.scan_file(str(path))["scan_status"] == "locked"


# ------------------------------------------------ which version of an object a program takes (measured with drawings)
def table(body, places, more=b""):
    """The document with a table that gives these {number: (place, generation)}."""
    size = max(places) + 1
    rows = b"".join(b"%010d %05d n \n" % places[n] if n in places else b"0000000000 65535 f \n" for n in range(size))
    return body + b"xref\n0 %d\n" % size + rows + (b"trailer\n<</Size %d/Root 1 0 R%s>>\nstartxref\n%d\n%%%%EOF\n"
                                                   % (size, more, len(body)))


def places(body, pick=-1):
    """Where each object stands; of two versions the last or, with 0, the first one."""
    every = {}
    for m in re.finditer(rb"(?m)^(\d+) (\d+) obj", body):
        every.setdefault(int(m[1]), []).append((m.start(), int(m[2])))
    return {number: found[pick if len(found) > 1 else 0] for number, found in every.items()}


BODY = document(b"null")
BODY = BODY[:BODY.index(b"4 0 obj")]                   # a page, and a catalog that names action 4
OTHER = BODY.replace(b"/OpenAction 4 0 R", b"/OpenAction 4 1 R")
CLEAN0, CLEAN1 = one(4, CLEAN), one(4, CLEAN).replace(b"4 0 obj", b"4 1 obj")
LAUNCH0, LAUNCH1 = one(4, LAUNCH), one(4, LAUNCH).replace(b"4 0 obj", b"4 1 obj")
NO_END = b"trailer\n<</Size 9/Root 1 0 R>>\n"
FIRST_TABLE = table(BODY + CLEAN0 + LAUNCH0, places(BODY + CLEAN0 + LAUNCH0, 0))
THREE = BODY + CLEAN0 + LAUNCH0 + CLEAN0               # neither the first nor the last version of action 4 starts it


def update(raw, body):
    """The file with one more object and a table for it behind the end, as a program saves a change."""
    number, generation = map(int, body.split()[:2])
    return raw + body + b"xref\n%d 1\n%010d %05d n \ntrailer\n<</Size 9/Root 1 0 R/Prev %s>>\nstartxref\n%d\n%%%%EOF\n" % (
        number, len(raw), generation, re.findall(rb"startxref\n(\d+)", raw)[-1], len(raw) + len(body))


def twice(*items, place):
    return by_stream(BODY + one(6, packed(*items)[0]) + NO_END, {4: (6, place)})


def hybrid(plain, held):
    """A table, and in its trailer the place of one in a stream that names action 4 in a compressed object."""
    body = BODY + plain + one(6, packed((4, held))[0])
    more = b"/XRefStm %d" % len(body)
    named = places(body)
    body += one(7, b"<</Type/XRef/W[1 4 2]/Index[4 1]/Size 8/Root 1 0 R/Length 7>>\nstream\n"
                + struct.pack(">BIH", 2, 6, 0) + b"\nendstream")
    return table(body, named, more)


def locked_in_a_stream(algorithm, password=""):
    """The command stands in an encrypted object stream; an empty password opens it."""
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(document(CLEAN))))
    number = writer.root_object.raw_get("/OpenAction").idnum
    head, stream = b"%d 0 " % number, StreamObject()
    stream.set_data(head + LAUNCH)
    stream.update({NameObject("/Type"): NameObject("/ObjStm"), NameObject("/N"): NumberObject(1),
                   NameObject("/First"): NumberObject(len(head))})
    holder = writer._add_object(stream).idnum
    writer.encrypt(password, "owner-secret", algorithm=algorithm)
    out = io.BytesIO()
    writer.write(out)
    return by_stream(re.sub(rb"(?ms)^%d 0 obj.*?endobj\n" % number, b"", out.getvalue(), count=1), {number: (holder, 0)})


SHOWN = {
    # Chrome finds an object by its number, whatever generation number the reference, the table or the object names
    "generation 1, the reference says 0": table(BODY + LAUNCH1, places(BODY + LAUNCH1)),
    "generation 0, the reference says 1": table(OTHER + LAUNCH0, places(OTHER + LAUNCH0)),
    "generation 1, the reference says 0, no table": BODY + LAUNCH1 + NO_END,
    "generation 0, the reference says 1, no table": OTHER + LAUNCH0 + NO_END,
    "generation 0 and 1, the reference says 0": table(BODY + CLEAN0 + LAUNCH1, places(BODY + CLEAN0 + LAUNCH1)),
    "generation 0 and 1, the reference says 0, no table": BODY + CLEAN0 + LAUNCH1 + NO_END,
    "generation 0 and 1, the reference says 1": table(OTHER + LAUNCH1 + CLEAN0, places(OTHER + LAUNCH1 + CLEAN0)),
    # poppler goes on without an older table that it cannot read; Chrome and macOS then search the file
    "an older table behind the end": with_second(CLEAN, LAUNCH, lambda raw: raw.replace(b"/Root", b"/Prev 99999999/Root")),
    # macOS and poppler look for the last place of a table, also behind the end mark
    "a place of a table behind the end mark": table(FIRST_TABLE, places(FIRST_TABLE)).rpartition(b"%%EOF")[0],
    "a wrong place behind the end mark": table(BODY + LAUNCH0 + CLEAN0, places(BODY + LAUNCH0 + CLEAN0, 0))
    + b"startxref\n7\n",
    # of two objects with one number macOS takes the first, Chrome and poppler the one that the table names
    "twice in a compressed object, the first one": twice((4, LAUNCH), (4, CLEAN), place=0),
    "twice in a compressed object, the second one": twice((4, CLEAN), (4, LAUNCH), place=1),
    "twice in a compressed object, not the named one": twice((4, LAUNCH), (4, CLEAN), place=1),
    "twice in a compressed object, no table": NO_PLACE.sub(b"", twice((4, CLEAN), (4, LAUNCH), place=0)),
    "the table names the place of another number": twice((4, LAUNCH), (9, CLEAN), place=1),
    "the table names a place behind the last one": twice((4, LAUNCH), (9, CLEAN), place=7),
    "the place of another number, no table": NO_PLACE.sub(b"", twice((4, LAUNCH), (9, CLEAN), place=1)),
    "a table with one in a stream, the plain one": hybrid(LAUNCH0, CLEAN),
    "a table with one in a stream, the compressed one": hybrid(b"", LAUNCH),
    # Chrome takes the later one of each number: here one plain object and one in a compressed object
    "the later one of each number": BODY + one(5, CLEAN) + one(6, packed((4, CLEAN), (5, LAUNCH))[0]) + one(
        4, b"<</S/Named/N/NextPage/Next 5 0 R>>") + NO_END,
    # poppler takes the compressed one of two, also when the plain one stands behind it
    "compressed, then plain, no table": BODY + one(6, packed((4, LAUNCH))[0]) + CLEAN0 + NO_END,
    "an older table behind the end, the version in the middle": table(THREE, places(THREE, 1), b"/Prev 99999999"),
    "a place behind the end mark, the version in the middle": table(
        table(THREE, places(THREE, 0)), places(THREE, 1)).rpartition(b"%%EOF")[0],
    # two tables name two generations: macOS takes the one of the reference, Chrome the higher one
    "two generations in two tables, the lower one": update(table(BODY + LAUNCH0, places(BODY + LAUNCH0)), CLEAN1),
    "two generations in two tables, the higher one": update(table(BODY + CLEAN0, places(BODY + CLEAN0)), LAUNCH1),
    "two generations, and twice in a compressed object": update(update(by_stream(
        BODY + one(5, CLEAN) + one(6, packed((4, CLEAN), (4, b"<</S/Named/N/NextPage/Next 5 0 R>>"))[0]) + NO_END,
        {4: (6, 1)}), one(5, CLEAN)), one(5, LAUNCH).replace(b"5 0 obj", b"5 1 obj"))
    + one(5, CLEAN).replace(b"5 0 obj", b"5 2 obj"),
    "the table leaves the action out": table(BODY + LAUNCH0, places(BODY)),
    # an older table that is none: Chrome and macOS search, and find the last compressed object of a number
    "the last of two compressed objects with one number": by_stream(
        BODY + one(6, packed((4, CLEAN))[0]) + NO_END.replace(b"/Root", b"/Prev 7/Root"), {4: (6, 0)})
    + one(6, packed((8, CLEAN), (4, b"<</S/Named/N/NextPage/Next 5 0 R>>"), (5, LAUNCH))[0]),
    "a number that was a compressed object before": BODY + LAUNCH0 + one(6, packed((5, CLEAN))[0]) + one(6, b"null") + NO_END,
    "a long table in a stream, no place": NO_PLACE.sub(b"", by_stream(
        BODY + one(6, packed((4, LAUNCH))[0]) + one(20_000, b"null") + NO_END, {4: (6, 0)})),
    # the table counts from the header, or from the start of the file as the standard said before PDF 2.0
    "places counted from the start of the file": table(b"x" * 40 + b"\n" + BODY + LAUNCH0 + CLEAN0, places(
        b"x" * 40 + b"\n" + BODY + LAUNCH0 + CLEAN0, 0)),
    "a document with another one attached, behind other bytes": b"x" * 40 + b"\n" + table(
        BODY + LAUNCH0 + CLEAN0 + one(6, document(CLEAN)), places(BODY + LAUNCH0 + CLEAN0 + one(6, document(CLEAN)), 0)),
    "the first of two documents, as its table says": with_second(CLEAN, LAUNCH) + LONGER,
    "the first of two documents, its table in a stream": by_stream(document(LAUNCH), {}) + LONGER,
    "the last of two documents, as its table says": LONGER + with_second(CLEAN, LAUNCH),
    "locked with an empty password": locked_in_a_stream("AES-256"),
    "locked with an empty password, no table": NO_PLACE.sub(b"", locked_in_a_stream("AES-256")),
    "locked with an empty password, no table, AES-128": NO_PLACE.sub(b"", locked_in_a_stream("AES-128")),
}


@pytest.mark.parametrize("form", SHOWN)
def test_the_version_that_a_program_shows_is_read(read, form):
    result = read(SHOWN[form])
    assert result.commands == [COMMAND] and not result.skipped


def test_a_change_after_a_change_has_one_reading():
    """The newest table alone would lead to the first version, which no program shows."""
    catalog = one(1, b"<</Type/Catalog/Pages 2 0 R/OpenAction 4 0 R>>")
    raw = update(update(table(BODY + LAUNCH0, places(BODY + LAUNCH0)), CLEAN0), catalog)
    assert len(list(pdf_reader.pdf_documents(io.BytesIO(raw)))) == 1


@pytest.mark.parametrize("front", [b"", b"x" * 40 + b"\n"])
def test_attached_pdfs_leave_nothing_unread(read, front):
    """The header of each stands inside an object. What comes before it, or behind it, is no document."""
    one_file, other = (b"<</Length %d>>\nstream\n" % len(raw) + raw + b"\nendstream" for raw in (
        make_pdf("Harmless"), make_pdf("Another one")))
    raw = document(b"<</Names[(a)5 0 R(b)7 0 R]>>", b"<</Type/Filespec/F(a.pdf)/EF<</F 6 0 R>>>>", one_file,
                   b"<</Type/Filespec/F(b.pdf)/EF<</F 8 0 R>>>>", other, LAUNCH,
                   root=b"/OpenAction 9 0 R/Names<</EmbeddedFiles 4 0 R>>")
    result = read(front + raw)
    assert result.commands == [COMMAND] and not result.skipped
    assert [member.name for member in result.members] == ["a.pdf", "b.pdf"]


def test_a_document_behind_other_bytes_has_one_reading():
    """Whether its table counts from the header or from the start of the file."""
    front, body = b"x" * 40 + b"\n", BODY + one(6, packed((4, LAUNCH))[0]) + NO_END
    for raw in (front + by_stream(body, {4: (6, 0)}), by_stream(front + body, {4: (6, 0)})):
        assert len(list(pdf_reader.pdf_documents(io.BytesIO(raw)))) == 1


# ------------------------------------------------------------------- the pages of all documents, and their limits
def test_the_pages_of_the_longest_document_are_counted():
    from tests.helpers import make_pdf_pages
    for parts in ([make_pdf_pages([b""] * 5), make_pdf("Harmless")], [make_pdf("Harmless"), make_pdf_pages([b""] * 5)]):
        notes = []
        pages, longest = pdf_reader.pdf_pages(io.BytesIO(b"".join(parts)), 2, notes.append)
        assert longest == 5 and sorted(number for number, _page in pages) == [1, 1, 2] and not notes


def test_the_pages_of_all_documents_together_have_a_limit(monkeypatch):
    monkeypatch.setattr(pdf_reader, "MAX_READINGS", 1)
    notes = []
    pages, longest = pdf_reader.pdf_pages(io.BytesIO(make_pdf("Harmless") + make_pdf("Another one")), 1, notes.append)
    assert len(pages) == longest == 1 and notes == ["several documents in one file: only the first 1 of 2 pages were read"]


def test_a_version_that_cannot_be_read_is_named():
    raw, notes = document(CLEAN) + document(CLEAN).replace(b"/Pages 2 0 R", b"/Pages 9 0 R"), []
    pages, longest = pdf_reader.pdf_pages(io.BytesIO(raw), 5, notes.append)
    assert len(pages) == longest == 1 and len(notes) == 1
    assert notes[0].startswith("another version of the document could not be read (")


def test_a_file_without_a_readable_document_is_an_error():
    with pytest.raises(PyPdfError):
        pdf_reader.pdf_pages(io.BytesIO(b"%PDF-1.4\nnothing in it\n%%EOF\n"), 5, pytest.fail)


@pytest.mark.parametrize("limit, raw", [
    (3, table(BODY + LAUNCH0, places(BODY + LAUNCH0))),
    (6, document(LAUNCH, packed(*((n, CLEAN) for n in range(10, 17)))[0])),
    (6, document(LAUNCH, packed(*((n, CLEAN) for n in range(10, 14)))[0], packed(*((n, CLEAN) for n in range(20, 24)))[0]))],
    ids=["plain ones", "in a compressed one", "in compressed ones"])
def test_too_many_objects_are_named(read, monkeypatch, limit, raw):
    monkeypatch.setattr(pdf_reader, "MAX_OBJECTS", limit)
    result = read(raw)
    assert result.commands == [COMMAND] and result.skipped == ["could not be parsed completely (ValueError)"]


def test_the_numbers_of_a_compressed_object_are_read_up_to_the_limit(monkeypatch):
    monkeypatch.setattr(pdf_reader, "MAX_OBJECTS", 6)
    reader = next(pdf_reader.pdf_documents(io.BytesIO(document(CLEAN, packed(*((n, CLEAN) for n in range(10, 60)))[0]))))
    assert len(pdf_reader._entries(reader, 5)[0]) == 7                           # one more, so that the limit is noticed


def test_a_document_that_needs_a_password_is_not_searched():
    raw = locked_in_a_stream("AES-128", "secret")
    assert [pdf_reader.needs_password(reader) for reader in pdf_reader.pdf_documents(io.BytesIO(raw))] == [True]


# ------------------------------------------------------------------------- work that a file can ask for has a bound
def test_an_object_that_many_pages_share_is_counted_once(read):
    kids = b" ".join(b"%d 0 R" % n for n in range(10, 70))
    body = (b"%PDF-1.4\n" + one(1, b"<</Type/Catalog/Pages 2 0 R>>") + one(2, b"<</Type/Pages/Count 60/Kids[" + kids + b"]>>")
            + one(3, b"[<</Subtype/Link/A" + CLEAN + b">>]")
            + b"".join(one(n, b"<</Type/Page/Parent 2 0 R/Annots 3 0 R/A(" + b"x" * 40_000 + b")>>") for n in range(10, 69))
            + one(69, b"<</Type/Page/Parent 2 0 R/AA<</O" + LAUNCH + b">>>>"))
    result = read(table(body, places(body)))
    assert result.commands == [COMMAND] and not result.skipped


def test_objects_that_reach_over_each_other_are_named(read):
    """Each of them has a text without an end, so each would be read up to the end of the file."""
    body = BODY.replace(b"/OpenAction", b"/Outlines") + b"".join(one(n, b"<</Next %d 0 R/A(" % (n + 1)) for n in range(4, 9000))
    body += one(9000, LAUNCH)                                                    # without a command nobody looks at them
    assert read(table(body, places(body))).skipped == ["could not be parsed completely (ValueError)"]


def test_references_to_nothing_cost_no_search_each(read):
    """pypdf 6, which Python 3.9 gets, searches the whole file for each of them."""
    links = b" ".join(b"%d 0 R" % n for n in range(100, 1100))
    body = BODY + one(4, b"<</S/Named/N/NextPage/Next[" + links + b" 5 0 R]>>") + one(5, LAUNCH) + b"%" + b"x" * (6 << 20) + b"\n"
    begin = time.perf_counter()
    assert read(table(body, places(body))).commands == [COMMAND]
    assert time.perf_counter() - begin < 5


def test_many_trailers_take_little_memory():
    raw = b"%PDF-1.4\n" + b"trailer\n<</A 1>>\n" * 500 + bytes(1 << 20)
    assert sum(map(len, pdf_reader._trailers(raw, []))) <= pdf_reader.MAX_TRAILERS * (1 << 16)


# --------------------------------------------------------------- ways to write it that made other readers fail
SCRIPT = "this.exportDataObject({cName: 'a', nLaunch: 2});"
WRITTEN = {
    "a comment in the trailer": document(LAUNCH).replace(b"/Root 1 0 R", b"/Root %!@#!@#\n1 0 R"),
    "a comment in a dictionary": document(LAUNCH).replace(b"/S/Launch", b"/S%/URI\n/Launch"),
    "a comment before a reference": document(LAUNCH).replace(b"/OpenAction 4", b"/OpenAction %99 0 R\r4"),
    "text in hexadecimal digits": document(LAUNCH.replace(b"(cmd.exe)", b"<63 6d642e657865>")),
    "names in hexadecimal digits": document(LAUNCH.replace(b"/Launch", b"/#4caunch").replace(b"/Win", b"/#57in")),
    "all of it in a compressed object": NO_TABLE.sub(b"", document(b"null", packed((4, LAUNCH.replace(
        b"(cmd.exe)", b"<636d642e657865>")))[0]).replace(b"4 0 obj\nnull\nendobj\n", b"").replace(
            b"/Root", b"/Root%/None 2 0 R\n")),
}


@pytest.mark.parametrize("form", WRITTEN)
def test_the_command_is_found_however_it_is_written(read, form):
    assert read(WRITTEN[form]).commands == [COMMAND]


@pytest.mark.parametrize("script", [
    b"<FEFF" + SCRIPT.encode("utf-16-be").hex().encode() + b">", b"(\xff\xfe" + SCRIPT.encode("utf-16-le").replace(
        b"(", b"\\(").replace(b")", b"\\)") + b")"], ids=["big end first", "little end first"])
def test_a_script_in_two_byte_letters_is_read(read, script):
    assert read(document(b"<</S/JavaScript/JS" + script + b">>")).opens_file


# --------------------------------------------------------------- forms in XML (XFA): their scripts run by themselves
def xfa(words, how="list"):
    stream = b"<</Length %d>>\nstream\n" % len(words) + words + b"\nendstream"
    form = b"<</Fields[]/XFA %s>>" % (b"[(config)6 0 R(template)%99 0 R\n5 0 R]" if how == "list" else b"5 0 R")
    return document(form, stream, b"<</Length 4>>\nstream\n<a/>\nendstream", root=b"/AcroForm 4 0 R")


@pytest.mark.parametrize("how", ["list", "one stream"])
def test_the_script_of_a_form_in_xml_is_read(read, how):
    words = b'<event activity="initialize"><script contentType="application/x-javascript">%s</script></event>'
    assert read(xfa(words % SCRIPT.replace("'", "&quot;").encode(), how)).opens_file
    assert read(xfa(words % b"xfa.host.messageBox(&quot;Hello&quot;);", how)).opens_file is False


@pytest.mark.parametrize("words", [
    rb'<?xml-stylesheet href="\\files.example.invalid\a\x.xslt" type="text/xsl" ?><a/>',
    rb'<image href="\\files.example.invalid\a\x.png"/>', b"<script>var a = '\\\\\\\\files.example.invalid\\\\a';</script>"],
    ids=["style sheet", "picture", "script"])
def test_a_form_in_xml_that_asks_a_server_is_found(read, words):
    assert read(xfa(words)).remote_objects == ["\\\\files.example[.]invalid\\"]


# --------------------------------------------------------------- the walk through the document
SERVER = b"<</S/GoToR/F(\\\\\\\\files.example.invalid\\\\a\\\\b.pdf)>>"


def test_an_action_behind_a_click_and_without_one_counts_as_without(read):
    """The bookmark is read first; opening the page does the same without a click."""
    click = document(b"<</First 5 0 R>>", b"<</Title(x)/A 6 0 R>>", SERVER, root=b"/Outlines 4 0 R")
    assert read(click).remote_objects == []
    both = click.replace(b"/MediaBox[0 0 99 99]", b"/MediaBox[0 0 9 9]/Annots[<</Subtype/Link/AA<</PO 6 0 R>>>>]")
    assert len(read(both).remote_objects) == 1


@pytest.mark.parametrize("names", [b"/F(run.cmd)", b"/F(a.txt)/DOS(run.cmd)", b"/UF(a.txt)/F(run.cmd)/Unix(b)"])
@pytest.mark.parametrize("files", [b"/F 6 0 R", b"/F 7 0 R/DOS 6 0 R", b"/UF 7 0 R/F 6 0 R", b"/Unix 6 0 R"])
def test_every_file_behind_an_attachment_is_read(read, names, files):
    """One name can stand for a different file in each system."""
    raw = document(b"<</Names[(a)5 0 R]>>", b"<</Type/Filespec%s/EF<<%s>>>>" % (names, files),
                   b"<</Length 9>>\nstream\necho text\nendstream", b"<</Length 5>>\nstream\nplain\nendstream",
                   root=b"/Names<</EmbeddedFiles 4 0 R>>")
    result = read(raw)
    assert {member.name for member in result.members} == {"run.cmd"}
    assert sorted(member.size for member in result.members) == ([5, 9] if b"7 0 R" in files else [9])


class Shared(list):
    walks = 0

    def __iter__(self):
        Shared.walks += 1
        return super().__iter__()

    def __reversed__(self):
        Shared.walks += 1
        return super().__reversed__()


def test_a_list_that_many_parts_share_is_walked_once():
    """Ten thousand parts with one list of a million entries took all memory."""
    shared = Shared()
    shared.extend({"/Kids": shared, "/Number": number} for number in range(50))
    Shared.walks = 0
    assert [part["/Number"] for part in pdf_objects._tree({"/Kids": shared, "/Number": -1}, "/Kids")] == [-1, *range(50)]
    assert Shared.walks == 1


def test_the_notes_of_all_pages_together_have_a_limit(read, monkeypatch):
    monkeypatch.setattr(pdf_objects, "MAX_ACTIONS", 100)
    raw = document(b"[" + b"<</Subtype/Text>>" * 30 + b"]", root=b"").replace(
        b"/Kids[3 0 R]/Count 1", b"/Kids[" + b"<</Type/Page/MediaBox[0 0 9 9]/Annots 4 0 R>>" * 5 + b"]/Count 5")
    with open(__file__, "rb"), pytest.raises(pdf_objects.TooManyEntries):
        list(pdf_objects.attached_files(PdfReader(io.BytesIO(raw))))


def test_the_names_of_all_parts_together_have_a_limit(monkeypatch):
    monkeypatch.setattr(pdf_objects, "MAX_ACTIONS", 100)
    names = ["a", {}] * 30
    with pytest.raises(pdf_objects.TooManyEntries):
        list(pdf_objects.name_tree({"/Kids": [{"/Names": names} for _ in range(5)]}))


# --------------------------------------------------------------- sizes and places
@pytest.mark.parametrize("front", [1023, 1024 + (1 << 20) - 2, 3 << 20])
def test_the_header_is_found_wherever_it_stands(tmp_path, front):
    from detectors.pdf_reader import begins_later
    path = tmp_path / "a.pdf"
    path.write_bytes(bytes(front) + document(LAUNCH))
    assert begins_later(path)
    path.write_bytes(bytes(front) + b"%PDX-1.4")
    assert not begins_later(path)


def test_a_large_document_says_that_it_was_read_only_once(read, monkeypatch):
    from detectors import document_objects, pdf_reader
    raw = document(LAUNCH)
    for module in (pdf_reader, document_objects):
        monkeypatch.setattr(module, "MAX_READ", len(raw))
    assert not read(raw).skipped
    result = read(raw + b"\n" * 9)
    assert result.commands == [COMMAND] and len(result.skipped) == 1 and "larger than" in result.skipped[0]


def test_a_file_that_is_gone_is_no_error(tmp_path):
    result = EmbeddedContentAnalyzer().analyze(tmp_path / "gone.pdf")
    assert (result.kind, result.skipped) == ("", [])


def test_a_file_without_an_end_mark_takes_no_long_search(tmp_path):
    """The reader walked back over the whole file line by line: 37 seconds for 30 MB of short lines."""
    import time
    path = tmp_path / "a.pdf"
    path.write_bytes(b"%PDF-1.4\n" + b"1 0 obj\n" * 500_000)
    start = time.perf_counter()
    result = EmbeddedContentAnalyzer().analyze(path)
    assert result.skipped == [] and time.perf_counter() - start < 3          # no name in it is worth reading
    path.write_bytes(b"%PDF-1.4\n/Launch\n" + b"1 0 obj\n" * 500_000)
    result = EmbeddedContentAnalyzer().analyze(path)
    assert result.skipped and time.perf_counter() - start < 3
