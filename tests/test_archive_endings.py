"""CR-102: WinRAR, 7-Zip and bsdtar open an archive by its content, whatever its ending says.

A RAR file called .gz or .r00 was "clean", and one file can be two archives. Every program in it is inert."""
import gzip
import io
import zipfile

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from core import folder_watch as FW
from engine.config import DEFAULT_EXTENSIONS
from engine.file_types import content_extension, is_chosen
from tests.archive_builder import ISO, RAR, SEVEN, build, unpacked
from tests.disc_builder import Item, udf
from tests.helpers import make_docx, make_pe
from tests.rar_builder import build_rar
from tests.test_legacy_archives import _arj, _cabinet
from tests.test_office_types import _macro
from tests.test_scanner_integration import _config, _indicators

SCRIPT = b"// an inert sample\r\nvar a = 'nothing';\r\n"
KINDS = ["zip", "tar", "tar.gz", "cab", "arj", "udf", ISO, SEVEN, RAR]
ENDINGS = (".zip", ".rar", ".7z", ".gz", ".xz", ".bz2", ".tar", ".tgz", ".txz", ".cab", ".arj", ".ace", ".iso", ".img", ".jar",
           ".z", ".taz", ".tzst", ".zst", ".lzh", ".lzma", ".zipx", ".uue", ".001", ".r00", ".r29")


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("endings")))


def content(kind, folder, name="invoice.js", data=SCRIPT):
    if kind in ("cab", "arj", "udf"):
        return {"cab": _cabinet, "arj": lambda: _arj(b"note.cmd", 0), "udf": lambda: udf([Item(name, data)])}[kind]()
    path = folder / f"made.{kind}"
    build(path, {name: data})
    raw = path.read_bytes()
    path.unlink()
    return raw


# ---------- an archive under the ending of another kind
@pytest.mark.parametrize("kind", KINDS)
def test_the_content_says_what_an_archive_is(tmp_path, kind):
    raw = content(kind, tmp_path)
    for ending in ENDINGS:
        path = tmp_path / f"invoice{ending}"
        path.write_bytes(raw)
        assert ce.detect_container(path) == kind.partition(".")[0], ending
        path.unlink()


@pytest.mark.parametrize("kind", ["zip", "tar", "tar.gz", "udf", ISO, SEVEN, RAR])
@pytest.mark.parametrize("ending", [".txz", ".r00", ".gz"])
def test_its_files_are_read(tmp_path, kind, ending):
    path = tmp_path / f"invoice{ending}"
    path.write_bytes(content(kind, tmp_path))
    assert unpacked(path) == ({"invoice.js": SCRIPT}, True)


def test_a_document_in_it_is_found(scanner, tmp_path):
    document = tmp_path / "invoice.docm"
    _macro(document)
    archive = build_rar(tmp_path / "invoice.rar", [("invoice.docm", document.read_bytes())]).rename(tmp_path / "invoice.gz")
    result = scanner.scan_file(str(archive))
    assert result["verdict"] == "Critical" and result["scan_status"] == "complete"


@pytest.mark.parametrize("ending", [".dat", ".txt", ".pdf", ".docx", ""])
def test_with_an_ending_of_something_else_it_is_not_opened_and_that_is_said(scanner, tmp_path, ending):
    """No program that unpacks archives is registered for these. The document in it is stored as it is, and is no part of
    the file itself."""
    path = build_rar(tmp_path / "x.rar", [("invoice.docx", make_docx(tmp_path / "a.docx").read_bytes())]).rename(tmp_path / f"x{ending}")
    assert ce.detect_container(path) is None
    assert scanner.scan_file(str(path))["scan_status"] == "partial"


def test_a_zip_file_that_is_called_a_document_is_not_reported_as_read(scanner, tmp_path):
    path = tmp_path / "report.docx"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("setup.exe", make_pe())
    assert scanner.scan_file(str(path))["scan_status"] == "partial"
    assert scanner.scan_file(str(make_docx(path)))["scan_status"] == "complete"


# ---------- other data in front, and two archives in one file
@pytest.mark.parametrize("front, found", [(b" ", True), (b"MZ" + bytes(5000), True), (bytes(4 << 20), True), (bytes(5 << 20), False)])
@pytest.mark.parametrize("ending", [".rar", ".z"])
def test_winrar_looks_for_the_beginning(tmp_path, front, found, ending):
    path = build_rar(tmp_path / "x.rar", [("invoice.js", SCRIPT)])
    raw = path.read_bytes()
    path = tmp_path / f"invoice{ending}"
    path.write_bytes(front + raw)
    assert ce.detect_container(path) == ("rar" if found else None)
    assert not found or unpacked(path) == ({"invoice.js": SCRIPT}, True)


@pytest.mark.parametrize("kind", ["tar", "tar.gz", SEVEN, RAR])
def test_windows_shows_the_zip_file_at_the_end_and_others_what_is_in_front(tmp_path, kind):
    path = tmp_path / "invoice.zip"
    path.write_bytes(content(kind, tmp_path, "first.js") + content("zip", tmp_path, "second.js"))
    assert unpacked(path)[0] == {"first.js": SCRIPT, "second.js": SCRIPT}


@pytest.mark.parametrize("ending", [".rar", ".r00", ".gz"])
def test_bsdtar_shows_the_zip_file_behind_a_rar_archive(tmp_path, ending):
    path = tmp_path / f"invoice{ending}"
    path.write_bytes(content("rar", tmp_path, "first.js") + content("zip", tmp_path, "second.js"))
    assert unpacked(path) == ({"first.js": SCRIPT, "second.js": SCRIPT}, True)


@pytest.mark.parametrize("behind", [b"", b"signature"])
def test_a_zip_file_in_a_rar_archive_is_no_second_archive(tmp_path, behind):
    path = build_rar(tmp_path / "x.rar", [("note.txt", b"text"), ("last.docx", content("zip", tmp_path))])
    path.write_bytes(path.read_bytes() + behind)
    assert set(unpacked(path)[0]) == {"note.txt", "last.docx"}


# ---------- what a compressed stream holds
@pytest.mark.parametrize("name", ["invoice.gz", "invoice.dat.gz"])
@pytest.mark.parametrize("kind", ["zip", "tar", "tar.gz", ISO, SEVEN, RAR])
def test_an_archive_in_a_compressed_stream_is_opened(tmp_path, kind, name):
    path = tmp_path / name
    path.write_bytes(gzip.compress(content(kind, tmp_path)))
    files, complete = unpacked(path)
    assert complete and files[max(files, key=len)] == SCRIPT


def test_a_stream_of_zeros_is_no_empty_archive(tmp_path):
    """Python's tarfile takes a block of zeros for the end of an archive."""
    path = tmp_path / "invoice.gz"
    path.write_bytes(gzip.compress(bytes(4096) + SCRIPT))
    assert ce.detect_container(path) == "gz"
    assert unpacked(path) == ({"invoice": bytes(4096) + SCRIPT}, True)


def test_a_document_in_a_compressed_stream_stays_one_file(tmp_path):
    document = make_docx(tmp_path / "a.docx").read_bytes()
    for name in ("report.docx.gz", "report.gz"):
        path = tmp_path / name
        path.write_bytes(gzip.compress(document))
        assert unpacked(path) == ({name[:-3]: document}, True)


# ---------- the name that a .gz file gives
def named(name, data=SCRIPT, extra=b""):
    """A .gz file with a name in its header, as gzip writes it."""
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
        gz.write(data)
    raw = out.getvalue()
    return raw[:3] + bytes([8 | 4 * bool(extra)]) + raw[4:10] + extra + name + b"\0" + raw[10:]


@pytest.mark.parametrize("archive, name, shown", [
    ("invoice.gz", b"invoice.js", "invoice.js"),
    ("report.txt.gz", b"report.js", "report.js"),
    ("report.gz", b"report.pdf", "report.pdf"),
    ("invoice.gz", b"C:\\work\\invoice.js", "invoice.js"),
    ("invoice.gz", b"../../invoice.js", "invoice.js"),
    ("invoice.gz", "R\u00e9sum\u00e9.js".encode("latin-1"), "R\u00e9sum\u00e9.js"),
    ("setup.exe.gz", b"note.txt", "setup.exe"),
    ("data.csv.gz", b"tmp1234", "data.csv"),
    ("data.csv.gz", b"other.csv", "data.csv"),
    ("data.gz", b"", "data"),
])
def test_the_name_in_the_header_counts_if_it_says_more(tmp_path, archive, name, shown):
    """7-Zip and WinRAR give the file the name in the header, gunzip that of the archive."""
    path = tmp_path / archive
    for extra in (b"", b"\x04\x00abcd"):
        path.write_bytes(named(name, extra=extra))
        assert unpacked(path) == ({shown: SCRIPT}, True)


def test_a_script_that_only_the_header_names_counts(scanner, tmp_path):
    for name, points in ((b"invoice.js", {"archive_executable"}), (b"invoice.pdf.js", {"archive_double_extension"}), (b"invoice", set())):
        path = tmp_path / "invoice.gz"
        path.write_bytes(named(name))
        found = _indicators(scanner.scan_file(str(path)))
        assert points <= found and bool(points) == bool(found), found


@pytest.mark.parametrize("raw", [b"", b"\x1f\x8b", b"\x1f\x8b\x08\x08", b"\x1f\x8b\x08\x0c" + bytes(6) + b"\xff\xff", named(b"x" * 100_000)])
def test_a_damaged_header_gives_no_name(tmp_path, raw):
    path = tmp_path / "invoice.gz"
    path.write_bytes(raw)
    assert ce._stream_name(path) in ("invoice", "x" * 100_000)


# ---------- folder scans
def test_a_folder_scan_finds_it_under_the_endings_of_archive_programs(tmp_path):
    raw, chosen = content("zip", tmp_path), tuple(DEFAULT_EXTENSIONS)
    for ending, kind in ((".r00", ".zip"), (".Z", ".zip"), (".001", ".zip"), (".dat", ""), (".r0", ""), ("", "")):
        path = tmp_path / f"invoice{ending}"
        path.write_bytes(raw)
        assert content_extension(str(path)) == kind and is_chosen(str(path), chosen) is bool(kind)
    disc = tmp_path / "invoice.lzh"
    disc.write_bytes(content("udf", tmp_path))
    assert content_extension(str(disc)) == ".iso"
    assert not is_chosen(str(disc), (".zip",)) and is_chosen(str(tmp_path / "invoice.r00"), (".zip",))


def test_a_scan_without_programs_and_archives_opens_nothing(tmp_path, monkeypatch):
    import engine.file_types as ft
    path = tmp_path / "notes.dat"
    path.write_bytes(make_pe())
    monkeypatch.setattr(ft, "content_extension", lambda _: pytest.fail("opened"))
    assert not is_chosen(str(path), (".pdf",))


def test_the_folder_monitor_sees_it_too(scanner, tmp_path):
    folder = tmp_path / "watch"
    folder.mkdir()
    clock = [1000.0]
    monitor = FW.FolderMonitor(scanner, [str(folder)], clock=lambda: clock[0])
    monitor.exts = (".zip",)
    for name in ("invoice.r00", "invoice.dat"):
        (folder / name).write_bytes(content("zip", tmp_path))
        monitor.note(str(folder / name))
    assert {name for queue in (monitor._pending, monitor._unnamed) for name in map(lambda p: p.rpartition("/")[2], queue)} == {"invoice.r00"}
