"""CR-98. A ZIP file whose two halves disagree, or that is damaged, hides nothing from a scan. The
odd forms are in `tests/zip_forms.py`; inert samples only."""

import bz2
import io
import random
import struct
import time
import zipfile
import zlib

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from engine import zip_reader
from engine.zip_reader import ZipReader, is_zip
from tests.helpers import make_pe, make_zipcrypto_zip
from tests.java_patterns import pattern
from tests.test_office_types import MACRO, _remote_template
from tests.test_scanner_integration import _config
from tests.vba_builder import office_file
from tests.zip_forms import (
    BUILT,
    END,
    ENTRY,
    FORMS,
    LOCAL,
    TEXT,
    build,
    deflated,
    end,
    entry,
    harmless,
    header,
    member,
    parts,
    put,
    unicode_name,
)

M = 1 << 20
NOISE = random.Random(98).randbytes(9000)


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("zip-reader")))


def _scan(scanner, path, raw):
    path.write_bytes(raw)
    result = scanner.scan_file(str(path))
    return {c["indicator"] for c in result["score_breakdown"]["contributions"]}, result


def _template(tmp_path):
    _remote_template(tmp_path / "ordinary.docx")
    return (tmp_path / "ordinary.docx").read_bytes()


SAMPLES = {
    "program.zip": ("archive_executable", lambda tmp_path: harmless("invoice.exe", make_pe())),
    "launcher.jar": ("archive_executable", lambda tmp_path: pattern("received program")),
    "macro.docm": ("macro_exec_primitive", lambda tmp_path: office_file(MACRO, "word")),
    "macro.xlsm": ("macro_exec_primitive", lambda tmp_path: office_file(MACRO)),
    "template.docx": ("external_relationship", _template),
}


# ----------------------------------------------------------------------- what a scan says
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("name", SAMPLES)
def test_an_odd_form_takes_nothing_away(scanner, tmp_path, name, form):
    sign, make = SAMPLES[name]
    raw = make(tmp_path)
    assert sign in _scan(scanner, tmp_path / name, raw)[0]
    signs, result = _scan(scanner, tmp_path / name, FORMS[form](raw))
    assert sign in signs, (result["risk_score"], sorted(signs), result["incomplete_reasons"])


@pytest.mark.parametrize("ending", [".zip", ".jar"])
@pytest.mark.parametrize("where", BUILT)
def test_a_program_that_one_half_does_not_show_is_seen(scanner, tmp_path, where, ending):
    signs, result = _scan(scanner, tmp_path / f"papers{ending}", BUILT[where])
    members = [m["name"] for m in result["scan_results"]["archive"]["members"]]
    assert any(name.rstrip("/\\").endswith("invoice.exe") for name in members), members
    assert "archive_executable" in signs


def test_the_last_of_many_joined_archives_is_looked_at_first(scanner, tmp_path):
    """GootLoader joins hundreds of ZIP files, and Windows shows the last one. The archive names more
    members than are unpacked, and each of the others has a script as well."""
    script = b'var s = new ActiveXObject("WScript.Shell"); s.Run("cmd /c echo %TEMP%");\r\n'
    alone = _scan(scanner, tmp_path / "one.zip", harmless("invoice.js", script))[1]
    raw = harmless("readme.js", b"document.title = 'Hello';\n") * 600 + harmless("invoice.js", script)[:-2]
    result = _scan(scanner, tmp_path / "many.zip", raw)[1]
    assert result["risk_score"] >= alone["risk_score"] > 35
    assert result["scan_results"]["archive"]["members"][0]["name"].endswith("invoice.js")


def _software(listed=None):
    licence = (b"Example Licence\r\n\r\nPermission is granted to use this program. It is provided as it is,\r\n"
               b"without warranty of any kind. The authors are not liable for damages.\r\n")
    files = {b"editor.exe": make_pe(), b"license.txt": licence, b"readme.txt": b"Start editor.exe.\r\n",
             b"plugins/a.dll": make_pe()}
    return build(*[member(name, data) for name, data in files.items()], listed=listed)


def test_files_that_no_program_shows_do_not_make_software_of_an_archive(scanner, tmp_path):
    assert "archive_executable" not in _scan(scanner, tmp_path / "a.zip", _software())[0]
    assert "archive_executable" in _scan(scanner, tmp_path / "b.zip", _software(listed={0}))[0]
    # A download that broke off is no trick.
    signs, result = _scan(scanner, tmp_path / "c.zip", FORMS["no directory"](_software()))
    assert "archive_executable" not in signs and result["scan_status"] == "partial"


def test_a_filled_up_program_is_a_bomb_whatever_size_it_gives(scanner, tmp_path):
    raw = build((b"invoice.exe", deflated(make_pe() + bytes(3 * M)), 10, 0, {}))
    assert "archive_zip_bomb" in _scan(scanner, tmp_path / "bomb.zip", raw)[0]


def test_a_name_from_macos_can_be_read_from_right_to_left(scanner, tmp_path):
    """macOS writes names in UTF-8 and does not say so."""
    name = ("invoice" + ce.RTLO + "fdp.exe").encode()
    for flags in (0, 0x800):
        assert "archive_rtlo_spoof" in _scan(scanner, tmp_path / "a.zip", build(member(name, TEXT, flags=flags)))[0]


@pytest.mark.parametrize("raw, reason", [
    (FORMS["no directory"](harmless()), "its directory is missing or damaged"),
    (harmless()[41:], "could not extract"),                         # the last part of a split archive
    (build(member(b"a.txt", TEXT), (b"b.txt", deflated(NOISE)[:5000] + b"\xff" * 99, 9000, 1, {})), "damaged"),
], ids=["no directory", "last part", "damaged"])
def test_a_file_of_which_something_is_missing_is_no_complete_scan(scanner, tmp_path, raw, reason):
    result = _scan(scanner, tmp_path / "a.zip", raw)[1]
    assert result["scan_status"] == "partial" and reason in str(result), result["incomplete_reasons"]


# ----------------------------------------------------------------------- what the reader lists
def _read(raw, kind=zipfile.ZipFile):
    with ZipReader(raw, kind) as z:
        found = []
        for info in z.infolist():
            try:
                found.append((info.filename, z.read(info)))
            except RuntimeError:                                    # encrypted
                found.append((info.filename, None))
        return z, found


@pytest.mark.parametrize("form", [*FORMS, *BUILT])
def test_the_reader_gives_all_of_the_program(form):
    raw = BUILT[form] if form in BUILT else FORMS[form](harmless("invoice.exe", TEXT))
    assert ("invoice.exe", TEXT) in [(name.rstrip("/\\"), data) for name, data in _read(raw)[1]]


def _zipped(files, method=zipfile.ZIP_DEFLATED, note=b"", **options):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as z:
        z.comment = note
        for name, data in files.items():
            with z.open(zipfile.ZipInfo(name) if name.endswith("/") else name, "w", **options) as member_file:
                member_file.write(data)
    return out.getvalue()


class _Pipe(io.RawIOBase):
    """A file without a way back: the sizes of a member stand behind its data."""

    def __init__(self):
        self.data = b""

    def writable(self):
        return True

    def write(self, data):
        self.data += bytes(data)
        return len(data)


def _piped():
    pipe = _Pipe()
    with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", TEXT)
        z.writestr("empty.txt", b"")
    return pipe.data


def _streamed(*members):
    """Every size stands behind the data, also that of a stored member. Go and Java write such files."""
    body, entries = b"", b""
    for name, packed, size, crc, options in members:
        entries += entry(name, len(body), packed, size, crc, flags=8, **options)
        body += header(name, b"", 0, 0, flags=8, **options) + packed
        body += struct.pack("<4s3I", b"PK\7\x08", crc, len(packed), size)
    return body + entries + end(len(members), len(entries), len(body))


def _with_gap(gap):
    """Data between the last member and the directory. No program looks at them."""
    raw = harmless()
    at = parts(raw)[0]
    directory = raw[at:parts(raw)[2]]
    return raw[:at] + gap + directory + end(1, len(directory), at + len(gap))


FILES = {"a.txt": TEXT, "docs/": b"", "docs/b.bin": NOISE, "empty.txt": b""}
SMALL = _zipped({"a.txt": TEXT, "b.bin": NOISE})
LAUNCHER = b"#!/bin/sh\nexec java -jar \"$0\"\n"
ORDINARY = {
    "stored": _zipped(FILES, zipfile.ZIP_STORED),
    "deflated": _zipped(FILES),
    "bzip2": _zipped(FILES, zipfile.ZIP_BZIP2),
    "LZMA": _zipped(FILES, zipfile.ZIP_LZMA),
    "no member": END + bytes(18),
    "a comment": _zipped(FILES, note=b"Made by hand"),
    "ZIP64": _zipped(FILES, force_zip64=True),
    "sizes behind the data": _piped(),
    "Arabic names": _zipped({"\u0641\u0627\u062a\u0648\u0631\u0629.txt": TEXT}),
    "names in the letters of DOS": build(member("\u00dcbung.txt".encode("cp437"), TEXT)),
    "a script in front": LAUNCHER + _zipped(FILES),
    "an archive in it": _zipped({"a.txt": TEXT, "small.zip": SMALL, "z.txt": TEXT}, zipfile.ZIP_STORED),
    "an archive in it that got no smaller": _zipped({"a.txt": TEXT, "small.zip": SMALL, "z.txt": TEXT}),
    "a script in front and an archive in it": LAUNCHER + _zipped({"a.txt": TEXT, "small.zip": SMALL},
                                                                 zipfile.ZIP_STORED),
    "data that begin like packed ones": build(member(b"a.xml", b"\3\0\x08\0" + TEXT, method=0),
                                              member(b"b.bin", deflated(TEXT), method=0)),
    "an archive in it, sent as a stream": _streamed(member(b"a.txt", TEXT), member(b"small.zip", SMALL, method=0)),
    "the block of an APK in front of the directory": _with_gap(b"\x20\0\0\0" + NOISE + b"APK Sig Block 42"),
    "zeros behind the end": _zipped(FILES) + bytes(512),
    "a mark by chance": _with_gap(LOCAL + b"\xff" * 40),
    "names of Info-ZIP": build(member("\u00dcbung.txt".encode("cp437"), TEXT, extra=unicode_name(
        "\u00dcbung.txt".encode("cp437"), "\u00dcbung.txt".encode()))),
}


@pytest.mark.parametrize("form", ORDINARY)
def test_an_ordinary_file_is_read_as_before(form):
    reader, found = _read(ORDINARY[form])
    with zipfile.ZipFile(io.BytesIO(ORDINARY[form])) as z:
        assert [data for _, data in found] == [z.read(info) for info in z.infolist()]
        assert [name for name, _ in found] == [info.filename for info in z.infolist()]
        assert reader.comment == z.comment
    assert not (reader.odd or reader.cut or reader.more or reader.damaged)


def test_a_large_file_with_an_archive_in_it_is_ordinary(monkeypatch):
    """What stands in front of the archive is checked only as far as the budget goes."""
    raw = _zipped({"a.txt": TEXT * 99, "small.zip": SMALL})
    monkeypatch.setattr(zip_reader, "_MAX_CHECKED", 1 << 16)
    assert not _read(raw)[0].odd


def test_a_mark_by_chance_in_encrypted_data(tmp_path):
    raw = make_zipcrypto_zip(tmp_path / "a.zip", "a.bin", NOISE, "infected").read_bytes()
    with ZipReader(raw.replace(raw[5000:5034], LOCAL + b"\xff" * 30)) as z:
        assert not z.odd


@pytest.mark.parametrize("form", [name for name in ORDINARY if name != "no member"])
def test_nothing_is_lost_when_the_directory_is_gone(form):
    reader, found = _read(ORDINARY[form][:ORDINARY[form].rfind(ENTRY) + 9])
    assert reader.cut and set(_read(ORDINARY[form])[1]) <= set(found)


def _crowd(count, *last):
    """That many small files, and then the last ones."""
    small = member(b"", b"")
    names = [b"notes/%06d.txt" % n for n in range(count)]
    headers = [header(name, *small[1:4]) for name in names]
    entries, at = [], 0
    for name, raw in zip(names, headers):
        entries.append(entry(name, at, *small[1:4]))
        at += len(raw)
    for name, packed, size, crc, _ in last:
        headers.append(header(name, packed, size, crc))
        entries.append(entry(name, at, packed, size, crc))
        at += len(headers[-1])
    directory = b"".join(entries)
    return b"".join(headers) + directory + end(0xFFFF, len(directory), at)


@pytest.mark.parametrize("form", ["flag bit 5", "no directory", "no end record"])
def test_a_program_behind_a_crowd_of_files_is_seen(scanner, tmp_path, form, monkeypatch):
    """More records than are kept. Every program goes on to the end of the directory."""
    monkeypatch.setattr(zip_reader, "_ROOM", 1 << 18)
    raw = _crowd(2000, member(b"invoice.exe", TEXT))
    raw = {"flag bit 5": lambda raw: raw.replace(b"\x14\0\0\0\x08\0", b"\x14\0\x20\0\x08\0"),
           "no directory": lambda raw: raw[:raw.index(ENTRY)], "no end record": lambda raw: raw[:-22]}[form](raw)
    with ZipReader(raw, first=lambda name: name.endswith(".exe")) as z:
        assert z.odd and z.more
        assert [z.read(info) for info in z.infolist() if info.filename == "invoice.exe"] == [TEXT]
    signs, result = _scan(scanner, tmp_path / "a.zip", raw)
    assert "archive_executable" in signs and result["scan_status"] == "partial"


ODD = {
    "a header in the comment": harmless()[:-2] + struct.pack("<H", 45) + header(b"invoice.exe", b"abcd", 4, 0, 0),
    "a header where the entry says": header(b"invoice.exe", b"abcd", 4, 0, 0) + harmless(),
    "a directory where the end record says": (lambda raw: bytes(parts(raw)[0]) + ENTRY + raw)(harmless()),
    "one member runs into the next one": build(
        (b"a.txt", deflated(NOISE)[:4000], 9000, zlib.crc32(NOISE), {}),
        member(b"b.bin", NOISE + header(b"invoice.exe", b"abcd", 4, 0, 0), method=0)),
    "two members in one place": (lambda one, two: header(*member(b"a.txt", TEXT)[:4]) + one + two + end(
        2, len(one + two), len(header(*member(b"a.txt", TEXT)[:4]))))(
        entry(b"a.txt", 0, *member(b"", TEXT)[1:4]), entry(b"b.txt", 0, *member(b"", TEXT)[1:4])),
}


@pytest.mark.parametrize("form", ODD)
def test_what_programs_read_in_two_ways_is_not_left_to_one(form):
    reader, found = _read(ODD[form])
    assert reader.odd and not reader.cut
    if b"invoice.exe" in ODD[form]:
        assert "invoice.exe" in [name for name, _ in found]


@pytest.mark.parametrize("record, names", [
    (member("\u00dcbung.exe".encode(), TEXT), ["\u00dcbung.exe"]),            # macOS, not marked as UTF-8
    (member(b"\x9abung.exe", TEXT, extra=unicode_name(b"\x9abung.exe", "\u00dcbung.exe".encode())),
     ["\u00dcbung.exe"]),
    (member(b"a.txt", TEXT, extra=unicode_name(b"a.txt", b"b.exe")), ["a.txt", "b.exe"]),
    (member(b"", TEXT), ["(no name)"]),
    (member(b"\0.exe", TEXT), ["(no name)"]),
    (member(b"a.exe\0.txt", TEXT), ["a.exe"]),
    (member(b"\xff\xfe.exe", TEXT, flags=0x800), ["\ufffd\ufffd.exe"]),
], ids=["macOS", "unicode name", "two names", "no name", "NUL", "NUL in it", "no UTF-8"])
def test_names(record, names):
    assert [name for name, _ in _read(build(record))[1]] == names


@pytest.mark.parametrize("size", [0, 1, 4096, M, 2 * M, 2 * M + 1])
@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_content_of_every_size(method, size):
    data = (NOISE * (size // len(NOISE) + 1))[:size]
    raw = _zipped({"a.bin": data, "b.txt": TEXT}, method)
    for form in (lambda raw: raw, FORMS["flag bit 5"], FORMS["real size 1"], put("entry", 24, "<I", 0x7FFFFFFF)):
        if form is FORMS["real size 1"] and (method == zipfile.ZIP_LZMA or not size):
            continue                                    # the size is the only end that LZMA data have
        assert _read(form(raw))[1] == [("a.bin", data), ("b.txt", TEXT)]


def test_a_damaged_member_is_given_up_to_the_damage():
    data = deflated(NOISE)
    raw = build((b"a.exe", data[:6000] + b"\xff" * 50 + data[6050:], len(NOISE), zlib.crc32(NOISE), {}))
    reader, [(_, found)] = _read(raw)
    assert reader.damaged and NOISE.startswith(found[:5000]) and len(found) >= 5000


@pytest.mark.parametrize("form", ["no directory", "flag bit 5", "a harmless ZIP behind it", "other names in the headers"])
def test_a_locked_member_opens_with_its_password(tmp_path, form):
    raw = make_zipcrypto_zip(tmp_path / "a.zip", "invoice.exe", TEXT, "infected").read_bytes()
    kinds = [(raw, zipfile.ZipFile)]
    if ce.AES_ZIP_AVAILABLE:
        import pyzipper
        with pyzipper.AESZipFile(tmp_path / "b.zip", "w", encryption=pyzipper.WZ_AES) as z:
            z.setpassword(b"infected")
            z.writestr("invoice.exe", TEXT)
        kinds.append(((tmp_path / "b.zip").read_bytes(), pyzipper.AESZipFile))
    for data, kind in kinds:
        with ZipReader(data, kind) as z:
            assert not z.odd
        with ZipReader(FORMS[form](data), kind) as z:
            info = next(info for info in z.infolist() if info.filename == "invoice.exe" and info.flag_bits & 1)
            assert z.odd and z.open(info, b"infected").read() == TEXT


def test_what_is_no_zip_file(tmp_path):
    for n, raw in enumerate((b"", b"PK", LOCAL, LOCAL + bytes(40), END, b"text " * 99, make_pe())):
        path = tmp_path / str(n)
        path.write_bytes(raw)
        assert not is_zip(path)
        with pytest.raises(zipfile.BadZipFile):
            ZipReader(path)


# ----------------------------------------------------------------------- what it may cost
_BOMB = deflated(bytes(32 * M))
_BLOCKS = b"\0\0\0\xff\xff" * (M // 5)                 # packed data that never end and hold nothing


def _over_each_other(count, size, **options):
    """Many members over the same data."""
    body = header(b"a.exe", _BOMB, size, 5, **options)
    listed = b"".join(entry(b"%d.exe" % n, 0, _BOMB, size, 5, **options) for n in range(count))
    return body + listed + end(count, len(listed), len(body))


def _many_names():
    """One header with thousands of names, and all the entries lead to it."""
    fields = b"".join(unicode_name(b"a.exe", b"%d.exe" % n) for n in range(3500))
    body = header(b"a.exe", b"", 0, 0, extra=fields)
    listed = b"".join(entry(b"%d.exe" % n, 0, b"", 0, 0, extra=unicode_name(b"x", b"%d.dll" % n)) for n in range(9000))
    return body + listed + end(9000, len(listed), len(body))


def _long_names():
    name = b"\xff." * 16_000
    body = header(name, b"", 0, 0, extra=unicode_name(name, b"\xc3\x9c." * 9000))
    listed = b"".join(entry(b"%d.exe" % n, 0, b"", 0, 0) for n in range(9000))
    return body + listed + end(9000, len(listed), len(body))


def _many_directories(**options):
    """256 end records, and each one leads to another entry of the same long directory."""
    one = entry(b"a.txt", 0, b"", 0, 0, **options)
    count = 9 * M // len(one)
    body = header(b"a.txt", b"", 0, 0) + one * count
    for n in range(256):
        at = len(body) - (count - n * (count // 256)) * len(one) - 22 * n
        body += end(1, len(body) - at, at)
    return body


def _many_beginnings():
    """Each end record puts the first member in another place, and there is a header in each place."""
    body = header(b"a", b"", 0, 0) * 40_000
    listed = b"".join(entry(b"a", 31 * n, b"", 0, 0) for n in range(20_000))
    raw = body + listed
    for n in range(12):
        raw += end(1, len(raw) - len(body), len(body) - 31 * n)
    return raw


HOSTILE = {
    "many names for one member": _many_names(),
    "long names for one member": _long_names(),
    "many directories": _many_directories(),
    "many directories with long fields": _many_directories(extra=struct.pack("<2H", 9, 65_000) + bytes(65_000)),
    "many beginnings": _many_beginnings(),
    "marks of headers": LOCAL * (M // 2),
    "marks of entries": ENTRY * (M // 2),
    "marks of end records": END * (M // 2),
    "headers": header(b"a", b"", 0, 0) * (M // 16),
    "long names over each other": struct.pack("<4s5H3I2H", LOCAL, *[0] * 8, 65535, 65535) * (M // 15),
    "long names in the directory": struct.pack("<4s6H3I5H2I", ENTRY, *[0] * 9, 65535, 65535, *[0] * 5) * (M // 23),
    "packed data without an end": header(b"a.exe", _BLOCKS, 1, 1),
    "many headers in front of data without an end": header(b"a.exe", b"\0\x20\0\xdf\xff", 0, 0) * 2000 + _BLOCKS,
    "many members over one bomb": _over_each_other(2000, 32 * M),
    "many stored members over one bomb": _over_each_other(2000, 32 * M, method=0),
    "many encrypted members over one bomb": _over_each_other(2000, 32 * M, flags=1),
    "a bomb of bzip2": build((b"a.exe", bz2.compress(bytes(32 * M)), 1, 1, {"method": 12})),
    "many fields in every record": build((b"a.exe", b"", 0, 0, {
        "extra": struct.pack("<2H", 0x7075, 0) * 16000})) * 9,
}


@pytest.mark.parametrize("form", HOSTILE)
def test_a_hostile_file_costs_no_more_than_its_size_allows(form, monkeypatch):
    raw, count, began = HOSTILE[form], [0, 0], time.process_time()
    real = zip_reader._Source.read

    def read(self, at, size):
        data = real(self, at, size)
        count[0] += 1
        count[1] += len(data)
        return data

    monkeypatch.setattr(zip_reader._Source, "read", read)
    unpacked = 0
    try:
        with ZipReader(raw) as z:
            for info in z.infolist()[:500]:
                try:
                    with z.open(info) as content:
                        for piece in iter(lambda: content.read(M), b""):
                            unpacked += len(piece)
                except RuntimeError:                                # encrypted
                    pass
    except zipfile.BadZipFile:
        pass
    assert count[1] < 40 * len(raw) + 64 * M and count[0] < 400_000 + len(raw) // 16, count
    assert unpacked <= (1 << 30) + 256 * len(raw) + 8 * M, unpacked
    assert time.process_time() - began < 30                         # about 3 s
