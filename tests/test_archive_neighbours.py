"""CR-101: one odd or damaged entry of an archive does not hide the files beside it.

The readers of the scanner used to give up at the first entry that they did not like, while the programs that people
use go on (tried with 7-Zip and bsdtar). RAR has its own tests (tests/test_rar_headers.py), ZIP too
(tests/test_zip_reader.py)."""
import io
import os
import struct
import subprocess
import sys
import tarfile
import zlib
from importlib.util import find_spec

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from tests.archive_builder import tar_entry, unpacked
from tests.helpers import make_pe
from tests.test_scanner_integration import _config

SCRIPT = b"// an inert sample\r\nvar a = 'nothing';\r\n" * 3
NOTE, WANTED = ("note.txt", b"text"), ("invoice.js", SCRIPT)
seven = pytest.mark.skipif(not ce.SEVENZIP_AVAILABLE, reason="py7zr not installed")
disc = pytest.mark.skipif(find_spec("pycdlib") is None, reason="pycdlib not installed")
needs_7zip = pytest.mark.skipif(not ce.sevenzip_tool(), reason="7-Zip not installed")


def members(path):
    """[(name, content, damaged)] in their order: a name can come twice."""
    with ce.ContainerExtractor().open(path) as res:
        return [(m.name.partition("!/")[2], open(m.path, "rb").read() if m.extracted else None, m.damaged)
                for m in res.members]


# ---------- 7z
def make_7z(path, *files, change=None, blocks=False, passwords=()):
    """`change` is done to the lists of the archive; with `blocks` each file is compressed by itself."""
    import py7zr
    for n, (name, data) in enumerate(files if blocks else [files]):
        how = {"password": passwords[n]} if passwords and passwords[n] else {}
        with py7zr.SevenZipFile(path, "a" if n else "w", **how) as z:
            for one, content in [(name, data)] if blocks else files:
                z.writestr(content, one)
            if change:
                change(z.header)
    return path


def _wrong_sum(which):
    def change(header):
        header.main_streams.substreamsinfo.digests[which] ^= 1
    return change


def _mark(value):
    def change(header):
        header.files_info.files[0]["attributes"] = value
    return change


@seven
@pytest.mark.parametrize("files, change, complete", [
    pytest.param((NOTE, WANTED), None, True, id="ordinary"),
    pytest.param((NOTE, WANTED), _wrong_sum(0), False, id="a wrong checksum beside it"),
    pytest.param(((("a" * 300) + ".txt", b"text"), WANTED), None, True, id="a name too long for the disk"),
    pytest.param((NOTE, WANTED), _mark(0x8000 | 0o100000 << 16), True, id="a file nobody may read"),
    pytest.param((("a", b"text"), ("a/invoice.js", SCRIPT)), None, True, id="a file with the name of its folder"),
    pytest.param((("a", b"text"), ("a/invoice.js", SCRIPT)), _mark(0x10), True, id="the same, marked as a folder"),
])
def test_an_odd_file_of_a_7z_does_not_hide_the_others(tmp_path, files, change, complete):
    path = make_7z(tmp_path / "a.7z", *files, change=change)
    unpacked_files, everything = unpacked(path)
    assert unpacked_files[files[1][0]] == SCRIPT and everything is complete


@seven
def test_a_file_of_a_7z_with_a_wrong_checksum_is_read_and_called_damaged(tmp_path):
    path = make_7z(tmp_path / "a.7z", NOTE, WANTED, change=_wrong_sum(1))
    assert members(path) == [(*NOTE, False), (*WANTED, True)]


@seven
def test_both_files_of_one_name_are_read(tmp_path):
    path = make_7z(tmp_path / "a.7z", ("invoice.js", b"text"), WANTED)
    assert sorted(content for _, content, _ in members(path)) == sorted([b"text", SCRIPT])


@seven
def test_a_damaged_block_of_a_7z_does_not_hide_the_next(tmp_path):
    path = make_7z(tmp_path / "a.7z", ("a.bin", os.urandom(3000)), WANTED, blocks=True)
    raw = bytearray(path.read_bytes())
    raw[32:64] = bytes(32)
    path.write_bytes(raw)
    files, everything = unpacked(path)
    assert files["invoice.js"] == SCRIPT and not everything


def _nine(number):
    return b"\xff" + struct.pack("<Q", number)                    # the longest form of a number in a list


def _with_list(entries, packed=b""):
    start = struct.pack("<QQI", len(packed), len(entries), zlib.crc32(entries))
    return b"7z\xbc\xaf\x27\x1c\0\4" + struct.pack("<I", zlib.crc32(start)) + start + packed + entries


def _packed_list(packed, size):
    return _with_list(b"\x17\x06\0\x01\x09" + _nine(len(packed)) + b"\0\x07\x0b\x01\0\x01\x21\x21\x01\x18\x0c"
                      + _nine(size) + b"\0\0", packed)


_STREAMS = b"\x01\x04\x06\0\x01\x09\x01\0\x07\x0b\x01\0\x01\0\x0c\x01\0\x08\x0d"     # one block, then how many files
ENDLESS = {
    "a list that ends too early": _packed_list(b"\x01\0\x63" + bytes(100) + b"\x01\xff\xff" + bytes(5), 5000),
    "a list that never begins": _packed_list(b"\x01\xff\xff" + bytes(100), 5000),
    "a list of a terabyte": _packed_list(b"\x01\0\x63" + bytes(100), 1 << 40),
    "too many files": _with_list(b"\x01\x05" + _nine(1 << 40) + b"\0\0"),
    "too many files in a block": _with_list(_STREAMS + _nine(1 << 40) + b"\0\0\0"),
    "files without names": _with_list(b"\x01\x05" + _nine(3000) + b"\x11\x01\0" + b"\x19\xbf\xff" + bytes(16383) + b"\0\0"),
    "too many streams in a block": _with_list(
        b"\x01\x04\x06\0\x01\x09\x01\0\x07\x0b\x01\0\x01\x10" + _nine(50_000) * 2 + b"\0\0" * 49_999 + bytes(9)),
}


@seven
@pytest.mark.parametrize("form", [*ENDLESS, "a block that ends too early"])
def test_a_7z_that_asks_for_too_much_is_no_endless_work(tmp_path, form):
    """In a process of its own, because nothing else ends such a reader (CR-127)."""
    path = tmp_path / "a.7z"
    if form in ENDLESS:
        path.write_bytes(ENDLESS[form])
    else:
        raw = bytearray(make_7z(path, ("a.bin", os.urandom(3000)), WANTED, blocks=True).read_bytes())
        raw[32:35], raw[135:138] = b"\x01\0\x63", b"\x01\xff\xff"      # 100 bytes as they are, then 65,536 more
        path.write_bytes(raw)
    code = ("import sys, detectors.container_extractor as ce\n"
            "with ce.ContainerExtractor().open(sys.argv[1]) as res:\n"
            "    print(res.unreadable_members, [m.name.partition('!/')[2] for m in res.members if m.extracted])")
    done = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True, timeout=30,
                          cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert done.stdout.strip() == ("1 []" if form in ENDLESS else "1 ['invoice.js']"), done.stderr


@seven
@pytest.mark.parametrize("password, opened", [("infected", True), ("no-usual-password", False)])
def test_an_open_block_does_not_hide_that_the_next_is_locked(tmp_path, password, opened):
    path = make_7z(tmp_path / "a.7z", NOTE, WANTED, blocks=True, passwords=(None, password))
    files, everything = unpacked(path)
    assert files == {"note.txt": b"text", "invoice.js": SCRIPT if opened else None} and everything is opened


@needs_7zip
@pytest.mark.parametrize("method", ["-mf=BCJ2", "-mf=ARM64", "-m0=Swap2 -m1=LZMA2", "-m0=Deflate64"])
def test_a_7z_with_a_method_that_the_library_does_not_know(tmp_path, method):
    (tmp_path / "setup.exe").write_bytes(make_pe())
    path = tmp_path / "a.7z"
    made = subprocess.run([ce.sevenzip_tool(), "a", "-y", *method.split(), str(path), "setup.exe"],
                          cwd=tmp_path, capture_output=True, timeout=60)
    if made.returncode:
        pytest.skip("this 7-Zip does not write it")
    assert unpacked(path) == ({"setup.exe": make_pe()}, True)


# ---------- TAR
END = bytes(1024)
FIRST, LAST = tar_entry(b"note.txt", b"text"), tar_entry(b"invoice.js", SCRIPT)
NO_NUMBER = b"yesterday\0\0\0"


def pax(line):
    return tar_entry(b"PaxHeaders/x", line, b"x")


LONG_NAME, PAX_NAME = tar_entry(b"././@LongLink", b"invoice.js\0", b"L"), pax(b"19 path=invoice.js\n")


@pytest.mark.parametrize("raw, complete", [             # None: older versions of tarfile do not say it
    pytest.param(FIRST + LAST + END, True, id="ordinary"),
    pytest.param(FIRST + LAST, True, id="no end"),
    pytest.param(FIRST + b"\xff" * 512 + LAST + END, False, id="a block of junk between"),
    pytest.param(FIRST + b"\1" * (2 << 20) + LAST + END, False, id="4,096 blocks of junk between"),
    pytest.param(tar_entry(b"note.txt", b"text", size=b"zzzzzzzzzzz\0") + LAST + END, False, id="the first size is no number"),
    pytest.param(FIRST + tar_entry(b"invoice.js", SCRIPT, date=NO_NUMBER) + END, True, id="its date is no number"),
    pytest.param(tar_entry(b"invoice.js", SCRIPT, date=NO_NUMBER) + END, True, id="the same as the first entry"),
    pytest.param(FIRST + tar_entry(b"invoice.js", SCRIPT, mode=b"zzzzzzz\0") + END, True, id="its mode is no number"),
    pytest.param(FIRST + tar_entry(b"invoice.js", SCRIPT, size=b"%07o xyz\0" % len(SCRIPT)) + END, True, id="letters behind the size"),
    pytest.param(FIRST + tar_entry(b"invoice.js", SCRIPT, check=b"%06o x") + END, True, id="letters behind the checksum"),
    pytest.param(FIRST + pax(b"nonsense=xy\n") + LAST + END, None, id="a damaged pax header before it"),
    pytest.param(pax(b"nonsense=xy\n") + FIRST + LAST + END, None, id="a damaged pax header at the start"),
    pytest.param(FIRST + pax(b"99 comment=ab\n") + LAST + END, None, id="a pax record with a wrong length"),
    pytest.param(FIRST + pax(b"13 comment=a\n") + b"\1" * 512 + LAST + END, False, id="junk behind a pax header"),
    pytest.param(FIRST + pax(b"13 comment=a\n") + tar_entry(b"invoice.js", SCRIPT, b"1", b"note.txt") + END, False,
                 id="a hard link with content"),
    pytest.param(FIRST + LONG_NAME + tar_entry(b"x/", SCRIPT, b"\0") + END, True, id="a file that looks like an old folder"),
    pytest.param(FIRST + PAX_NAME + tar_entry(b"x/", SCRIPT, b"\0") + END, True, id="the same with a pax header"),
    pytest.param(FIRST + tar_entry(b"invoice.js/", SCRIPT, b"\0") + END, True, id="an old folder with content"),
    pytest.param(FIRST + tar_entry(b"dir/", kind=b"\0") + LAST + END, True, id="an old folder"),
    pytest.param(FIRST + LONG_NAME + tar_entry(b"x", SCRIPT, date=NO_NUMBER) + END, True, id="a long name, no date"),
    pytest.param(FIRST + PAX_NAME + tar_entry(b"x", SCRIPT, date=NO_NUMBER) + END, True, id="a pax name, no date"),
    pytest.param(FIRST + LONG_NAME + b"\1" * 512 + tar_entry(b"x", SCRIPT) + END, False, id="junk behind a long name"),
    pytest.param(FIRST + tar_entry(b"dir/", b"\1" * 1024, b"5") + LAST + END, False, id="a folder with content before it"),
    pytest.param(FIRST + tar_entry(b"pipe", b"\1" * 1024, b"6") + LAST + END, True, id="a pipe with content before it"),
])
def test_an_odd_entry_of_a_tar_does_not_hide_the_others(tmp_path, raw, complete):
    path = tmp_path / "a.tar"
    path.write_bytes(raw)
    files, everything = unpacked(path)
    assert files["invoice.js"] == SCRIPT and everything in ((False, True) if complete is None else (complete,))


def test_a_header_with_a_wrong_checksum_is_said(tmp_path):
    path = tmp_path / "a.tar"
    path.write_bytes(FIRST + tar_entry(b"invoice.js", SCRIPT, check=b"7%05o\0 ") + END)
    files, everything = unpacked(path)
    assert files["note.txt"] == b"text" and not everything


@pytest.mark.parametrize("last", [False, True])
def test_hard_links_that_repeat_the_size_have_no_content(tmp_path, last):
    """GNU tar and others write the size of the file into its hard links, but not the content."""
    link = tar_entry(b"same.txt", b"", b"1", b"note.txt", size=b"%011o\0" % 4)
    path = tmp_path / "a.tar"
    path.write_bytes(FIRST + (LAST + link if last else link + LAST) + END)
    files, everything = unpacked(path)
    assert files["note.txt"] == b"text" and files["invoice.js"] == SCRIPT and everything


def test_ordinary_archives_of_each_format_of_tar_stay_complete(tmp_path):
    long_name = "folder/" * 20 + "file.txt"
    for form in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
        path = tmp_path / f"a{form}.tar"
        with tarfile.open(path, "w", format=form) as t:
            for name, data in ((long_name, b"text"), ("empty.txt", b""), WANTED):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        assert unpacked(path) == ({long_name: b"text", "empty.txt": b"", "invoice.js": SCRIPT}, True)


# ---------- discs
def make_disc(path, short="INVOICE.JS", unix="invoice.js", windows="invoice.js", without=None):
    """A disc with up to three lists of names, for old systems, for Unix and for Windows, that can differ."""
    import pycdlib
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, rock_ridge="1.09" if unix else None, joliet=3 if windows else None)
    for name, data, rr, joliet in (("NOTE.TXT", b"text", "note.txt", "/note.txt"), ("EMPTY.TXT", b"", "empty.txt", "/empty.txt"),
                                   (short, SCRIPT, unix, f"/{windows}")):
        iso.add_fp(io.BytesIO(data), len(data), f"/{name};1", rr_name=rr if unix else None,
                   joliet_path=joliet if windows else None)
    if without:
        iso.rm_hard_link(**{without: f"/{short};1" if without == "iso_path" else f"/{windows}"})
    iso.write(str(path))
    iso.close()
    return path


@disc
@pytest.mark.parametrize("names", [
    pytest.param({}, id="ordinary"), pytest.param({"unix": None}, id="without names for Unix"),
    pytest.param({"windows": None}, id="without names for Windows"),
    pytest.param({"without": "iso_path"}, id="only the names for Windows have it"),
    pytest.param({"without": "joliet_path"}, id="only the names for Windows lack it"),
])
def test_each_file_of_a_disc_is_read_once(tmp_path, names):
    found = members(make_disc(tmp_path / "a.iso", **names))
    assert sorted(content for _, content, _ in found) == [b"", SCRIPT, b"text"]
    assert "invoice.js" in {name.lower().partition(";")[0] for name, _, _ in found}


@disc
@pytest.mark.parametrize("names", [
    pytest.param({"unix": "photo.jpg", "short": "PHOTO.JPG"}, id="Windows shows a script"),
    pytest.param({"windows": "photo.jpg"}, id="Unix shows a script"),
])
def test_a_harmless_name_on_one_list_does_not_hide_the_other(tmp_path, names):
    path = make_disc(tmp_path / "a.iso", **names)
    with ce.ContainerExtractor().open(path) as res:
        assert any(name.endswith("invoice.js") for name in res.executable_members)
    assert RS.RansomwareScanner(_config(tmp_path)).scan_file(str(path))["risk_score"] >= 35


@disc
def test_a_disc_that_the_library_refuses_is_read(tmp_path):
    from pycdlib import PyCdlib as find_library
    path = make_disc(tmp_path / "a.iso")
    raw = bytearray(path.read_bytes())
    raw[16 * 2048 + 127] = 2                 # the number of the disc in its set, written twice: 1 and now 2
    path.write_bytes(raw)
    with pytest.raises(Exception, match="disagree"):
        find_library().open(str(path))
    assert unpacked(path) == ({"note.txt": b"text", "empty.txt": b"", "invoice.js": SCRIPT}, True)
