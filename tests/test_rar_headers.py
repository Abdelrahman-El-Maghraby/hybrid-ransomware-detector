"""CR-101, CR-106: every file that a RAR archive holds is looked at, however odd the blocks around it are.

The library alone gives up at the first block that it does not like, shows only the last of two files with one name and
says nothing about hidden streams or old versions, while WinRAR (by the source of UnRAR) or 7-Zip write those files."""
import random
import struct
import time
import zlib
from pathlib import Path

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from detectors import archive_rar
from detectors.container_extractor import ContainerExtractor
from tests.archive_builder import unpacked
from tests.rar_builder import build_volumes, split, whole
from tests.rar_forms import (
    MAIN,
    NEW,
    OLD,
    SERVICE,
    new_archive,
    new_block,
    new_file,
    new_stream,
    number,
    old_archive,
    old_block,
    old_file,
    old_stream,
    oldest_stream,
    quick_archive,
    record,
)
from tests.test_office_types import _macro
from tests.test_scanner_integration import _config, _indicators

pytestmark = pytest.mark.skipif(not ce.RAR_AVAILABLE, reason="rarfile not installed")
needs_tool = pytest.mark.skipif(not ce.rar_tool_available() or bool(ce.rar_codec_problem()) and ce.rar_decrypts(),
                                reason="nothing unpacks RAR")

TEXT, SCRIPT = b"plain text\r\n" * 9, b"// an inert sample\r\nvar a = 'nothing';\r\n" * 9
ZONE = b"[ZoneTransfer]\r\nZoneId=3\r\n"
AWAY = ":..\\..\\..\\Startup\\note.js"
N_TEXT, N_SCRIPT, O_TEXT, O_SCRIPT = (new_file("a.txt", TEXT), new_file("note.js", SCRIPT),
                                      old_file("a.txt", TEXT), old_file("note.js", SCRIPT))
FAMILIES = [pytest.param(new_archive, new_file, new_stream, id="RAR 5"),
            pytest.param(old_archive, old_file, old_stream, id="RAR 4"),
            pytest.param(old_archive, old_file, oldest_stream, id="RAR 2")]


def unpack(tmp_path, raw, name="sample.rar"):
    path = tmp_path / name
    path.write_bytes(raw)
    return unpacked(path)


# ---------- one odd block does not hide what stands beside it
@pytest.mark.parametrize("raw, complete", [
    pytest.param(new_archive(new_file("a.txt", TEXT, crc=1), N_SCRIPT), False, id="5 the neighbour's header is damaged"),
    pytest.param(old_archive(old_file("a.txt", TEXT, crc=1), O_SCRIPT), False, id="4 the neighbour's header is damaged"),
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, crc=1)), False, id="5 its own header is damaged"),
    pytest.param(old_archive(O_TEXT, old_file("note.js", SCRIPT, crc=1)), False, id="4 its own header is damaged"),
    pytest.param(new_archive(new_file("note.js", SCRIPT, crc=1)), False, id="5 the only header is damaged"),
    pytest.param(new_archive(N_TEXT, new_block(9, 0, b"", b"junk"), N_SCRIPT), True, id="5 a block of an unknown kind"),
    pytest.param(new_archive(new_block(9, 0, b"x"), N_TEXT, N_SCRIPT), True, id="5 the same as the first block"),
    pytest.param(new_archive(new_file("CMT", b"\xff\xfe\xfd", kind=SERVICE), N_SCRIPT), True, id="5 a comment without UTF-8"),
    pytest.param(new_archive(new_file("a.txt", TEXT, extra=record(1, b"\0")), N_SCRIPT), False, id="5 a record too short"),
    pytest.param(new_archive(new_file("a.txt", TEXT, extra=number(90) + b"\3xx"), N_SCRIPT), True, id="5 a record too long"),
    pytest.param(old_archive(O_TEXT, old_file("note.js", SCRIPT, tail=bytes(9))), True, id="4 a header with a longer end"),
    pytest.param(old_archive(old_file("a.txt", TEXT, flags=0x400), O_SCRIPT), None, id="4 a key without its salt"),
    pytest.param(old_archive(old_block(0x75, 0x8000, struct.pack("<I", len(O_SCRIPT)) + bytes(6)), O_SCRIPT), None,
                 id="4 a comment that covers the file"),
    pytest.param(old_archive(O_SCRIPT, O_TEXT, main=old_block(0x73, 0x8000, struct.pack("<I", len(O_SCRIPT)) + bytes(2))),
                 None, id="4 a first block that covers the file"),
    pytest.param(old_archive(O_TEXT, old_block(0x78, 0, struct.pack("<I", 40) + bytes(10)) + b"\xff" * 40, O_SCRIPT),
                 None, id="4 recovery data without their mark"),
])
def test_an_odd_block_does_not_hide_a_file(tmp_path, raw, complete):
    files, everything = unpack(tmp_path, raw)
    assert files["note.js"] == SCRIPT
    assert complete is None or everything is complete


@pytest.mark.parametrize("raw, name", [
    pytest.param(new_archive(new_file("note.js", SCRIPT, fields=12, real=0)), "note.js", id="5 its size is unknown"),
    pytest.param(new_archive(new_file("note.js", SCRIPT, real=len(SCRIPT) + 99)), "note.js", id="5 it says more than it has"),
    pytest.param(old_archive(old_file("note.js", SCRIPT, real=len(SCRIPT) + 99)), "note.js", id="4 it says more than it has"),
    pytest.param(new_archive(new_file("note.js", SCRIPT, dcrc=1)), "note.js", id="5 its checksum is wrong"),
    pytest.param(old_archive(old_file(b"\xe9tude.js", SCRIPT)), "\u00e9tude.js", id="4 a letter of another code page"),
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, extra=record(5, b"\5\0\5a.txt"))), "note.js",
                 id="5 a copy with content of its own"),
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, extra=record(5, b"\6\0\5a.txt"))), "note.js",
                 id="5 a link of an unknown kind"),
])
def test_a_file_is_unpacked_whatever_it_says_about_itself(tmp_path, raw, name):
    assert SCRIPT in [content for shown, content in unpack(tmp_path, raw)[0].items() if shown == name]


def test_two_files_of_one_name_are_both_unpacked(tmp_path):
    (tmp_path / "s.rar").write_bytes(new_archive(N_SCRIPT, new_file("note.js", TEXT)))
    with ContainerExtractor().open(tmp_path / "s.rar") as res:
        assert [Path(m.path).read_bytes() for m in res.members] == [SCRIPT, TEXT] and not res.unreadable_members


def test_the_files_of_a_set_come_out_whole_although_one_block_is_damaged(tmp_path):
    big = split("big.bin", b"B" * 3000, 2)
    first, second = build_volumes(tmp_path, "set", [[whole("a.txt", b"hello"), big[0]], [big[1], whole("b.txt", b"bee")]])
    raw = bytearray(second.read_bytes())
    raw[raw.index(b"b.txt") - 20] ^= 1
    second.write_bytes(raw)
    with ContainerExtractor().open(first) as res:
        assert {m.name.partition("!/")[2]: Path(m.path).read_bytes() for m in res.members if m.extracted} == {
            "a.txt": b"hello", "big.bin": b"B" * 3000, "b.txt": b"bee"}


# ---------- marks of volumes in an archive that is whole
VOLUME_5, VOLUME_4 = new_block(MAIN, 0, number(1)), old_block(0x73, 0x111, bytes(6))


@pytest.mark.parametrize("raw", [
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, flags=16)), id="5 it goes on"),
    pytest.param(old_archive(O_TEXT, old_file("note.js", SCRIPT, flags=2)), id="4 it goes on"),
    pytest.param(new_archive(new_file("note.js", SCRIPT, flags=16), N_TEXT), id="5 it goes on, first of two"),
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, flags=8)), id="5 it began before"),
    pytest.param(old_archive(O_TEXT, old_file("note.js", SCRIPT, flags=1)), id="4 it began before"),
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, flags=24)), id="5 both"),
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, flags=16), main=VOLUME_5, end=1), id="5 a first volume"),
    pytest.param(old_archive(O_TEXT, old_file("note.js", SCRIPT, flags=2), main=VOLUME_4, end=0x4001), id="4 a first volume"),
    pytest.param(new_archive(new_file("note.js", SCRIPT, flags=8), main=new_block(MAIN, 0, b"\3\1")), id="5 a later volume"),
    pytest.param(old_archive(old_file("note.js", SCRIPT, flags=1), O_TEXT, main=VOLUME_4), id="4 a later volume"),
    pytest.param(new_archive(new_file("note.js", SCRIPT[:99], flags=16, real=len(SCRIPT)),
                             new_file("note.js", SCRIPT[99:], flags=8, real=len(SCRIPT), check=zlib.crc32(SCRIPT)), N_TEXT),
                 id="5 both parts in one archive"),
])
def test_what_is_here_of_an_unfinished_file_is_looked_at(tmp_path, raw):
    files, everything = unpack(tmp_path, raw)
    assert files["note.js"] == SCRIPT
    assert not everything or raw.count(b"note.js") == 2


def test_the_end_of_a_file_is_not_taken_for_a_file(tmp_path):
    """An ordinary later volume by itself: the content behind the name is the middle of something."""
    raw = new_archive(new_file("a.exe", TEXT, flags=8, check=1), N_SCRIPT, main=new_block(MAIN, 0, b"\3\1"))
    assert unpack(tmp_path, raw, "set.part2.rar") == ({"a.exe": None, "note.js": SCRIPT}, False)


# One block of 2,048 bytes ("000", "001" and so on) as RAR 5 packed it, and the same without the mark of the last block
LAST = bytes.fromhex("c4aa34443424fa32eb47fac44d7dbde60580820a8cc1032a95ca229b501a93dd40fc00400200d4600436ed15f9b754832a"
                     "644ecd7c1fe0")
PACKED = (b"\x84\xea" + LAST[2:]) * 299 + LAST
LINES = b"".join(b"%03d\n" % n for n in range(512)) * 300


@needs_tool
@pytest.mark.parametrize("data, says, main, least, complete", [
    pytest.param(PACKED, dict(fields=12, real=0), None, 1 << 18, None, id="its size is unknown"),
    pytest.param(PACKED[:9000], dict(flags=16), None, 1 << 18, False, id="its beginning"),
    pytest.param(PACKED, dict(flags=8), new_block(MAIN, 0, b"\3\1"), len(LINES), False, id="whole in a later volume"),
    pytest.param(PACKED[9009:], dict(flags=8), new_block(MAIN, 0, b"\3\1"), None, False, id="its end in a later volume"),
])
def test_packed_files_without_a_size_or_an_end_are_unpacked_too(tmp_path, data, says, main, least, complete):
    file = new_file("n.txt", data, **{"method": 0x180, "check": zlib.crc32(LINES), "real": len(LINES), **says})
    files, everything = unpack(tmp_path, new_archive(file, main=main))
    # unar alone keeps back the end of a file whose size it is not told, and that is not called complete.
    assert everything is (files["n.txt"] == LINES if complete is None else complete)
    assert files["n.txt"] is None if least is None else (
        LINES.startswith(files["n.txt"]) and least <= len(files["n.txt"]) <= len(LINES))


@pytest.mark.skipif(not ce.trusted_which("bsdtar"), reason="bsdtar not installed")
@pytest.mark.parametrize("beside", ["nothing", "a 7-Zip without the codec"])
def test_the_program_that_every_mac_has_unpacks_packed_files(tmp_path, monkeypatch, beside):
    """rarfile's own command gives "--" where bsdtar expects the archive: not one packed file was read with it."""
    if beside != "nothing" and not ce.sevenzip_tool():
        pytest.skip("7-Zip not installed")
    library = ce._rarfile
    for name in ("UNRAR_TOOL", "UNAR_TOOL", *(["SEVENZIP_TOOL", "SEVENZIP2_TOOL"] if beside == "nothing" else [])):
        monkeypatch.setattr(library, name, "there-is-no-such-program")
    monkeypatch.setattr(library, "CURRENT_SETUP", None)
    monkeypatch.setattr(ce, "_WINDOWS_RAR_TOOLS", ())
    monkeypatch.setattr(ce, "sevenzip_lacks_rar_codec", lambda output: True)
    monkeypatch.setattr(ce, "_rar_tool_state", None)
    monkeypatch.setattr(ce, "_rar_codec_state", None)
    how = {"method": 0x180, "check": zlib.crc32(LINES), "real": len(LINES)}
    names = ["n[1].txt", "-x.txt", "a*b?.txt", "back\\slash.txt", "n1.txt"]
    files, everything = unpack(tmp_path, new_archive(*[new_file(name, PACKED, **how) for name in names]))
    assert len(files) == 5 and set(files.values()) == {LINES} and everything
    with ContainerExtractor().open(Path(__file__).parent / "data" / "rar" / "rar5-psw.rar") as res:
        assert {m.skipped_reason for m in res.members} == {
            ce.BSDTAR_NO_PASSWORDS if beside == "nothing" else ce.RAR_NO_CODEC}


# ---------- streams of Windows, old versions and the list for quick opening
@pytest.mark.parametrize("archive, file, stream", FAMILIES)
def test_a_file_in_a_stream_is_unpacked(tmp_path, archive, file, stream):
    """CVE-2025-8088: a harmless document in front, the programs in streams that nobody is shown."""
    files, everything = unpack(tmp_path, archive(file("cv.txt", TEXT), stream(":note.js", SCRIPT)))
    assert files == {"cv.txt": TEXT, "cv.txt:note.js": SCRIPT} and everything
    files, _ = unpack(tmp_path, archive(file("note.js", TEXT), stream("::$DATA", SCRIPT)))
    assert SCRIPT in files.values()


@pytest.mark.parametrize("archive, file, stream", FAMILIES)
def test_a_stream_that_leaves_the_folder_is_a_traversal(tmp_path, archive, file, stream):
    path = tmp_path / "cv.rar"
    path.write_bytes(archive(file("cv.txt", TEXT), stream(AWAY, SCRIPT)))
    result = RS.RansomwareScanner(_config(tmp_path)).scan_file(str(path))
    assert "archive_zip_slip" in _indicators(result) and result["scan_status"] == "partial"


@pytest.mark.parametrize("archive, file, stream", FAMILIES)
def test_the_mark_of_the_web_is_nothing(tmp_path, archive, file, stream):
    """Windows keeps it beside every downloaded file, and WinRAR can pack it."""
    names = ["a", *(f"cv{n}.txt" for n in range(120))]
    files, everything = unpack(tmp_path, archive(*[b for name in names for b in (file(name, TEXT),
                                                                               stream(":Zone.Identifier", ZONE))]))
    assert files == {**dict.fromkeys(names, TEXT), "./a:Zone.Identifier": ZONE} and everything
    path = tmp_path / "cv.rar"
    path.write_bytes(archive(file("cv.txt", TEXT), stream(":Zone.Identifier", ZONE)))
    result = RS.RansomwareScanner(_config(tmp_path)).scan_file(str(path))
    assert (result["risk_score"], result["scan_status"]) == (0, "complete")


@pytest.mark.parametrize("raw", [
    pytest.param(new_archive(N_TEXT, new_file("note.js", SCRIPT, extra=record(4, b"\0\1"))), id="RAR 5"),
    pytest.param(old_archive(O_TEXT, old_file("note.js;1", SCRIPT, flags=0x800)), id="RAR 4")])
def test_an_old_version_of_a_file_is_unpacked(tmp_path, raw):
    """WinRAR names it only when asked for old versions, 7-Zip always."""
    assert unpack(tmp_path, raw) == ({"a.txt": TEXT, "[VER]/1/note.js": SCRIPT}, True)


@pytest.mark.parametrize("more", [{}, {"early": 5}, {"behind_end": True}])
def test_the_list_for_quick_opening_may_name_other_files(tmp_path, more):
    files, _ = unpack(tmp_path, quick_archive("note.txt", "notes.js", SCRIPT, **more))
    assert files == {"note.txt": SCRIPT, "notes.js": SCRIPT}
    assert unpack(tmp_path, quick_archive("note.js", "note.js", SCRIPT)) == ({"note.js": SCRIPT}, True)


def test_a_document_in_a_stream_alarms_as_it_does_outside(tmp_path):
    scanner, scores = RS.RansomwareScanner(_config(tmp_path)), []
    document = Path(_macro(tmp_path / "invoice.docm") or tmp_path / "invoice.docm").read_bytes()
    for name, blocks in (("in.rar", [N_TEXT, new_stream(":invoice.docm", document)]),
                         ("out.rar", [N_TEXT, new_file("invoice.docm", document)])):
        (tmp_path / name).write_bytes(new_archive(*blocks))
        scores.append(scanner.scan_file(str(tmp_path / name))["risk_score"])
    assert scores[0] == scores[1] >= 80


# ---------- nothing in a header makes the reader fail or run away
def test_any_header_is_read_without_an_error(tmp_path):
    rng, path = random.Random(8088), tmp_path / "s.rar"
    import rarfile
    for _ in range(1500):
        new = rng.random() < .5
        raw = bytearray(new_archive(N_TEXT, new_stream(":x", b"y"), N_SCRIPT) if new else old_archive(
            O_TEXT, old_stream(":x", b"y"), O_SCRIPT))
        for _ in range(rng.randint(1, 4)):
            raw[rng.randrange(len(NEW if new else OLD), len(raw))] = rng.choice((0, 1, 2, 8, 16, 127, 128, 255))
        path.write_bytes(raw[:rng.randint(len(raw) // 2, len(raw))])
        look = archive_rar.Look(path, rarfile)
        look.write(tmp_path / "copy.rar", range(len(look.found)), 1 << 20)


def test_a_number_without_an_end_takes_no_time(tmp_path):
    raw = new_archive(N_SCRIPT, bytes(4) + b"\xff" * (1 << 20))
    start = time.perf_counter()
    files, everything = unpack(tmp_path, raw)
    assert files["note.js"] == SCRIPT and not everything
    assert time.perf_counter() - start < 10                  # it was quadratic: 3 seconds for a quarter of this
