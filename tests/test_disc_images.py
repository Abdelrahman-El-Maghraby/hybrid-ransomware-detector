"""CR-101. Discs as no library makes them: what 7-Zip and bsdtar show of one must be checked. Made block by block
(tests/disc_builder.py), never mounted, with inert contents."""
import re
import struct
import subprocess

import pytest

import RansomwareScanner as RS
from detectors import archive_iso
from detectors import container_extractor as ce
from tests.archive_builder import unpacked
from tests.disc_builder import BLOCK, START, Item, iso, record, udf, unix, wide
from tests.test_office_types import _macro
from tests.test_scanner_integration import _config

TEXT, SCRIPT = b"text", b"rem harmless text\r\n" * 8
N = len(SCRIPT)
BOTH = {"NOTE.TXT": TEXT, "RUN.CMD": SCRIPT}
LONG = b"".join(b"line %05d\r\n" % n for n in range(900))


def _link(name="run.cmd"):
    return unix(name, 0o120777, "notes.txt")


ISO_FORMS = {
    "ordinary": (iso(lambda p: [record("NOTE.TXT;1", p + 1, 4), record("RUN.CMD;1", p, N)],
                     blocks={0: SCRIPT, 1: TEXT}), BOTH, True),
    "not in order": (iso(lambda p: [record("RUN.CMD;1", p, N), record("NOTE.TXT;1", p + 1, 4)],
                         blocks={0: SCRIPT, 1: TEXT}), BOTH, True),
    "names for Unix": (iso(lambda p: [record("NOTE.TXT;1", p + 1, 4, 0, unix("note.txt")),
                                      record("RUN.CMD;1", p, N, 0, unix("run.cmd"))],
                           blocks={0: SCRIPT, 1: TEXT}, rock=True), {"note.txt": TEXT, "run.cmd": SCRIPT}, True),
    "a link for Unix that has a content": (iso(lambda p: [record("RUN.CMD;1", p, N, 0, _link())], rock=True,
                                               blocks={0: SCRIPT}), {"run.cmd": SCRIPT}, True),
    "a link for Unix, a file for Windows": (iso(lambda p: [record("RUN.CMD;1", p, N, 0, _link())],
                                                lambda p: [record(wide("run.cmd"), p, N)], {0: SCRIPT}, True),
                                            {"run.cmd": SCRIPT}, True),
    "two files at one place, the first short": (iso(lambda p: [record("NOTE.TXT;1", p, 4), record("RUN.CMD;1", p, N)],
                                                    blocks={0: SCRIPT}), {"NOTE.TXT": SCRIPT[:4], "RUN.CMD": SCRIPT}, True),
    "two files at one place, the first empty": (iso(lambda p: [record("NOTE.TXT;1", p, 0), record("RUN.CMD;1", p, N)],
                                                    blocks={0: SCRIPT}), {"NOTE.TXT": b"", "RUN.CMD": SCRIPT}, True),
    "one short name, two for Unix": (iso(lambda p: [record("A;1", p + 1, 4, 0, unix("note.txt")),
                                                    record("A;1", p, N, 0, unix("run.cmd"))],
                                         blocks={0: SCRIPT, 1: TEXT}, rock=True),
                                     {"note.txt": TEXT, "run.cmd": SCRIPT}, True),
    "one file in two parts": (iso(lambda p: [record("RUN.CMD;1", p, BLOCK, 128), record("RUN.CMD;1", p + 3, N)],
                                  blocks={0: LONG[:BLOCK], 3: SCRIPT}), {"RUN.CMD": LONG[:BLOCK] + SCRIPT}, True),
    "a folder that is the first one": (iso(lambda p: [record("DIR", 20, BLOCK, 2), record("RUN.CMD;1", p, N)],
                                           blocks={0: SCRIPT}), {"RUN.CMD": SCRIPT}, True),
    "a folder that lies elsewhere": (iso(lambda p: [record("DEEP;1", p, 0, 0, unix("deep", 0o040755, moved=p + 1))],
                                         blocks={1: record(b"\0", 41, BLOCK, 2) + record(b"\1", 20, BLOCK, 2)
                                                 + record("RUN.CMD;1", 42, N, 0, unix("run.cmd")), 2: SCRIPT},
                                         rock=True), {"deep/run.cmd": SCRIPT}, True),
    # what is read is checked, and that systems may show something else is said
    "a record before the content": (iso(lambda p: [record("RUN.CMD;1", p, N, extended=1)],
                                        blocks={0: b"\1" * BLOCK, 1: SCRIPT}), {"RUN.CMD": SCRIPT}, False),
    "gaps in the content": (iso(lambda p: [record("RUN.CMD;1", p, 2 * BLOCK, unit=1, gap=1)],
                                blocks={0: b"a" * BLOCK, 1: b"b" * BLOCK}), {"RUN.CMD": b"a" * BLOCK + b"b" * BLOCK}, False),
    "longer than the disc": (iso(lambda p: [record("RUN.CMD;1", p + 9, 1 << 20)], blocks={9: SCRIPT}, block=50),
                             {"RUN.CMD": SCRIPT.ljust(BLOCK, b"\0")}, False),
    "a place behind the end": (iso(lambda p: [record("NOTE.TXT;1", 5000, 100), record("RUN.CMD;1", p, N)],
                                   blocks={0: SCRIPT}), {"NOTE.TXT": b"", "RUN.CMD": SCRIPT}, False),
    "a file that says it is a folder": (iso(lambda p: [record("NOTE.TXT;1", p, 4, 2), record("RUN.CMD;1", p, N)],
                                            blocks={0: SCRIPT}), {"RUN.CMD": SCRIPT}, False),
}


@pytest.mark.parametrize("form", ISO_FORMS)
def test_the_files_of_a_disc_are_read_as_systems_show_them(tmp_path, form):
    raw, files, everything = ISO_FORMS[form]
    path = tmp_path / "a.iso"
    path.write_bytes(raw)
    found = unpacked(path)
    assert ({k: v for k, v in found[0].items() if v is not None}, found[1]) == (files, everything)
    result = RS.RansomwareScanner(_config(tmp_path)).scan_file(str(path))
    assert result["risk_score"] >= 35 and (result["scan_status"] == "complete") == everything


def test_two_files_of_one_name_are_both_read(tmp_path):
    for order in ((1, 4), (0, N)), ((0, N), (1, 4)):
        path = tmp_path / "a.iso"
        path.write_bytes(iso(lambda p: [record("RUN.CMD;1", p + at, size) for at, size in order],
                             blocks={0: SCRIPT, 1: TEXT}))
        with ce.ContainerExtractor().open(path) as view:
            assert sorted(open(m.path, "rb").read() for m in view.members) == sorted((TEXT, SCRIPT))
            assert not view.unreadable_members


@pytest.mark.parametrize("records, blocks", [
    (lambda p, n: [record("INVOICE.DOCM;1", p + 20, 4), record("INVOICE.DOCM;1", p, n)], {20: TEXT}),
    (lambda p, n: [record("A.TXT;1", p, 4), record("INVOICE.DOCM;1", p, n)], {}),
    (lambda p, n: [record("INVOICE.DOCM;1", p, n, 0, _link("invoice.docm"))], {}),
], ids=["behind another of its name", "behind a short file at its place", "called a link"])
def test_a_document_that_a_disc_hides_is_judged(tmp_path, records, blocks):
    _macro(tmp_path / "a.docm")
    raw = (tmp_path / "a.docm").read_bytes()
    scanner, path = RS.RansomwareScanner(_config(tmp_path)), tmp_path / "a.iso"
    path.write_bytes(iso(lambda p: [record("INVOICE.DOCM;1", p, len(raw))], blocks={0: raw}))
    plain = scanner.scan_file(str(path))["risk_score"]
    assert plain >= 80
    path.write_bytes(iso(lambda p: records(p, len(raw)), blocks={0: raw, **blocks}, rock=True))
    assert scanner.scan_file(str(path))["risk_score"] == plain


@pytest.mark.parametrize("longer, short, counts", [
    ("report.vbsx", "REPORT.VBS", True), ("notes.txt", "NOTES.CMD", True),
    ("notes.common", "NOTES.COM", False), ("setup.script", "SETUP.SCR", False), ("report.common", "REPORT.CMD", True)])
def test_an_ending_that_old_systems_cut(tmp_path, longer, short, counts):
    path = tmp_path / "a.iso"
    path.write_bytes(iso(lambda p: [record(short + ";1", p, N, 0, unix(longer))], blocks={0: SCRIPT}, rock=True))
    with ce.ContainerExtractor().open(path) as view:
        assert bool(view.executable_members) == counts and not view.unreadable_members


def test_a_link_of_one_list_says_nothing_about_the_names_of_another(tmp_path):
    """Windows sees `out` as a folder where Unix sees a link: an ordinary disc of a folder with links."""
    folder = record(b"\0", 41, BLOCK, 2) + record(b"\1", 20, BLOCK, 2) + record(wide("note.txt"), 42, 4)
    path = tmp_path / "a.iso"
    path.write_bytes(iso(lambda p: [record("OUT;1", p, 0, 0, unix("out", 0o120777, "../elsewhere"))],
                         lambda p: [record(wide("out"), p + 1, BLOCK, 2)], {1: folder, 2: TEXT}, True))
    with ce.ContainerExtractor().open(path) as view:
        assert not view.zip_slip and any(m.name.endswith("out/note.txt") and m.extracted for m in view.members)


# ---------- UDF
ITEMS = [Item("note.txt", TEXT), Item("run.cmd", LONG, "pieces"),
         Item("dir", [Item("\u0645\u0644\u0641.js", SCRIPT, "inside"), Item("far.txt", LONG, "goes on")]),
         Item("hole.bin", b"behind a hole", "hole"), Item("gone.cmd", b"gone", mark=4), Item("empty", b"")]
FILES = {"note.txt": TEXT, "run.cmd": LONG, "dir/\u0645\u0644\u0641.js": SCRIPT, "dir/far.txt": LONG,
         "hole.bin": bytes(BLOCK) + b"behind a hole", "empty": b""}


@pytest.mark.parametrize("metadata", [0, 1, 2])
@pytest.mark.parametrize("extended", [False, True])
def test_the_files_of_a_udf_disc_are_read_without_another_program(tmp_path, monkeypatch, metadata, extended):
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: None)
    path = tmp_path / "a.iso"
    path.write_bytes(udf(ITEMS, metadata=metadata, extended=extended))
    assert unpacked(path) == (FILES, True)


@pytest.mark.skipif(not ce.sevenzip_tool(), reason="7-Zip not installed")
@pytest.mark.parametrize("metadata", [0, 1])
def test_7zip_shows_the_same_files(tmp_path, metadata):
    """That the discs of the builder are discs. (It says where a disc ends by a guess of its own, and calls some
    of these too long; its list is the same.)"""
    tool = ce.sevenzip_tool()
    version = re.search(rb"7-Zip.*? (\d+)\.\d\d", subprocess.run([tool], capture_output=True, timeout=30).stdout)
    if int(version[1]) < 20:
        pytest.skip("p7zip 17.05 also lists the deleted file and cannot read the second form")
    path = tmp_path / "a.iso"
    path.write_bytes(udf(ITEMS, metadata=metadata))
    out = subprocess.run([tool, "l", "-slt", "-ba", "-tudf", "-sccUTF-8", str(path)],
                         capture_output=True, timeout=30).stdout.decode().replace("\r\n", "\n")
    blocks = [dict(line.split(" = ", 1) for line in b.splitlines() if " = " in line) for b in out.split("\n\n")]
    assert {b["Path"].replace("\\", "/"): int(b["Size"]) for b in blocks if b.get("Folder") == "-"} \
        == {name: len(content) for name, content in FILES.items()}


def test_two_files_of_one_name_and_hidden_ones_on_a_udf_disc(tmp_path):
    path = tmp_path / "a.iso"
    path.write_bytes(udf([Item("same.txt", TEXT), Item("same.txt", LONG), Item("run.cmd", SCRIPT, mark=1)]))
    with ce.ContainerExtractor().open(path) as view:
        assert sorted(open(m.path, "rb").read() for m in view.members) == sorted((TEXT, LONG, SCRIPT))
        assert [m.name for m in view.members if m.hidden] == ["a.iso!/run.cmd"]


def _with(raw, block, at, new):
    raw = bytearray(raw)
    raw[block * BLOCK + at:block * BLOCK + at + len(new)] = new
    return bytes(raw)


def _list_block(raw):
    """The first block that holds the rest of a list of pieces."""
    return next(n for n in range(START, len(raw) // BLOCK) if raw[n * BLOCK:n * BLOCK + 4] == b"\2\1\3\0")


UDF_DAMAGE = {
    "a list that leads to itself": lambda raw, n: _with(raw, n, 20, struct.pack("<III", 8, BLOCK | 3 << 30, n - START)),
    "a list that ends too early": lambda raw, n: _with(raw, n, 20, struct.pack("<I", 0)),
    "a list that is none": lambda raw, n: _with(raw, n, 0, b"\0\0"),
}


@pytest.mark.parametrize("damage", UDF_DAMAGE)
def test_a_damaged_file_of_a_udf_disc_hides_no_other(tmp_path, damage):
    raw = udf([Item("far.txt", LONG, "goes on"), Item("run.cmd", SCRIPT)])
    path = tmp_path / "a.iso"
    path.write_bytes(UDF_DAMAGE[damage](raw, _list_block(raw)))
    files, everything = unpacked(path)
    assert files["run.cmd"] == SCRIPT and LONG.startswith(files["far.txt"]) and files["far.txt"] and not everything


def test_each_volume_that_a_udf_disc_names_is_read(tmp_path):
    """Systems look for the list of volumes at three places, and not all in the same order."""
    raw = bytearray(udf([Item("note.txt", TEXT)]))
    other = udf([Item("run.cmd", SCRIPT)], count=1200)
    # the second disc lies behind the first, and only the last sector leads to it
    raw += other
    for n in range(1200 + 32, 1200 + 36):       # its volume begins 1200 sectors later
        if raw[n * BLOCK] == 5:
            raw[n * BLOCK + 188:n * BLOCK + 192] = struct.pack("<I", 1200 + START)
    last = len(raw) - BLOCK
    raw[last + 20:last + 24] = struct.pack("<I", 1200 + 32)
    path = tmp_path / "a.iso"
    path.write_bytes(raw)
    assert unpacked(path) == ({"note.txt": TEXT, "run.cmd": SCRIPT}, True)


def test_an_unknown_kind_of_udf_is_reported(tmp_path):
    path = tmp_path / "a.iso"
    path.write_bytes(udf([Item("run.cmd", SCRIPT)], metadata=1, partition="*UDF Virtual Partition"))
    result = RS.RansomwareScanner(_config(tmp_path)).scan_file(str(path))
    assert result["scan_status"] == "partial"


# ---------- limits
def _root_at(raw, size):
    """The first folder lies at block 60 and has this size."""
    return _with(raw, 16, 156, record(b"\0", 60, size, 2))


def _sectors(records):
    out, sector = b"", record(b"\0", 60, BLOCK, 2) + record(b"\1", 60, BLOCK, 2)
    for one in records:
        if len(sector) + len(one) > BLOCK:
            out, sector = out + sector.ljust(BLOCK, b"\0"), b""
        sector += one
    return out + sector.ljust(BLOCK, b"\0")


@pytest.mark.parametrize("records", [
    [record(b"F%05d.TXT;1" % n, 20, 5) for n in range(12_000)],
    [record(b"F.TXT;1", n % 900, 5, 128) for n in range(30_000)],
    [record(b"\1", 60, BLOCK, 2)] * 30_000,
], ids=["files", "pieces of one file", "folders above"])
def test_a_crowd_of_records_comes_to_an_end_and_is_reported(tmp_path, records):
    folder = _sectors(records)
    path = tmp_path / "a.iso"
    path.write_bytes(_root_at(iso(lambda p: [], blocks={20: folder}, block=1000), len(folder)))
    disc = archive_iso.Disc(path)
    assert disc.faults and sum(map(len, disc.lists)) <= archive_iso.MANY


def test_an_enormous_folder_does_not_hide_another(tmp_path):
    empty = record(b"\0", 60, 900 * BLOCK, 2)
    rows = [record(f"D{n}", 60 + n, 900 * BLOCK, 2) for n in range(40)] + [record("GOOD", 50, BLOCK, 2)]
    good = record(b"\0", 50, BLOCK, 2) + record(b"\1", 20, BLOCK, 2) + record("RUN.CMD;1", 51, N)
    path = tmp_path / "a.iso"
    path.write_bytes(iso(lambda p: rows, blocks={10: good, 11: SCRIPT, **{20 + n: empty for n in range(40)}}, block=1000))
    assert unpacked(path)[0]["GOOD/RUN.CMD"] == SCRIPT


def test_a_name_that_goes_on_without_an_end(tmp_path):
    def goes_on(place):
        return b"CE\x1c\1" + b"".join(struct.pack("<I", n) + struct.pack(">I", n) for n in (place, 0, 28))
    path = tmp_path / "a.iso"
    path.write_bytes(iso(lambda p: [record("RUN.CMD;1", p, N, 0, goes_on(p + 1)), record("B.CMD;1", p, 4)],
                         blocks={0: SCRIPT, 1: goes_on(42), 2: goes_on(41)}, rock=True))
    files, everything = unpacked(path)
    assert files["RUN.CMD"] == SCRIPT and files["B.CMD"] == SCRIPT[:4] and not everything
