"""B4: an OLE stream is never read past the size of its file (detectors/ole_limits)."""

import struct

import pytest

olefile = pytest.importorskip("olefile")

import detectors  # noqa: E402,F401  (installs the bound)
from detectors.cfb_writer import write_cfb  # noqa: E402
from detectors.macro_analysis import OLEVBA_AVAILABLE, MacroAnalyzer  # noqa: E402

CONTENT = bytes(range(256)) * 20                   # 5,120 bytes: a regular-FAT stream


def _with_declared_size(size: int, loop: bool, name: str = "Data") -> bytes:
    """A one-stream compound file whose stream claims `size` bytes; with `loop`
    its FAT chain points its first sector back at itself."""
    data = bytearray(write_cfb({name: CONTENT}))
    sector = 1 << struct.unpack_from("<H", data, 30)[0]
    dir_start = struct.unpack_from("<I", data, 48)[0]
    fat_start = struct.unpack_from("<I", data, 76)[0]
    with olefile.OleFileIO(bytes(data)) as ole:
        sid = ole._find([name])
        start = ole.direntries[sid].isectStart
    struct.pack_into("<I", data, 512 + dir_start * sector + sid * 128 + 120, size)
    if loop:
        struct.pack_into("<I", data, 512 + fat_start * sector + 4 * start, start)
    return bytes(data)


def test_a_looping_stream_is_read_only_up_to_the_file_size():
    # Before: olefile followed the loop for the full declared 4 MiB (2.3x that at peak).
    data = _with_declared_size(4 * 1024 * 1024, loop=True)
    with olefile.OleFileIO(data) as ole:
        assert len(ole.openstream("Data").read()) <= len(data)


def test_an_inflated_size_keeps_the_real_content():
    data = _with_declared_size(4 * 1024 * 1024, loop=False)
    with olefile.OleFileIO(data) as ole:
        assert ole.openstream("Data").read() == CONTENT


def test_the_bound_is_installed_on_this_olefile():
    # the wrapper copies olefile 0.47's _open signature; another one is left alone
    assert getattr(olefile.OleFileIO._open, "aegis_bounded", False), olefile.__version__


def _read(data: bytes, name: str, original: bool = False) -> bytes:
    bound = olefile.OleFileIO._open
    if original:
        olefile.OleFileIO._open = bound.aegis_original
    try:
        with olefile.OleFileIO(data) as ole:
            return ole.openstream(name).read()
    finally:
        olefile.OleFileIO._open = bound


def _small_file_with_large_entry(size: int) -> bytes:
    """A 2,560-byte file whose 64-byte stream claims `size` bytes from FAT sector 0."""
    data = bytearray(write_cfb({"Small": b"MACROTEXT" * 7}))
    dir_start = struct.unpack_from("<I", data, 48)[0]
    with olefile.OleFileIO(bytes(data)) as ole:
        sid, root = ole._find(["Small"]), ole.root.isectStart
    struct.pack_into("<I", data, 512 + dir_start * 512 + sid * 128 + 116, root)
    struct.pack_into("<I", data, 512 + dir_start * 512 + sid * 128 + 120, size)
    return bytes(data)


@pytest.mark.parametrize("size", [0x10000, 0x7FFFFFFF])
def test_a_large_entry_in_a_small_file_reads_what_olefile_reads(size):
    """Cut to a file under the 4,096-byte cutoff, a large stream must still be read
    from the FAT, not the MiniFAT; 0x7FFFFFFF is olefile's unknown size, already
    bounded by the FAT olefile cuts to the file, and is left alone."""
    data = _small_file_with_large_entry(size)
    assert len(data) < 4096
    assert _read(data, "Small") == _read(data, "Small", original=True)
    assert len(_read(data, "Small")) == 512                 # one FAT sector, not 64 mini bytes


def test_ordinary_streams_are_unchanged():
    with olefile.OleFileIO(write_cfb({"Data": CONTENT, "Small": b"x" * 100})) as ole:
        assert ole.openstream("Data").read() == CONTENT
        assert ole.openstream("Small").read() == b"x" * 100


@pytest.mark.skipif(not OLEVBA_AVAILABLE, reason="oletools not installed")
def test_macro_analysis_reads_a_looping_stream_within_the_file_size(tmp_path, monkeypatch):
    sizes = []
    original = olefile.OleFileIO._open

    def spy(self, start, size=None, *args, **kwargs):
        stream = original(self, start, size, *args, **kwargs)
        sizes.append(stream.size)
        return stream

    monkeypatch.setattr(olefile.OleFileIO, "_open", spy)
    path = tmp_path / "f.doc"
    path.write_bytes(_with_declared_size(4 * 1024 * 1024, loop=True))
    result = MacroAnalyzer().analyze_file(str(path))
    assert result.error == "" and not result.has_macros
    assert sizes and max(sizes) <= path.stat().st_size


# ------------------------------------------------- how the entries of a document hang together (CR-116)
def _entries(raw: bytes):
    """{name: place of the entry} of a file of write_cfb, whose directory is one piece."""
    sector = 1 << struct.unpack_from("<H", raw, 30)[0]
    at, found = 512 + struct.unpack_from("<I", raw, 48)[0] * sector, {}
    while at < len(raw) and raw[at + 66]:
        found[raw[at:at + struct.unpack_from("<H", raw, at + 64)[0] - 2].decode("utf-16-le")] = at
        at += 128
    return found


def _chain(tree, count: int = 3000) -> bytes:
    """Each of `count` empty entries is the right neighbour of the one before; the others hang behind the last."""
    return write_cfb({**tree, **{f"N{n:04d}": b"" for n in range(count)}})


def _to_the_left(tree) -> bytes:
    raw = bytearray(_chain(tree))
    for at in _entries(raw).values():
        raw[at + 68:at + 76] = raw[at + 72:at + 76] + raw[at + 68:at + 72]
    return bytes(raw)


def _folders(tree) -> bytes:
    """The same entries as folders, each one in the one before."""
    raw, none = bytearray(_chain(tree)), b"\xff" * 4
    entries = _entries(raw)
    root, places = entries["Root Entry"], [at for name, at in entries.items() if name[0] == "N"]
    raw[places[0] + 72:places[0] + 76] = raw[places[-1] + 72:places[-1] + 76]        # behind it hang the others
    for at, below in zip(places, places[1:] + [None]):
        raw[at + 66] = 1
        raw[at + 76:at + 80] = none if below is None else struct.pack("<I", (below - root) // 128)
        if at != places[0]:
            raw[at + 72:at + 76] = none
    return bytes(raw)


def _loop(tree) -> bytes:
    """The last of the entries names the first one as its neighbour, on the side where nothing hangs."""
    raw = bytearray(_chain(tree, 50))
    places = _entries(raw)
    raw[places["N0049"] + 68:places["N0049"] + 72] = struct.pack("<I", (places["N0000"] - places["Root Entry"]) // 128)
    return bytes(raw)


SHAPES = {"to the right": _chain, "to the left": _to_the_left, "folders in folders": _folders, "in a circle": _loop}


@pytest.fixture
def scan(tmp_path):
    import RansomwareScanner as RS
    from tests.test_scanner_integration import _config

    def run(data, name):
        (tmp_path / name).write_bytes(data)
        return RS.RansomwareScanner(_config(tmp_path)).scan_file(str(tmp_path / name))
    return run


@pytest.mark.skipif(not OLEVBA_AVAILABLE, reason="oletools not installed")
@pytest.mark.parametrize("shape", SHAPES)
def test_a_macro_is_found_beside_thousands_of_entries(scan, monkeypatch, shape):
    from tests import vba_builder
    monkeypatch.setattr(vba_builder, "write_cfb", SHAPES[shape])
    data = vba_builder.project({"M1": 'Sub AutoOpen()\nShell "calc.exe"\nEnd Sub\n'})
    result = scan(data, "a.doc")
    assert result["risk_score"] >= 80 and result["scan_status"] == "complete", result["incomplete_reasons"]


@pytest.mark.parametrize("shape", SHAPES)
def test_a_mail_with_thousands_of_entries_is_read(scan, shape):
    from tests.msg_builder import msg_tree
    tree = msg_tree(subject="Invoice", attachments=(("invoice.pdf.exe", b"MZ" + bytes(600)),))
    result, plain = scan(SHAPES[shape](tree), "a.msg"), scan(write_cfb(tree), "b.msg")
    assert plain["risk_score"] >= 25
    assert (result["risk_score"], result["scan_status"]) == (plain["risk_score"], plain["scan_status"])


def test_the_entries_are_the_same_as_olefiles_own():
    """Random trees, also with numbers that lead nowhere or to an entry that hangs somewhere already."""
    import random
    draw, kind = random.Random(116), olefile.olefile.OleDirectoryEntry
    new = kind.build_storage_tree

    def listed(raw):
        with olefile.OleFileIO(raw) as ole:
            return ole.listdir(True, True), [[kid.sid for kid in entry.kids] for entry in ole.direntries if entry]
    names = [f"N{n:02d}" for n in range(24)]
    for damaged in [False] * 150 + [True] * 50:
        raw = bytearray(write_cfb(dict.fromkeys(names, b"x")))
        places, numbers = _entries(raw), list(range(1, 25))
        folders = draw.sample(names, 5)

        def tree(chosen):
            """A random tree of these entries; the ones of a folder come from the end of the list."""
            if not chosen:
                return 0xFFFFFFFF
            middle = draw.randrange(len(chosen))
            at = places[names[chosen[middle] - 1]]
            below = chosen[middle + 1:] if names[chosen[middle] - 1] in folders else []
            right = [] if below else chosen[middle + 1:]
            raw[at + 66] = 1 if below else 2
            struct.pack_into("<III", raw, at + 68, tree(chosen[:middle]), tree(right), tree(below))
            return chosen[middle]
        struct.pack_into("<I", raw, places["Root Entry"] + 76, tree(numbers))
        if damaged:                                         # one more way to an entry, or to none
            struct.pack_into("<I", raw, places[draw.choice(names)] + draw.choice((68, 72)), draw.choice((3, 99, 0, 24)))
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(kind, "build_storage_tree", new.aegis_original)
            before = listed(bytes(raw))
        now = listed(bytes(raw))
        # an entry with two ways to it can hang in the other folder, but none is lost (0 is the root, no entry of a folder)
        assert now == before or damaged and sorted(sum(now[1], [])) == sorted(sum(before[1], []))[0 in sum(before[1], []):]
