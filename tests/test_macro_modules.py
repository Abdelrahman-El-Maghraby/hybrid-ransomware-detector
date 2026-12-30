"""The source and the compiled part of a macro have limits, and the scan says what it could not read (CR-115).

Every macro here is a harmless text that is only scanned."""

import io
import math
import random
import struct
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

import RansomwareScanner as RS
from detectors import macro_analysis, macro_modules
from detectors.cfb_writer import write_cfb
from tests import vba_builder
from tests.test_scanner_integration import _config, _indicators

pytestmark = pytest.mark.skipif(not macro_analysis.OLEVBA_AVAILABLE, reason="needs oletools")

SOURCE = 'Sub AutoOpen()\nShell "calc.exe"\nEnd Sub\n'
PLAIN = "Sub Total()\nRange(\"A1\").Value = 3\nEnd Sub\n"
REPEAT = b"\x03\xb0\x02\x61\xfc\x0f"          # six bytes that unpack to a block of 4,096
FALSE = vba_builder.packed(b'Attribute VB_Name = "M1"\r\n')         # a source that says nothing
LINES = b"\x00\x00"
STARTS = struct.pack("<HH", 0xB6, 8) + b"calc.exe"            # a compiled line with a text that no source shows


def _compiled(lines, words=0, magic=0xCAFE, code=b""):
    """The compiled part of a module: `lines` lines, all of them the same `words` empty instructions."""
    code = code or LINES * words
    table = struct.pack("<LHHL", 0, len(code) if code else words * 2, 0, 0) * lines
    return bytes(0x3C) + struct.pack("<HHH", magic, 0, lines) + table + bytes(10) + code + bytes(150)


def _document(change=lambda streams: None, modules=None, make=None):
    """A Word document with these macro modules, after `change` was made to the streams of its project."""
    def write(tree):
        tree["VBA"]["_VBA_PROJECT"] = b"\xcc\x61\xb2\x00\x00\x00\x00" + bytes(163)
        change(tree)
        return write_cfb(tree)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(vba_builder, "write_cfb", write)
        return (make or vba_builder.office_file)(modules or {"M1": SOURCE}, "word")


@pytest.fixture
def scan(tmp_path):
    def run(data, name="a.docm"):
        (tmp_path / name).write_bytes(data)
        return RS.RansomwareScanner(_config(tmp_path)).scan_file(str(tmp_path / name))
    return run


def _reasons(result):
    return [str(reason) for reason in result["incomplete_reasons"] if "'macro'" in str(reason)]


def _module(edit, name="M1"):
    def change(tree):
        tree["VBA"][name] = edit(tree["VBA"][name])
    return change


def _all(*changes):
    def change(tree):
        for one in changes:
            one(tree)
    return change


def _without(name):
    return lambda tree: (tree if name in tree else tree["VBA"]).pop(name)


def _other_name(tree):
    tree["VBA"]["M2"] = tree["VBA"].pop("M1")


def _version(number):
    def change(tree):
        tree["VBA"]["_VBA_PROJECT"] = b"\xcc\x61" + struct.pack("<H", number) + tree["VBA"]["_VBA_PROJECT"][4:]
    return change


def _old_mac(data):
    """The compiled part of a document of an old Mac: the two bytes of each number are turned around."""
    return bytes(2) + b"\x00\x01" + bytes(0x38) + struct.pack(">HHH", 0xCAFE, 0, 0) + bytes(150) + data


def _with_text(text, gap):
    """A compiled part that holds a text which looks like the begin of a source."""
    return _module(lambda data: _compiled(1, 40) + b"\x01\x00" + bytes(gap) + text + bytes(9) + data)


READ = {
    "as it is": lambda tree: None,
    "the list of modules is junk": lambda tree: tree["VBA"].update(dir=b"\x55" * 300),
    "the list of modules is cut": lambda tree: tree["VBA"].update(dir=tree["VBA"]["dir"][:40]),
    "no list of modules": _without("dir"),
    "no list of names": _without("PROJECT"),
    "no version": _without("_VBA_PROJECT"),
    "a module that is not on the list": _other_name,
    "a folder in small letters": lambda tree: tree.update(vba=tree.pop("VBA")),
    "a compiled part": _module(lambda data: _compiled(3, 4) + data),
    "an empty compiled part": _module(lambda data: _compiled(0, 0) + data),
    "a compiled part of an old Mac": _module(_old_mac),
    "a compiled part of an old Office": _all(_module(lambda data: bytes(200) + data), _version(0x5E)),
    "a compiled part with a word of the source": _with_text(b"\0Attribut fehlt", 14),
    "a compiled part with this word elsewhere": _with_text(b"\0Attribut fehlt", 50),
}


@pytest.mark.parametrize("form", READ)
def test_a_project_that_is_read_to_the_end_is_complete(scan, form):
    result = scan(_document(READ[form]))
    assert result["risk_score"] >= 80 and not _reasons(result)


HIDDEN = {
    "junk": _module(lambda data: b"\x55" * 300),
    "missing": _without("M1"),
    "cut": _module(lambda data: data[:30]),
    "another first byte": _module(lambda data: b"\x02" + data[1:]),
    "damaged in the middle": _module(lambda data: data[:12] + b"\xff" * 6 + data[18:]),
    "emptied": _module(lambda data: vba_builder.packed(b"")),
    "only the compiled part": _module(lambda data: _compiled(3, 4)),
}


@pytest.mark.parametrize("form", HIDDEN)
def test_a_module_without_a_source_is_not_called_clean(scan, form):
    result = scan(_document(HIDDEN[form]))
    assert result["scan_status"] == "partial" and len(_reasons(result)) == 1


HALF = {
    "a compiled part that says nothing": _module(lambda data: b"\x16\x01" * 400 + data),
    "a compiled part with another mark": _module(lambda data: _compiled(3, 4, magic=0xCAFF) + data),
    "a line that nobody can read": _module(lambda data: _compiled(1, code=b"\x63\x01") + data),
    "names with another mark": _all(_module(lambda data: _compiled(3, 4) + data),
                                    lambda tree: tree["VBA"].update(_VBA_PROJECT=b"\xcd" + tree["VBA"]["_VBA_PROJECT"][1:])),
    "lines that are not there": _module(lambda data: _compiled(65535, 0)[:200] + data),
    "a second source behind it": _module(lambda data: data + vba_builder.packed(b"Attribute VB_Name = \"M1\"\r\n")),
    "another folder": lambda tree: tree.update(VBA2=tree.pop("VBA")),
}


@pytest.mark.parametrize("form", HALF)
def test_a_macro_is_found_and_the_rest_is_said(scan, form):
    result = scan(_document(HALF[form]))
    assert result["risk_score"] >= 80
    assert result["scan_status"] == "partial" and len(_reasons(result)) == 1


def test_an_ordinary_macro_with_a_compiled_part_has_no_finding(scan):
    result = scan(_document(_module(lambda data: _compiled(3, 4) + data), {"M1": PLAIN}))
    assert result["risk_score"] < 25 and not _reasons(result)


# ----------------------------------------------------------- small documents that grow
def _soon(scan, data, name="a.docm", seconds=20):
    begin = time.perf_counter()
    result = scan(data, name)
    assert time.perf_counter() - begin < seconds
    assert result["scan_status"] == "partial" and _reasons(result)
    return result


def test_a_source_that_grows_without_end(scan):
    grown = _module(lambda data: data + REPEAT * 20_000, "Big")
    result = _soon(scan, _document(grown, {"Big": PLAIN, "M1": SOURCE}))
    assert result["risk_score"] >= 80                           # the small module beside it is read


def test_a_compiled_part_that_grows_without_end(scan):
    grown = _module(lambda data: _compiled(600, 30_000) + data)
    assert _soon(scan, _document(grown))["risk_score"] >= 80


def _crowd(tree):
    tree["Data"] = b"\x11" * (1 << 20)
    tree.update({f"S{n:03d}": b"x" * 5000 for n in range(400)})


def _shared(raw):
    """The same old document, but its 400 entries all name the same megabyte."""
    raw = bytearray(raw)
    entries = [at for at in range(0, len(raw), 128) if raw[at + 66] == 2 and raw[at + 1] == 0]
    shared = next(at for at in entries if raw[at:at + 8] == "Data".encode("utf-16-le"))
    for at in entries:
        if raw[at] == ord("S"):
            raw[at + 116:at + 128] = raw[shared + 116:shared + 128]
    return bytes(raw)


def test_entries_that_share_their_bytes_are_not_read_without_end(scan):
    tree = {"WordDocument": b"\xec\xa5" + bytes(5000)}
    _crowd(tree)
    result = _soon(scan, _shared(write_cfb(tree)), "a.doc", 10)
    assert result["risk_score"] == 0 and "streams not searched" in _reasons(result)[0]


def test_a_macro_is_found_between_such_entries(scan):
    data = _shared(_document(_crowd, make=lambda modules, folder: vba_builder.project(modules)))
    assert scan(data, "a.doc")["risk_score"] >= 80


def _behind(count):
    """`count` modules that grow, and one behind them that starts a program."""
    names = [f"A{n}" for n in range(count)]
    return _all(*(_module(lambda data: data + REPEAT * 600, name) for name in names)), {
        **dict.fromkeys(names, PLAIN), "Z": SOURCE}


@pytest.mark.parametrize("count", [1, 9, 40])
def test_modules_that_grow_push_no_other_out(scan, count):
    assert _soon(scan, _document(*_behind(count)))["risk_score"] >= 80


def test_a_compiled_part_that_grows_pushes_no_other_out(scan):
    """The source of Z says nothing, but its compiled part starts a program."""
    grown = [_module(lambda data: _compiled(600, 30_000) + data, f"A{n}") for n in range(3)]
    change = _all(*grown, _module(lambda data: _compiled(1, code=STARTS) + FALSE, "Z"))
    result = _soon(scan, _document(change, {**{f"A{n}": PLAIN for n in range(3)}, "Z": PLAIN}))
    assert "vba_stomping" in _indicators(result)


def test_a_list_of_modules_that_grows_without_end(scan):
    begin = time.perf_counter()
    result = scan(_document(lambda tree: tree["VBA"].update(dir=tree["VBA"]["dir"] + REPEAT * 20_000)))
    assert time.perf_counter() - begin < 20
    assert result["risk_score"] >= 80


def test_the_small_modules_are_searched_first(tmp_path, monkeypatch):
    monkeypatch.setattr(macro_modules, "MAX_SOURCE", 6000)
    path = tmp_path / "a.docm"
    path.write_bytes(_document(modules={"A": PLAIN * 60, "B": PLAIN * 90, "C": PLAIN * 90, "Z": SOURCE}))
    result = macro_analysis.MacroAnalyzer().analyze_file(str(path))
    assert result.critical and result.error == "2 of 4 macro sources too long, only searched for some words"


def test_the_lines_of_all_long_sources_have_one_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(macro_modules, "MAX_SOURCE", 1)
    monkeypatch.setattr(macro_modules, "MAX_LINES", 50)
    path = tmp_path / "a.docm"
    path.write_bytes(_document(modules={"A": SOURCE, "B": SOURCE, "C": SOURCE}))
    result = macro_analysis.MacroAnalyzer().analyze_file(str(path))
    assert result.critical and result.vba_code_size < 60


@pytest.mark.parametrize("blocks", [0, 300, 3700])
def test_remarks_in_front_do_not_hide_the_macro(scan, blocks):
    """A document of 1 KB can hold 15 MB of remarks. What starts a program is found behind them."""
    remark = vba_builder.packed(b'Attribute VB_Name = "M1"\r\n\'' + b"a" * 4069)
    result = scan(_document(_module(lambda data: remark + REPEAT * blocks + _part("\n" + SOURCE))))
    assert result["risk_score"] >= 80
    assert result["scan_status"] == ("partial" if blocks else "complete")


def test_the_lines_with_a_telling_word():
    """Each line once, a long one only around the word, and never more than asked for."""
    lines = ["x = 1", "a = Shell(b): CreateObject c", "shelling = 2", "y" * 2000 + " Run z " + "y" * 2000, "SUB AUTOOPEN()", ""]
    found = macro_modules._telling("\n".join(lines), 10_000).split("\n")
    assert [found[0], found[2]] == [lines[1], lines[4]] and len(found) == 3
    assert "Run z" in found[1] and len(found[1]) == 500 + 3 + 500
    assert macro_modules._telling("Shell 1\n" * 50, 70) == "\n".join(["Shell 1"] * 10)
    assert macro_modules._telling("x = 1\n" * 50, 70) == ""


@pytest.mark.parametrize("kind", [1, 2], ids=["a folder", "another module"])
def test_an_entry_with_the_same_name_does_not_hide_a_module(tmp_path, kind):
    """The names of a folder are unique for Office, but nothing keeps a file from having one twice.
    Only the compiled part of the second module says what it starts."""
    raw = bytearray(_document(_module(lambda data: _compiled(1, code=STARTS) + FALSE, "M2"), {"M1": PLAIN, "M2": PLAIN},
                              lambda modules, folder: vba_builder.project(modules)))
    first, second = (raw.index(name.encode("utf-16-le") + bytes(60)) for name in ("M1", "M2"))
    raw[first + 66], raw[second:second + 4] = kind, "m1".encode("utf-16-le")
    (tmp_path / "a.doc").write_bytes(raw)
    assert macro_analysis.MacroAnalyzer().analyze_file(str(tmp_path / "a.doc")).vba_stomping


@pytest.mark.parametrize("read", [3, 0])
def test_more_modules_than_are_read(tmp_path, monkeypatch, read):
    monkeypatch.setattr(macro_modules, "MAX_MODULES", read)
    path = tmp_path / "a.docm"
    path.write_bytes(_document(modules={name: PLAIN * len(name) for name in ("A", "BB", "CCC", "DDDD", "EEEEE")}))
    assert macro_analysis.MacroAnalyzer().analyze_file(str(path)).error == f"{5 - read} of 5 macro modules not read to the end"


def test_two_modules_with_one_name_are_two(tmp_path):
    """The one of the first project is damaged, the one of the second is not."""
    path = tmp_path / "a.docm"
    path.write_bytes(_document(HIDDEN["damaged in the middle"]))
    with zipfile.ZipFile(path, "a") as zf:
        zf.writestr("word/other/vbaProject.bin", zipfile.ZipFile(io.BytesIO(_document())).read("word/vbaProject.bin"))
    result = macro_analysis.MacroAnalyzer().analyze_file(str(path))
    assert result.critical and result.error == "1 of 2 macro modules not read to the end"


@pytest.mark.parametrize("name", ["a.docm", "a.doc"])
def test_olevba_does_not_disassemble_the_document_again(tmp_path, monkeypatch, name):
    asked = []
    monkeypatch.setattr(macro_modules.pcodedmp, "processFile", lambda *args, **options: asked.append(1))
    project = _document(make=lambda modules, folder: vba_builder.project(modules))
    (tmp_path / name).write_bytes(project if name == "a.doc" else _document())
    result = macro_analysis.MacroAnalyzer().analyze_file(str(tmp_path / name))
    assert result.critical and not result.error and not asked


def test_an_error_of_the_disassembler_does_not_lose_the_macro(scan, monkeypatch):
    monkeypatch.setattr(macro_modules.pcodedmp, "pcodeDump", lambda *args, **options: 1 / 0)
    result = scan(_document(READ["a compiled part"]))
    assert result["risk_score"] >= 80 and result["scan_status"] == "partial"


# ----------------------------------------------------------- a source that breaks a rule
def _part(text, first=b"", mark=0xB000, more=0):
    """One part: `first`, seven letters in its group, and the rest as letters."""
    text = text.replace("\n", "\r\n").encode()
    part = first + text[:7 if first else 0]
    part += b"".join(b"\0" + text[at:at + 8] for at in range(7 if first else 0, len(text), 8))
    return struct.pack("<H", mark | len(part) - 1 + more) + part


BROKEN = {
    "a copy of the part before": FALSE + _part("\n" + SOURCE, first=b"\x01\x00\xf0"),
    "a last part that is cut": b"\x01" + _part("Attribute VB_Name = \"M1\"\n" + SOURCE, more=50),
    "a later part with another mark": FALSE + _part(SOURCE, mark=0xD000),
    "a part that is too long": FALSE + b"\x03\xb0\x02a\xff\x0f" + _part("\n" + SOURCE),       # 4,099 letters
    "bytes behind the last part": FALSE + _part(SOURCE) + b"\x01",
}


@pytest.mark.parametrize("form", BROKEN)
def test_a_source_that_breaks_a_rule_is_read_on(scan, form):
    """What Office does with it is not known, so the macro counts and the scan is not complete."""
    result = scan(_document(_module(lambda data: BROKEN[form])))
    assert result["risk_score"] >= 80
    assert result["scan_status"] == "partial" and len(_reasons(result)) == 1


def test_the_source_is_found_when_the_project_names_another_place(scan):
    """The project says that the source begins at 0: there is one that says nothing."""
    result = scan(_document(_module(lambda data: FALSE + bytes(9) + data)))
    assert result["risk_score"] >= 80


# ----------------------------------------------------------- the unpacker and its limits
def test_the_limit_of_one_source():
    """Blocks that grow, and blocks of nothing, which take time as well."""
    text, whole = macro_modules._unpacked(b"\x01" + REPEAT * 1000, 100_000)
    assert 100_000 <= len(text) <= 104_096 and not whole
    assert macro_modules._unpacked(b"\x01" + b"\x00\xb0\x00" * 1000 + _part("x"), 100_000) == (b"x", True)
    assert macro_modules._unpacked(b"\x01" + b"\x00\xb0\x00" * 2000 + _part("x"), 100_000) == (b"", False)


@pytest.mark.parametrize("limit, packed, allowed", [("MAX_TEXT", b"\x01" + REPEAT, 2), ("MAX_READS", FALSE.ljust(1000, b"\0"), 10)])
def test_the_limits_of_all_sources_together(monkeypatch, limit, packed, allowed):
    """olevba asks for each place that looks like a source, with all that is behind it."""
    monkeypatch.setattr(macro_modules, limit, 10_000)
    asked = 0
    with pytest.raises(macro_modules._Enough), macro_modules._limits(SimpleNamespace(ole_file=None, ole_subfiles=())):
        for asked in range(100):
            macro_modules.unpack(packed)
    assert asked == allowed


def test_what_was_packed_comes_out_again():
    draw = random.Random(20261229)
    for size in (1, 2, 17, 4095, 4096, 4097, 9000):
        for letters in (1, 3, 256):
            data = bytes(1 + draw.randrange(min(letters, 255)) for _ in range(size))
            text = macro_modules.unpack(vba_builder.packed(data))
            assert text.rstrip(b"\0") == data                   # a block that does not get smaller is filled up


@pytest.mark.parametrize("junk", [b"", b"\x01", b"\x01\x00", b"\x01\x00\x00\x00", b"\x02\x00\xb0", b"\x01\x02\xb0"])
def test_what_is_no_packed_source_is_refused(junk):
    with pytest.raises(ValueError):
        macro_modules.unpack(junk)


def test_scans_at_the_same_time_do_not_mix_their_errors(tmp_path, capfd):
    good, bad = tmp_path / "good.docm", tmp_path / "bad.docm"
    good.write_bytes(_document(_module(lambda data: _compiled(40, 200) + data)))
    bad.write_bytes(_document(_module(lambda data: _compiled(65535, 0)[:200] + data)))
    errors = sys.stderr
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda path: macro_analysis.MacroAnalyzer().analyze_file(str(path)).error, [good, bad] * 24))
    assert set(results[::2]) == {""} and set(results[1::2]) == {"1 of 1 macro modules not read to the end"}
    assert sys.stderr is errors and capfd.readouterr() == ("", "")
    assert macro_modules._work.text == macro_modules._work.reads == math.inf
