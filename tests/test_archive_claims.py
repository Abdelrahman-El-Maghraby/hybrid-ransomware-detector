"""CR-100: what an entry of an archive calls itself is only a claim, its content is what lands on the disk.

A script that is marked as a link, a folder, a device or something unknown is read like every other file. What can be
nothing but a link stays one (tests/test_archive_links.py)."""
import io
import zipfile

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from tests.archive_builder import ISO, KINDS, LINK, RAR, SEVEN, ZIP, build, marked, tar_entry, unpacked
from tests.helpers import make_pe
from tests.test_java_launch import MANIFEST, START, manifest, record
from tests.test_office_types import _macro
from tests.test_scanner_integration import _config, _indicators

SCRIPT = b"// an inert sample\r\nvar a = 'nothing';\r\n"
PROGRAMS = {"invoice.js": SCRIPT, "long.js": SCRIPT * 300, "run.bat": b"start calc.exe", "tool.cmd": b"calc",
            "page.hta": b"<p>text</p>", "setup.exe": make_pe()}
CLAIMING = [ZIP, SEVEN, RAR, ISO]


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("claims")))


@pytest.fixture(scope="module")
def document(tmp_path_factory):
    path = tmp_path_factory.mktemp("document") / "invoice.docm"
    _macro(path)
    return path.read_bytes()


def programs(path):
    with ce.ContainerExtractor().open(path) as res:
        return sorted(name.partition("!/")[2] for name in res.executable_members), res.zip_slip


@pytest.mark.parametrize("kind", CLAIMING)
def test_a_program_that_calls_itself_a_link_is_read(tmp_path, kind):
    path = marked(tmp_path / f"a.{kind}", PROGRAMS)
    assert unpacked(path) == (PROGRAMS, True)
    assert programs(path) == (sorted(PROGRAMS), False)


@pytest.mark.parametrize("kind", CLAIMING)
def test_the_mark_changes_nothing_about_the_verdict(scanner, tmp_path, document, kind):
    (tmp_path / "plain").mkdir()
    plain = scanner.scan_file(str(build(tmp_path / "plain" / f"a.{kind}", {"invoice.docm": document})))
    claimed = scanner.scan_file(str(marked(tmp_path / f"a.{kind}", {"invoice.docm": document})))
    assert plain["risk_score"] >= 80
    for key in ("risk_score", "verdict", "scan_status"):
        assert claimed[key] == plain[key], key
    assert _indicators(claimed) == _indicators(plain)


def test_the_mark_counts_whatever_system_wrote_the_entry(tmp_path):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as z:
        for system, name in ((0, "dos.js"), (3, "unix.js"), (11, "ntfs.js")):
            info = zipfile.ZipInfo(name)
            info.create_system, info.external_attr = system, LINK << 16
            z.writestr(info, SCRIPT)
    assert unpacked(path) == (dict.fromkeys(("dos.js", "unix.js", "ntfs.js"), SCRIPT), True)


@pytest.mark.parametrize("kind", CLAIMING)
def test_a_misleading_name_counts_once(scanner, tmp_path, kind):
    result = scanner.scan_file(str(marked(tmp_path / f"a.{kind}", {"invoice.pdf.exe": make_pe()})))
    names = [c["indicator"] for c in result["score_breakdown"]["contributions"]]
    assert names.count("archive_double_extension") == 1


@pytest.mark.parametrize("kind", KINDS)
def test_ordinary_links_stay_links(tmp_path, kind):
    links = {"lib/libx.so": "libx.so.1", "bin/tool": "../lib/node_modules/tool/cli.js", "run.sh": "scripts/run.sh",
             "Current": "Versions/A", "python3": "/usr/bin/python3", "C++": "c++-17", "x@2": "x@2.1",
             "setup.exe": "tools/setup.exe"}
    files = {"scripts/run.sh": b"echo\n", "tools/setup.exe": b"text"}
    path = build(tmp_path / f"a.{kind}", files, links)
    assert unpacked(path) == (files, True)
    assert "setup.exe" not in programs(path)[0]


@pytest.mark.parametrize("kind", KINDS)
def test_a_link_with_blanks_may_be_a_command_and_costs_nothing(scanner, tmp_path, kind):
    path = build(tmp_path / f"a.{kind}", {"notes.txt": b"text"}, {"Fonts": "Fonts and Colours", "X": "X Framework"})
    result = scanner.scan_file(str(path))
    assert (result["risk_score"], result["scan_status"]) == (0, "complete")


@pytest.mark.skipif(not ce.SEVENZIP_AVAILABLE, reason="py7zr not installed")
@pytest.mark.parametrize("mark", [
    pytest.param(0x10, id="a folder of Windows"), pytest.param(0x8000 | 0o040755 << 16, id="a folder of Unix"),
    pytest.param(0x8010 | 0o040755 << 16, id="a folder of both"), pytest.param(0x400, id="a reparse point"),
    pytest.param(0x410, id="a reparse folder"), pytest.param(0x8000 | 0o010644 << 16, id="a pipe"),
    pytest.param(0x8000 | 0o140644 << 16, id="a socket"), pytest.param(0x8000 | 0o020644 << 16, id="a device")])
def test_a_7z_entry_with_content_is_a_file(tmp_path, mark):
    import py7zr
    path = tmp_path / "a.7z"
    with py7zr.SevenZipFile(path, "w") as z:
        z.writestr(b"text", "notes.txt")
        z.writestr(SCRIPT, "invoice.js")
        z.header.files_info.files[-1]["attributes"] = mark
    assert unpacked(path) == ({"notes.txt": b"text", "invoice.js": SCRIPT}, True)
    assert programs(path) == (["invoice.js"], False)


@pytest.mark.skipif(not ce.SEVENZIP_AVAILABLE, reason="py7zr not installed")
def test_a_real_folder_of_a_7z_is_no_file(tmp_path):
    import py7zr
    (tmp_path / "empty").mkdir()
    with py7zr.SevenZipFile(tmp_path / "a.7z", "w") as z:
        z.write(tmp_path / "empty", "empty")
        z.writestr(b"text", "notes.txt")
    assert unpacked(tmp_path / "a.7z") == ({"notes.txt": b"text"}, True)


@pytest.mark.parametrize("kind, complete", [
    pytest.param(b"Q", True, id="unknown"), pytest.param(b"7", True, id="continuous"), pytest.param(b"\0", True, id="old"),
    pytest.param(b"3", False, id="device"), pytest.param(b"6", False, id="pipe")])
def test_a_tar_entry_with_content_is_a_file(tmp_path, kind, complete):
    path = tmp_path / "a.tar"
    path.write_bytes(tar_entry(b"notes.txt", b"text") + tar_entry(b"invoice.js", SCRIPT, kind) + bytes(1024))
    files, everything = unpacked(path)
    assert (files["notes.txt"], files["invoice.js"], everything) == (b"text", SCRIPT, complete)
    assert programs(path) == (["invoice.js"], False)


@pytest.mark.parametrize("kind", [pytest.param(b"2", id="link"), pytest.param(b"5", id="folder")])
def test_content_behind_a_tar_entry_that_has_none_is_said(tmp_path, kind):
    """No program that was tried writes it. The scan says that something was left out."""
    path = tmp_path / "a.tar"
    path.write_bytes(tar_entry(b"notes.txt", b"text") + tar_entry(b"invoice.js", SCRIPT, kind, b"notes.txt") + bytes(1024))
    files, complete = unpacked(path)
    assert files["notes.txt"] == b"text" and not complete


def test_the_class_that_starts_a_jar_is_read_even_if_it_calls_itself_a_link(scanner, tmp_path):
    results = []
    for name, mode in (("plain.jar", 0o100644), ("claimed.jar", LINK)):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for member, raw in ((MANIFEST, manifest(START)), ("demo/Example.class", record())):
                info = zipfile.ZipInfo(member)
                info.create_system, info.external_attr = 3, mode << 16
                z.writestr(info, raw)
        (tmp_path / name).write_bytes(out.getvalue())
        results.append(scanner.scan_file(str(tmp_path / name)))
    plain, claimed = results
    assert plain["risk_score"] >= 25
    assert (claimed["risk_score"], claimed["scan_status"]) == (plain["risk_score"], plain["scan_status"])
    assert _indicators(claimed) == _indicators(plain)
