"""CR-74. Stored, inert members. No multi-volume resolution or path-based unpacking."""

import struct
import zlib
from pathlib import Path

import pytest

from detectors import container_extractor as ce
from engine.config import DEFAULT_EXTENSIONS
from tests.test_scanner_integration import scanner  # noqa: F401

PLAIN = b"rem example only\r\n"


@pytest.mark.parametrize("ext,fragment", [
    (".ace", bytes(7) + b"**ACE**" + bytes(60)),
    (".cab", b"MSCF" + bytes(64)),
    (".arj", b"\x60\xea" + bytes(64)),
], ids=["ace", "cab", "arj"])
def test_invalid_or_unsupported_containers_never_report_complete(scanner, tmp_path, ext, fragment):
    p = tmp_path / "scan" / ("broken" + ext)
    p.write_bytes(fragment)
    r = scanner.scan_file(str(p))
    assert r["scan_status"] in ("partial", "unsupported") and r["incomplete_reasons"]
    assert r["scan_results"]["archive"]["is_container"]
    assert not r["scan_results"].get("layer_errors")


def _cabinet():
    """One uncompressed member with no additional cabinets, links or paths."""
    file_record = struct.pack("<IIHHHH", len(PLAIN), 0, 0, 0x5421, 0, 0x20) + b"notice.cmd\0"
    block = struct.pack("<IHH", 0, len(PLAIN), len(PLAIN)) + PLAIN
    offset = 36 + 8 + len(file_record)
    header = struct.pack("<4s5IBB5H", b"MSCF", 0, offset + len(block), 0, 44, 0, 3, 1, 1, 1, 0, 0, 0)
    return header + struct.pack("<IHH", offset, 1, 0) + file_record + block


def test_cabinet_data_is_scanned_or_the_missing_reader_is_explicit(tmp_path):
    p = tmp_path / "test.cab"
    p.write_bytes(_cabinet())
    with ce.ContainerExtractor().open(p) as view:
        assert view.container_type == "cab"
        if not ce.sevenzip_tool():
            assert view.unreadable_members and view.missing_support
            return
        assert view.executable_members == ["test.cab!/notice.cmd"]
        assert Path(view.members[0].path).read_bytes() == PLAIN


def _arj(name=b"notes.cmd", flags=0):
    def block(header):
        return b"\x60\xea" + struct.pack("<H", len(header)) + header + struct.pack("<I", zlib.crc32(header)) + bytes(2)

    main = bytes([30, 3, 1, 0, flags, 0, 2, 0]) + bytes(22) + b"test.arj\0\0"
    member = bytes([30, 3, 1, 0, 0, 0, 0, 0]) + bytes(4)
    member += struct.pack("<IIIHHH", len(PLAIN), len(PLAIN), zlib.crc32(PLAIN), 0, 0x20, 0) + name + bytes(2)
    return block(main) + block(member) + PLAIN + b"\x60\xea\0\0"


def test_arj_member_is_scanned(tmp_path):
    p = tmp_path / "demo.arj"
    p.write_bytes(_arj())
    with ce.ContainerExtractor().open(p) as view:
        assert view.container_type == "arj"
        if not ce.sevenzip_tool():
            assert view.unreadable_members and view.missing_support
            return
        assert view.executable_members == ["demo.arj!/notes.cmd"]
        assert Path(view.members[0].path).read_bytes() == PLAIN


@pytest.mark.parametrize("ext,data", [(".arj", _arj), (".cab", _cabinet)])
def test_reader_missing_lists_the_dependency(tmp_path, monkeypatch, ext, data):
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: None)
    p = tmp_path / ("demo" + ext)
    p.write_bytes(data())
    with ce.ContainerExtractor().open(p) as view:
        assert view.missing_support and "7-Zip" in view.missing_support[0]
        assert view.unreadable_members


@pytest.mark.parametrize("ext,data", [
    (".arj", _arj(flags=4)),
    (".cab", _cabinet()[:30] + b"\x01" + _cabinet()[31:]),
], ids=["arj", "cab"])
def test_multipart_never_consults_another_file(monkeypatch, tmp_path, ext, data):
    monkeypatch.setattr(ce, "sevenzip_list", lambda *a, **kw: pytest.fail("must stop before listing"))
    p = tmp_path / ("demo" + ext)
    p.write_bytes(data)
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members
        assert "volume" in view.members[-1].skipped_reason.lower()


def test_legacy_archives_are_included_but_still_need_a_signature(tmp_path):
    for suffix in (".cab", ".arj", ".ace"):
        p = tmp_path / ("example" + suffix)
        assert suffix in DEFAULT_EXTENSIONS
        p.write_bytes(PLAIN)
        assert ce.detect_container(p) is None


def _ace(name=b"folder/example.cmd", method=0, wide=False, flags=0, data=PLAIN):
    def block(body):
        return struct.pack("<HH", ~zlib.crc32(body) & 0xffff, len(body)) + body

    main = b"\0\0\1**ACE**" + bytes([20, 20, 2]) + bytes(13)
    start = struct.pack("<BH", 3 if wide else 1, flags | (5 if wide else 1))
    lengths = struct.pack("<QQ" if wide else "<II", len(data), len(data))
    info = struct.pack("<IIIBBHHH", 0, 32, ~zlib.crc32(data) & 0xffffffff, method, 0, 0, 0, len(name))
    return block(main) + block(start + lengths + info + name) + data


@pytest.mark.parametrize("wide", [False, True])
def test_stored_ace_members_are_read_and_checked(tmp_path, wide):
    p = tmp_path / "demo.ace"
    p.write_bytes(_ace(wide=wide))
    with ce.ContainerExtractor().open(p) as view:
        assert view.container_type == "ace"
        assert view.executable_members == ["demo.ace!/folder/example.cmd"]
        assert Path(view.members[0].path).read_bytes() == PLAIN
    p.write_bytes(_ace(wide=wide)[:-1] + b"X")
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and not view.members[0].extracted


@pytest.mark.parametrize("content", [_ace(method=1), _ace(flags=0x4000), _ace()[:-4]],
                         ids=["compressed", "locked", "short"])
def test_ace_cannot_claim_full_coverage_of_unread_data(tmp_path, content):
    p = tmp_path / "demo.ace"
    p.write_bytes(content)
    with ce.ContainerExtractor().open(p) as view:
        assert view.container_type == "ace" and view.unreadable_members
        assert not any(m.extracted for m in view.members)


def test_ace_applies_limits_and_refuses_outside_paths(tmp_path):
    p = tmp_path / "demo.ace"
    p.write_bytes(_ace(name=b"../data.cmd"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.zip_slip and not any(m.extracted for m in view.members)
    p.write_bytes(_ace())
    with ce.ContainerExtractor(max_total_bytes=2).open(p) as view:
        assert view.skipped_members == 1 and not view.members


def test_suspicious_named_members_pass_through_the_regular_checks(tmp_path):
    if not ce.sevenzip_tool():
        pytest.skip("7-Zip not installed")
    p = tmp_path / "demo.arj"
    p.write_bytes(_arj(name=b"manual.pdf.cmd"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.double_extension_members and view.members[0].extracted
    with ce.ContainerExtractor(max_total_bytes=1).open(p) as view:
        assert view.skipped_members == 1 and not view.members


def test_listing_is_bounded_and_uses_a_fixed_format(tmp_path, monkeypatch):
    from detectors import macos_packages as mp
    from tests.test_macos_packages_edges import _Proc

    def listing(argv, **kwargs):
        assert "-tcab" in argv and "-spd" in argv and "--" in argv
        assert argv[1] == "l" and kwargs["cwd"] == str(tmp_path)
        return _Proc(b"Path = example.cmd\nSize = 18\n\n" * 200000)

    monkeypatch.setattr(mp.subprocess, "Popen", listing)
    with pytest.raises(mp.FormatError, match="limit"):
        mp.sevenzip_list("7zz", tmp_path / "test.cab", kind="cab", work_dir=tmp_path)


def test_truncated_or_ambiguous_listing_is_rejected(tmp_path, monkeypatch):
    """CR-101: the entries that are sound are kept: one odd entry must not hide the others."""
    from detectors import macos_packages as mp
    from tests.test_macos_packages_edges import _Proc

    good = b"Path = ok\nSize = 3\n\n"
    for data, names in ((b"Path = test\n", []), (b"Path = a\nSize = 1\nPath = b\n", ["a"]),
                        (b"Path = a\nSize = -2\n", []), (b"Path = \xff\nSize = none\n", []),
                        (b"Path = x\n\nSize = 5\n", []), (b"no listing at all\n", [])):
        for around, kept in ((b"", []), (good, ["ok"])):
            monkeypatch.setattr(mp.subprocess, "Popen", lambda *a, **kw: _Proc(around + data + b"\n" + around))
            with pytest.raises(mp.FaultyListing) as caught:
                mp.sevenzip_list("7zz", tmp_path / "test.arj", kind="arj", work_dir=tmp_path)
            assert [i.path for i in caught.value.items] == kept + names + kept


def test_a_folder_without_a_size_is_no_fault(tmp_path, monkeypatch):
    from detectors import macos_packages as mp
    from tests.test_macos_packages_edges import _Proc

    listing = b"Path = docs\nFolder = +\nSize = \n\nPath = docs/a.txt\nFolder = -\nSize = 3\n\n"
    monkeypatch.setattr(mp.subprocess, "Popen", lambda *a, **kw: _Proc(listing))
    assert [(i.path, i.size, i.is_dir) for i in mp.sevenzip_list(
        "7zz", tmp_path / "test.udf", kind="udf", work_dir=tmp_path)] == [("docs", 0, True), ("docs/a.txt", 3, False)]


def _odd_cabinet(how):
    """Two files, and one thing that is wrong with the archive that holds them."""
    files = [("a.txt", b"text"), ("run.cmd", PLAIN)]
    records = b"".join(struct.pack("<IIHHHH", 5000 if how == "file too large" and name == "run.cmd" else len(data),
                                   at, 0, 0x5421, 0, 0x20) + name.encode() + b"\0"
                       for (name, data), at in zip(files, (0, 4)))
    data = b"".join(data for _, data in files)
    offset = 36 + 8 + len(records)
    total = 1 << 30 if how == "archive too large" else offset + 8 + len(data)
    return struct.pack("<4s5IBB5H", b"MSCF", 0, total, 0, 44, 0, 3, 1, 1, len(files), 0, 0, 0) \
        + struct.pack("<IHH", offset, 1, 0) + records + struct.pack("<IHH", 0, len(data), len(data)) + data


@pytest.mark.skipif(not ce.sevenzip_tool(), reason="needs 7-Zip")
@pytest.mark.parametrize("ending,how", [("cab", ""), ("cab", "file too large"), ("cab", "archive too large"),
                                        ("arj", ""), ("arj", "no end")])
def test_a_fault_in_an_archive_does_not_hide_its_program(tmp_path, ending, how):
    """CR-101: until then an archive in which 7-Zip reported any fault was only called unreadable, though 7-Zip
    lists and writes its files."""
    p = tmp_path / f"a.{ending}"
    p.write_bytes(_odd_cabinet(how) if ending == "cab" else _arj(b"run.cmd")[:-4 if how else None])
    with ce.ContainerExtractor().open(p) as view:
        run = next(m for m in view.members if m.name.endswith("run.cmd"))
        assert Path(run.path).read_bytes() == PLAIN and run.executable and run.damaged == (how == "file too large")
        assert bool(view.unreadable_members or run.damaged) == bool(how)


def test_content_of_another_size_is_called_damaged_and_nothing_is_a_link(tmp_path, monkeypatch):
    """Until CR-101 content that did not fit the listed size was thrown away. 7-Zip writes it for a person who
    opens such an archive, so it is checked, and the member is called damaged.
    CR-100: what the list calls a link ("a") is read like a file. The reader only writes to a pipe, so nothing
    is followed."""
    from detectors import macos_packages as mp

    names = []

    class Input:
        def __init__(self, tool, archive, name, work, *, kind):
            assert kind == "cab"
            names.append(name)

        def chunks(self):
            yield b"too many bytes"

        def close(self):
            return True

    def listing(*a, **kw):
        return [mp.ListedItem("a", 1, False, True), mp.ListedItem("b", 5, False, False),
                mp.ListedItem("dir", 0, True, False)]

    monkeypatch.setattr(ce, "sevenzip_tool", lambda: "fake")
    monkeypatch.setattr(ce, "sevenzip_list", listing)
    monkeypatch.setattr(ce, "SevenZipMember", Input)
    p = tmp_path / "example.cab"
    p.write_bytes(_cabinet())
    with ce.ContainerExtractor().open(p) as view:
        assert names == ["a", "b"]
        assert [Path(m.path).read_bytes() for m in view.members] == [b"too many bytes"] * 2
        assert all(m.damaged for m in view.members)
