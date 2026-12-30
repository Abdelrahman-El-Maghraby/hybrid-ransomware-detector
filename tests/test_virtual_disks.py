"""CR-75, CR-124. Never mount images or follow a parent reference. A fault costs its part, not the whole disk."""

import sys
from pathlib import Path

import pytest

from detectors import container_extractor as ce
from detectors import virtual_disks
from engine.config import DEFAULT_EXTENSIONS
from tests.test_scanner_integration import scanner  # noqa: F401
from tests.virtual_disk_builder import (
    MIB,
    PLAIN,
    _checked,
    exfat,
    fat_volume,
    gpt,
    grown,
    mbr,
    ntfs,
    table,
    vhd,
    vhdx,
    widened,
)

FAT, LENGTH = fat_volume(), len(fat_volume()) // 512


def opened(tmp_path, name, raw):
    """Is the harmless script in the disk found, and was everything read?"""
    p = tmp_path / name
    p.write_bytes(raw)
    with ce.ContainerExtractor().open(p) as view:
        if not ce.sevenzip_tool() and view.missing_support:
            pytest.skip("no 7-Zip")
        found = [m for m in view.members if m.name.lower().endswith("read.cmd")]
        assert all(m.executable and Path(m.path).read_bytes() == PLAIN for m in found)
        return len(found), not view.unreadable_members


@pytest.mark.parametrize("ext,fragment", [
    (".vhd", b"not a disk" + bytes(1014) + b"conectix" + bytes(504)),
    (".vhdx", b"vhdxfile" + bytes(2048)),
], ids=["vhd", "vhdx"])
def test_disk_marker_is_an_incomplete_inspection_not_a_verdict(scanner, tmp_path, ext, fragment):
    p = tmp_path / "scan" / ("image" + ext)
    p.write_bytes(fragment)
    r = scanner.scan_file(str(p))
    assert r["scan_status"] == "partial" and r["incomplete_reasons"]
    assert not r["scan_results"].get("layer_errors")
    assert r["risk_score"] < 25
    assert ext in DEFAULT_EXTENSIONS


@pytest.mark.parametrize("name,build", [
    ("fixed.vhd", vhd), ("dynamic.vhd", lambda data: vhd(data, 3)),
    ("disk.vhdx", vhdx), ("partition.vhdx", lambda data: vhdx(mbr(data))),
])
def test_files_in_small_standalone_disks_are_checked(tmp_path, name, build):
    p = tmp_path / name
    p.write_bytes(build(fat_volume()))
    assert ce.detect_container(p) == p.suffix[1:]
    with ce.ContainerExtractor().open(p) as view:
        if not ce.sevenzip_tool():
            assert view.missing_support and view.unreadable_members
            return
        assert [m.rsplit("/", 1)[-1].lower() for m in view.executable_members] == ["read.cmd"]
        assert Path(view.members[0].path).read_bytes() == PLAIN
        assert not view.unreadable_members


@pytest.mark.parametrize("name,build", [
    ("child.vhd", lambda: vhd(bytes(512), 4)),
    ("child.vhdx", lambda: vhdx(bytes(512), has_parent=True)),
    ("dirty.vhdx", lambda: vhdx(bytes(512), dirty=True)),
    ("partial.vhdx", lambda: vhdx(bytes(512), state=7)),
    ("unknown.vhd", lambda: vhd(bytes(512))),
    ("unsupported.vhdx", lambda: vhdx(bytes(512))),
    ("broken.vhdx", lambda: vhdx(bytes(512))[:65536] + bytes(2 * 65536)),
    ("corrupt.vhd", lambda: vhd(bytes(512))[:-448] + bytes(448)),
])
def test_unsupported_disks_do_not_reach_an_external_tool(tmp_path, name, build, monkeypatch):
    p = tmp_path / name
    p.write_bytes(build())
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("unverified disk reached external reader"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.container_type == p.suffix[1:]
        assert view.unreadable_members and not any(m.extracted for m in view.members)


@pytest.mark.parametrize("name,build", [("too-big.vhd", vhd), ("too-big.vhdx", vhdx)])
def test_logical_size_checked_before_copying(tmp_path, monkeypatch, name, build):
    p = tmp_path / name
    p.write_bytes(build(fat_volume()))
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("past the byte budget"))
    with ce.ContainerExtractor(max_total_bytes=1024).open(p) as view:
        assert view.unreadable_members and not view.zip_bomb and not view.total_uncompressed
        assert "budget" in view.members[0].skipped_reason


def test_disk_reader_only_receives_a_private_filesystem_copy(tmp_path, monkeypatch):
    p = tmp_path / "standalone.vhdx"
    volume = fat_volume()
    p.write_bytes(vhdx(volume))
    seen = []

    def listing(tool, archive, *, kind, work_dir):
        assert archive != p and archive.parent != p.parent
        assert archive.read_bytes() == volume
        seen.append((kind, archive))
        return []

    monkeypatch.setattr(ce, "sevenzip_tool", lambda: "mock")
    monkeypatch.setattr(ce, "sevenzip_list", listing)
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members
    assert len(seen) == 1 and seen[0][0] == "fat"
    assert not seen[0][1].exists()


def test_name_alone_does_not_identify_a_disk(tmp_path):
    for ext in (".vhd", ".vhdx"):
        p = tmp_path / ("file" + ext)
        p.write_bytes(PLAIN)
        assert ce.detect_container(p) is None


def test_a_gpt_directory_has_a_copy_at_the_end(tmp_path, monkeypatch):
    raw = gpt(FAT)
    copy = len(raw) - 33 * 512
    front = raw[:1024] + bytes(16) + raw[1040:]
    assert opened(tmp_path, "disk.vhdx", vhdx(raw)) == (1, True)
    assert opened(tmp_path, "disk.vhdx", vhdx(front)) == (1, True)

    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("invalid GPT directory"))
    p = tmp_path / "disk.vhdx"
    p.write_bytes(vhdx(front[:copy] + bytes(16) + front[copy + 16:]))
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and not view.executable_members


def test_vhdx_validates_the_selected_headers_before_copying(tmp_path, monkeypatch):
    source = bytearray(vhdx(fat_volume()))
    source[65536 + 16] ^= 1
    source[2 * 65536 + 16] ^= 1
    p = tmp_path / "corrupt.vhdx"
    p.write_bytes(source)
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("damaged headers"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and "checksum" in view.members[0].skipped_reason


def test_virtual_disk_member_uses_the_full_pipeline(scanner, tmp_path):
    p = tmp_path / "scan" / "disk.vhd"
    p.write_bytes(vhd(fat_volume()))
    r = scanner.scan_file(str(p))
    if ce.sevenzip_tool():
        archive = r["scan_results"]["archive"]
        assert archive["deep_scanned"] == 1
        assert r["risk_score"] >= 35
    else:
        assert r["scan_status"] == "partial"


def test_the_place_of_an_empty_log_does_not_matter(tmp_path):
    source = bytearray(vhdx(FAT))
    active = source[2 * 65536:2 * 65536 + 4096]
    active[4:8] = bytes(4)
    active[72:80] = (4 * MIB).to_bytes(8, "little")
    source[2 * 65536:2 * 65536 + 4096] = _checked(active)
    assert opened(tmp_path, "disk.vhdx", source) == (1, True)


@pytest.mark.parametrize("name,raw", [("disk.vhd", vhd(FAT, 3)), ("disk.vhdx", vhdx(FAT))], ids=["vhd", "vhdx"])
def test_a_disk_without_its_last_bytes_is_still_read(tmp_path, name, raw):
    assert opened(tmp_path, name, raw[:-512]) == (1, True)


def test_two_blocks_of_a_disk_may_share_their_place(tmp_path):
    raw = bytearray(grown(FAT, 4 * MIB))
    raw[1540:1544] = raw[1536:1540]
    assert opened(tmp_path, "disk.vhd", raw) == (1, True)


def test_the_footer_at_the_end_counts(tmp_path):
    raw = bytearray(vhd(FAT, 3))
    raw[60:64], raw[64:68] = (4).to_bytes(4, "big"), bytes(4)
    raw[64:68] = (~sum(raw[:512]) & 0xffffffff).to_bytes(4, "big")
    assert opened(tmp_path, "disk.vhd", raw) == (1, False)


@pytest.mark.parametrize("volume", [FAT, mbr(FAT)], ids=["alone", "partition"])
@pytest.mark.parametrize("name,build,size", [
    ("disk.vhd", grown, 200 * MIB), ("disk.vhd", grown, 2040 * 1024 * MIB),
    ("disk.vhdx", widened, 200 * MIB), ("disk.vhdx", widened, 127 * 1024 * MIB),
])
def test_a_small_file_may_be_a_large_disk(tmp_path, name, build, size, volume):
    """Only what stands in the file is copied. Before, a disk of more than 100 MiB on paper was not read."""
    assert opened(tmp_path, name, build(volume, size)) == (1, True)


GOOD = (1, 1, LENGTH)


@pytest.mark.parametrize("complete,rows", [
    (True, [(5, 0, 0), GOOD]), (True, [(5, 1 << 31, 100), GOOD]), (True, [(0x85, 5000, 100), GOOD]),
    (False, [(7, 0xfffffff0, 100), GOOD]), (False, [(7, 10, 50), GOOD]), (False, [(0x83, 2000, 0), GOOD]),
    (True, [(1, 1, 4), GOOD]), (True, [(1, 1, 0)]), (True, [(0, 9, 9), GOOD]),
    (False, [(0xee, 1, 0xffffffff), GOOD]), (False, [GOOD, (0xee, 1, 0xffffffff)]),
], ids=str)
def test_an_odd_partition_takes_nothing_away(tmp_path, complete, rows):
    raw = table(*rows, content=FAT).ljust(2 * MIB, b"\0")
    assert opened(tmp_path, "disk.vhd", vhd(raw)) == (1, complete)
    assert opened(tmp_path, "disk.vhd", vhd(table(*rows[::-1], content=FAT).ljust(2 * MIB, b"\0"))) == (1, complete)


def test_the_drives_of_an_extended_partition_are_read(tmp_path):
    second = table((1, 1, LENGTH), content=FAT)
    raw = table((15, 1, 2 * LENGTH + 2), content=table((1, 1, LENGTH), (5, 1 + LENGTH, LENGTH + 1), content=FAT) + second)
    assert opened(tmp_path, "disk.vhd", vhd(raw)) == (2, True)


def test_a_chain_of_partition_tables_without_an_end(tmp_path):
    raw = table((5, 1, 100), GOOD, content=table((5, 0, 100), (5, 0, 100))).ljust(2 * MIB, b"\0")
    assert opened(tmp_path, "disk.vhd", vhd(raw)) == (0, False)


@pytest.mark.parametrize("change", [
    {43: b"NO NAME    XXXXXXXX"}, {510: b"\0\0"}, {0: b"\x49\0\0"}, {0: b"\xeb\xfe\0"}, {54: bytes(8), 510: b"\0\0"},
], ids=str)
@pytest.mark.parametrize("pack", [lambda v: v, mbr], ids=["alone", "partition"])
def test_a_fat_volume_as_windows_accepts_it(tmp_path, change, pack):
    """The driver asks neither for the name of the format nor for the last two bytes."""
    raw = bytearray(FAT)
    for at, new in change.items():
        raw[at:at + len(new)] = new
    assert opened(tmp_path, "disk.vhd", vhd(pack(bytes(raw)))) == (1, True)


@pytest.mark.parametrize("pack", [lambda v: v, mbr, gpt], ids=["alone", "table", "gpt"])
@pytest.mark.parametrize("volume", [
    ntfs(), ntfs()[:510] + bytes(2) + ntfs()[512:], exfat(), exfat(in_row=False),
    exfat([("a long name in front of it.txt", b"text"), ("READ.CMD", PLAIN)]),
], ids=["ntfs", "ntfs, no last bytes", "exfat", "exfat by table", "exfat, two files"])
def test_the_other_filesystems_of_windows(tmp_path, volume, pack):
    assert opened(tmp_path, "disk.vhdx", vhdx(pack(volume))) == (1, True)


def test_what_ntfs_keeps_for_itself_costs_nothing(tmp_path):
    """The log of a large volume alone would use up two thirds of the byte limit."""
    size = 40 * 1024 * MIB
    assert opened(tmp_path, "disk.vhd", grown(ntfs(size=size, log=200 * MIB), size)) == (1, True)


def _room(path):
    if sys.platform != "win32":
        return path.stat().st_blocks * 512
    import ctypes
    high = ctypes.c_ulong()
    low = ctypes.windll.kernel32.GetCompressedFileSizeW(str(path), ctypes.byref(high))
    return (high.value << 32) + (low & 0xffffffff)


@pytest.mark.parametrize("size", [MIB, 5 * 1024 * MIB])
def test_the_copy_of_a_volume_takes_only_the_room_of_its_content(tmp_path, size):
    """CR-131: on Windows the copy was filled with zeros to its size on paper, which can be 64 TB."""
    path, copy = tmp_path / "disk.vhd", tmp_path / "copy.raw"
    path.write_bytes(grown(ntfs(size=size), size))
    with open(path, "rb") as source:
        disk = virtual_disks.open_disk(source, "vhd")
        volume, = virtual_disks.volumes(disk)
        disk.copy(volume, copy)
        assert copy.stat().st_size == volume.size == size and _room(copy) < 64 * MIB
        with open(copy, "rb") as raw:
            assert raw.read(MIB) == disk.read(0, MIB) and not raw.seek(-512, 2) + 512 - size
            assert raw.read() == disk.read(size - 512, 512)


def test_a_folder_of_exfat_that_leads_back(tmp_path):
    raw = bytearray(exfat())
    raw[32 * 512 + 32 + 20:32 * 512 + 32 + 24] = (2).to_bytes(4, "little")
    assert opened(tmp_path, "disk.vhd", vhd(bytes(raw))) == (0, True)


@pytest.mark.parametrize("name,raw", [
    ("log.vhdx", vhdx(FAT, dirty=True)), ("block.vhdx", vhdx(FAT, state=7)),
    ("marks.vhd", grown(FAT, 4 * MIB, bits=b"\0")),
], ids=["log with changes", "block written in part", "sectors marked as empty"])
def test_what_cannot_be_checked_is_said(tmp_path, name, raw):
    assert opened(tmp_path, name, raw) == (1, name == "marks.vhd")


def test_no_room_for_a_copy(tmp_path, monkeypatch):
    """The scan goes on and says so."""
    def full(target):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr("detectors.virtual_disks._sparse", full)
    p = tmp_path / "disk.vhd"
    p.write_bytes(vhd(FAT))
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and not view.executable_members
