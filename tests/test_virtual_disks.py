"""CR-75. Never mount images or follow a parent reference. Only the FAT file is listed."""

from pathlib import Path

import pytest

from detectors import container_extractor as ce
from engine.config import DEFAULT_EXTENSIONS
from tests.test_scanner_integration import scanner  # noqa: F401
from tests.virtual_disk_builder import PLAIN, fat_volume, mbr, vhd, vhdx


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


def test_gpt_volume_and_invalid_directory(tmp_path, monkeypatch):
    from tests.virtual_disk_builder import gpt
    volume = fat_volume()
    raw = gpt(volume)
    p = tmp_path / "disk.vhdx"
    p.write_bytes(vhdx(raw))
    with ce.ContainerExtractor().open(p) as view:
        if ce.sevenzip_tool():
            assert view.executable_members and Path(view.members[0].path).read_bytes() == PLAIN
        else:
            assert view.missing_support

    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("invalid GPT directory"))
    p.write_bytes(vhdx(raw[:1024] + bytes(16) + raw[1040:]))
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


def test_vhdx_never_reads_the_log_as_payload(tmp_path, monkeypatch):
    from tests.virtual_disk_builder import MIB, _checked

    source = bytearray(vhdx(fat_volume()))
    start = 2 * 65536
    active = source[start:start + 4096]
    active[4:8] = bytes(4)
    active[72:80] = (4 * MIB).to_bytes(8, "little")
    source[start:start + 4096] = _checked(active)
    p = tmp_path / "invalid.vhdx"
    p.write_bytes(source)
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("disk log is not payload"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members
        assert "overlap" in view.members[0].skipped_reason


def test_guard_with_metadata_on_both_media_formats(tmp_path):
    from detectors.virtual_disks import DiskError, disk_copy

    for suffix, image in [("vhd", vhd(fat_volume(), 3)), ("vhdx", vhdx(fat_volume()))]:
        src = tmp_path / ("disk." + suffix)
        src.write_bytes(image[:-512])
        target = tmp_path / (suffix + ".raw")
        with pytest.raises(DiskError):
            disk_copy(src, suffix, target, 10 * 1024**2)
        assert not target.exists()


def test_dynamic_vhd_cannot_reuse_an_allocated_block(tmp_path, monkeypatch):
    """A valid header checksum alone says nothing about two logical blocks sharing bytes."""
    from tests.virtual_disk_builder import MIB

    raw = bytearray(vhd(fat_volume(), 3))
    for offset in (0, len(raw) - 512):
        raw[offset + 40:offset + 56] = (3 * MIB).to_bytes(8, "big") * 2
        raw[offset + 64:offset + 68] = bytes(4)
        checksum = ~sum(raw[offset:offset + 512]) & 0xffffffff
        raw[offset + 64:offset + 68] = checksum.to_bytes(4, "big")
    raw[540:544] = (2).to_bytes(4, "big")
    raw[548:552] = bytes(4)
    raw[548:552] = (~sum(raw[512:1536]) & 0xffffffff).to_bytes(4, "big")
    raw[1540:1544] = raw[1536:1540]
    p = tmp_path / "invalid.vhd"
    p.write_bytes(raw)
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("overlapping VHD blocks"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and "overlap" in view.members[0].skipped_reason


def test_dynamic_vhd_rejects_conflicting_footer_copies(tmp_path, monkeypatch):
    source = bytearray(vhd(fat_volume(), 3))
    source[60:64] = (4).to_bytes(4, "big")
    source[64:68] = bytes(4)
    source[64:68] = (~sum(source[:512]) & 0xffffffff).to_bytes(4, "big")
    p = tmp_path / "ambiguous.vhd"
    p.write_bytes(source)
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: pytest.fail("ambiguous VHD type"))
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and not view.executable_members
