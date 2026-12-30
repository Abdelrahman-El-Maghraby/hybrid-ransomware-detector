"""CR-74. An inert UDF directory, never mounted."""

import io
from importlib.util import find_spec
from pathlib import Path

import pytest

from detectors import container_extractor as ce
from tests.disc_builder import Item, udf

PLAIN = b"rem harmless text\r\n"


@pytest.mark.skipif(find_spec("pycdlib") is None, reason="pycdlib not installed")
def test_udf_path_and_the_original_iso_tree_are_both_inspected(tmp_path):
    import pycdlib
    p = tmp_path / "bridge.iso"
    image = pycdlib.PyCdlib()
    image.new(udf="2.60")
    image.add_fp(io.BytesIO(PLAIN), len(PLAIN), iso_path="/READ.ME;1", udf_path="/note.cmd")
    image.add_fp(io.BytesIO(PLAIN), len(PLAIN), iso_path="/OLD.CMD;1", udf_path="/manual.txt")
    image.write(str(p))
    image.close()
    with ce.ContainerExtractor().open(p) as view:
        names = {name.rsplit("!/", 1)[-1] for name in view.executable_members}
        assert {"note.cmd", "OLD.CMD"} <= names
        assert not view.unreadable_members


def _only_udf(p):
    pycdlib = pytest.importorskip("pycdlib")
    image = pycdlib.PyCdlib()
    image.new(udf="2.60")
    image.add_fp(io.BytesIO(PLAIN), len(PLAIN), iso_path="/READ.ME;1", udf_path="/note.cmd")
    image.write(str(p))
    image.close()
    data = bytearray(p.read_bytes())
    blocks = [data[n * 2048:(n + 1) * 2048] for n in range(16, 32)]
    udf = [b for b in blocks if b[1:6] in (b"BEA01", b"NSR02", b"NSR03", b"TEA01")]
    assert len(udf) == 3
    for n, block in enumerate(blocks, 16):
        if block[1:6] in (b"CD001", b"BEA01", b"NSR02", b"NSR03", b"TEA01"):
            data[n * 2048:(n + 1) * 2048] = bytes(2048)
    data[16 * 2048:19 * 2048] = b"".join(udf)
    p.write_bytes(data)


def test_udf_without_any_iso_namespace(tmp_path, monkeypatch):
    # CR-101: until then only 7-Zip read such a disc, now none is needed
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: None)
    p = tmp_path / "only.iso"
    _only_udf(p)
    assert ce.detect_container(p) == "udf"
    with ce.ContainerExtractor().open(p) as view:
        assert view.executable_members == ["only.iso!/note.cmd"]
        assert Path(view.members[0].path).read_bytes() == PLAIN
        assert not view.unreadable_members


def test_missing_udf_reader_reports_an_inspection_gap(tmp_path, monkeypatch):
    # CR-101: with a kind of UDF that the reader does not know, since it reads the ordinary ones itself
    p = tmp_path / "only.img"
    p.write_bytes(udf([Item("note.cmd", PLAIN)], metadata=1, partition="*UDF Sparable Partition"))
    monkeypatch.setattr(ce, "sevenzip_tool", lambda: None)
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members and view.missing_support


def test_a_disc_with_a_lone_unrelated_sector_is_not_claimed(tmp_path):
    p = tmp_path / "other.iso"
    p.write_bytes(bytes(32769) + b"BEA01" + bytes(5000))
    assert ce.detect_container(p) is None
