"""CR-4: `.tar`, `.tgz` / `.tar.gz` and `.gz` files are unpacked and their
members scanned, with the same bomb, path and name checks as the other formats.
Before this, a tar or gzip wrapper hid its members from every archive check and
the file got only the generic layers (`scan_status` unsupported)."""

import gzip
import io
import os
import tarfile
import zipfile

import pytest

import RansomwareScanner as RS
from detectors.container_extractor import ContainerExtractor, detect_container
from tests.helpers import make_pdf
from tests.test_file_integrity import _pe_bytes
from tests.test_scanner_integration import _config, _indicators


def tar_file(path, members, mode="w"):
    """members: {name: bytes} for files, or {name: TarInfo} for links and others."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, mode) as tf:
        for name, data in members.items():
            if isinstance(data, tarfile.TarInfo):
                tf.addfile(data)
                continue
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def gz_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gzip.compress(data))
    return path


def link(name, target, kind=tarfile.SYMTYPE):
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, target
    return info


def names(res):
    return [m.name.split("!/", 1)[-1] for m in res.members]


# ----------------------------------------------------------------- detection
def test_detect_container_knows_tar_and_gzip(tmp_path):
    plain = tar_file(tmp_path / "a.tar", {"x.txt": b"x"})
    tgz = tar_file(tmp_path / "b.tgz", {"x.txt": b"x"}, "w:gz")
    targz = tar_file(tmp_path / "c.tar.gz", {"x.txt": b"x"}, "w:gz")
    single = gz_file(tmp_path / "d.txt.gz", b"hello")
    assert detect_container(plain) == "tar"
    assert detect_container(tgz) == "tar" and detect_container(targz) == "tar"
    assert detect_container(single) == "gz"


def test_detect_container_needs_the_content_too(tmp_path):
    """A ZIP file called .tar is one all the same (CR-102): programs that unpack archives go by the content."""
    (tmp_path / "fake.tar").write_bytes(b"not a tar archive at all" * 40)
    (tmp_path / "fake.gz").write_bytes(b"not gzip")
    z = tmp_path / "zip.tar"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("x.txt", "x")
    for name, kind in (("fake.tar", None), ("fake.gz", None), ("zip.tar", "zip")):
        assert detect_container(tmp_path / name) == kind, name


# --------------------------------------------------------------------- tar
def test_tar_members_are_extracted_and_classified(tmp_path):
    p = tar_file(tmp_path / "parcel.tar", {"docs/note.pdf": make_pdf("hello"),
                                           "invoice.pdf.exe": _pe_bytes(2048)})
    with ContainerExtractor().open(p) as res:
        assert res.container_type == "tar"
        assert sorted(names(res)) == ["docs/note.pdf", "invoice.pdf.exe"]
        assert all(m.extracted for m in res.members)
        assert any(n.endswith("invoice.pdf.exe") for n in res.double_extension_members)
        assert any(n.endswith("invoice.pdf.exe") for n in res.executable_members)


def test_tar_disguised_program_is_found_by_its_bytes(tmp_path):
    p = tar_file(tmp_path / "parcel.tgz", {"statement.pdf": _pe_bytes(2048)}, "w:gz")
    with ContainerExtractor().open(p) as res:
        assert [m.executable for m in res.members] == [True]


@pytest.mark.parametrize("member", [
    link("evil", "/etc/passwd"),
    link("hard", "../../outside", tarfile.LNKTYPE),
])
def test_tar_links_are_blocked_not_followed(tmp_path, member):
    p = tar_file(tmp_path / "links.tar", {"ok.txt": b"fine", member.name: member})
    with ContainerExtractor().open(p) as res:
        assert res.zip_slip
        blocked = [m for m in res.members if m.name.endswith(member.name)]
        assert blocked and not blocked[0].extracted


def test_tar_links_between_members_are_not_an_attack(tmp_path):
    # software archives link libraries and folders to each other: never followed,
    # and the target member is scanned itself
    p = tar_file(tmp_path / "lib.tar", {"lib/libx.so.1": b"\x7fELF" + b"\0" * 60,
                                        "lib/libx.so": link("lib/libx.so", "libx.so.1"),
                                        "latest": link("latest", "lib", tarfile.SYMTYPE)})
    with ContainerExtractor().open(p) as res:
        assert not res.zip_slip
        assert names(res) == ["lib/libx.so.1"] and res.members[0].extracted


def test_tar_path_escape_is_blocked(tmp_path):
    p = tar_file(tmp_path / "slip.tar", {"../../escape.sh": b"echo hi\n"})
    with ContainerExtractor().open(p) as res:
        assert res.zip_slip and not any(m.extracted for m in res.members)
    assert not (tmp_path.parent / "escape.sh").exists()


def test_tar_over_the_byte_budget_is_only_listed(tmp_path):
    # CR-57: before, large was a bomb
    p = tar_file(tmp_path / "big.tar", {"a.bin": b"A" * 5000})
    with ContainerExtractor(max_total_bytes=1000).open(p) as res:
        assert not res.zip_bomb and not res.members
        assert res.skipped_members == 1 and res.total_uncompressed == 0


def test_tar_with_many_entries_checks_names_of_the_rest(tmp_path):
    members = {f"f{i:03d}.txt": b"x" for i in range(30)}
    members["zz_run.exe"] = _pe_bytes(1024)
    p = tar_file(tmp_path / "many.tar", members)
    with ContainerExtractor(max_members=10).open(p) as res:
        assert not res.zip_bomb
        assert res.skipped_members == 21
        assert any(n.endswith("zz_run.exe") for n in res.executable_members)


def test_oversized_tar_header_is_not_read_into_memory(tmp_path, monkeypatch):
    # tarfile reads a PAX or GNU long-name header whole: a small .tar.gz can declare
    # one of gigabytes. Reads are capped, and such a header stops the listing.
    import detectors.container_extractor as ce
    monkeypatch.setattr(ce, "_TAR_HEADER_LIMIT", 64 * 1024)
    p = tmp_path / "pax.tar.gz"
    with tarfile.open(p, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("a.txt")
        info.size = 1
        info.pax_headers = {"comment": "A" * 200_000}
        tf.addfile(info, io.BytesIO(b"a"))
    with ContainerExtractor().open(p) as res:
        assert res.zip_bomb and "header" in res.zip_bomb_reason
        assert not any(m.extracted for m in res.members)


@pytest.mark.parametrize("data, bomb", [(b"\0" * 200_000, True), (os.urandom(200_000), False)],
                         ids=["zeros", "noise"])
def test_entry_of_unknown_type_is_not_read_without_a_limit(tmp_path, monkeypatch, data, bomb):
    # nothing is unpacked of it, but to find the entry behind it all of it is decompressed
    import detectors.container_extractor as ce
    monkeypatch.setattr(ce, "_TAR_LIST_LIMIT", 20)
    info = tarfile.TarInfo("odd")
    info.type, info.size = b"Z", len(data)
    p = tmp_path / "odd.tar.gz"
    with tarfile.open(p, "w:gz") as tf:
        tf.addfile(info, io.BytesIO(data))
        tf.addfile(tarfile.TarInfo("behind.txt"))
    with ContainerExtractor(max_total_bytes=1000).open(p) as res:
        assert res.zip_bomb is bomb and res.unrolled <= 100_000
        assert not any(m.extracted for m in res.members)


def test_zip_inside_tar_gz_is_expanded(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.js", "WScript.Echo(1)")
    p = tar_file(tmp_path / "outer.tar.gz", {"pack.zip": buf.getvalue()}, "w:gz")
    with ContainerExtractor().open(p) as res:
        assert "pack.zip!/inner.js" in names(res)


def test_damaged_tar_gz_is_reported_not_raised(tmp_path):
    good = tar_file(tmp_path / "x.tgz", {"a.bin": os.urandom(50000)}, "w:gz")
    cut = tmp_path / "cut.tgz"
    cut.write_bytes(good.read_bytes()[:20000])
    with ContainerExtractor().open(cut) as res:
        assert res.unreadable_members >= 1


# -------------------------------------------------------------------- gzip
def test_gzip_member_is_named_after_the_file(tmp_path):
    p = gz_file(tmp_path / "invoice.pdf.exe.gz", _pe_bytes(2048))
    with ContainerExtractor().open(p) as res:
        assert res.container_type == "gz"
        assert names(res) == ["invoice.pdf.exe"]
        assert res.members[0].extracted and res.members[0].executable
        assert res.double_extension_members


def test_gzip_ratio_bomb_is_stopped(tmp_path):
    p = gz_file(tmp_path / "zeros.bin.gz", b"\0" * (8 * 1024 * 1024))
    with ContainerExtractor(max_total_bytes=4 * 1024 * 1024).open(p) as res:
        assert res.zip_bomb and "expands" in res.zip_bomb_reason
        assert not any(m.extracted for m in res.members)


def test_gzip_over_the_byte_budget_is_stopped(tmp_path):
    p = gz_file(tmp_path / "noise.bin.gz", bytes(range(256)) * 40)
    with ContainerExtractor(max_total_bytes=4096).open(p) as res:
        # CR-57: larger than the limit, but no hundred times larger than the .gz
        assert not res.zip_bomb and not res.members and res.skipped_members == 1


def test_damaged_gzip_is_reported_not_raised(tmp_path):
    good = gz_file(tmp_path / "x.txt.gz", bytes(range(256)) * 400)
    cut = tmp_path / "cut.txt.gz"
    cut.write_bytes(good.read_bytes()[:100])
    with ContainerExtractor().open(cut) as res:
        assert res.unreadable_members >= 1


# ---------------------------------------------------------- through scan_file
@pytest.fixture
def scanner(tmp_path):
    return RS.RansomwareScanner(_config(tmp_path))


def test_scanner_reads_inside_a_tar_gz(scanner, tmp_path):
    p = tar_file(tmp_path / "scan" / "invoice.tar.gz",
                 {"note.pdf": make_pdf("hello"), "invoice.pdf": _pe_bytes(4096)}, "w:gz")
    r = scanner.scan_file(str(p))
    assert "archive_member:disguised_executable" in _indicators(r)
    assert r["verdict"] in ("High", "Critical")
    arc = r["scan_results"]["archive"]
    assert arc["container_type"] == "tar"
    assert {m["name"].split("!/")[-1] for m in arc["member_results"]} == {"note.pdf",
                                                                       "invoice.pdf"}
    assert r["scan_status"] != "unsupported"


def test_scanner_reads_inside_a_gz(scanner, tmp_path):
    p = gz_file(tmp_path / "scan" / "report.pdf.gz", _pe_bytes(4096))
    r = scanner.scan_file(str(p))
    assert "archive_member:disguised_executable" in _indicators(r)
    assert r["scan_status"] != "unsupported"


def test_tar_and_gzip_are_default_scan_types():
    for ext in (".tar", ".tgz", ".gz"):
        assert ext in RS.SUPPORTED_EXTENSIONS
