"""CR-73. Harmless in-memory containers only. Never attach a disk or start a member."""

import bz2
import io
import lzma
import tarfile
import zipfile
from pathlib import Path

import pytest

from aegis_gui.formatting import file_type_groups
from detectors import container_extractor as ce
from engine.config import DEFAULT_EXTENSIONS, current_extensions
from tests.test_scanner_integration import _indicators, scanner  # noqa: F401

FORMATS = {".xz", ".bz2", ".txz", ".tbz", ".tbz2",
           ".jar", ".msix", ".appx", ".msixbundle", ".appxbundle"}
PLAIN = b"rem example only\r\n"


def test_new_default_types_preserve_custom_selections():
    assert FORMATS <= set(DEFAULT_EXTENSIONS)
    groups = file_type_groups(DEFAULT_EXTENSIONS)
    assert FORMATS <= {e for g in groups if g.title != "Other files" for e in g.extensions}
    assert current_extensions([".csv", ".zip"]) == [".csv", ".zip"]


@pytest.mark.parametrize("ext", [".tar.xz", ".tar.bz2", ".txz", ".tbz", ".tbz2"])
def test_tar_member_is_inspected_with_compression(tmp_path, ext):
    p = tmp_path / ("examples" + ext)
    with tarfile.open(p, "w:xz" if "x" in ext else "w:bz2") as t:
        entry = tarfile.TarInfo("document.pdf.cmd")
        entry.size = len(PLAIN)
        t.addfile(entry, io.BytesIO(PLAIN))
    with ce.ContainerExtractor().open(p) as view:
        assert view.container_type == "tar"
        assert view.double_extension_members and not view.unreadable_members
        assert Path(view.members[0].path).read_bytes() == PLAIN


@pytest.mark.parametrize("ext,compress", [(".xz", lzma.compress), (".bz2", bz2.compress)])
def test_single_stream_and_bounded_expansion(tmp_path, ext, compress):
    p = tmp_path / ("notice.cmd" + ext)
    p.write_bytes(compress(PLAIN))
    with ce.ContainerExtractor().open(p) as view:
        assert view.executable_members == [p.name + "!/notice.cmd"]
        assert Path(view.members[0].path).read_bytes() == PLAIN
    p.write_bytes(compress(bytes(5000)))
    with ce.ContainerExtractor(max_total_bytes=300, max_ratio=3).open(p) as view:
        assert view.zip_bomb and view.total_uncompressed <= 300


@pytest.mark.parametrize("ext,compress", [(".xz", lzma.compress), (".bz2", bz2.compress)])
def test_damaged_stream_reports_incomplete_inspection(scanner, tmp_path, ext, compress):
    p = tmp_path / "scan" / ("notes.txt" + ext)
    p.write_bytes(compress(PLAIN)[:-9])
    assert scanner.scan_file(str(p))["scan_status"] == "partial"


@pytest.mark.parametrize("ext", [".jar", ".msix", ".appx", ".msixbundle", ".appxbundle"])
def test_zip_packages_reach_member_scanning(scanner, tmp_path, ext):
    p = tmp_path / "scan" / ("sample" + ext)
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("test.cmd", "rem inert marker only: vssadmin delete shadows /all /quiet")
    r = scanner.scan_file(str(p))
    assert r["scan_results"]["archive"]["members"][0]["extracted"]
    assert any(s.startswith("archive_member:") for s in _indicators(r))


@pytest.mark.parametrize("main", [False, True])
def test_archive_start_class_is_distinguished_from_a_java_library(tmp_path, main):
    p = tmp_path / "example.jar"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n" + ("Main-Class: org.Demo\n" if main else ""))
        z.writestr("org/Demo.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(64))
    with ce.ContainerExtractor().open(p) as view:
        assert view.is_container and len(view.members) == 2
        assert bool(view.executable_members) is main


@pytest.mark.parametrize("ext,compress", [(".bz2", bz2.compress), (".xz", lzma.compress)])
def test_streams_read_a_later_section_with_the_same_budget(tmp_path, ext, compress):
    p = tmp_path / ("example.txt" + ext)
    p.write_bytes(compress(b"first") + compress(PLAIN))
    with ce.ContainerExtractor().open(p) as view:
        assert ce.detect_container(p) == ext[1:]
        assert Path(view.members[0].path).read_bytes() == b"first" + PLAIN


def test_xz_sets_a_dictionary_limit_even_for_later_sections(tmp_path, monkeypatch):
    p = tmp_path / "words.txt.xz"
    p.write_bytes(lzma.compress(PLAIN) + bytes(4) + lzma.compress(b"end"))
    real = lzma.LZMADecompressor
    limits = []

    def make(*args, **kwargs):
        limits.append(kwargs.get("memlimit"))
        return real(*args, **kwargs)

    monkeypatch.setattr(lzma, "LZMADecompressor", make)
    with ce.ContainerExtractor().open(p) as view:
        assert len(limits) >= 2 and all(0 < n <= 128 * 1024**2 for n in limits)
        assert Path(view.members[0].path).read_bytes() == PLAIN + b"end"


@pytest.mark.parametrize("extra", [b"", b"\0"])
def test_tar_random_access_stays_within_the_same_stream(tmp_path, extra):
    p = tmp_path / "group.tar.xz"
    values = {"before.txt": b"a" * 200000 + extra, "after.cmd": PLAIN}
    with tarfile.open(p, "w:xz") as tf:
        for name, data in values.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tf.addfile(entry, io.BytesIO(data))
    with ce.ContainerExtractor().open(p) as view:
        assert {Path(m.name).name: Path(m.path).read_bytes() for m in view.members} == values


@pytest.mark.parametrize("manifest,expected", [
    ("Main-Class: org.\r\n Demo\r\n", True),
    ("main-class: org.Demo\n", True),
    ("Main-Class: org.Missing\n", False),
    ("Manifest-Version: 1.0\n\nName: test\nMain-Class: org.Demo\n", False),
])
def test_jar_entry_point_requires_a_matching_class_in_the_main_section(tmp_path, manifest, expected):
    p = tmp_path / "example.jar"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", manifest)
        z.writestr("org/Demo.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(64))
    with ce.ContainerExtractor().open(p) as view:
        assert bool(view.executable_members) is expected


@pytest.mark.parametrize("ext", sorted(FORMATS))
def test_the_extension_alone_does_not_open_a_container(tmp_path, ext):
    p = tmp_path / ("sample" + ext)
    p.write_bytes(PLAIN)
    assert ce.detect_container(p) is None


def test_jar_needs_class_content_not_just_a_matching_name(tmp_path):
    p = tmp_path / "notes.jar"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Main-Class: Example\n")
        z.writestr("Example.class", b"manual page")
    with ce.ContainerExtractor().open(p) as view:
        assert not view.executable_members


def test_jar_with_an_unread_main_section_reports_the_limit(tmp_path):
    p = tmp_path / "long.jar"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", ("Entry: text\n" * 8000) + "Main-Class: A\n")
    with ce.ContainerExtractor().open(p) as view:
        assert view.unreadable_members


def test_archive_manifest_is_local_to_its_container(tmp_path):
    p = tmp_path / "lib.jar"
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as z:
        z.writestr("org/Demo.class", b"\xca\xfe\xba\xbe" + bytes(60))
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Main-Class: org.Demo\n")
        z.writestr("dependency.zip", payload.getvalue())
    with ce.ContainerExtractor().open(p) as view:
        assert not view.executable_members


def test_xz_unaligned_input_buffer_has_repeatable_end_of_stream():
    from detectors.archive_streams import XZInput

    data = lzma.compress(PLAIN)
    start = io.BytesIO(data + bytes(8))
    # Read the end padding in more than one call from the input file.
    class SplitInput:
        def read(self, size):
            return start.read(min(size, len(data) + 1))

    with io.BufferedReader(XZInput(SplitInput())) as reader:
        assert reader.read(100) == PLAIN
        assert reader.read(100) == b""
