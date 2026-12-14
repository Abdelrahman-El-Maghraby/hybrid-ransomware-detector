"""A1 (part 5.7b): detectors/macos_packages.py paths the package tests leave out.

Every input is generated here: compressed streams, cpio and XAR headers built
byte by byte. The 7-Zip wrapper runs against a stand-in process, so no 7-Zip,
package or disk image from outside the test is opened."""

import bz2
import gzip
import io
import lzma
import struct
import subprocess
import types
import zlib

import pytest

from detectors import macos_packages as mp
from tests.macos_builder import cpio_odc


def _pbzx(*chunks):
    out = b"pbzx" + struct.pack(">Q", 1 << 24)
    for chunk in chunks:
        out += struct.pack(">QQ", 0, len(chunk)) + chunk
    return out


# --------------------------------------------------------------- decompression

def test_an_unknown_encoding_is_a_format_error():
    with pytest.raises(mp.FormatError, match="unknown encoding 'application/x-zip'"):
        mp.bounded_decompress(b"data", "application/x-zip", 100)


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress,
                                  lambda d: lzma.compress(d, format=lzma.FORMAT_XZ)],
                         ids=["gzip", "bzip2", "xz"])
def test_stream_decompress_recognises_each_compressed_form(pack):
    assert mp.stream_decompress(pack(b"payload " * 10), 1000) == b"payload " * 10


def test_a_plain_stream_is_returned_within_the_budget_only():
    assert mp.stream_decompress(b"070707 plain cpio", 100) == b"070707 plain cpio"
    with pytest.raises(mp.BudgetExceeded):
        mp.stream_decompress(b"x" * 101, 100)


def test_pbzx_rejects_a_stream_that_is_not_pbzx():
    with pytest.raises(mp.FormatError, match="not a pbzx stream"):
        mp.pbzx_decompress(b"pbzx", 100)                 # too short for its header
    with pytest.raises(mp.FormatError, match="not a pbzx stream"):
        mp.pbzx_decompress(b"xbzp" + b"\0" * 20, 100)


def test_pbzx_rejects_a_chunk_cut_short():
    stream = _pbzx(b"raw chunk")[:-3]
    with pytest.raises(mp.FormatError, match="truncated pbzx chunk"):
        mp.pbzx_decompress(stream, 100)


def test_pbzx_keeps_what_came_before_an_xz_chunk_that_ends_early():
    whole = lzma.compress(b"second part " * 50, format=lzma.FORMAT_XZ)
    with pytest.raises(mp.Truncated) as cut:
        mp.pbzx_decompress(_pbzx(b"first ", whole[:-12]), 10_000)
    assert cut.value.partial.startswith(b"first ")


def test_pbzx_stops_at_the_budget_with_stored_chunks():
    with pytest.raises(mp.BudgetExceeded):
        mp.pbzx_decompress(_pbzx(b"a" * 60, b"b" * 60), 100)


# ------------------------------------------------------------------------ cpio

def _newc_header(mode=0o100644, filesize=0, namesize=1):
    return b"070701" + b"".join(b"%08X" % v for v in
                                (1, mode, 0, 0, 1, 0, filesize, 0, 0, 0, 0, namesize, 0))


@pytest.mark.parametrize("data, message", [
    (b"070707" + b"0" * 30, "truncated cpio header"),               # odc, header cut
    (_newc_header()[:60], "truncated cpio header"),                 # newc, header cut
    (b"PK\x03\x04 not cpio", "not a cpio archive"),
    (_newc_header(filesize=50, namesize=2) + b"a\0\0\0" + b"short", "truncated cpio member"),
    (cpio_odc([("./a.txt", b"x", 0o100644)])[:-87], "ends without its trailer"),
])
def test_malformed_cpio_is_a_format_error(data, message):
    with pytest.raises(mp.FormatError, match=message):
        list(mp.read_cpio(data))


def test_cpio_member_limit():
    data = cpio_odc([(f"./f{i}", b"x", 0o100644) for i in range(5)])
    with pytest.raises(mp.TooManyEntries):
        list(mp.read_cpio(data, max_entries=3))


def test_cpio_entry_kinds():
    link = mp.CpioEntry("l", 0o120777, b"target")
    assert link.is_link and not link.is_file and not link.is_executable


# ------------------------------------------------------------------------- XAR

def _xar(tmp_path, toc_xml, header_size=28, toc_len=None, toc_size=None, magic=b"xar!"):
    toc = zlib.compress(toc_xml)
    head = magic + struct.pack(">HHQQ", header_size, 1, toc_len if toc_len is not None
                               else len(toc), toc_size if toc_size is not None
                               else len(toc_xml)) + b"\0\0\0\0"
    path = tmp_path / "p.pkg"
    path.write_bytes(head + toc)
    return path


def test_read_xar_needs_defusedxml(tmp_path, monkeypatch):
    monkeypatch.setattr(mp, "_DET", None)
    with pytest.raises(mp.FormatError, match="defusedxml is needed"):
        mp.read_xar(_xar(tmp_path, b"<xar><toc/></xar>"))


def test_read_xar_rejects_other_files_and_huge_tables(tmp_path):
    with pytest.raises(mp.FormatError, match="not a XAR archive"):
        mp.read_xar(_xar(tmp_path, b"<xar/>", magic=b"zip!"))
    short = tmp_path / "short.pkg"
    short.write_bytes(b"xar!")
    with pytest.raises(mp.FormatError, match="not a XAR archive"):
        mp.read_xar(short)
    with pytest.raises(mp.FormatError, match="table of contents too large"):
        mp.read_xar(_xar(tmp_path, b"<xar/>", toc_len=mp.MAX_TOC + 1))
    with pytest.raises(mp.FormatError, match="table of contents too large"):
        mp.read_xar(_xar(tmp_path, b"<xar/>", toc_size=8 * mp.MAX_TOC + 1))


def test_read_xar_without_a_toc_element(tmp_path):
    with pytest.raises(mp.FormatError, match="no <toc>"):
        mp.read_xar(_xar(tmp_path, b"<xar><other/></xar>"))


def test_an_entry_outside_the_file_is_refused_before_reading(tmp_path):
    path = tmp_path / "p.pkg"
    path.write_bytes(b"x" * 100)
    entry = mp.XarEntry("Payload", "file", offset=50, length=60, size=60, encoding="")
    with pytest.raises(mp.FormatError, match="package data outside the file"):
        mp.xar_read_entry(path, 0, entry, 1000)


def test_is_xar_of_a_missing_file_is_false(tmp_path):
    assert mp.is_xar(tmp_path / "missing.pkg") is False


# ------------------------------------------------------------------------- DMG

def test_dmg_kind_reads_an_encrypted_trailer_and_survives_a_missing_file(tmp_path):
    image = tmp_path / "a.dmg"
    image.write_bytes(b"\0" * 1000 + b"cdsaencr")
    assert mp.dmg_kind(image) == "encrypted"
    assert mp.dmg_kind(tmp_path / "missing.dmg") is None


# ---------------------------------------------------------------------- 7-Zip

def test_sevenzip_tool_finds_the_windows_install_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(mp, "trusted_which", lambda name: None)
    exe = tmp_path / "x86" / "7-Zip" / "7z.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"stand-in, never run")
    fake_os = types.SimpleNamespace(name="nt", environ={"ProgramFiles": str(tmp_path / "none"),
                                                        "ProgramFiles(x86)": str(tmp_path / "x86")})
    monkeypatch.setattr(mp, "os", fake_os)
    assert mp.sevenzip_tool() == str(exe)
    fake_os.environ["ProgramFiles(x86)"] = str(tmp_path / "none")
    assert mp.sevenzip_tool() is None


def test_sevenzip_list_reports_an_image_it_cannot_open(tmp_path):
    def runner(args, capture_output, timeout):
        return types.SimpleNamespace(returncode=2, stdout=b"")
    with pytest.raises(mp.FormatError, match="7-Zip could not open the image"):
        mp.sevenzip_list("7z", tmp_path / "a.dmg", runner=runner)


class _Proc:
    """A stand-in for subprocess.Popen: nothing is started."""

    def __init__(self, data=b"", waits=(0,), kill_error=False):
        self.stdout = io.BytesIO(data)
        self._waits = list(waits)
        self.kill_error = kill_error
        self.killed = 0

    def kill(self):
        self.killed += 1
        if self.kill_error:
            raise OSError("already gone")

    def wait(self, timeout=None):
        result = self._waits.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


def _member(tmp_path, proc, timeout=120):
    return mp.SevenZipMember("7z", tmp_path / "a.dmg", "Payload/a.pdf", tmp_path,
                             timeout=timeout, popen=lambda *a, **k: proc)


def test_a_member_that_does_not_stop_is_killed_after_its_wait(tmp_path):
    proc = _Proc(b"abc", waits=[subprocess.TimeoutExpired("7z", 10), -9])
    member = _member(tmp_path, proc)
    assert b"".join(member.chunks()) == b"abc"
    assert member.close() is False and proc.killed == 1


def test_a_member_past_its_time_limit_is_not_ok_even_if_7zip_exits_cleanly(tmp_path):
    proc = _Proc(waits=[0], kill_error=True)          # the kill finds the process gone
    member = _member(tmp_path, proc, timeout=0.01)
    member._timer.join(5)
    assert member.timed_out and proc.killed == 1
    assert member.close() is False
