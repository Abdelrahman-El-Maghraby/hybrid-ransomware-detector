"""A1 (part 5.7b): detectors/container_extractor.py helpers the archive tests leave out.

Member-name safety, the bounded tar stream, tar decompression kinds, RAR tool
discovery and the fallback when an archive cannot be walked. RAR discovery runs
against a stand-in `rarfile` module: no RAR program is searched for or started.
Every archive is generated in a temporary folder."""

import bz2
import io
import lzma
import os
import tarfile
import types

import pytest

from detectors import container_extractor as ce
from detectors.container_extractor import ContainerExtractor

# ---------------------------------------------------------------- member names

@pytest.mark.parametrize("name, reason", [
    ("", "empty or NUL"),
    ("a\x00b.txt", "empty or NUL"),
    ("/etc/passwd", "absolute path"),
    ("C:\\Windows\\a.dll", "absolute path"),
    ("\\\\server\\share\\a.txt", "absolute path"),
    ("../up.txt", "directory traversal"),
    ("a\\..\\..\\up.txt", "directory traversal"),
])
def test_unsafe_member_names_are_named(name, reason):
    assert reason in ce._unsafe_member_path(name)


@pytest.mark.parametrize("name", ["a.txt", "docs/a.txt", "docs\\a.txt", "a..b.txt"])
def test_ordinary_member_names_are_safe(name):
    assert ce._unsafe_member_path(name) is None


# ---------------------------------------------------------- bounded tar stream

def test_bounded_tar_stream_refuses_unbounded_or_oversized_reads():
    stream = ce._BoundedTarStream(io.BytesIO(b"x" * 100), limit=50)
    for size in (-1, None, ce._TAR_HEADER_LIMIT + 1):
        with pytest.raises(ce._TarHeaderTooLarge):
            stream.read(size)
    assert stream.read(10) == b"x" * 10 and stream.tell() == 10
    with pytest.raises(ce._BudgetExceeded):
        stream.read(41)                                   # 10 + 41 > 50


def test_bounded_tar_stream_refuses_seeks_past_the_limit():
    stream = ce._BoundedTarStream(io.BytesIO(b"x" * 100), limit=50)
    assert stream.seek(20) == 20
    assert stream.seek(10, 1) == 30
    with pytest.raises(ce._BudgetExceeded):
        stream.seek(60)
    with pytest.raises(ce._BudgetExceeded):
        stream.seek(25, 1)                                # 30 + 25 > 50
    assert stream.seek(0, 2) == 100                       # from the end: not checked here
    stream.close()
    assert stream.fileobj.closed


def _tar_bytes():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        data = b"inert"
        info = tarfile.TarInfo("a.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize("name, pack", [
    ("a.tar.bz2", bz2.compress),
    ("a.tar.xz", lambda d: lzma.compress(d, format=lzma.FORMAT_XZ)),
    ("a.tar", lambda d: d),
])
def test_open_tar_stream_decompresses_each_kind(tmp_path, name, pack):
    path = tmp_path / name
    path.write_bytes(pack(_tar_bytes()))
    with open(path, "rb") as raw, ce._open_tar_stream(raw) as fh:
        assert fh.read() == _tar_bytes()


def test_detect_container_of_an_unreadable_gz_is_none(tmp_path):
    folder = tmp_path / "looks.gz"
    folder.mkdir()                                        # open() fails: not a container
    assert ce.detect_container(folder) is None


# -------------------------------------------------------------- RAR discovery

@pytest.fixture
def fresh_rar_state(monkeypatch):
    monkeypatch.setattr(ce, "_rar_tool_state", None)
    monkeypatch.setattr(ce, "_rar_codec_state", None)
    monkeypatch.setattr(ce, "RAR_AVAILABLE", True)


def _fake_rarfile(open_cmd="UNRAR_TOOL", setup_error=None):
    calls = []

    def tool_setup(force=False):
        calls.append(force)
        if setup_error is not None:
            raise setup_error
        return types.SimpleNamespace(setup={"open_cmd": (open_cmd, "x")})
    return types.SimpleNamespace(UNRAR_TOOL="unrar", UNAR_TOOL="unar", BSDTAR_TOOL="bsdtar",
                                 SEVENZIP_TOOL="7z", SEVENZIP2_TOOL="7zz", BSDTAR_CONFIG={"open_cmd": ("BSDTAR_TOOL",)},
                                 ToolSetup=lambda config: types.SimpleNamespace(setup=config),
                                 tool_setup=tool_setup, calls=calls)


def test_rar_tools_are_looked_for_in_the_windows_program_folders(tmp_path, monkeypatch,
                                                                 fresh_rar_state):
    fake = _fake_rarfile()
    monkeypatch.setattr(ce, "_rarfile", fake)
    monkeypatch.setattr(ce, "trusted_which", lambda name: None)
    seven = tmp_path / "pf" / "7-Zip" / "7z.exe"
    seven.parent.mkdir(parents=True)
    seven.write_bytes(b"stand-in, never run")

    class Os:                                             # this module's os only
        name = "nt"
        environ = {"ProgramFiles": str(tmp_path / "pf"), "ProgramFiles(x86)": ""}
        path = types.SimpleNamespace(
            isabs=lambda p: os.path.isabs(p) and os.path.exists(p),
            join=lambda base, rel: os.path.join(base, *rel.split("\\")),
            isfile=os.path.isfile)
    monkeypatch.setattr(ce, "os", Os())
    assert ce.rar_tool_available() is True
    assert fake.SEVENZIP_TOOL == os.path.join(str(tmp_path / "pf"), "7-Zip", "7z.exe")
    assert fake.UNRAR_TOOL == "unrar"                     # WinRAR not installed
    assert fake.calls == [True]
    assert ce.rar_tool_available() is True and fake.calls == [True]    # cached


def test_rar_without_a_working_tool(monkeypatch, fresh_rar_state):
    monkeypatch.setattr(ce, "_rarfile", _fake_rarfile(setup_error=RuntimeError("no tool")))
    monkeypatch.setattr(ce, "trusted_which", lambda name: None)
    assert ce.rar_tool_available() is False
    assert ce.rar_decrypts() is False
    assert ce.rar_codec_problem() == ""


def test_rar_decrypts_only_with_a_tool_that_takes_passwords(monkeypatch, fresh_rar_state):
    monkeypatch.setattr(ce, "trusted_which", lambda name: None)
    monkeypatch.setattr(ce, "_rarfile", _fake_rarfile(open_cmd="BSDTAR_TOOL"))
    assert ce.rar_decrypts() is False
    monkeypatch.setattr(ce, "_rarfile", _fake_rarfile(open_cmd="UNAR_TOOL"))
    assert ce.rar_decrypts() is True
    broken = _fake_rarfile()
    monkeypatch.setattr(ce, "_rarfile", broken)
    broken.tool_setup = lambda force=False: (_ for _ in ()).throw(OSError("gone"))
    assert ce.rar_decrypts() is False


@pytest.mark.parametrize("codecs, problem", [
    ("Codecs:\n 0 ED  40301 BZip2\n 0 ED  21 LZMA2\nHashers:\n", ce.RAR_NO_CODEC),
    ("Codecs:\n 0 ED  40301 BZip2\n 0 D   40305 Rar5\nHashers:\n", ""),
])
def test_rar_codec_probe_of_a_7zip_build(monkeypatch, fresh_rar_state, codecs, problem):
    monkeypatch.setattr(ce, "trusted_which", lambda name: None)
    fake = _fake_rarfile(open_cmd="SEVENZIP_TOOL")
    monkeypatch.setattr(ce, "_rarfile", fake)
    seen = []

    def run(args, **kwargs):
        seen.append(args)
        return types.SimpleNamespace(stdout=codecs)
    monkeypatch.setattr(ce.subprocess, "run", run)
    assert ce.rar_codec_problem() == problem
    # the 7-Zip discovery chose (on Windows runners the installed one; it is not run)
    assert seen == [[fake.SEVENZIP_TOOL, "i"]]
    assert ce.rar_codec_problem() == problem and len(seen) == 1     # cached


def test_a_failing_rar_codec_probe_never_breaks_a_scan(monkeypatch, fresh_rar_state):
    monkeypatch.setattr(ce, "trusted_which", lambda name: None)
    monkeypatch.setattr(ce, "_rarfile", _fake_rarfile(open_cmd="SEVENZIP_TOOL"))

    def run(args, **kwargs):
        raise OSError("cannot start")
    monkeypatch.setattr(ce.subprocess, "run", run)
    assert ce.rar_codec_problem() == ""


# ------------------------------------------------------ an archive that breaks

def test_an_archive_that_cannot_be_walked_is_reported_not_raised(tmp_path, monkeypatch):
    path = tmp_path / "a.tar"
    path.write_bytes(_tar_bytes())
    extractor = ContainerExtractor()

    def walk(*args, **kwargs):
        raise RuntimeError("parser failed half-way")
    monkeypatch.setattr(extractor, "_walk", walk)
    with extractor.open(path) as result:
        assert result.unreadable_members == 1
        (member,) = result.members
        assert member.name == "a.tar!/(rest of archive)"
        assert "could not be parsed completely (RuntimeError)" in member.skipped_reason


# --------------------------------------------------- ZIP member error outcomes

class _Zip:
    def __init__(self, error):
        self.error = error

    def open(self, info, pwd=None):
        raise self.error


@pytest.mark.parametrize("error, outcome", [
    (NotImplementedError("compression type 99"), "unsupported"),
    (RuntimeError("Bad password"), "failed"),
    (KeyError("pyzipper's own error type"), "failed"),
])
def test_zip_member_errors_leave_no_partial_file(tmp_path, error, outcome):
    target = tmp_path / "member.bin"
    target.write_bytes(b"partial")
    res = ce.ContainerResult(is_container=True)
    got = ContainerExtractor()._extract_zip_member(_Zip(error), object(), target, None, res)
    assert got == outcome and not target.exists()


# ------------------------------------------------ RAR members without a tool

class _CannotExec(Exception):
    pass


def _rar_info(encrypted=False):
    return types.SimpleNamespace(filename="docs/a.txt", file_size=5, compress_size=5, compress_type=0x33,
                                 is_symlink=lambda: False,
                                 needs_password=lambda: encrypted)


class _Rar:
    def __init__(self, error):
        self.error, self.tries = error, []

    def open(self, info, pwd=None):
        self.tries.append(pwd)
        raise self.error


@pytest.fixture
def rar_stand_in(monkeypatch):
    monkeypatch.setattr(ce, "_rarfile", types.SimpleNamespace(RarCannotExec=_CannotExec))
    monkeypatch.setattr(ce, "rar_tool_available", lambda: True)

    def run(rf, info, tmp_path, decrypts=True, codec=""):
        monkeypatch.setattr(ce, "rar_decrypts", lambda: decrypts)
        monkeypatch.setattr(ce, "rar_codec_problem", lambda: codec)
        res = ce.ContainerResult(is_container=True, container_type="rar")
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        member = ce.ArchiveMember("a.rar!/docs/a.txt")
        ContainerExtractor(passwords=("infected", "malware"))._rar_member(
            rf, info, member, tmp_path / "a.rar", sandbox, 1, None, res)
        assert res.members == [member]
        return res, member
    return run


def test_a_rar_member_without_a_decompressor_is_named_not_scanned(tmp_path, rar_stand_in):
    rf = _Rar(_CannotExec())
    res, member = rar_stand_in(rf, _rar_info(), tmp_path)
    assert member.skipped_reason == "needs a RAR decompressor (7-Zip, unrar or unar)"
    assert not member.extracted and rf.tries == [None]
    assert ce._MISSING_LIBRARY["rar-tool"] in res.missing_support


def test_an_encrypted_rar_member_with_only_bsdtar_says_why(tmp_path, rar_stand_in):
    res, member = rar_stand_in(_Rar(_CannotExec()), _rar_info(encrypted=True), tmp_path,
                               decrypts=False)
    assert member.skipped_reason == ce.BSDTAR_NO_PASSWORDS and member.encrypted


def test_a_7zip_without_the_rar_codec_is_blamed_not_the_password(tmp_path, rar_stand_in):
    rf = _Rar(RuntimeError("CRC error"))
    res, member = rar_stand_in(rf, _rar_info(encrypted=True), tmp_path, codec=ce.RAR_NO_CODEC)
    assert member.skipped_reason == ce.RAR_NO_CODEC
    assert len(rf.tries) == 1                             # no further passwords tried
    assert ce._MISSING_LIBRARY["rar-codec"] in res.missing_support


def test_a_stored_rar_member_needs_no_codec(tmp_path, rar_stand_in):
    """One with a wrong checksum was not read beside a 7-Zip without the RAR codec, which was named as the reason."""
    rf, info = _Rar(RuntimeError("CRC error")), _rar_info()
    info.compress_type = 0x30
    res, member = rar_stand_in(rf, info, tmp_path, codec=ce.RAR_NO_CODEC)
    assert len(rf.tries) == 2 and not res.missing_support           # the second time without the checksum


def test_every_password_is_tried_before_a_rar_member_is_given_up(tmp_path, rar_stand_in):
    rf = _Rar(RuntimeError("wrong password"))
    res, member = rar_stand_in(rf, _rar_info(encrypted=True), tmp_path)
    assert "infected" in rf.tries and "malware" in rf.tries
    assert not member.extracted
