"""CR-57: a link in an archive is ordinary; what it is used for can be an attack.

Every link in a ZIP, 7z, RAR or ISO, and in a tar every link with ".." in it, was an "escape"
(Critical), as in any package of software. Now a link counts when something is stored through it,
when it asks another computer, or when it shows the secrets of this one. Nothing is ever made or
followed: only the words are judged."""

import io
import tarfile
import tracemalloc
import unicodedata

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from detectors.container_extractor import ContainerExtractor
from tests.archive_builder import KINDS, LINK, TAR, TGZ, ZIP, build
from tests.helpers import make_zipcrypto_zip
from tests.rar_builder import build_rar
from tests.test_scanner_integration import _config, _indicators


def scan(path, **limits):
    with ContainerExtractor(**limits).open(path) as res:
        return res


def names(members):
    return [getattr(m, "name", m).split("!/", 1)[1] for m in members]


def refused(res):
    return names(m for m in res.members if m.skipped_reason == "unsafe path (zip slip)")


@pytest.mark.parametrize("kind", KINDS)
def test_the_links_of_software_are_no_attack(tmp_path, kind):
    files = {"lib/libx.so.1": b"x", "README.md": b"read me", "doc/a.txt": b"a", "etc/passwd": b"nobody"}
    links = {"lib/libx.so": "libx.so.1", "latest": "lib", "share/doc/README": "../../README.md",
             "Doc": "doc", "users": "etc/passwd", "me": "."}
    res = scan(build(tmp_path / f"tool.{kind}", files, links))
    assert not res.zip_slip and not res.links_out and not res.unreadable_members
    assert sorted(names(res.members)) == sorted(files) and all(m.extracted for m in res.members)


@pytest.mark.parametrize("kind", KINDS)
def test_a_link_to_a_program_of_the_computer_is_a_remark(tmp_path, kind):
    links = {"bin/python": "/usr/bin/python3", "certs": "../../../etc/ssl/cert.pem"}
    res = scan(build(tmp_path / f"venv.{kind}", {"a.txt": b"a"}, links))
    assert not res.zip_slip and res.links_out == 2
    assert "2 link(s) lead out of the archive (never followed)" in res.detail


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("target", [
    "/etc/passwd", "../../../etc/shadow", "/Users/me/.ssh/id_rsa", "../../.aws/credentials", "/root/.ssh",
    "/net/10.0.0.5/share", "//files.example/share/x", "//me@10.0.0.5/x"])
def test_a_link_to_secrets_or_to_another_computer_is_refused(tmp_path, kind, target):
    res = scan(build(tmp_path / f"a.{kind}", {"ok.txt": b"fine"}, {"docs/notes": target}))
    assert res.zip_slip and f"symbolic link 'docs/notes' to '{target}'" in res.zip_slip_reason
    assert refused(res) == ["docs/notes"]
    assert [m.extracted for m in res.members if m.name.endswith("ok.txt")] == [True]


@pytest.mark.parametrize("target, bad", [
    (r"\\10.0.0.5\share\x", True), (r"\??\UNC\files\share", True), (r"C:\Windows\win.ini", True),
    (r"..\..\Windows\win.ini", True), ("//usr/lib/libx.so", False), ("/etc/ssl/certs", False),
    ("/network/x", False), ("/home/me/ssh/notes", False)])
def test_which_places_count(tmp_path, target, bad):
    assert scan(build(tmp_path / "a.zip", {}, {"x": target})).zip_slip is bad


@pytest.mark.parametrize("kind", KINDS)
def test_what_is_stored_beneath_a_link_is_refused(tmp_path, kind):
    # whoever unpacks it with a program that follows links writes to that folder
    if kind == "iso":
        pytest.skip("a disk image has one entry for each name")
    res = scan(build(tmp_path / f"a.{kind}", {"cfg/run.sh": b"#!/bin/sh", "ok.txt": b"fine"},
                     {"cfg": "/Users/Shared"}))
    assert res.zip_slip and "'cfg/run.sh', written through a symbolic link" in res.zip_slip_reason
    assert refused(res) == ["cfg/run.sh"] and not any(m.executable for m in res.members if m.extracted)


@pytest.mark.parametrize("link, stored", [
    ("Folder", "folder/x.txt"), ("folder", "FOLDER\\x.txt"), ("folder", "folder./x.txt"),
    ("caf\u00e9", unicodedata.normalize("NFD", "caf\u00e9") + "/x.txt"), ("a/b", "a//b/x.txt"),
    ("notes.txt", "notes.txt"), ("notes.txt", "Notes.TXT")])
def test_another_spelling_of_the_link_is_the_same_place(tmp_path, link, stored):
    res = scan(build(tmp_path / "a.zip", {stored: b"x"}, {link: "/Users/Shared/y"}))
    assert res.zip_slip and "written through a symbolic link" in res.zip_slip_reason


@pytest.mark.parametrize("kind", [ZIP, TAR])
def test_links_that_only_seem_to_stay_inside(tmp_path, kind):
    # a -> . and a/b -> .. each stay inside by their words; together they lead one folder up
    res = scan(build(tmp_path / f"a.{kind}", {"b/evil.sh": b"x"}, {"a": ".", "a/b": ".."}))
    assert res.zip_slip and refused(res) == ["a/b"]


def test_a_name_that_only_begins_like_a_link_is_another_file(tmp_path):
    files = {"lib64/x.txt": b"x", "lib-old/x.txt": b"x", "lib.txt": b"x"}
    assert not scan(build(tmp_path / "a.zip", files, {"lib": "lib64"})).zip_slip


# ------------------------------------------------------------------ hard links (tar)
def tar_with(path, *entries):
    with tarfile.open(path, "w") as t:
        for name, kind, content in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(content)
                t.addfile(info, io.BytesIO(content))
            else:
                info.linkname = content
                t.addfile(info)
    return path


def test_hard_links_between_files_are_ordinary(tmp_path):
    res = scan(tar_with(tmp_path / "git.tar", ("bin/git", tarfile.REGTYPE, b"x"),
                        ("bin/git-add", tarfile.LNKTYPE, "bin/git"), ("current", tarfile.SYMTYPE, "bin")))
    assert not res.zip_slip and names(res.members) == ["bin/git"]


@pytest.mark.parametrize("name, target, why", [
    ("x", "../../outside", "hard link 'x' to '../../outside'"),
    ("x", "/etc/hosts", "hard link 'x' to '/etc/hosts'"),
    ("../x", "a.txt", "directory traversal"),
    ("x", "there/hosts", "'x', written through a symbolic link"),
    ("there/x", "a.txt", "'there/x', written through a symbolic link")])
def test_a_hard_link_that_reaches_outside_is_refused(tmp_path, name, target, why):
    res = scan(tar_with(tmp_path / "a.tar", ("there", tarfile.SYMTYPE, "/opt"), ("a.txt", tarfile.REGTYPE, b"a"),
                        (name, tarfile.LNKTYPE, target)))
    assert res.zip_slip and why in res.zip_slip_reason and refused(res) == [name]


# ---------------------------------------------------------------- what cannot be read
def test_a_link_that_cannot_be_read_is_said(tmp_path):
    res = scan(build_rar(tmp_path / "a.rar", [("x", b"/etc/passwd"), ("ok.txt", b"fine")],
                         unix_modes={"x": LINK}, packed=["x"]))
    # CR-109: bsdtar, which could not be used until then, writes zeros for it
    assert not res.zip_slip and (res.unreadable_members == 1) != res.members[0].damaged
    assert [(m.name, m.skipped_reason) for m in res.members if m.skipped_reason] == [
        ("a.rar!/x", "a link; where it leads could not be read")]


def test_links_of_a_locked_archive_are_read_with_the_usual_passwords(tmp_path):
    path = make_zipcrypto_zip(tmp_path / "a.zip", "x", b"/etc/passwd", "infected", LINK)
    assert scan(path).zip_slip
    path = make_zipcrypto_zip(tmp_path / "b.zip", "x", b"/etc/passwd", "n0t-in-list", LINK)
    assert not scan(path).zip_slip and scan(path).unreadable_members == 1


def test_a_link_with_the_name_of_a_document_that_opens_a_program(tmp_path):
    path = build(tmp_path / "a.zip", {"data/run.exe": b"MZ", "img/1.jpg": b"x"},
                 {"Invoice.pdf": "data/run.exe", "cover.jpg": "img/1.jpg"})
    assert names(scan(path).double_extension_members) == ["Invoice.pdf"]


# --------------------------------------------------------- beyond the member limit
def test_an_unsafe_name_counts_wherever_it_is(tmp_path):
    # before: only the first 500 names were asked whether they reach outside
    files = {**{f"{n}.txt": b"x" for n in range(8)}, "../../evil.sh": b"x"}
    res = scan(build(tmp_path / "a.zip", files), max_members=5)
    assert res.zip_slip and "directory traversal" in res.zip_slip_reason
    assert len(res.members) <= 6 and res.skipped_members == 4


def test_an_enormous_tar_header_is_not_read_to_find_out_the_type(tmp_path, monkeypatch):
    # tarfile.is_tarfile() read it whole: 2.2 GB of memory for a .tgz of 600 KB
    monkeypatch.setattr(ce, "_TAR_HEADER_LIMIT", 64 * 1024)
    path = tmp_path / "a.tgz"
    info = tarfile.TarInfo("a.txt")
    info.pax_headers = {"comment": "A" * 20_000_000}
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as t:
        t.addfile(info)
    tracemalloc.start()
    try:
        assert ce.detect_container(path) == "tar"
        assert tracemalloc.get_traced_memory()[1] < 2_000_000
    finally:
        tracemalloc.stop()


# ------------------------------------------------------------- through the scanner
@pytest.fixture
def scanner(tmp_path):
    return RS.RansomwareScanner(_config(tmp_path))


@pytest.mark.parametrize("kind", [ZIP, TGZ])
def test_a_package_with_links_is_clean(scanner, tmp_path, kind):
    path = build(tmp_path / "scan" / f"tool.{kind}", {"lib/libx.so.1": b"text", "README.md": b"read me"},
                 {"lib/libx.so": "libx.so.1", "share/README": "../README.md", "python": "/usr/bin/python3"})
    r = scanner.scan_file(str(path))
    assert (r["verdict"], r["risk_score"], r["scan_status"]) == ("Clean", 0, "complete")


@pytest.mark.parametrize("kind", [ZIP, TGZ])
def test_an_archive_that_writes_through_a_link_is_critical(scanner, tmp_path, kind):
    path = build(tmp_path / "scan" / f"a.{kind}", {"cfg/notes.txt": b"x"}, {"cfg": "/Users/Shared"})
    r = scanner.scan_file(str(path))
    assert "archive_zip_slip" in _indicators(r) and r["verdict"] == "Critical"
