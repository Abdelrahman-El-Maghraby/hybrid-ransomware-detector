"""CR-55: an archive or a disk image that shows a shortcut and hides the program that it starts.
Windows lists only "Invoice.lnk"; the attribute of the other file, or of its folder, is in the
archive. A portable program with its shortcut looks the same but hides nothing."""

import io
import subprocess
import zipfile
from importlib.util import find_spec
from pathlib import Path

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from detectors.container_extractor import ContainerExtractor
from detectors.scoring import ScoringMatrix
from engine.report import FINDING_SECTIONS
from tests.helpers import make_pe
from tests.lnk_builder import shortcut
from tests.rar_builder import build_rar
from tests.test_scanner_integration import _config

PROGRAM = make_pe()
FILES = {"Invoice.lnk": shortcut("D:\\x\\data\\setup.exe", relative=".\\data\\setup.exe"),
         "data/setup.exe": PROGRAM, "data/notes.txt": b"nothing"}


def folders(files):
    """Every folder around the files, the outer ones first."""
    return list(dict.fromkeys(name[:n + 1] for name in files for n, letter in enumerate(name) if letter == "/"))


def zipped(path, files, hidden=()):
    with zipfile.ZipFile(path, "w") as z:
        for name in [*folders(files), *files]:
            info = zipfile.ZipInfo(name)
            info.create_system, info.external_attr = 0, (0x10 if name.endswith("/") else 0x20) | (2 if name in hidden else 0)
            z.writestr(info, files.get(name, b""))


def rar(path, files, hidden=()):
    build_rar(path, [*files.items(), *((name, b"") for name in folders(files))], hidden=hidden)


def seven(path, files, hidden=()):
    import py7zr
    with py7zr.SevenZipFile(path, "w") as z:
        source = path.with_name("source")
        for name, data in files.items():
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_bytes(data)
        for one in sorted(source.iterdir()):
            z.writeall(one, one.name)
        for entry in z.header.files_info.files:
            if entry["filename"] in hidden or entry["filename"] + "/" in hidden:
                entry["attributes"] |= 2


def disk(path, files, hidden=(), rock=True, joliet=True):
    import pycdlib
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3 if joliet else None, rock_ridge="1.09" if rock else None)

    def names(name, short):
        out = {"iso_path": short}
        if joliet:
            out["joliet_path"] = "/" + name
        return {**out, **({"rr_name": name.rpartition("/")[2]} if rock else {})}

    def hide(name, short):
        if name in hidden:
            iso.set_hidden(**({"joliet_path": "/" + name.rstrip("/")} if joliet else {"iso_path": short}))

    short = {"": ""}
    for n, name in enumerate(folders(files)):
        short[name] = f"{short[name[:name.rfind('/', 0, -1) + 1]]}/D{n}"
        iso.add_directory(**names(name.rstrip("/"), short[name]))
        hide(name, short[name])
    for n, (name, data) in enumerate(files.items()):
        at = f"{short[name[:name.rfind('/') + 1]]}/F{n}.{name.rpartition('.')[2].upper()};1"
        iso.add_fp(io.BytesIO(data), len(data), **names(name, at))
        hide(name, at)
    iso.write(str(path))
    iso.close()


FORMATS = [
    pytest.param("zip", zipped, id="zip"),
    pytest.param("rar", rar, id="rar", marks=pytest.mark.skipif(not ce.RAR_AVAILABLE, reason="rarfile not installed")),
    pytest.param("7z", seven, id="7z", marks=pytest.mark.skipif(not ce.SEVENZIP_AVAILABLE, reason="py7zr not installed")),
    pytest.param("iso", disk, id="iso", marks=pytest.mark.skipif(find_spec("pycdlib") is None, reason="pycdlib not installed")),
]


def inside(path):
    with ContainerExtractor().open(path) as res:
        return [name.split("!/", 1)[1] for name in res.hidden_programs], res


@pytest.mark.parametrize("hidden", ["data/", "data/setup.exe"], ids=["folder", "file"])
@pytest.mark.parametrize("kind, build", FORMATS)
def test_a_program_that_the_archive_hides(tmp_path, kind, build, hidden):
    path = tmp_path / f"Invoice.{kind}"
    build(path, FILES, hidden=(hidden,))
    found, res = inside(path)
    assert found == ["data/setup.exe"]
    assert {m.name.split("!/")[1] for m in res.members if m.hidden} == (
        {"data/setup.exe", "data/notes.txt"} if hidden.endswith("/") else {"data/setup.exe"})
    assert "1 program(s) hidden from view" in res.detail


@pytest.mark.parametrize("kind, build", FORMATS)
def test_what_an_ordinary_archive_hides(tmp_path, kind, build):
    for number, (files, hidden) in enumerate([
        (FILES, ()),                                                      # a portable program
        (FILES, ("data/notes.txt",)),
        (FILES, ("Invoice.lnk",)),                                        # nobody sees the shortcut
        ({"setup.exe": PROGRAM, "data/a.dll": PROGRAM}, ("data/",)),      # no shortcut
        # the copy of a user's folder
        ({"Desktop/App.lnk": FILES["Invoice.lnk"], "AppData/App/app.exe": PROGRAM}, ("AppData/", "AppData/App/")),
    ]):
        path = tmp_path / str(number) / f"a.{kind}"
        path.parent.mkdir()
        build(path, files, hidden=hidden)
        found, res = inside(path)
        assert found == [] and "hidden from view" not in res.detail, number


@pytest.mark.skipif(find_spec("pycdlib") is None, reason="pycdlib not installed")
@pytest.mark.parametrize("rock, joliet", [(True, False), (False, True), (False, False)], ids=["Rock Ridge", "Joliet", "short names"])
def test_every_kind_of_names_in_a_disk_image(tmp_path, rock, joliet):
    path = tmp_path / "a.iso"
    short = {"INVOICE.LNK": FILES["Invoice.lnk"], "SETUP.EXE": PROGRAM}
    if not (rock or joliet):
        import pycdlib
        iso = pycdlib.PyCdlib()
        iso.new()
        for name, data in short.items():
            iso.add_fp(io.BytesIO(data), len(data), f"/{name};1")
        iso.set_hidden(iso_path="/SETUP.EXE;1")
        iso.write(str(path))
        iso.close()
    else:
        disk(path, FILES, ("data/setup.exe",), rock, joliet)
    assert inside(path)[0] == (["data/setup.exe"] if rock or joliet else ["SETUP.EXE"])


def test_an_archive_inside_another_and_one_made_on_a_mac(tmp_path):
    inner = tmp_path / "Invoice.zip"
    zipped(inner, FILES, ("data/",))
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.write(inner, "Invoice.zip")
        z.writestr("setup.exe", PROGRAM)
    assert inside(outer)[0] == ["Invoice.zip!/data/setup.exe"]
    mac = tmp_path / "mac.zip"
    with zipfile.ZipFile(mac, "w") as z:
        for name, data in FILES.items():
            info = zipfile.ZipInfo(name)
            info.create_system, info.external_attr = 3, 0o100644 << 16
            z.writestr(info, data)
    assert inside(mac)[0] == []


SEVEN_ZIP = Path("C:/Program Files/7-Zip/7z.exe")


@pytest.mark.skipif(not SEVEN_ZIP.is_file(), reason="needs 7-Zip on Windows, which keeps the attributes of Windows")
@pytest.mark.parametrize("kind", ["zip", "7z"])
def test_what_7_zip_writes_on_windows(tmp_path, kind):
    source = tmp_path / "source"
    (source / "data").mkdir(parents=True)
    for name, data in FILES.items():
        (source / name).write_bytes(data)
    subprocess.run(["attrib", "+h", str(source / "data")], check=True, timeout=60)
    path = tmp_path / f"Invoice.{kind}"
    subprocess.run([str(SEVEN_ZIP), "a", str(path), ".\\*"], cwd=source, check=True, capture_output=True, timeout=60)
    assert inside(path)[0] == ["data/setup.exe"]


def test_the_result_the_points_and_the_report(tmp_path):
    scanner = RS.RansomwareScanner(_config(tmp_path, isolate_scans=False))
    path = Path(tmp_path) / "Invoice.zip"

    def points(hidden):
        zipped(path, FILES, hidden)
        result = scanner.scan_file(str(path))
        return {c["indicator"]: c["points"] for c in result["score_breakdown"]["contributions"]}, result

    shown, hidden = points(()), points(("data/",))
    assert "archive_hidden_program" not in shown[0] and shown[1]["scan_results"]["archive"]["hidden_programs"] == []
    assert hidden[0]["archive_hidden_program"] == ScoringMatrix().W_ARCHIVE_HIDDEN and hidden[1]["verdict"] == "High"
    archive = hidden[1]["scan_results"]["archive"]
    assert archive["hidden_programs"] == ["Invoice.zip!/data/setup.exe"]
    assert [m["name"] for m in archive["members"] if m.get("hidden")] == ["Invoice.zip!/data/setup.exe", "Invoice.zip!/data/notes.txt"]
    [program] = [m for m in archive["member_results"] if m["name"].endswith("setup.exe")]
    assert "hidden_program" in program["archive_flags"]
    lines = [one for section in FINDING_SECTIONS for one in section(hidden[1]["scan_results"])]
    assert any("hidden program: Invoice.zip!/data/setup.exe" in one for one in lines)
