"""The same files and links in an archive of each format the scanner unpacks (CR-57)."""

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

import detectors.container_extractor as ce
from tests.rar_builder import build_rar

LINK = 0o120777                     # a symbolic link, as Unix writes it down
ZIP, TAR, TGZ = "zip", "tar", "tar.gz"
SEVEN = pytest.param("7z", marks=pytest.mark.skipif(not ce.SEVENZIP_AVAILABLE, reason="py7zr not installed"))
RAR = pytest.param("rar", marks=pytest.mark.skipif(not ce.RAR_AVAILABLE, reason="rarfile not installed"))
ISO = pytest.param("iso", marks=pytest.mark.skipif(not ce.ISO_AVAILABLE, reason="pycdlib not installed"))
KINDS = [ZIP, TAR, TGZ, SEVEN, RAR, ISO]


def build(path, files, links=None):
    """The archive `path`, its format by its name: the `links` {name: target} come first."""
    path, links = Path(path), links or {}
    kind = "tar.gz" if path.name.endswith(".tar.gz") else path.suffix[1:]
    {"zip": _zip, "tar": _tar, "tar.gz": _tar, "7z": _seven, "rar": _rar, "iso": _iso}[kind](path, files, links)
    return path


def _zip(path, files, links):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, target in links.items():
            info = zipfile.ZipInfo(name)
            info.create_system, info.external_attr = 3, LINK << 16
            z.writestr(info, target)
        for name, data in files.items():
            z.writestr(name, data)


def _tar(path, files, links):
    with tarfile.open(path, "w:gz" if path.suffix == ".gz" else "w") as t:
        for name, target in links.items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            t.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


def _seven(path, files, links):
    import py7zr
    with py7zr.SevenZipFile(path, "w") as z:
        for name, data in [*links.items(), *files.items()]:
            z.writestr(data, name)
        for entry in z.header.files_info.files:
            if entry["filename"] in links:
                entry["attributes"] = 0x8000 | LINK << 16


def _rar(path, files, links):
    build_rar(path, [*((name, target.encode()) for name, target in links.items()), *files.items()],
              unix_modes=dict.fromkeys(links, LINK))


def _iso(path, files, links):
    import pycdlib
    iso = pycdlib.PyCdlib()
    iso.new(rock_ridge="1.09")
    short = {"": ""}
    names = [*links, *files]
    for n, folder in enumerate(dict.fromkeys(name[:at] for name in names for at, c in enumerate(name) if c == "/")):
        above, _, leaf = folder.rpartition("/")
        short[folder] = f"{short[above]}/D{n}"
        iso.add_directory(short[folder], rr_name=leaf)
    for n, name in enumerate(names):
        above, _, leaf = name.rpartition("/")
        at = f"{short[above]}/F{n}.;1"
        if name in links:
            iso.add_symlink(at, leaf, links[name])
        else:
            iso.add_fp(io.BytesIO(files[name]), len(files[name]), at, rr_name=leaf)
    iso.write(str(path))
    iso.close()
