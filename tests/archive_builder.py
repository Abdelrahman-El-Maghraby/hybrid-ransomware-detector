"""The same files and links in an archive of each format the scanner unpacks (CR-57)."""

import io
import tarfile
import zipfile
from importlib.util import find_spec
from pathlib import Path

import pytest

import detectors.container_extractor as ce
from tests.rar_builder import build_rar

LINK = 0o120777                     # a symbolic link, as Unix writes it down
ZIP, TAR, TGZ = "zip", "tar", "tar.gz"
SEVEN = pytest.param("7z", marks=pytest.mark.skipif(not ce.SEVENZIP_AVAILABLE, reason="py7zr not installed"))
RAR = pytest.param("rar", marks=pytest.mark.skipif(not ce.RAR_AVAILABLE, reason="rarfile not installed"))
ISO = pytest.param("iso", marks=pytest.mark.skipif(find_spec("pycdlib") is None, reason="pycdlib not installed"))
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


def marked(path, files):
    """The archive `path` whose `files` call themselves links, but hold their own content."""
    path = Path(path)
    if path.suffix == ".iso":
        _marked_iso(path, files)
    elif path.suffix == ".rar":
        build_rar(path, files.items(), unix_modes=dict.fromkeys(files, LINK))
    else:
        {".zip": _zip, ".7z": _seven}[path.suffix](path, {}, files)
    return path


def _marked_iso(path, files):
    """The names for Unix are links with content. Windows reads the other list of names, which has no links."""
    import pycdlib
    disc = pycdlib.PyCdlib()
    disc.new(rock_ridge="1.09", joliet=3)
    for n, (name, data) in enumerate(files.items()):
        disc.add_fp(io.BytesIO(data), len(data), f"/F{n}.;1", rr_name=name, joliet_path="/" + name)
        disc.rm_hard_link(iso_path=f"/F{n}.;1")
        disc.add_symlink(f"/F{n}.;1", name, "notes.txt")
    out = io.BytesIO()
    disc.write_fp(out)
    disc.close()
    raw = bytearray(out.getvalue())
    for n, name in enumerate(files):                # each link gets the place and the size of the file
        link, file = (raw.index(bytes([len(b)]) + b) - 32 for b in (b"F%d.;1" % n, name.encode("utf-16-be")))
        raw[link + 2:link + 18] = raw[file + 2:file + 18]
    path.write_bytes(raw)


_TAR_FIELDS = {"mode": 100, "size": 124, "date": 136}


def tar_entry(name, data=b"", kind=b"0", link=b"", check=b"%06o\0 ", **fields):
    """One entry of a TAR. `fields` are the bytes in place of its numbers, `check` is how its checksum is written."""
    head = bytearray(512)
    for at, value in ((0, name), (100, b"0000644\0"), (108, b"0000000\0"), (116, b"0000000\0"),
                      (124, b"%011o\0" % len(data)), (136, b"00000000000\0"), (148, b" " * 8), (156, kind), (157, link),
                      (257, b"ustar\x0000"), *((_TAR_FIELDS[key], value) for key, value in fields.items())):
        head[at:at + len(value)] = value
    head[148:156] = check % sum(head)
    return bytes(head) + data + bytes(-len(data) % 512)


def unpacked(path):
    """{name: content, None if it was not unpacked}, and is that everything?"""
    with ce.ContainerExtractor().open(Path(path)) as res:
        files = {m.name.partition("!/")[2]: Path(m.path).read_bytes() if m.extracted else None for m in res.members}
        gaps = res.unreadable_members + res.skipped_members + sum(m.damaged or bool(m.skipped_reason) for m in res.members)
        return files, not gaps
