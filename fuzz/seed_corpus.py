#!/usr/bin/env python3
"""Generate benign seed bytes in a scratch directory, never download samples."""

import argparse
import io
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.macos_builder import build_dmg, build_pkg, cpio_odc
from tests.test_fuzz_parsers import SEEDS

# One kind per target of fuzz_pe_rar_ole.py, in the same order (the index is
# the first byte of each seed).
PE_RAR_OLE_KINDS = ["pe", "pe", "rar", "ole_doc", "ole_xls", "ole_doc", "ole_ppt"]


def pe_rar_ole_seeds(root):
    """Benign PE, RAR and OLE files built from scratch by the test builders."""
    from detectors.cfb_writer import write_cfb
    from tests.helpers import make_pe
    from tests.rar_builder import build_rar
    word = bytearray(512)
    word[0:2] = b"\xec\xa5"                                   # FIB magic, no text
    biff = b"\x09\x08\x08\x00\x00\x06\x05\x00" + b"\0" * 4 + b"\x0a\x00\x00\x00"  # BOF, EOF
    return {
        "pe": make_pe(imports={"kernel32.dll": ["ExitProcess"]}, strings=b"hello\0"),
        "rar": build_rar(root / "s.rar", [("readme.txt", b"hello")]).read_bytes(),
        "ole_doc": write_cfb({"WordDocument": bytes(word), "1Table": b"\0" * 64}),
        "ole_xls": write_cfb({"Workbook": biff}),
        "ole_ppt": write_cfb({"PowerPoint Document": b"\0" * 64, "Current User": b"\0" * 32}),
    }


def generate(group, destination):
    destination.mkdir(parents=True, exist_ok=True)
    if group == "pe_rar_ole":
        with tempfile.TemporaryDirectory(prefix="aegis_fuzz_seeds_") as tmp:
            seeds = pe_rar_ole_seeds(Path(tmp))
        _write(destination, PE_RAR_OLE_KINDS, seeds)
        print(f"Generated {len(list(destination.iterdir()))} seeds for {group}")
        return
    seeds = dict(SEEDS)
    seeds["bin"] = bytes(range(256)) * 8
    # Benign OLE container, for structural macro parsing (no VBA payload).
    seeds["ole"] = seeds["msg"]
    with tempfile.TemporaryDirectory(prefix="aegis_fuzz_seeds_") as tmp:
        root = Path(tmp)
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            info = tarfile.TarInfo("readme.txt")
            info.size = 5
            archive.addfile(info, io.BytesIO(b"hello"))
        seeds["dmg"] = build_dmg(root / "safe.dmg", partition=tar.getvalue()).read_bytes()
        seeds["pkg"] = build_pkg(root / "safe.pkg", payload=[
            ("./readme.txt", b"hello", 0o100644)]).read_bytes()
    kinds = (["zip", "docx", "docx", "pdf", "eml", "msg", "html", "js",
              "elf", "one", "bin", "dmg", "pkg", "lnk"] if group == "parsers" else
             ["docx", "pdf", "docx", "ole", "ole", "docx", "pdf", "docx",
              "rtf", "bin", "bin", "bin"])
    _write(destination, kinds, seeds)
    if group == "parsers":
        (destination / "255-cpio").write_bytes(
            b"\xff" + cpio_odc([("readme.txt", b"hello", 0o100644)]))
    print(f"Generated {len(list(destination.iterdir()))} seeds for {group}")


def _write(destination, kinds, seeds):
    for index, kind in enumerate(kinds):
        data = seeds[kind]
        for variant, content in [("valid", data), ("truncated", data[:32]),
                                 ("empty", b"\x00"), ("tail", data + b"\xff" * 16)]:
            (destination / f"{index:02d}-{kind}-{variant}").write_bytes(bytes([index]) + content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("group", choices=["parsers", "b4", "pe_rar_ole"])
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    generate(args.group, args.destination)
