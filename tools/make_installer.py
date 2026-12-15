#!/usr/bin/env python3
"""Wrap a finished folder build (python build.py) in a native installer.

    python tools/make_installer.py deb     # Linux: dist/aegis-sentinel_<version>_<arch>.deb
    python tools/make_installer.py inno    # Windows: dist/aegis-sentinel-<version>-windows-x86_64-setup.exe
    python build.py --installer            # build, smoke-test, archive, then the above for this OS

deb   needs dpkg-deb (any Debian or Ubuntu host). The package installs the
      bundle read-only under /opt/aegis-sentinel, puts hrd-scanner and
      hrd-scanner-gui into /usr/bin (small launchers) and adds a desktop menu entry. Per-user
      data (settings, .env, quarantine) stays in the user's home, as in the
      archive build. Remove with `sudo apt remove aegis-sentinel`.
inno  needs Inno Setup 6 (ISCC.exe; `choco install innosetup` or the
      installer from jrsoftware.org). The setup installs for the current user
      without administrator rights by default (%LOCALAPPDATA%\\Programs), adds
      Start-menu entries and, unless unticked, puts hrd-scanner on the user's
      PATH; the uninstaller in Apps & features removes all of it.

Neither installer is signed: Windows SmartScreen warns until the setup is
Authenticode-signed (paid certificate, see docs/RELEASING.md). Each installer's
SHA-256 is added to dist/SHA256SUMS like the archives.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
APP_NAME = "HybridRansomwareDetector"            # the folder build.py makes in dist/
PACKAGE = "aegis-sentinel"
DISPLAY_NAME = "Aegis Sentinel"
PROGRAMS = ("hrd-scanner", "hrd-scanner-gui")
INSTALL_DIR = f"/opt/{PACKAGE}"
ISS = ROOT / "installers" / "windows" / "aegis-sentinel.iss"
HOMEPAGE = "https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector"
MAINTAINER = "Abdelrahman El-Maghraby"


def engine_version() -> str:
    m = re.search(r'^ENGINE_VERSION\s*=\s*"([^"]+)"',
                  (ROOT / "engine" / "config.py").read_text(encoding="utf-8"), re.M)
    if not m:
        sys.exit("Could not read ENGINE_VERSION from engine/config.py")
    return m.group(1)


def deb_version(version: str) -> str:
    """4.9.0-beta.2 -> 4.9.0~beta.2: a tilde sorts before the release in dpkg,
    as a pre-release should."""
    if not re.fullmatch(r"\d+(\.\d+)*([-.~+][0-9A-Za-z.]+)?", version):
        raise ValueError(f"not a version dpkg accepts: {version!r}")
    return version.replace("-", "~", 1)


def numeric_version(version: str) -> str:
    """The x.y.z part, for Windows file-version fields that take numbers only."""
    m = re.match(r"\d+(\.\d+){0,3}", version)
    if not m:
        raise ValueError(f"no numeric version in {version!r}")
    return m.group(0)


def deb_arch() -> str:
    dpkg = shutil.which("dpkg")
    if dpkg:
        out = subprocess.run([dpkg, "--print-architecture"], capture_output=True,
                             text=True, check=False).stdout.strip()
        if out:
            return out
    machine = platform.machine().lower()
    return {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)


def glibc_floor() -> Optional[str]:
    """PyInstaller bundles link against the build host's glibc and need at
    least that version where they run."""
    name, ver = platform.libc_ver()
    return ver if name == "glibc" and ver else None


def control_fields(version: str, arch: str, installed_kib: int,
                   libc: Optional[str]) -> Dict[str, str]:
    fields = {
        "Package": PACKAGE,
        "Version": deb_version(version),
        "Architecture": arch,
        "Maintainer": MAINTAINER,
        "Installed-Size": str(installed_kib),
        "Section": "utils",
        "Priority": "optional",
        "Homepage": HOMEPAGE,
    }
    if libc:
        fields["Depends"] = f"libc6 (>= {libc})"
    fields["Recommends"] = "libx11-6"                 # the desktop window
    fields["Description"] = (
        "Hybrid ransomware detector (CLI and desktop app)\n"
        " Aegis Sentinel inspects files without running them (documents, archives,\n"
        " programs, scripts, e-mail) and gives a 0-100 risk score with the reasons.\n"
        " This package installs the standalone build under /opt/aegis-sentinel;\n"
        " settings and data stay in each user's home folder.")
    return fields


DESKTOP_ENTRY = f"""[Desktop Entry]
Type=Application
Name={DISPLAY_NAME}
Comment=Scan files for ransomware without running them
Exec=hrd-scanner-gui
Terminal=false
Categories=Utility;Security;
"""


def _tree_size_kib(path: Path) -> int:
    total = sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())
    return max(1, (total + 1023) // 1024)


def stage_deb(src: Path, root: Path, version: str, arch: str,
              libc: Optional[str] = None) -> Path:
    """Lay out the package tree under root (not yet packed)."""
    missing = [p for p in PROGRAMS if not (src / p).is_file()]
    if missing:
        sys.exit(f"{src} is not a folder build: {', '.join(missing)} missing "
                 "(run `python build.py` first)")
    opt = root / INSTALL_DIR.lstrip("/")
    shutil.copytree(src, opt, symlinks=True)
    bindir = root / "usr" / "bin"
    bindir.mkdir(parents=True)
    for prog in PROGRAMS:
        # a small launcher, not a symlink: the bundle finds its _internal folder
        # from its own path, which stays /opt/... this way on every PyInstaller
        (bindir / prog).write_text(f'#!/bin/sh\nexec {INSTALL_DIR}/{prog} "$@"\n', encoding="utf-8")
        (bindir / prog).chmod(0o755)
    apps = root / "usr" / "share" / "applications"
    apps.mkdir(parents=True)
    (apps / f"{PACKAGE}.desktop").write_text(DESKTOP_ENTRY, encoding="utf-8")
    doc = root / "usr" / "share" / "doc" / PACKAGE
    doc.mkdir(parents=True)
    shutil.copyfile(ROOT / "LICENSE", doc / "copyright")
    for d in [root, *(p for p in root.rglob("*") if p.is_dir() and not p.is_symlink())]:
        d.chmod(0o755)
    for f in (p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        f.chmod(0o755 if os.access(f, os.X_OK) else 0o644)
    debian = root / "DEBIAN"
    debian.mkdir(mode=0o755)
    fields = control_fields(version, arch, _tree_size_kib(root), libc)
    (debian / "control").write_text(
        "".join(f"{k}: {v}\n" for k, v in fields.items()), encoding="utf-8")
    return root


def add_checksum(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    sums = path.parent / "SHA256SUMS"
    lines = [ln for ln in (sums.read_text().splitlines() if sums.exists() else [])
             if not ln.endswith(path.name)]
    sums.write_text("\n".join(lines + [f"{digest}  {path.name}"]) + "\n")
    return digest


def build_deb(src: Path, out_dir: Path, version: str) -> Path:
    dpkg_deb = shutil.which("dpkg-deb")
    if not dpkg_deb:
        sys.exit("dpkg-deb not found: build the .deb on Debian or Ubuntu")
    arch = deb_arch()
    out = out_dir / f"{PACKAGE}_{deb_version(version)}_{arch}.deb"
    with tempfile.TemporaryDirectory() as tmp:
        root = stage_deb(src, Path(tmp) / "pkg", version, arch, glibc_floor())
        subprocess.run([dpkg_deb, "--root-owner-group", "-Zxz", "--build", str(root), str(out)],
                       check=True)
    return out


def find_iscc() -> Optional[str]:
    for candidate in (os.environ.get("ISCC"), shutil.which("iscc"), shutil.which("ISCC")):
        if candidate and Path(candidate).is_file():
            return candidate
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base:
            exe = Path(base) / "Inno Setup 6" / "ISCC.exe"
            if exe.is_file():
                return str(exe)
    return None


def iscc_defines(src: Path, out_dir: Path, version: str) -> List[str]:
    return [f"/DAppVersion={version}", f"/DAppNumericVersion={numeric_version(version)}",
            f"/DSourceDir={src}", f"/DOutputDir={out_dir}", f"/DRepoDir={ROOT}"]


def build_inno(src: Path, out_dir: Path, version: str) -> Path:
    iscc = find_iscc()
    if not iscc:
        sys.exit("Inno Setup 6 (ISCC.exe) not found: `choco install innosetup`, "
                 "or set ISCC to its path")
    for prog in PROGRAMS:
        if not (src / f"{prog}.exe").is_file():
            sys.exit(f"{src} is not a Windows folder build ({prog}.exe missing)")
    subprocess.run([iscc, "/Qp", *iscc_defines(src, out_dir, version), str(ISS)], check=True)
    out = out_dir / f"{PACKAGE}-{version}-windows-x86_64-setup.exe"
    if not out.is_file():
        sys.exit(f"Inno Setup finished but {out.name} is not in {out_dir}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n\n", 1)[1])
    ap.add_argument("kind", choices=["deb", "inno"])
    ap.add_argument("--src", type=Path, default=DIST / APP_NAME,
                    help="the folder build (default dist/%(default)s)")
    ap.add_argument("--out", type=Path, default=DIST, help="output folder")
    ap.add_argument("--version", default=None, help="default: ENGINE_VERSION")
    args = ap.parse_args(argv)
    version = args.version or engine_version()
    src = args.src.resolve()
    if not src.is_dir():
        sys.exit(f"{src} not found: run `python build.py` first")
    args.out.mkdir(parents=True, exist_ok=True)
    out_dir = args.out.resolve()
    out = (build_deb if args.kind == "deb" else build_inno)(src, out_dir, version)
    add_checksum(out)
    print(f"Installer: {out}  ({out.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
