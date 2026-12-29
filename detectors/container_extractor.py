"""
Safe archive inspection (ZIP packages, 7z, RAR, ISO, tar and compressed streams):
unpack into a throw-away sandbox,
defend against archive attacks, and hand every member to the full scan
pipeline.

WHY THIS EXISTS
---------------
Malicious documents are usually *delivered* in archives - an invoice.zip
attached to an email - partly because many gateways don't look inside, and
partly because a password-protected archive (password in the email body)
defeats scanning entirely. ISO images are used the same way: files inside an
ISO did not inherit the Windows "downloaded from the internet" mark, so Office
macros and SmartScreen warnings were bypassed.

All formats go through the same checks:

* **Limits** - what fits into the member and byte limits is unpacked, programs,
  scripts and archives first; the rest is checked by name only and the scan is
  reported as partial. Limits are checked against the declared sizes before
  anything is written; ZIP and ISO members are also limited while streaming
  (declared sizes can lie), 7z members are checked right after extraction.
* **Bombs** - a large archive is not one (CR-57). A bomb holds more than the byte
  limit and more than 100 times its own size, is a program filled up with zeros
  until scanners leave it out, has an enormous tar header, or is nested too deep.
* **Path escapes ("zip slip")** - members whose names escape the extraction
  directory (`../../.bashrc`, absolute paths, drive letters) or that would be
  written through a link of the same archive, and links that ask another computer
  or show secrets (`/etc/passwd`). Such members are never written; their presence is
  itself evidence of an attack. Any other link is ordinary, and left out.
* **Executables and lure names** - scripts/executables/shortcuts inside the
  archive (by extension *and* by magic bytes), double extensions like
  `invoice.pdf.exe`, and the right-to-left-override trick (`invoice\\u202Efdp.exe`
  displays as `invoiceexe.pdf`).
* **Encryption** - encrypted members (ZipCrypto, WinZip AES, 7z AES, RAR, including
  7z and RAR archives whose file names are encrypted) are tried against a short list of
  passwords commonly used for malware delivery ("infected", the archive's own
  name, ...). If none works the archive is reported as unreadable, because an
  archive the scanner cannot open is a classic evasion technique.

FORMATS AND LIBRARIES (all optional, pure Python or prebuilt wheels)
--------------------------------------------------------------------
  .zip            standard library; AES members need `pyzipper`
  .7z             `py7zr`
  .iso / .img     pycdlib for ISO and UDF bridges, 7-Zip for UDF-only images
  .cab .arj       local 7-Zip, single volume only
  .ace            stored members and file headers, no compressed data
  .vhd .vhdx      bounded standalone virtual disks, 7-Zip for FAT and NTFS
  .tar and aliases   standard library (plain, gzip, bzip2 or xz compressed)
  .gz .bz2 .xz    single-file streams, with a separate limit on the XZ dictionary
  .jar .msix .appx and bundles    ZIP reader, including nested packages
  .rar            `rarfile` + one decompressor already on the machine: 7-Zip,
                  unrar, unar or bsdtar (RAR's compression is proprietary, so
                  no pure-Python decoder exists)
A recognised archive whose library is missing is reported as unreadable, with
the package to install.

RAR and macOS disk images (and CHM help files, detectors/embedded_content.py)
run an external program. It is only ever asked to decompress ONE member to
stdout (`7z e -so`, `unrar p`), never to write files, so its own path and link
handling (the source of past unrar traversal bugs) is never used: every byte
comes back through a bounded writer and the sandbox naming as the other
formats. RAR member names, sizes, encryption and symlinks are read by `rarfile`
in Python, so the name checks work even with no tool installed; a disk image is
listed with `7z l -slt` first and its links and folders are never requested.
"""

from __future__ import annotations

import contextlib
import gzip
import itertools
import logging
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unicodedata
import zipfile
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import (
    Any,
    BinaryIO,
    Collection,
    Deque,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Set,
    Tuple,
    Union,
    cast,
)

from core.tools import trusted_which
from engine import own_temp
from engine.zip_reader import ZipReader, is_folder, is_zip

from . import java_analysis, java_launch
from .legacy_archives import ace_chunks, ace_files
from .macos_packages import (
    FS_IMAGE_SUFFIXES,
    BudgetExceeded,
    CpioEntry,
    FormatError,
    SevenZipMember,
    TooManyEntries,
    Truncated,
    dmg_kind,
    is_xar,
    read_cpio,
    read_xar,
    sevenzip_list,
    sevenzip_tool,
    stream_decompress,
    xar_read_entry,
)
from .virtual_disks import DiskError, disk_copy, disk_kind, partition_copy, volumes

logger = logging.getLogger("RansomwareScanner.archive")

try:  # WinZip AES (compression type 99); also reads ZipCrypto and plain ZIPs
    import pyzipper as _pyzipper  # type: ignore
    AES_ZIP_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the environment
    _pyzipper = None
    AES_ZIP_AVAILABLE = False

try:
    import py7zr as _py7zr  # type: ignore
    SEVENZIP_AVAILABLE = True
except ImportError:  # pragma: no cover
    _py7zr = None  # type: ignore[assignment]
    SEVENZIP_AVAILABLE = False

try:
    import pycdlib as _pycdlib  # type: ignore
    ISO_AVAILABLE = True
except ImportError:  # pragma: no cover
    _pycdlib = None  # type: ignore[assignment]
    ISO_AVAILABLE = False

try:
    import rarfile as _rarfile  # type: ignore
    RAR_AVAILABLE = True
except ImportError:  # pragma: no cover
    _rarfile = None
    RAR_AVAILABLE = False

PathLike = Union[str, Path]

DEFAULT_PASSWORDS = ("infected", "malware", "virus", "password", "123456", "1234", "123")
EXECUTABLE_EXTENSIONS = frozenset({
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".msi", ".msix", ".appx", ".dll",
    ".cpl", ".jar", ".iso", ".img", ".vhd", ".vhdx", ".one", ".url", ".scf", ".reg",
    ".chm", ".xll", ".sys", ".sh", ".app", ".command", ".pkg", ".mpkg", ".dmg",
})
LURE_EXTENSIONS = frozenset({
    ".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf",
    ".txt", ".jpg", ".jpeg", ".png", ".gif", ".csv", ".zip", ".mp3", ".mp4", ".html",
})
# CR-41: names that deceive nobody, so a document's extension before them is no lure.
# A double click does not start a library: Aspose.Pdf.dll, Ionic.Zip.dll.
_LIBRARIES = frozenset({".dll", ".sys"})
# Ordinary for a file in a folder, though not in an archive or a message: Windows' own list
# of recent documents (report.pdf.lnk), a saved link, and what a developer calls the
# script that makes or holds such a file (page.html.js, export.csv.ps1).
_NAMED_BY_WINDOWS = frozenset({".lnk", ".url"})
_DEVELOPER_SCRIPTS = frozenset({".js", ".jar", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".command"})
_DEVELOPER_FILES = frozenset({".txt", ".html", ".csv", ".zip"})
_EXEC_MAGIC = ((b"MZ", "pe"), (b"\x7fELF", "elf"), (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk"),
               (b"\xcf\xfa\xed\xfe", "macho"), (b"\xce\xfa\xed\xfe", "macho"))
# CR-57: a disk is largely empty, so one that shrinks well is no program filled up with zeros.
_DISKS = frozenset({".iso", ".img", ".vhd", ".vhdx", ".dmg", ".pkg", ".mpkg"})
_LINK_LIMIT = 4096                  # no system follows a longer path
# A link that opens a folder of another computer: a Windows share, or macOS' own /net.
_FAR_LINK = re.compile(r"\A(?:\\\\|\\\?\?\\UNC\\|//[^/]*\w[.@]\w|/net/[^/])", re.I)
_SECRET_LINK = re.compile(r"/(?:etc/(?:passwd|shadow|sudoers|master\.passwd)|win\.ini|"
                          r"\.(?:ssh|aws|gnupg)(?:/.*)?)\Z", re.I | re.S)
_ODD_PATH = re.compile(r"\A\Z|\A[/\\]|\.\.|[:\x00]")        # all that can be an unsafe name
RTLO = "\u202e"   # right-to-left override (escaped: never put the raw character in source)
_HIDDEN = 0x2     # FILE_ATTRIBUTE_HIDDEN
_STREAM_CHUNK = 64 * 1024
_CONTAINER_SUFFIXES = frozenset({".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".cab", ".docm",
                                 ".arj", ".ace",
                                 ".xz", ".bz2", ".txz", ".tbz", ".tbz2", ".appxbundle", ".msixbundle",
                                 ".xlsm", ".pptm", ".doc", ".xls", ".eml", ".msg"})
_SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
_RAR_MAGICS = (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")      # RAR 1.5-4.x, RAR 5
_ISO_DESCRIPTOR_OFFSETS = (0x8001, 0x8801, 0x9001)
_GZIP_MAGIC = b"\x1f\x8b"
# Listing a compressed tar decompresses everything before the last header read, so
# the listing itself stops after this many entries (names past it are not checked).
# CR-57: and after twice the byte limit, for all archives of one scan together.
_TAR_LIST_LIMIT = 10_000
# tarfile reads a PAX or GNU long-name header whole, at the size the archive
# declares: no single read may be larger than this (real ones are a few KB).
_TAR_HEADER_LIMIT = 8 * 1024 * 1024
_TAR_COMPRESSORS = ((b"\x1f\x8b", "gzip"), (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "lzma"))
_STREAM_MAGIC = {".xz": b"\xfd7zXZ\x00", ".bz2": b"BZh", ".gz": _GZIP_MAGIC}
_FORMAT_EXTENSIONS = {"zip": {".zip", ".jar", ".msix", ".appx", ".appxbundle", ".msixbundle"},
                      "vhd": {".vhd"}, "vhdx": {".vhdx"},
                      "cab": {".cab"}, "arj": {".arj"}, "ace": {".ace"},
                      "7z": {".7z"}, "iso": {".iso", ".img"},
                      "rar": {".rar"}, "pkg": {".pkg", ".mpkg"}, "dmg": {".dmg"},
                      "tar": {".tar", ".tgz", ".txz", ".tbz", ".tbz2"},
                      "gz": {".gz"}, "xz": {".xz"}, "bz2": {".bz2"}}
_MISSING_LIBRARY = {"7z": "py7zr", "iso": "pycdlib", "rar": "rarfile", "pkg": "defusedxml",
                    "archive-tool": "7-Zip (to inspect this archive format)",
                    "rar-tool": "7-Zip, unrar or unar (a RAR decompressor)",
                    "rar-codec": "unrar or unar (this 7-Zip build has no RAR codec)",
                    "dmg-tool": "7-Zip (to open DMG disk images)"}
# Programs, not Python packages: the advice is "install", not "pip install".
_MISSING_TOOLS = {_MISSING_LIBRARY["rar-tool"], _MISSING_LIBRARY["rar-codec"], _MISSING_LIBRARY["archive-tool"],
                  _MISSING_LIBRARY["dmg-tool"]}
# Installers carry programs and scripts by design: listed, scanned, not scored as such.
_INSTALLER_FORMATS = ("pkg", "dmg")
# Where the RAR decompressors live on Windows when they are not on PATH.
_RARFILE_TOOL_SETTINGS = ("UNRAR_TOOL", "UNAR_TOOL", "BSDTAR_TOOL", "SEVENZIP_TOOL",
                          "SEVENZIP2_TOOL")
_WINDOWS_RAR_TOOLS = (("SEVENZIP_TOOL", r"7-Zip\7z.exe"), ("UNRAR_TOOL", r"WinRAR\UnRAR.exe"))
_rar_tool_state: Optional[bool] = None
_rar_codec_state: Optional[str] = None
RAR_NO_CODEC = ("the installed 7-Zip has no RAR codec, so it cannot decompress RAR members "
                "(install unrar or unar)")
_RAR_CODEC_NAME = re.compile(r"\bRar[1-5]?\b")


def rar_tool_available() -> bool:
    """True if rarfile can find a program to decompress RAR members (cached)."""
    global _rar_tool_state
    if not RAR_AVAILABLE:
        return False
    if _rar_tool_state is None:
        # rarfile runs these by name; give it absolute paths found outside the
        # current directory (core.tools.trusted_which).
        for setting in _RARFILE_TOOL_SETTINGS:
            name = getattr(_rarfile, setting, None)
            if isinstance(name, str) and name:
                found = trusted_which(name)
                if found:
                    setattr(_rarfile, setting, found)
        if os.name == "nt":
            for setting, rel in _WINDOWS_RAR_TOOLS:
                if os.path.isabs(getattr(_rarfile, setting)):
                    continue
                for base in filter(None, (os.environ.get("ProgramFiles"),
                                          os.environ.get("ProgramFiles(x86)"))):
                    candidate = os.path.join(base, rel)
                    if os.path.isfile(candidate):
                        setattr(_rarfile, setting, candidate)
                        break
        try:
            _rarfile.tool_setup(force=True)
            _rar_tool_state = True
        except Exception:
            _rar_tool_state = False
    return _rar_tool_state

BSDTAR_NO_PASSWORDS = ("encrypted RAR needs 7-Zip, unrar or unar "
                       "(the RAR tool found, bsdtar, cannot decrypt)")
RAR_MISSING_VOLUME = ("continues in another volume of a multi-volume RAR "
                      "that was not found next to this one")
RAR_LATER_VOLUME = ("a later volume of a multi-volume RAR: the file it continues "
                    "is scanned with the first volume")


def rar_decrypts() -> bool:
    """True when the RAR tool rarfile chose can open encrypted members. bsdtar
    (libarchive; on every Mac) reads plain RAR but takes no password."""
    if not rar_tool_available():
        return False
    try:
        return _rarfile.tool_setup().setup.get("open_cmd", ("",))[0] != "BSDTAR_TOOL"
    except Exception:
        return False


def sevenzip_lacks_rar_codec(info_output: str) -> bool:
    """True when `7z i` output lists codecs but none of them is a RAR codec.

    Some 7-Zip builds (distribution packages, Homebrew's `sevenzip`) recognise the
    RAR format but leave out the RAR decompression codec. They list the archive and
    then fail on every compressed member, which used to be reported as "encrypted".
    """
    codecs = info_output.partition("Codecs:")[2].partition("Hashers:")[0]
    return bool(codecs.strip()) and not _RAR_CODEC_NAME.search(codecs)


def rar_codec_problem() -> str:
    """Why RAR members cannot be decompressed here, or "" if nothing is known to be wrong.

    Only a 7-Zip without the RAR codec is detected (cached); unrar, unar and bsdtar
    always decompress RAR when they are present.
    """
    global _rar_codec_state
    if _rar_codec_state is None:
        _rar_codec_state = ""
        try:
            if rar_tool_available():
                tool = _rarfile.tool_setup().setup.get("open_cmd", ("",))[0]
                if tool in ("SEVENZIP_TOOL", "SEVENZIP2_TOOL"):
                    out = subprocess.run([getattr(_rarfile, tool), "i"], capture_output=True,
                                         text=True, errors="replace", timeout=15).stdout
                    if sevenzip_lacks_rar_codec(out):
                        _rar_codec_state = RAR_NO_CODEC
        except Exception as e:                   # never let the probe break a scan
            logger.debug("RAR codec probe failed: %s", e)
    return _rar_codec_state

_BAD_ZIP_ERRORS = (zipfile.BadZipFile, NotImplementedError, EOFError) + (
    (_pyzipper.BadZipFile,) if AES_ZIP_AVAILABLE and _pyzipper.BadZipFile is not zipfile.BadZipFile
    else ())


class _BudgetExceeded(Exception):
    """Raised by a bounded writer when a member outgrows the decompression budget."""


@dataclass
class ArchiveMember:
    name: str                       # display path, e.g. "invoice.zip!/docs/a.docm"
    size: int = 0
    compressed_size: int = 0
    encrypted: bool = False
    extracted: bool = False
    executable: bool = False
    damaged: bool = False           # what came out does not fit its sizes and its checksum
    skipped_reason: str = ""
    path: Optional[str] = None      # sandbox path while the context is open
    nested: bool = False            # a container itself (its members are listed too)
    hidden: bool = False            # Windows does not show it, or the folder that it is in

    def as_dict(self) -> Dict:
        return {"name": self.name, "size": self.size,
                "compressed_size": self.compressed_size, "encrypted": self.encrypted,
                "extracted": self.extracted, "executable": self.executable,
                "hidden": self.hidden, "damaged": self.damaged, "skipped_reason": self.skipped_reason}


@dataclass
class ContainerResult:
    available: bool = True
    is_container: bool = False
    container_type: str = ""
    members: List[ArchiveMember] = field(default_factory=list)
    names_only: List[ArchiveMember] = field(default_factory=list)   # past the limits
    total_uncompressed: int = 0
    max_depth_reached: int = 0
    zip_bomb: bool = False
    zip_bomb_reason: str = ""
    zip_slip: bool = False
    zip_slip_reason: str = ""
    unreadable_members: int = 0
    skipped_members: int = 0        # past the limits: names checked, not unpacked
    links_out: int = 0              # links to somewhere on the computer: never followed
    on_disk: int = 0                # the size of the file that was given
    unrolled: int = 0               # bytes that were decompressed only to look at them
    waiting: Deque[Tuple[Path, str, int]] = field(default_factory=deque)   # archives to look into
    installers: List[str] = field(default_factory=list)            # the .pkg and .dmg among them
    password_used: Optional[str] = None
    executable_members: List[str] = field(default_factory=list)
    double_extension_members: List[str] = field(default_factory=list)
    rtlo_members: List[str] = field(default_factory=list)
    installer_executables: List[str] = field(default_factory=list)  # pkg/dmg contents
    packaged_programs: List[str] = field(default_factory=list)     # came with the files that belong to them
    java: Dict[str, object] = field(default_factory=dict)
    hidden_names: Set[str] = field(default_factory=set)            # files and folders with that mark
    hidden_programs: List[str] = field(default_factory=list)       # ... beside a shortcut that is shown
    contradictory: Set[str] = field(default_factory=set)           # archives that show each program something else
    detail: str = ""
    missing_support: List[str] = field(default_factory=list)   # libraries to install

    @property
    def encrypted_unreadable(self) -> bool:
        return self.unreadable_members > 0 and any(m.encrypted and not m.extracted
                                                   for m in self.members)

    def hide(self, display: str, names: Iterable[str]) -> None:
        """Files and folders of the archive `display` that carry Windows' mark for hidden ones."""
        self.hidden_names.update(_plain_path(f"{display}!/{visible_name(name)}") for name in names)

    def set_apart(self, names: Iterable[str]) -> None:
        """Programs that came the way software comes (software_package.py): listed and scanned, and
        no finding by themselves."""
        ordinary = set(names)
        self.packaged_programs = [name for name in self.executable_members if name in ordinary]
        self.executable_members = [name for name in self.executable_members if name not in ordinary]
        self.detail = ContainerExtractor._summary(self)

    def as_dict(self) -> Dict:
        return {
            "available": self.available,
            "is_container": self.is_container,
            "container_type": self.container_type,
            "member_count": len(self.members),
            "members": [m.as_dict() for m in self.members[:200]],
            "total_uncompressed": self.total_uncompressed,
            "max_depth_reached": self.max_depth_reached,
            "zip_bomb": self.zip_bomb,
            "zip_bomb_reason": self.zip_bomb_reason,
            "zip_slip": self.zip_slip,
            "zip_slip_reason": self.zip_slip_reason,
            "unreadable_members": self.unreadable_members,
            "skipped_members": self.skipped_members,
            "encrypted_unreadable": self.encrypted_unreadable,
            "password_used": self.password_used,
            **({"java": dict(self.java)} if self.java else {}),
            "executable_members": self.executable_members[:50],
            "double_extension_members": self.double_extension_members[:50],
            "rtlo_members": self.rtlo_members[:50],
            "installer_executables": self.installer_executables[:50],
            "packaged_programs": self.packaged_programs[:50],
            "hidden_programs": self.hidden_programs[:50],
            "detail": self.detail,
        }


def visible_name(name: str) -> str:
    """Render a member name safely for reports (control chars + RTLO shown)."""
    out = name.replace(RTLO, "[RTLO]")
    return re.sub(r"[\x00-\x1f\x7f]", "?", out)


def _plain_path(name: str) -> str:
    """A name for comparing: Windows knows no difference between a and A, or \\ and /."""
    return name.replace("\\", "/").rstrip("/").lower()


def _folders(path: str) -> List[str]:
    """The folders around a file, from the archive down. Windows shows no longer paths."""
    return [path[:slash.start()] for slash in re.finditer("/", path[:1024])]


# M20: on Windows these names (any case, with any extension, before trailing
# spaces) open a device, not a file, so a member written as "NUL.exe" never
# reaches the disk and is never examined.
_WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])(?=[ .]|\Z)",
                             re.I)


def windows_name(name: str) -> str:
    """M24: the name Windows saves. Its file API drops trailing dots and spaces,
    so "invoice.pdf.exe." lands on disk as "invoice.pdf.exe"."""
    return name.rstrip(". ")


def double_extension(name: str, runs: FrozenSet[str] = EXECUTABLE_EXTENSIONS,
                     loose: bool = False) -> bool:
    """"invoice.pdf.exe": a document's name on something that `runs` when it is opened.
    Windows hides the last extension. `loose`: a file in a folder, not a member or an
    attachment."""
    clean = windows_name(name.replace(RTLO, ""))
    suffixes = [s.strip().lower() for s in PurePosixPath(clean).suffixes]
    if len(suffixes) < 2 or suffixes[-2] not in LURE_EXTENSIONS:
        return False
    if loose and (suffixes[-1] in _NAMED_BY_WINDOWS or (
            suffixes[-1] in _DEVELOPER_SCRIPTS and suffixes[-2] in _DEVELOPER_FILES)):
        return False
    return suffixes[-1] in runs and suffixes[-1] not in _LIBRARIES


def not_a_device(name: str) -> str:
    """A sandbox file name that is never a Windows device name ("_NUL.exe")."""
    return "_" + name if _WINDOWS_DEVICE.match(name) else name


_ACTION_FILES = frozenset(".library-ms .settingcontent-ms .iqy .csv .rdp .sct .jnlp .appinstaller".split())


def member_priority(name: str) -> int:
    """Unpack these first when an archive holds more than the limits allow."""
    suffix = PurePosixPath(windows_name(name.replace("\\", "/").replace(RTLO, ""))).suffix.lower()
    if RTLO in name or suffix in EXECUTABLE_EXTENSIONS or suffix in _CONTAINER_SUFFIXES:
        return 0
    return 1 if suffix in _ACTION_FILES else 2


def _unsafe_member_path(name: str) -> Optional[str]:
    """Return a reason if extracting `name` could escape the sandbox."""
    if not _ODD_PATH.search(name):
        return None
    if not name or "\x00" in name:
        return "empty or NUL-containing member name"
    for flavour in (PurePosixPath(name), PureWindowsPath(name)):
        if flavour.is_absolute() or flavour.drive or str(flavour).startswith(("/", "\\")):
            return f"absolute path '{visible_name(name)}'"
        if ".." in flavour.parts:
            return f"directory traversal in '{visible_name(name)}'"
    return None


class _Entry(NamedTuple):
    """One file or link, as the list of an archive names it (the same for every format)."""
    name: str
    size: int = 0
    packed: int = 0                 # its size in the archive; 0: not known
    info: Any = None                # what the library of the format knows it by
    link: Optional[str] = None      # where a link points; "": that could not be read
    hard: str = ""                  # tar: only one more name for this file of the archive
    block: Any = None               # a solid block is decompressed from its start ...
    end: int = 0                    # ... so much of it up to the end of this file


def _affordable(entries: List[_Entry], order: Iterable[int], room: int, left: int) -> Set[int]:
    """Which entries, tried in this order, fit into `room` places and `left` bytes."""
    chosen: Set[int] = set()
    unrolled: Dict[Any, int] = {}
    for i in order:
        if len(chosen) >= room:
            break
        entry = entries[i]
        block = i if entry.block is None else (entry.block,)
        further = max(0, (entry.end or entry.size) - unrolled.get(block, 0))
        if further <= left:
            chosen.add(i)
            left -= further
            unrolled[block] = unrolled.get(block, 0) + further
    return chosen


def _leads_to(name: str, target: str) -> str:
    """Where in the archive the link `name` leads, going by its words; "" if that is outside."""
    target = target.replace("\\", "/")
    at = posixpath.normpath(posixpath.join(posixpath.dirname(name.replace("\\", "/")), target))
    return "" if at == ".." or at.startswith(("../", "/")) or PureWindowsPath(target).drive else at


def _same_name(name: str) -> str:
    """Equal for two paths that Windows or macOS cannot keep apart (case, accents, final dots)."""
    parts = unicodedata.normalize("NFC", name.replace("\\", "/")).casefold().split("/")
    return "\0".join(part for part in map(windows_name, parts) if part)


def _through_links(entries: List[_Entry]) -> Set[int]:
    """What would be written through a link of the same archive: stored beneath it, or a file under
    its name. No program that packs a folder makes this; it is how an archive reaches other folders,
    also with links that seem to stay inside (a -> ., a/b -> ..)."""
    if all(entry.link is None for entry in entries):
        return set()
    names = [(_same_name(e.name), 0 if e.link is not None else 1, i) for i, e in enumerate(entries)]
    names += [(_same_name(e.hard), 2, i) for i, e in enumerate(entries) if e.hard]
    found: Set[int] = set()
    link = None
    for name, kind, i in sorted(names):
        # nothing sorts between a name and what is beneath it: NUL is the lowest character
        if link is not None and (name.startswith(link + "\0") or (kind == 1 and name == link)):
            found.add(i)
        elif kind == 0 and name != _same_name(_leads_to(entries[i].name, entries[i].link or "")):
            link = name                      # "Doc -> doc" is only another spelling
    return found


def _harmful_link(entry: _Entry) -> Optional[str]:
    """A link that does harm when it is opened: it asks another computer, or shows secrets.
    A hard link outside the archive is always one: what is written to it changes that file."""
    if entry.hard and not _leads_to("", entry.hard):
        return f"hard link '{visible_name(entry.name)}' to '{visible_name(entry.hard[:200])}'"
    target = entry.link or ""
    if not (_FAR_LINK.match(target) or (_SECRET_LINK.search(target.replace("\\", "/"))
                                        and not _leads_to(entry.name, target))):
        return None
    return f"symbolic link '{visible_name(entry.name)}' to '{visible_name(target[:200])}'"


def _is_tar(path: Path) -> bool:
    try:
        with open(path, "rb") as raw, _open_tar_stream(raw) as stream:
            bounded = _BoundedTarStream(stream, 4 * _TAR_HEADER_LIMIT)
            tarfile.open(fileobj=cast(BinaryIO, bounded), mode="r:").close()
        return True
    except (_TarHeaderTooLarge, _BudgetExceeded):
        return True                # refused when it is listed
    except Exception:              # no tar, a damaged compression stream, an unreadable file
        return False


class _TarHeaderTooLarge(Exception):
    """A single read asked tarfile's stream for more than `_TAR_HEADER_LIMIT`."""


class _BoundedTarStream:
    """The (decompressed) tar stream, refusing any one read over `_TAR_HEADER_LIMIT`
    and any read past `limit` bytes in all, so a header cannot claim the memory or
    a compressed tar the time of a bomb. Member data is read in small chunks."""

    def __init__(self, fileobj, limit: int):
        self.fileobj, self.limit = fileobj, limit

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0 or size > _TAR_HEADER_LIMIT:
            raise _TarHeaderTooLarge(size)
        if self.fileobj.tell() + size > self.limit:
            raise _BudgetExceeded()
        return self.fileobj.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        target = offset if whence == 0 else self.fileobj.tell() + offset if whence == 1 else None
        if target is not None and target > self.limit:      # skipping decompresses too
            raise _BudgetExceeded()
        return self.fileobj.seek(offset, whence)

    def tell(self) -> int:
        return self.fileobj.tell()

    def close(self) -> None:
        self.fileobj.close()


def _open_tar_stream(raw: BinaryIO) -> Any:
    """The tar in an open file, decompressed as `tarfile` mode "r:*" would; `raw` itself if
    it is not compressed."""
    head = raw.read(6)
    raw.seek(0)
    kind = next((k for magic, k in _TAR_COMPRESSORS if head.startswith(magic)), None)
    if kind == "gzip":
        return gzip.GzipFile(fileobj=raw, mode="rb")
    if kind == "bz2":
        import bz2
        return bz2.BZ2File(raw, "rb")
    if kind == "lzma":
        import io

        from .archive_streams import XZInput
        return io.BufferedReader(XZInput(raw))
    return raw


def detect_container(file_path: PathLike) -> Optional[str]:
    """Match both extension and content. A compressed tar is inspected as a tar,
    other compressed streams as one file."""
    path = Path(file_path)
    ext = path.suffix.lower()
    try:
        if ext in _FORMAT_EXTENSIONS["zip"]:
            return "zip" if is_zip(path) else None
        if ext in (".vhd", ".vhdx"):
            return disk_kind(path)
        if ext in (".cab", ".arj", ".ace"):
            with open(path, "rb") as fh:
                head = fh.read(14)
            if ext == ".ace":
                return "ace" if head[7:] == b"**ACE**" else None
            return ext[1:] if head.startswith(b"MSCF" if ext == ".cab" else b"\x60\xea") else None
        if ext in _FORMAT_EXTENSIONS["7z"]:
            with open(path, "rb") as fh:
                return "7z" if fh.read(6) == _SEVENZIP_MAGIC else None
        if ext in _FORMAT_EXTENSIONS["rar"]:
            with open(path, "rb") as fh:
                head = fh.read(8)
            return "rar" if head.startswith(_RAR_MAGICS) else None
        if ext in _FORMAT_EXTENSIONS["iso"]:
            with open(path, "rb") as fh:
                previous = b""
                for off in _ISO_DESCRIPTOR_OFFSETS:
                    fh.seek(off)
                    marker = fh.read(5)
                    if marker == b"CD001":
                        return "iso"
                    if previous == b"BEA01" and marker in (b"NSR02", b"NSR03"):
                        return "udf"
                    previous = marker
        if ext in _FORMAT_EXTENSIONS["pkg"]:
            return "pkg" if is_xar(path) else None
        if ext in _FORMAT_EXTENSIONS["dmg"]:
            return "dmg" if dmg_kind(path) else None
        if ext in _FORMAT_EXTENSIONS["tar"]:
            return "tar" if _is_tar(path) else None
        if ext in _STREAM_MAGIC:
            with open(path, "rb") as fh:
                head = fh.read(6)
            if not head.startswith(_STREAM_MAGIC[ext]):
                return "zip" if head.startswith(b"PK\x03\x04") and is_zip(path) else None
            if path.stem.lower().endswith(".tar") and _is_tar(path):
                return "tar"
            return ext[1:]
    except OSError:
        return None
    return None


def _open_zip(path: Path) -> ZipReader:
    return ZipReader(path, _pyzipper.AESZipFile if AES_ZIP_AVAILABLE else zipfile.ZipFile,
                     lambda name: member_priority(name) == 0)


class _JarStart(NamedTuple):
    """What Java starts when a JAR is opened, by its manifests (java_launch.py)."""
    manifests: Tuple[_Entry, ...] = ()
    raw: bytes = b""                # the last manifest that was read
    unread: str = ""                # why a manifest is not known
    classes: FrozenSet[str] = frozenset()       # "a/B.class"
    found: Tuple[_Entry, ...] = ()  # the files of this archive with these classes
    elsewhere: bool = False         # Java also looks for them in other files


def _plain_jar(archive: Path, zf: ZipReader, manifest: bytes) -> bool:
    """Two ordinary ZIP records with no other data or launch options.

    The ZIP reader has already checked the extracted bytes. Also exclude
    archive prefixes and trailers, extra records, ambiguous lengths and
    unused compressed data before reducing a program finding.
    """
    lines = manifest.replace(b"\r\n", b"\n").split(b"\n")
    items = zf.infolist()
    if (len(items) != 2 or zf.odd or zf.damaged or zf.comment or len(lines) != 4 or any(lines[2:])
            or lines[0].lower() != b"manifest-version: 1.0" or not lines[1].lower().startswith(b"main-class: ")
            or not lines[1].isascii() or not all(32 <= ch <= 126 for ch in lines[1])):
        return False
    offset, directory = 0, 0
    try:
        with archive.open("rb") as src:
            for item in sorted(items, key=lambda i: i.header_offset):
                if (item.header_offset != offset or item.extra or item.comment or item.flag_bits
                        or not item.filename.isascii() or item.file_size > 65536 or item.compress_size > 65536):
                    return False
                header = src.read(30)
                name = item.filename.encode("ascii")
                if (len(header) != 30 or not header.startswith(b"PK\x03\x04") or header[6:8] != b"\0\0"
                        or int.from_bytes(header[8:10], "little") != item.compress_type
                        or int.from_bytes(header[18:22], "little") != item.compress_size
                        or int.from_bytes(header[22:26], "little") != item.file_size
                        or int.from_bytes(header[26:], "little") != len(name) or src.read(len(name)) != name):
                    return False
                packed = src.read(item.compress_size)
                if item.compress_type == zipfile.ZIP_DEFLATED:
                    reader = zlib.decompressobj(-15)
                    data = reader.decompress(packed, item.file_size + 1)
                    if not reader.eof or reader.unused_data or len(data) != item.file_size:
                        return False
                elif item.compress_type != zipfile.ZIP_STORED or len(packed) != item.file_size:
                    return False
                offset = src.tell()
                directory += 46 + len(name)
            src.seek(directory, 1)
            end = src.read(23)
            return (offset == zf.start_dir and len(end) == 22 and end[:12] == b"PK\x05\x06" + bytes(4) + b"\x02\0\x02\0"
                    and int.from_bytes(end[12:16], "little") == directory
                    and int.from_bytes(end[16:20], "little") == offset and end[20:] == b"\0\0")
    except (OSError, zlib.error):
        return False


class _BoundedWriter:
    """File-like sink that refuses to grow past `budget` bytes."""

    def __init__(self, fh, budget: int):
        self.fh, self.budget, self.written = fh, budget, 0

    def write(self, data) -> int:
        self.written += len(data)
        if self.written > self.budget:
            raise _BudgetExceeded()
        return self.fh.write(data)


class ContainerExtractor:
    """Recursive, bounded archive extraction into a temporary sandbox."""

    SUPPORTED_EXTENSIONS = frozenset(set().union(*_FORMAT_EXTENSIONS.values()))

    def __init__(self, max_depth: int = 3, max_total_bytes: int = 100 * 1024 * 1024,
                 max_members: int = 500, max_ratio: float = 100.0,
                 passwords=DEFAULT_PASSWORDS):
        self.max_depth = int(max_depth)
        self.max_total_bytes = int(max_total_bytes)
        self.max_members = int(max_members)
        self.max_ratio = float(max_ratio)
        self.passwords = tuple(passwords)
        self._local = threading.local()

    def is_container(self, file_path: PathLike) -> bool:
        return detect_container(file_path) is not None

    @contextlib.contextmanager
    def open(self, file_path: PathLike) -> Iterator[ContainerResult]:
        """Extract into a sandbox that exists only inside the `with` block."""
        path = Path(file_path)
        result = ContainerResult(is_container=True,
                                 container_type=detect_container(path) or "zip")
        with contextlib.suppress(OSError):
            result.on_disk = path.stat().st_size
        sandbox = own_temp.make("hrd_unpack_")
        try:
            # CR-57: level by level. An archive inside takes neither the bytes nor the
            # places that the files beside it need.
            result.waiting.append((path, path.name, 1))
            while result.waiting and not result.zip_bomb:
                archive, display, depth = result.waiting.popleft()
                try:
                    self._walk(archive, display, sandbox, depth, result)
                except Exception as e:             # a hostile archive must not end the scan
                    logger.debug("Archive %s could not be walked completely: %s", display, e)
                    self._rest(display, f"could not be parsed completely ({type(e).__name__})", result)
            inside = tuple(f"{name}!/" for name in result.installers)
            result.installer_executables = [m for m in result.executable_members if m.startswith(inside)]
            result.executable_members = [m for m in result.executable_members if not m.startswith(inside)]
            self._find_hidden(result)
            result.detail = self._summary(result)
            yield result
        finally:
            shutil.rmtree(sandbox, ignore_errors=True)

    # ------------------------------------------------------------- internals
    def _walk(self, archive: Path, display: str, sandbox: Path, depth: int,
              res: ContainerResult) -> None:
        if depth > self.max_depth:
            res.zip_bomb = True
            res.zip_bomb_reason = f"Archives nested deeper than {self.max_depth} levels."
            return
        res.max_depth_reached = max(res.max_depth_reached, depth)
        fmt = detect_container(archive) or "zip"
        if fmt in {"cab", "arj"}:
            self._walk_legacy(fmt, archive, display, sandbox, depth, res)
            return
        if fmt == "udf":
            self._typed_archive(fmt, archive, display, sandbox, depth, res)
            return
        if fmt in {"vhd", "vhdx"}:
            self._walk_disk(fmt, archive, display, sandbox, depth, res)
            return
        if fmt in _INSTALLER_FORMATS:
            res.installers.append(display)
        walk = {"7z": self._walk_7z, "rar": self._walk_rar, "iso": self._walk_iso, "tar": self._walk_tar,
                "gz": self._walk_stream, "xz": self._walk_stream, "bz2": self._walk_stream,
                "pkg": self._walk_pkg, "dmg": self._walk_dmg, "ace": self._walk_ace}.get(fmt, self._walk_zip)
        walk(archive, display, sandbox, depth, res)

    @staticmethod
    def _rest(display: str, why: str, res: ContainerResult) -> None:
        """An archive of which only the beginning could be read."""
        res.unreadable_members += 1
        res.members.append(ArchiveMember(f"{display}!/(rest of archive)", skipped_reason=why))

    @contextlib.contextmanager
    def extra_passwords(self, passwords) -> Iterator[None]:
        """Try these passwords first while the block runs (e.g. ones written in the
        e-mail an archive came with). Per thread, so parallel scans do not mix."""
        previous = getattr(self._local, "extra", ())
        self._local.extra = tuple(p for p in (passwords or ()) if p) + tuple(previous)
        try:
            yield
        finally:
            self._local.extra = previous

    def current_extra_passwords(self) -> tuple:
        """The passwords added by `extra_passwords` in this thread (e.g. from an e-mail)."""
        return tuple(getattr(self._local, "extra", ()))

    def _candidates(self, archive: Path) -> List[Optional[str]]:
        stem = Path(archive.name).stem
        extra = getattr(self._local, "extra", ())
        return list(dict.fromkeys([*extra, *self.passwords, stem, stem.lower()]))

    def _missing(self, fmt: str, res: ContainerResult, count: int = 1) -> None:
        res.unreadable_members += count
        lib = _MISSING_LIBRARY[fmt]
        if lib not in res.missing_support:
            res.missing_support.append(lib)
            how = f"install {lib}" if lib in _MISSING_TOOLS else f"pip install {lib}"
            logger.warning("Cannot look inside this %s archive: %s "
                           "(its contents were NOT scanned).", fmt.split("-")[0], how)

    # ---------- shared member handling
    def _refuse(self, shown: str, size: int, packed: int, reason: str, res: ContainerResult) -> None:
        """What would be written outside the folder, or a link that does harm: an attack by itself."""
        res.zip_slip = True
        res.zip_slip_reason = res.zip_slip_reason or f"Blocked {reason}."
        if len(res.members) < self.max_members:
            res.members.append(ArchiveMember(shown, size, packed, skipped_reason="unsafe path (zip slip)"))

    def _safe(self, entries: List[_Entry], display: str, res: ContainerResult) -> List[_Entry]:
        """The files that can be unpacked. A link is never made or followed here; it is judged by
        where it leads whoever unpacks the archive."""
        through = _through_links(entries)
        files = []
        for i, entry in enumerate(entries):
            shown = f"{display}!/{visible_name(entry.name)}"
            reason = _unsafe_member_path(entry.name) or _harmful_link(entry)
            if not reason and i in through:
                reason = f"'{visible_name(entry.name)}', written through a symbolic link"
            if reason:
                self._refuse(shown, entry.size, entry.packed, reason, res)
            elif entry.link is None and not entry.hard:
                files.append(entry)
            else:
                self._note_link(entry, shown, res)
        return files

    def _note_link(self, entry: _Entry, shown: str, res: ContainerResult) -> None:
        """A link that is no attack by itself: its name can still promise a document."""
        target = entry.hard or entry.link or ""
        base = PurePosixPath(entry.name.replace("\\", "/")).name
        if RTLO in base:
            res.rtlo_members.append(shown)
        if double_extension(base) or double_extension(base + PurePosixPath(target.replace("\\", "/")).suffix):
            res.double_extension_members.append(shown)
        if not target:
            res.unreadable_members += 1
            if len(res.members) < self.max_members:
                res.members.append(ArchiveMember(shown, skipped_reason="a link; where it leads could not be read"))
        elif not entry.hard and not _leads_to(entry.name, target):
            res.links_out += 1

    def _far_more(self, size: int, on_disk: int, res: ContainerResult) -> bool:
        """CR-57: are `size` more bytes, out of `on_disk`, a decompression bomb? Large archives and
        files that shrink well are ordinary. A bomb is more than the limit and far more than the file
        that was given, or that by itself."""
        whole = res.total_uncompressed + size
        return whole > self.max_total_bytes and (
            whole > self.max_ratio * res.on_disk
            or (size > self.max_total_bytes and size > self.max_ratio * on_disk))

    def _bomb(self, entries: List[_Entry], on_disk: int, res: ContainerResult) -> str:
        """Why an archive is a bomb by what it says about its files, or ""."""
        declared = sum(entry.size for entry in entries)
        if self._far_more(declared, on_disk, res):
            return (f"Declared uncompressed size {declared:,} bytes is {declared / max(on_disk, 1):,.0f}x the "
                    f"size on disk and exceeds the {self.max_total_bytes:,}-byte limit.")
        for entry in entries:
            if self._filled_up(entry.name, entry.size, entry.packed):
                return (f"'{visible_name(entry.name)}' expands {entry.size / entry.packed:,.0f}x "
                        f"(limit {self.max_ratio:.0f}x).")
        return ""

    def _filled_up(self, name: str, size: int, packed: int) -> bool:
        """A program filled up with zeros until scanners leave it out (T1027.001)."""
        if size <= 1024 * 1024 or not packed or size <= self.max_ratio * packed:
            return False
        suffix = PurePosixPath(windows_name(name.replace("\\", "/").replace(RTLO, ""))).suffix.lower()
        return suffix in EXECUTABLE_EXTENSIONS and suffix not in _DISKS

    def _jar_start(self, jar: ZipReader, entries: List[_Entry], res: ContainerResult) -> _JarStart:
        """Read the manifests of a JAR before its files are chosen: the class that Java starts must be
        among them. Only a look ahead: the files still pass every check of an archive."""
        manifests = tuple(entry for entry in entries if entry.name.rstrip("/").upper() == java_launch.MANIFEST
                          and not entry.info.flag_bits & 1                  # Java opens neither of these
                          and entry.info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
        classes: Set[str] = set()
        elsewhere, unread, raw = False, "", b""
        for n, entry in enumerate(manifests):
            room = min(self._look_ahead(res), java_launch.MAIN_SECTION + 1)
            if room <= 0:                                                   # that says nothing about this JAR
                break
            if n == java_launch.MANIFESTS or entry.size > self.max_total_bytes:
                unread = "too many JAR manifests" if n == java_launch.MANIFESTS else "the JAR manifest is too large"
                break
            raw = b""
            try:
                with jar.open(entry.info) as src:
                    raw = src.read(room)
                start = java_launch.started(raw)
                classes |= start.classes
                elsewhere = elsewhere or start.elsewhere
            except Exception:  # ZIP readers also raise implementation-specific format errors
                unread = "could not read the JAR main section"
            res.unrolled += len(raw)
        if not classes:
            return _JarStart(manifests, raw, unread)
        found = tuple(entry for entry in entries if java_launch.class_path(entry.name) in classes)
        elsewhere = elsewhere or any(entry.name.rstrip("/").upper() == java_launch.INDEX for entry in entries)
        return _JarStart(manifests, raw, unread, frozenset(classes), found, elsewhere)

    def _fit(self, entries: List[_Entry], display: str, on_disk: int, res: ContainerResult,
             first: Collection[str] = ()) -> List[_Entry]:
        """What is unpacked within the limits: programs, scripts and archives first, then the names
        in `first` and, when the bytes run out, small files before large ones. The rest is only
        checked by name."""
        room = self.max_members - len(res.members)
        left = self.max_total_bytes - res.total_uncompressed
        if not res.zip_bomb:
            res.zip_bomb_reason = self._bomb(entries, on_disk, res)
            res.zip_bomb = bool(res.zip_bomb_reason)
        chosen: Set[int] = set()
        if not res.zip_bomb:
            tight = sum(entry.size for entry in entries) > left
            if not tight and len(entries) <= room:
                return entries
            chosen = _affordable(entries, sorted(range(len(entries)), key=lambda i: (
                member_priority(entries[i].name), entries[i].name not in first,
                entries[i].size if tight else 0)), room, left)
            res.skipped_members += len(entries) - len(chosen)
        for i, entry in enumerate(entries):
            if i not in chosen:
                res.names_only.append(self._new_member(entry, display, res))
        return [entry for i, entry in enumerate(entries) if i in chosen]

    def _chosen(self, entries: List[_Entry], display: str, on_disk: int,
                res: ContainerResult, first: Collection[str] = ()) -> Iterator[Tuple[_Entry, ArchiveMember]]:
        """The files to unpack, for every format: each with its line in the report."""
        for entry in self._fit(self._safe(entries, display, res), display, on_disk, res, first):
            if res.zip_bomb:
                return
            yield entry, self._new_member(entry, display, res)

    @staticmethod
    def _target(name: str, sandbox: Path, res: ContainerResult) -> Path:
        base = PurePosixPath(name.replace("\\", "/")).name or "member"
        target_dir = sandbox / f"m{len(res.members):04d}"
        target_dir.mkdir(parents=True, exist_ok=True)
        safe = windows_name(re.sub(r"[^\w.\- ]", "_", base.replace(RTLO, ""))[-120:])
        if not safe:
            # "", ".", ".." (e.g. ".<RTLO>.") or only dots and spaces would name the
            # member folder or the sandbox itself; Windows also drops trailing dots.
            safe = "member"
        return target_dir / not_a_device(safe)

    def _new_member(self, entry: _Entry, display: str, res: ContainerResult) -> ArchiveMember:
        shown = f"{display}!/{visible_name(entry.name)}"
        member = ArchiveMember(shown, entry.size, entry.packed)
        base = PurePosixPath(entry.name.replace("\\", "/")).name or "member"
        self._classify_name(base, shown, member, res)
        return member

    def _finish(self, member: ArchiveMember, target: Path, depth: int, res: ContainerResult) -> None:
        """Count unreadable members, check magic bytes, record, keep containers for later."""
        if not member.extracted:
            res.unreadable_members += 1
            member.skipped_reason = member.skipped_reason or (
                "encrypted - password unknown" if member.encrypted else "could not extract")
        else:
            with open(target, "rb") as fh:
                head = fh.read(8)
            kind = next((k for magic, k in _EXEC_MAGIC if head.startswith(magic)), None)
            if kind and not member.executable:
                member.executable = True
                res.executable_members.append(member.name)
        res.members.append(member)
        if member.extracted and detect_container(target):
            member.nested = True
            res.waiting.append((target, member.name, depth + 1))

    def _stream_into(self, target: Path, read_chunks, res: ContainerResult) -> str:
        """Write chunks to `target` within the budget: 'ok' | 'bomb' | 'failed'."""
        written = 0
        budget = self.max_total_bytes - res.total_uncompressed
        with open(target, "wb") as dst:
            for chunk in read_chunks:
                written += len(chunk)
                if written > budget:
                    dst.close()
                    target.unlink(missing_ok=True)
                    res.zip_bomb = True
                    res.zip_bomb_reason = (f"Actual decompressed data exceeded the "
                                           f"{self.max_total_bytes:,}-byte limit.")
                    return "bomb"
                dst.write(chunk)
        res.total_uncompressed += written
        return "ok"

    @staticmethod
    def _find_hidden(res: ContainerResult) -> None:
        """CR-55: the person sees a shortcut and nothing else; the program that it starts lies
        beside it, or in a folder there, and is marked as hidden."""
        if not res.hidden_names:
            return
        paths = [(member, _plain_path(member.name)) for member in res.members]
        for member, path in paths:
            member.hidden = path in res.hidden_names or not res.hidden_names.isdisjoint(_folders(path))
        shown = {path.rpartition("/")[0] for member, path in paths
                 if not member.hidden and windows_name(path).endswith(".lnk")}
        res.hidden_programs = [member.name for member, path in paths if member.hidden and member.executable
                               and not shown.isdisjoint(_folders(path))]

    def _walk_disk(self, kind: str, archive: Path, display: str, sandbox: Path,
                   depth: int, res: ContainerResult) -> None:
        # Only a checked, local filesystem copy reaches an external tool. The
        # logical disk and partition reads consume the shared look-ahead limit.
        with tempfile.TemporaryDirectory(dir=sandbox) as root:
            disk = Path(root) / "disk.raw"
            try:
                limit = min(self.max_total_bytes - res.total_uncompressed, self._look_ahead(res))
                length = disk_copy(archive, kind, disk, limit)
                res.unrolled += length
                for i, volume in enumerate(volumes(disk, length), 1):
                    if res.zip_bomb:
                        break
                    shown, image = display, disk
                    if not volume.kind:
                        self._rest(display, "unsupported partition filesystem", res)
                        continue
                    if volume.offset:
                        if volume.size > self._look_ahead(res):
                            self._rest(display, "partition exceeds the remaining scan budget", res)
                            break
                        shown = f"{display}!/partition-{i}"
                        image = Path(root) / f"volume-{i}.raw"
                        partition_copy(disk, volume, image)
                        res.unrolled += volume.size
                    self._typed_archive(volume.kind, image, shown, sandbox, depth, res)
            except DiskError as exc:
                self._rest(display, str(exc), res)

    def _walk_ace(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        entries: List[_Entry] = []
        size = archive.stat().st_size
        with open(archive, "rb") as src:
            try:
                for item in ace_files(src, size):
                    entries.append(_Entry(item.name, item.size, item.packed, item))
            except ValueError as exc:
                self._rest(display, str(exc), res)
            for entry, member in self._chosen(entries, display, size, res):
                target = self._target(entry.name, sandbox, res)
                member.encrypted = entry.info.encrypted
                try:
                    if self._stream_into(target, ace_chunks(src, entry.info), res) == "ok":
                        member.extracted, member.path = True, str(target)
                except ValueError as exc:
                    target.unlink(missing_ok=True)
                    member.skipped_reason = str(exc)
                self._finish(member, target, depth, res)

    def _walk_legacy(self, kind: str, archive: Path, display: str, sandbox: Path,
                     depth: int, res: ContainerResult) -> None:
        with open(archive, "rb") as src:
            header = src.read(36)
        if len(header) < 36:
            self._rest(display, "truncated archive header", res)
            return
        if (kind == "cab" and header[30] & 3) or (kind == "arj" and header[8] & 4):
            self._rest(display, "multi-volume archive, related files are not opened", res)
            return
        self._typed_archive(kind, archive, display, sandbox, depth, res)

    def _typed_archive(self, kind: str, archive: Path, display: str, sandbox: Path,
                       depth: int, res: ContainerResult) -> None:
        """Only the specified decoder may list or stream a file. Never extract to a supplied path."""
        tool = sevenzip_tool()
        if not tool:
            self._missing("archive-tool", res)
            return
        work = sandbox / "reader"
        work.mkdir(exist_ok=True)
        try:
            items = sevenzip_list(tool, archive, kind=kind, work_dir=work)
        except (FormatError, ValueError, OSError, subprocess.SubprocessError):
            self._rest(display, "archive could not be listed safely", res)
            return
        if not items:
            self._rest(display, "archive contains no readable directory", res)
            return
        entries = [_Entry(i.path, i.size, link="" if i.is_link else None) for i in items if not i.is_dir]
        for entry, member in self._chosen(entries, display, archive.stat().st_size, res):
            target = self._target(entry.name, sandbox, res)
            status = self._stream_image_member(tool, archive, entry.name, target, work, res, kind=kind)
            if status == "too-large":
                self._too_large(member.name, entry.size, res)
                return
            if status == "ok" and target.stat().st_size == entry.size:
                member.extracted, member.path = True, str(target)
            else:
                member.skipped_reason = "archive member failed extraction or size verification"
            self._finish(member, target, depth, res)

    # ---------- ZIP (stdlib; AES through pyzipper)
    def _walk_zip(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        try:
            zf = _open_zip(archive)
        except (*_BAD_ZIP_ERRORS, OSError) as e:
            res.unreadable_members += 1
            logger.debug("Unreadable archive %s: %s", display, e)
            return
        with zf:
            if zf.more or zf.cut:
                self._rest(display, "too many records that contradict each other" if zf.more else
                           "its directory is missing or damaged", res)
            if zf.odd and zf.listed:
                res.contradictory.add(f"{display}!/".replace("\\", "/").lower())
            res.hide(display, (i.filename for i in zf.infolist() if i.external_attr & _HIDDEN))
            entries = [_Entry(i.filename, i.file_size, i.compress_size, i) for i in zf.infolist() if not is_folder(i)]
            self._read_zip_links(zf, entries, archive)
            is_jar = archive.suffix.lower() == ".jar"
            jar = self._jar_start(zf, entries, res) if is_jar else _JarStart()
            first = {entry.name for entry in (*jar.manifests, *jar.found)}
            unpacked: Dict[_Entry, ArchiveMember] = {}
            for entry, member in self._chosen(entries, display, archive.stat().st_size, res, first):
                self._zip_member(zf, entry.info, member, archive, sandbox, depth, res)
                if member.extracted:
                    unpacked[entry] = member
            unknown = self._mark_start(jar, bool(zf.more or zf.cut), unpacked, display, res)
            if depth == 1 and is_jar and res.executable_members:
                self._read_classes(jar, unknown, zf, archive, unpacked, res)

    def _mark_start(self, jar: _JarStart, cut: bool, unpacked: Dict[_Entry, ArchiveMember], display: str,
                    res: ContainerResult) -> str:
        """The class that Java starts is a program. If it cannot be read, or lies in another file, the
        manifest that names it stands for it. Returns why it is not known."""
        if jar.unread:
            self._rest(display, jar.unread, res)
        unknown = "manifest" if jar.unread else ""
        for entry in jar.found:
            member, head = unpacked.get(entry), b""
            if member and member.path:
                with open(member.path, "rb") as f:
                    head = f.read(4)
            if member and head == b"\xca\xfe\xba\xbe":
                if not member.executable:
                    member.executable = True
                    res.executable_members.append(member.name)
            elif not member or member.damaged:           # a whole file that is no class cannot be started
                unknown = unknown or "class"
        if (jar.elsewhere or cut) and jar.classes - {java_launch.class_path(entry.name) for entry in jar.found}:
            unknown = unknown or "elsewhere"
        if unknown:
            member = unpacked.get(jar.manifests[0])
            if not member or not member.executable:
                res.executable_members.append(f"{display}!/{visible_name(jar.manifests[0].name)}")
            if member:
                member.executable = True
        return unknown

    def _read_classes(self, jar: _JarStart, unknown: str, zf: ZipReader, archive: Path,
                      unpacked: Dict[_Entry, ArchiveMember], res: ContainerResult) -> None:
        """What the code of a JAR can do, for the explanation of its points."""
        paths = {entry.info.header_offset: member.path for entry, member in unpacked.items() if member.path}
        review = java_analysis.read_archive(
            zf, jar.classes, extracted=paths,
            limited=bool(res.skipped_members or res.unreadable_members or res.zip_bomb or res.zip_slip),
            blocked=res.zip_bomb or res.zip_slip,
            allowance=min(self.max_total_bytes - res.total_uncompressed, self._look_ahead(res)),
            ratio=self.max_ratio)
        res.unrolled += int(review["additional_bytes"])
        # Classes that were not unpacked can still have been read.
        review["start_unknown"] = "" if unknown == "class" and review["class_complete"] else unknown
        if review["simple"]:
            review["simple"] = _plain_jar(archive, zf, jar.raw)
        res.java = review

    def _read_zip_links(self, zf: Any, entries: List[_Entry], archive: Path) -> None:
        """Where the links of a ZIP point is their content."""
        passwords: List[Optional[str]] = list(self._candidates(archive))
        for n, entry in enumerate(entries):
            if not stat.S_ISLNK((entry.info.external_attr >> 16) & 0xFFFF):
                continue
            target = ""
            encrypted = entry.info.flag_bits & 0x1
            for pwd in passwords if encrypted else [None]:
                with contextlib.suppress(Exception), zf.open(entry.info, pwd=pwd.encode() if pwd else None) as src:
                    target = src.read(_LINK_LIMIT).decode("utf-8", "replace")
                    break
            if encrypted:                  # the one that opened it; none is tried twice
                passwords = [pwd] if target else []
            entries[n] = entry._replace(link=target)

    def _zip_member(self, zf: ZipReader, info, member: ArchiveMember, archive: Path, sandbox: Path, depth: int,
                    res: ContainerResult) -> None:
        member.encrypted = bool(info.flag_bits & 0x1)
        target = self._target(info.filename, sandbox, res)
        candidates: List[Optional[str]] = [None]
        if member.encrypted:
            candidates = self._candidates(archive)
        for pwd in candidates:
            outcome = self._extract_zip_member(zf, info, target, pwd, res)
            if outcome == "ok":
                member.extracted = True
                member.path = str(target)
                member.damaged = not zf.whole(info)
                if member.damaged:
                    member.size, member.compressed_size = target.stat().st_size, zf.damaged[info.header_offset]
                if pwd:
                    res.password_used = pwd
                break
            if outcome == "bomb":
                res.members.append(member)
                return
            if outcome == "unsupported":
                member.skipped_reason = ("unsupported compression or encryption method"
                                         + ("" if AES_ZIP_AVAILABLE else
                                            " (AES needs: pip install pyzipper)"))
                break
        self._finish(member, target, depth, res)

    def _extract_zip_member(self, zf: ZipReader, info, target: Path, pwd: Optional[str],
                            res: ContainerResult) -> str:
        try:
            with zf.open(info, pwd=pwd.encode() if pwd else None) as src:
                outcome = self._stream_into(target, iter(lambda: src.read(_STREAM_CHUNK), b""),
                                            res)
            if outcome != "ok" or zf.whole(info):
                return outcome
            size, packed = target.stat().st_size, zf.damaged[info.header_offset]
            if self._filled_up(info.filename, size, packed):
                res.zip_bomb = True
                res.zip_bomb_reason = (f"'{visible_name(info.filename)}' expands {size / packed:,.0f}x "
                                       f"(limit {self.max_ratio:.0f}x), and says something else.")
                target.unlink()
                return "bomb"
            if size:
                return "ok"
            target.unlink()
            return "failed"
        except NotImplementedError:
            target.unlink(missing_ok=True)
            return "unsupported"
        except (RuntimeError, *_BAD_ZIP_ERRORS, zlib.error, EOFError, OSError, ValueError):
            target.unlink(missing_ok=True)       # wrong password / corrupt member
            return "failed"
        except Exception:                        # pyzipper raises its own error types
            target.unlink(missing_ok=True)
            return "failed"

    # ---------- 7z (py7zr)
    @staticmethod
    def _list_7z(z: Any, display: str, res: ContainerResult) -> List[_Entry]:
        res.hide(display, (f.filename for f in z.files if (f.file_properties().get("attributes") or 0) & _HIDDEN))
        entries: List[_Entry] = []
        ends: Dict[int, int] = {}
        for f in z.files:
            size, block = int(f.uncompressed or 0), id(f.folder)
            ends[block] = ends.get(block, 0) + size
            if not f.is_directory:
                entries.append(_Entry(f.filename, size, int(f.compressed or 0),
                                      link="" if f.is_symlink else None, block=block, end=ends[block]))
        return entries

    def _read_7z_links(self, archive: Path, entries: List[_Entry], candidates: List[Optional[str]],
                       res: ContainerResult) -> None:
        """Where the links point is their content. It is read into memory: py7zr would make a real
        link when it unpacks one."""
        links = [i for i, e in enumerate(entries) if e.link is not None and e.size <= _LINK_LIMIT]
        links = sorted(_affordable(entries, links, len(links), self._look_ahead(res)))
        res.unrolled += sum({entries[i].block: entries[i].end for i in links}.values())
        for pwd in candidates if links else []:
            with contextlib.suppress(Exception):
                memory = _py7zr.io.BytesIOFactory(_LINK_LIMIT)
                with _py7zr.SevenZipFile(archive, password=pwd) as z:
                    z.extract(targets=[entries[i].name for i in links], factory=memory)
                for i in links:
                    content = memory.products.get(PurePosixPath(entries[i].name).as_posix())
                    if content is not None:
                        content.seek(0)
                        entries[i] = entries[i]._replace(link=content.read().decode("utf-8", "replace"))
                return

    def _walk_7z(self, archive: Path, display: str, sandbox: Path, depth: int,
                 res: ContainerResult) -> None:
        if not SEVENZIP_AVAILABLE:
            self._missing("7z", res)
            return
        candidates: List[Optional[str]] = [None]
        try:
            with _py7zr.SevenZipFile(archive) as z:
                entries, needs_pwd = self._list_7z(z, display, res), z.needs_password()
            if needs_pwd:
                candidates = list(self._candidates(archive))
        except _py7zr.exceptions.PasswordRequired:
            # The file NAMES are encrypted too: nothing is listed until a password opens it.
            entries, needs_pwd = [], True
            for pwd in self._candidates(archive):
                try:
                    with _py7zr.SevenZipFile(archive, password=pwd) as z:
                        entries = self._list_7z(z, display, res)
                    candidates = [pwd]
                    break
                except Exception:
                    continue
            else:
                res.unreadable_members += 1
                res.members.append(ArchiveMember(f"{display}!/(encrypted file names)",
                                                 encrypted=True,
                                                 skipped_reason="encrypted - password unknown"))
                return
        except Exception as e:
            res.unreadable_members += 1
            logger.debug("Unreadable 7z %s: %s", display, e)
            return

        self._read_7z_links(archive, entries, candidates, res)
        chosen = list(self._chosen(entries, display, archive.stat().st_size, res))
        if not chosen:
            return

        raw = Path(tempfile.mkdtemp(prefix="raw7z_", dir=sandbox))
        used, extracted = None, False
        for pwd in candidates:
            shutil.rmtree(raw, ignore_errors=True)
            raw.mkdir()
            try:
                with _py7zr.SevenZipFile(archive, password=pwd) as z:
                    z.extract(path=raw, targets=[entry.name for entry, _ in chosen])
                used, extracted = pwd, True
                break
            except Exception:
                continue
        for entry, member in chosen:
            member.encrypted = needs_pwd
            target = self._target(entry.name, sandbox, res)
            src = (raw / entry.name).resolve()
            if extracted and raw.resolve() in src.parents and src.is_file() \
                    and not src.is_symlink():
                size = src.stat().st_size
                if res.total_uncompressed + size > self.max_total_bytes:
                    res.zip_bomb = True
                    res.zip_bomb_reason = (f"Actual decompressed data exceeded the "
                                           f"{self.max_total_bytes:,}-byte limit.")
                    res.members.append(member)
                    break
                os.replace(src, target)
                res.total_uncompressed += size
                member.extracted, member.path = True, str(target)
                if used:
                    res.password_used = used
            self._finish(member, target, depth, res)
        shutil.rmtree(raw, ignore_errors=True)

    # ---------- RAR (rarfile + an external decompressor)
    @staticmethod
    def _list_rar(rf: Any, display: str, res: ContainerResult) -> List[_Entry]:
        """The files; Windows' marks are in the mode only if the archive was made there."""
        res.hide(display, (i.filename for i in rf.infolist() if int(i.mode or 0) & _HIDDEN
                           and i.host_os in (_rarfile.RAR_OS_WIN32, _rarfile.RAR_OS_MSDOS)))
        infos = [i for i in rf.infolist() if not i.is_dir()]
        block = "all" if getattr(rf, "is_solid", bool)() else None
        ends = itertools.accumulate(int(i.file_size or 0) for i in infos)
        return [_Entry(i.filename, int(i.file_size or 0), int(i.compress_size or 0), i,
                       ContainerExtractor._rar_link(rf, i) if i.is_symlink() else None,
                       block=block, end=end if block else 0)
                for i, end in zip(infos, ends)]

    @staticmethod
    def _rar_link(rf: Any, info: Any) -> str:
        """Where a link points: said in the list (RAR 5), or its content (before), which is
        read only where that needs no other program."""
        redirect = getattr(info, "file_redir", None)
        if redirect:
            return str(redirect[2])
        if info.compress_type == _rarfile.RAR_M0:
            with contextlib.suppress(Exception), rf.open(info) as src:
                return bytes(src.read(_LINK_LIMIT)).decode("utf-8", "replace")
        return ""

    def _walk_rar(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        if not RAR_AVAILABLE:
            self._missing("rar", res)
            return
        try:
            rf = _rarfile.RarFile(str(archive), errors="strict")
            listing_pwd: Optional[str] = None
            if rf.needs_password() and not rf.infolist():
                # RAR5 "encrypt file names": nothing is listed until a password opens it.
                for pwd in self._candidates(archive):
                    try:
                        rf = _rarfile.RarFile(str(archive), errors="strict")
                        rf.setpassword(pwd)
                        rf.infolist()
                        listing_pwd = pwd
                        break
                    except Exception:
                        continue
                if listing_pwd is None:
                    res.unreadable_members += 1
                    res.members.append(ArchiveMember(f"{display}!/(encrypted file names)",
                                                     encrypted=True,
                                                     skipped_reason="encrypted - password unknown"))
                    return
            entries = self._list_rar(rf, display, res)
        except Exception as e:                   # corrupt, or a volume without its set
            if not self._rar_volume_alone(archive, display, sandbox, depth, e, res):
                res.unreadable_members += 1
                logger.debug("Unreadable RAR %s: %s", display, e)
            return
        with contextlib.closing(rf):
            on_disk = sum(os.path.getsize(volume) for volume in rf.volumelist())
            if depth == 1:
                res.on_disk = on_disk            # the other volumes belong to the file that was given
            for entry, member in self._chosen(entries, display, on_disk, res):
                self._rar_member(rf, entry.info, member, archive, sandbox, depth, listing_pwd, res)

    def _rar_volume_alone(self, archive: Path, display: str, sandbox: Path, depth: int,
                          error: Exception, res: ContainerResult) -> bool:
        """One volume of a multi-volume RAR without the rest of its set: a later
        volume scanned on its own, or a first volume whose next part is missing.

        The volume is read by itself. Files wholly inside it are unpacked and
        scanned; a file that runs on into another volume is name-checked and
        listed as not unpacked (scan_status partial), and so is the tail of a
        file that started in an earlier volume. False = not a volume problem."""
        try:
            rf = _rarfile.RarFile(str(archive), errors="strict", part_only=True)
            entries = self._list_rar(rf, display, res)
        except Exception:
            return False
        split = _rarfile.RAR_FILE_SPLIT_BEFORE | _rarfile.RAR_FILE_SPLIT_AFTER
        later = isinstance(error, _rarfile.NeedFirstVolume)
        if not later and not any(int(entry.info.flags) & split for entry in entries):
            rf.close()
            return False
        with contextlib.closing(rf):
            if later:
                # rarfile does not list the tail of a file that began in an earlier
                # volume; that file is scanned when its first volume is.
                res.unreadable_members += 1
                res.members.append(ArchiveMember(
                    f"{display}!/(continued from an earlier volume)",
                    skipped_reason=RAR_LATER_VOLUME))
            # what is not unpacked takes nothing of the limits
            entries = [entry._replace(size=0, end=0) if int(entry.info.flags) & split else entry
                       for entry in entries]
            for entry, member in self._chosen(entries, display, archive.stat().st_size, res):
                if int(entry.info.flags) & split:        # it continues in a volume that is not here
                    member.size = int(entry.info.file_size or 0)
                    member.encrypted = bool(entry.info.needs_password())
                    member.skipped_reason = RAR_MISSING_VOLUME
                    res.unreadable_members += 1
                    res.members.append(member)
                else:
                    self._rar_member(rf, entry.info, member, archive, sandbox, depth, None, res)
        logger.debug("RAR %s read as a single volume (%s)", display, error)
        return True

    def _rar_member(self, rf, info, member: ArchiveMember, archive: Path, sandbox: Path, depth: int,
                    listing_pwd: Optional[str], res: ContainerResult) -> None:
        member.encrypted = bool(info.needs_password())
        target = self._target(info.filename, sandbox, res)
        rar_tool_available()                     # also locates 7-Zip / WinRAR on Windows
        candidates: List[Optional[str]] = [None]
        if member.encrypted:
            candidates = [listing_pwd] if listing_pwd else self._candidates(archive)
        for pwd in candidates:
            try:
                with rf.open(info, pwd=pwd) as src:
                    outcome = self._stream_into(
                        target, iter(lambda: src.read(_STREAM_CHUNK), b""), res)
            except _rarfile.RarCannotExec:
                # No decompressor installed. Stored members don't need one, so this
                # is per member; the name checks above were still applied.
                target.unlink(missing_ok=True)
                if member.encrypted and rar_tool_available() and not rar_decrypts():
                    member.skipped_reason = BSDTAR_NO_PASSWORDS
                else:
                    member.skipped_reason = "needs a RAR decompressor (7-Zip, unrar or unar)"
                self._missing("rar-tool", res, count=0)
                break
            except Exception as e:               # wrong password, CRC error, tool failure
                target.unlink(missing_ok=True)
                logger.debug("RAR member %s failed: %s", member.name, e)
                if rar_codec_problem():
                    # The tool cannot decompress RAR at all: say so instead of
                    # blaming a password, and stop trying passwords.
                    member.skipped_reason = rar_codec_problem()
                    self._missing("rar-codec", res, count=0)
                    break
                continue
            if outcome == "bomb":
                res.members.append(member)
                return
            member.extracted, member.path = True, str(target)
            if pwd:
                res.password_used = pwd
            break
        self._finish(member, target, depth, res)

    # ---------- ISO 9660 (pycdlib)
    @staticmethod
    def _iso_hides(iso: Any, tree: str, path: str) -> bool:
        """The mark is in each tree of names; Windows reads the one of Joliet."""
        for one in (tree, "joliet_path"):
            with contextlib.suppress(Exception):         # no such tree, or a name that it shortens
                if getattr(iso.get_record(**{one: path}), "file_flags", 0) & 1:
                    return True
        return False

    @staticmethod
    def _iso_link(record: Any) -> Optional[str]:
        """Where a link points, None for a file. Only Rock Ridge has links (not UDF entries)."""
        names = getattr(record, "rock_ridge", None)
        if names is None or not names.is_symlink():
            return None
        try:
            return bytes(names.symlink_path()).decode("utf-8", "replace")
        except Exception:
            return ""

    def _walk_iso(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        if not ISO_AVAILABLE:
            self._missing("iso", res)
            return
        iso = _pycdlib.PyCdlib()
        try:
            iso.open(str(archive))
        except Exception as e:
            res.unreadable_members += 1
            logger.debug("Unreadable ISO %s: %s", display, e)
            return
        try:
            # Prefer the names Windows/Linux show: Rock Ridge, then Joliet, then 8.3.
            key = ("rr_path" if iso.has_rock_ridge() else
                   "joliet_path" if iso.has_joliet() else "iso_path")
            entries: List[_Entry] = []
            # UDF can expose different files or names on the very same disc.
            # Preserve both views and apply the member budget to their union.
            trees = [key, "udf_path"] if iso.has_udf() else [key]
            for tree in trees:
                try:
                    self._iso_directory(iso, tree, entries, display, res)
                except Exception as exc:
                    logger.debug("Incomplete %s directory: %s", tree, exc)
                    self._rest(display, f"could not finish listing {tree}", res)
            for entry, member in self._chosen(entries, display, archive.stat().st_size, res):
                key, location = entry.info
                if self._iso_hides(iso, key, location):
                    res.hide(display, [entry.name])
                target = self._target(entry.name, sandbox, res)
                budget = self.max_total_bytes - res.total_uncompressed
                try:
                    with open(target, "wb") as fh:
                        sink = _BoundedWriter(fh, budget)
                        iso.get_file_from_iso_fp(cast(BinaryIO, sink), **{key: location})
                    res.total_uncompressed += sink.written
                    member.extracted, member.path = True, str(target)
                except _BudgetExceeded:
                    target.unlink(missing_ok=True)
                    res.zip_bomb = True
                    res.zip_bomb_reason = (f"Actual decompressed data exceeded the "
                                           f"{self.max_total_bytes:,}-byte limit.")
                    res.members.append(member)
                    return
                except Exception as e:
                    target.unlink(missing_ok=True)
                    logger.debug("ISO member %s failed: %s", member.name, e)
                self._finish(member, target, depth, res)
        finally:
            with contextlib.suppress(Exception):
                iso.close()

    def _iso_directory(self, iso: Any, key: str, entries: List[_Entry], display: str,
                       res: ContainerResult) -> None:
        for index, (dirname, _dirs, files) in enumerate(iso.walk(**{key: "/"})):
            if index >= 10_000:
                raise ValueError("disc directory limit")
            for fn in files:
                if len(entries) >= 10_000:
                    raise ValueError("disc listing limit")
                path = dirname.rstrip("/") + "/" + fn
                rec = iso.get_record(**{key: path})
                name = re.sub(r";\d+$", "", path[1:]) if key == "iso_path" else path[1:]
                size = rec.get_data_length()
                link = self._iso_link(rec) if key == "rr_path" else None
                entries.append(_Entry(name, size, size, (key, path), link))
            if dirname != "/" and self._iso_hides(iso, key, dirname):
                res.hide(display, [dirname[1:]])

    # ---------- tar (stdlib tarfile; plain or compressed)
    def _walk_tar(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        entries: List[_Entry] = []
        why, tf = "", None
        with open(archive, "rb") as raw:
            stream = _open_tar_stream(raw)
            plain = stream is raw                # its list is read without what is between the headers
            bounded = _BoundedTarStream(stream, sys.maxsize if plain else self._look_ahead(res))
            try:
                tf = tarfile.open(fileobj=cast(BinaryIO, bounded), mode="r:")
                why = self._list_tar(tf, entries)
            except _TarHeaderTooLarge:
                res.zip_bomb = True
                res.zip_bomb_reason = f"A tar header exceeds the {_TAR_HEADER_LIMIT:,}-byte limit."
            except _BudgetExceeded:
                why = "the rest is past the limits"
                if self._far_more(stream.tell(), raw.tell(), res):
                    res.zip_bomb = True
                    res.zip_bomb_reason = f"The archive expands more than {self.max_ratio:.0f}x."
            except Exception as e:                 # damaged or truncated stream
                why = "damaged"
                logger.debug("tar %s listing stopped: %s", display, e)
            if not plain:
                res.unrolled += stream.tell()
                bounded.limit += self.max_total_bytes        # what is in the list may be read to its end
            for entry, member in self._chosen(entries, display, archive.stat().st_size, res):
                self._tar_member(tf, entry.info, member, sandbox, depth, res)
            if why and not res.zip_bomb:
                self._rest(display, f"could not be listed completely ({why})", res)

    def _look_ahead(self, res: ContainerResult) -> int:
        """CR-57: how much may still be decompressed only to look at it, in all archives of the scan:
        twice the byte limit, and the headers (3 blocks for each entry at most)."""
        return 2 * self.max_total_bytes + 3 * 512 * _TAR_LIST_LIMIT - res.unrolled

    @staticmethod
    def _list_tar(tf: tarfile.TarFile, entries: List[_Entry]) -> str:
        """Read the headers one at a time into `entries`; returns why it stopped before the end."""
        while len(entries) < _TAR_LIST_LIMIT:
            info = tf.next()
            if info is None:
                return ""
            if not info.isdir():
                entries.append(_Entry(info.name, info.size, 0, info, info.linkname if info.issym() else None,
                                      info.linkname if info.islnk() else ""))
        return f"more than {_TAR_LIST_LIMIT:,} entries"

    def _tar_member(self, tf, info, member: ArchiveMember, sandbox: Path, depth: int,
                    res: ContainerResult) -> None:
        if not info.isreg():                       # device, FIFO: nothing to read
            member.skipped_reason = "not a regular file"
            res.members.append(member)
            return
        target = self._target(info.name, sandbox, res)
        try:
            src = tf.extractfile(info)             # read only: tarfile writes nothing
            if src is None:
                raise OSError("no data")
            with src:
                outcome = self._stream_into(
                    target, iter(lambda: src.read(_STREAM_CHUNK), b""), res)
        except Exception as e:
            target.unlink(missing_ok=True)
            logger.debug("tar member %s failed: %s", member.name, e)
            outcome = "failed"
        if outcome == "bomb":
            res.members.append(member)
            return
        if outcome == "ok":
            member.extracted, member.path = True, str(target)
        self._finish(member, target, depth, res)

    # ---------- gzip, bzip2 and xz (one compressed file)
    def _walk_stream(self, archive: Path, display: str, sandbox: Path, depth: int,
                     res: ContainerResult) -> None:
        name = archive.stem
        packed = archive.stat().st_size
        for entry, member in self._chosen([_Entry(name or "member", packed=packed)], display, packed, res):
            target = self._target(entry.name, sandbox, res)
            try:
                with open(archive, "rb") as raw, _open_tar_stream(raw) as src:
                    outcome = self._stream_into(target, self._stream_chunks(raw, src, entry, res), res)
            except _BudgetExceeded:                    # stopped there: a bomb, or too large
                target.unlink(missing_ok=True)
                res.names_only.append(member)
                res.skipped_members += not res.zip_bomb
                return
            except Exception as e:                     # damaged or truncated stream
                target.unlink(missing_ok=True)
                logger.debug("compressed stream %s failed: %s", display, e)
                outcome = "failed"
            if outcome == "ok":
                member.size = target.stat().st_size
                member.extracted, member.path = True, str(target)
            self._finish(member, target, depth, res)

    def _stream_chunks(self, raw: BinaryIO, src: Any, entry: _Entry, res: ContainerResult) -> Iterator[bytes]:
        """The content of a compressed stream of unknown size. Stops (raises) at the limits.
        It is a bomb if what was read of the file until then became far more, whatever is behind it."""
        left = min(self.max_total_bytes - res.total_uncompressed, self._look_ahead(res))
        if left < 0:
            raise _BudgetExceeded()            # nothing more is read only to look at it
        total, complete = 0, False
        try:
            for chunk in iter(lambda: src.read(_STREAM_CHUNK), b""):
                total += len(chunk)
                filled_up = self._filled_up(entry.name, total, entry.packed)
                if filled_up or total > left:
                    if filled_up or self._far_more(total, raw.tell(), res):
                        res.zip_bomb = True
                        res.zip_bomb_reason = (f"'{visible_name(entry.name)}' expands more than "
                                               f"{self.max_ratio:.0f}x (limit {self.max_ratio:.0f}x).")
                    raise _BudgetExceeded()
                yield chunk
            complete = True
        finally:
            if not complete:                   # too large or damaged: read for nothing
                res.unrolled += total

    # ---------- macOS installer package (.pkg: XAR + cpio, pure Python)
    def _walk_pkg(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        try:
            entries, heap = read_xar(archive)
        except FormatError as e:
            if "defusedxml" in str(e):
                self._missing("pkg", res)
            else:
                res.unreadable_members += 1
            return
        except Exception as e:
            res.unreadable_members += 1
            logger.debug("Unreadable package %s: %s", display, e)
            return
        files = [e for e in entries if e.kind == "file"]
        if len(res.members) + len(files) > self.max_members:
            self._too_many(f"{display}!/", len(files), res)
            return
        for entry in files:
            shown = f"{display}!/{visible_name(entry.name)}"
            reason = _unsafe_member_path(entry.name)
            if reason:
                self._refuse(shown, entry.size, entry.length, reason, res)
                continue
            budget = self.max_total_bytes - res.total_uncompressed
            try:
                data = xar_read_entry(archive, heap, entry, budget)
            except BudgetExceeded:
                res.total_uncompressed = self.max_total_bytes    # D11: that work was done
                self._too_large(shown, entry.size, res)
                continue
            except Truncated as e:                   # L-D2: keep what it held
                self._cut_short(shown, f"{len(e.partial)} bytes read before the cut", res)
                data = e.partial
            except Exception as e:
                res.unreadable_members += 1
                logger.debug("Package entry %s failed: %s", shown, e)
                continue
            leaf = PurePosixPath(entry.name).name
            if leaf in ("Scripts", "Payload"):
                if len(data) > entry.length:             # D11: the XAR layer expanded it
                    res.total_uncompressed += len(data)
                self._pkg_stream(data, entry.name, display, sandbox, depth, res,
                                 scripts=(leaf == "Scripts"))
                continue
            member = self._new_member(_Entry(entry.name, len(data), entry.length), display, res)
            target = self._target(entry.name, sandbox, res)
            target.write_bytes(data)
            res.total_uncompressed += len(data)
            member.extracted, member.path = True, str(target)
            self._finish(member, target, depth, res)

    def _pkg_stream(self, data: bytes, stream: str, display: str, sandbox: Path, depth: int,
                    res: ContainerResult, scripts: bool) -> None:
        """A component's Scripts or Payload: a compressed cpio archive. D11: the
        decompressed stream counts against the byte budget once, whether or not
        its cpio can be read, so a package whose entries share one compressed range
        (or hold many unreadable streams) cannot decompress past the budget."""
        budget = self.max_total_bytes - res.total_uncompressed
        shown_stream = f"{display}!/{visible_name(stream)}"
        cut = False
        items: List[CpioEntry] = []
        try:
            try:
                raw = stream_decompress(data, budget)
            except Truncated as e:                   # L-D2: a cut stream; keep what it held
                raw, cut = e.partial, True
            res.total_uncompressed += len(raw)       # members below are part of it
            for c in read_cpio(raw, self.max_members):
                if c.is_file:
                    items.append(c)
        except TooManyEntries:
            self._too_many(shown_stream, self.max_members + 1, res)
            return
        except BudgetExceeded:
            res.total_uncompressed = self.max_total_bytes        # D11: that work was done
            self._too_large(shown_stream, len(data), res)
            return
        except Exception as e:
            logger.debug("Package stream %s/%s unreadable: %s", display, stream, e)
            if not items:
                res.unreadable_members += 1
                return
            cut = True                               # members before the error are kept
        if cut:
            self._cut_short(shown_stream, f"{len(items)} file(s) read before the cut", res)
        if len(res.members) + len(items) > self.max_members:
            self._too_many(f"{display}!/{visible_name(stream)}", len(items), res)
            return
        for item in items:
            name = f"{stream}/{item.name}"
            shown = f"{display}!/{visible_name(name)}"
            reason = _unsafe_member_path(item.name)
            if reason:
                self._refuse(shown, len(item.data), len(item.data), reason, res)
                continue
            member = self._new_member(_Entry(name, len(item.data), len(item.data)), display, res)
            if (scripts or item.is_executable) and not member.executable:
                member.executable = True                 # install scripts run as root
                res.executable_members.append(shown)
            target = self._target(name, sandbox, res)
            target.write_bytes(item.data)
            member.extracted, member.path = True, str(target)
            self._finish(member, target, depth, res)

    @staticmethod
    def _cut_short(shown: str, kept: str, res: ContainerResult) -> None:
        """L-D2: a package stream or entry that ends early: what it held is scanned,
        and it is listed as not fully unpacked (scan_status partial)."""
        res.unreadable_members += 1
        res.members.append(ArchiveMember(f"{shown} (cut short)",
                                         skipped_reason=f"cut short: {kept}"))

    # ---------- macOS disk image (.dmg: UDIF -> HFS+/APFS, through 7-Zip)
    def _walk_dmg(self, archive: Path, display: str, sandbox: Path, depth: int,
                  res: ContainerResult) -> None:
        if dmg_kind(archive) == "encrypted":
            res.unreadable_members += 1
            res.members.append(ArchiveMember(
                f"{display}!/(encrypted disk image)", encrypted=True,
                skipped_reason="encrypted disk image - password unknown"))
            return
        tool = sevenzip_tool()
        if not tool:
            self._missing("dmg-tool", res)
            return
        self._sevenzip_image(tool, archive, display, sandbox, depth, res, level=1)

    def _sevenzip_image(self, tool: str, image: Path, display: str, sandbox: Path,
                        depth: int, res: ContainerResult, level: int) -> None:
        """List and size-check, then stream each regular file through the byte
        budget with `7z e -so`, one at a time (RF-4). 7-Zip never writes a file,
        so its own path and link handling is not relied on (S-01); links and
        folders are never requested, and an entry 7-Zip cannot read costs that
        entry only, not the whole image. File-system images inside are opened
        one level deeper."""
        try:
            items = sevenzip_list(tool, image)
        except Exception as e:
            res.unreadable_members += 1
            logger.debug("7-Zip could not list %s: %s", display, e)
            return
        files = sorted((i for i in items if not i.is_dir and not i.is_link), key=lambda i: i.path)
        declared = sum(i.size for i in files)
        if len(res.members) + len(files) > self.max_members:
            self._too_many(f"{display}!/", len(files), res)
            return
        if res.total_uncompressed + declared > self.max_total_bytes:
            self._too_large(f"{display}!/", declared, res)   # large apps are normal here
            return
        work = Path(tempfile.mkdtemp(prefix="img_", dir=sandbox))    # 7-Zip's cwd: stays empty
        for item in files:
            rel = item.path.replace("\\", "/").lstrip("/")
            shown = f"{display}!/{visible_name(rel)}"
            if len(res.members) >= self.max_members:
                self._too_many(shown, 1, res)
                return
            target = self._target(rel, sandbox, res)
            outcome = self._stream_image_member(tool, image, item.path, target, work, res)
            if outcome == "too-large":                 # the listing under-stated the size
                self._too_large(shown, item.size, res)
                return
            if (outcome == "ok" and level < 2 and rel.lower().endswith(FS_IMAGE_SUFFIXES)
                    and not detect_container(target)):
                self._sevenzip_image(tool, target, shown, sandbox, depth, res, level + 1)
                target.unlink(missing_ok=True)
                continue
            member = self._new_member(_Entry(rel, item.size, item.size), display, res)
            if outcome == "ok":
                member.extracted, member.path = True, str(target)
            else:
                member.skipped_reason = "7-Zip could not extract this file"
            self._finish(member, target, depth, res)

    def _stream_image_member(self, tool: str, image: Path, name: str, target: Path,
                             work: Path, res: ContainerResult, *, kind: str = "") -> str:
        """'ok' | 'too-large' (past the byte budget while streaming) | 'failed'."""
        budget = self.max_total_bytes - res.total_uncompressed
        written = 0
        member = SevenZipMember(tool, image, name, work, kind=kind)
        try:
            with open(target, "wb") as dst:
                for chunk in member.chunks():
                    written += len(chunk)
                    if written > budget:
                        break
                    dst.write(chunk)
        finally:
            ok = member.close()
        if written > budget:
            target.unlink(missing_ok=True)
            return "too-large"
        if not ok:
            target.unlink(missing_ok=True)
            return "failed"
        res.total_uncompressed += written
        return "ok"

    @staticmethod
    def _too_many(shown: str, count: int, res: ContainerResult) -> None:
        """An installer with more files than the member limit (an app bundle easily
        has thousands): noted as not unpacked, not a bomb."""
        res.unreadable_members += 1
        res.members.append(ArchiveMember(shown, skipped_reason=f"{count} files - more than "
                                                               f"the member limit; not unpacked"))

    @staticmethod
    def _too_large(shown: str, size: int, res: ContainerResult) -> None:
        """Installer content past the byte budget: noted as not unpacked, not a bomb."""
        res.unreadable_members += 1
        res.members.append(ArchiveMember(shown, size,
                                         skipped_reason="larger than the scan budget - "
                                                        "not unpacked"))

    @staticmethod
    def _classify_name(base: str, shown: str, member: ArchiveMember,
                       res: ContainerResult) -> None:
        clean = windows_name(base.replace(RTLO, ""))
        suffixes = [s.strip().lower() for s in PurePosixPath(clean).suffixes]
        if RTLO in base:
            res.rtlo_members.append(shown)
        if suffixes and suffixes[-1] in EXECUTABLE_EXTENSIONS:
            member.executable = True
            res.executable_members.append(shown)
            if double_extension(base):
                res.double_extension_members.append(shown)

    @staticmethod
    def _summary(res: ContainerResult) -> str:
        bits = [f"{len(res.members)} member(s), {res.total_uncompressed:,} bytes extracted"]
        if res.zip_bomb:
            bits.append(f"ZIP BOMB: {res.zip_bomb_reason}")
        if res.zip_slip:
            bits.append(f"ZIP SLIP: {res.zip_slip_reason}")
        if res.skipped_members:
            bits.append(f"{res.skipped_members} member(s) past the limits: "
                        "names checked, contents not scanned")
        if res.links_out:
            bits.append(f"{res.links_out} link(s) lead out of the archive (never followed)")
        if res.executable_members:
            bits.append(f"{len(res.executable_members)} executable/script member(s)")
        if res.installer_executables:
            bits.append(f"{len(res.installer_executables)} program/script file(s) in the "
                        f"installer (expected in an installer; each one scanned)")
        if res.packaged_programs:
            bits.append(f"{len(res.packaged_programs)} program/script file(s) with the files that belong to "
                        "software")
        if res.double_extension_members:
            bits.append("double-extension lure name(s)")
        if res.rtlo_members:
            bits.append("right-to-left-override filename spoofing")
        if res.hidden_programs:
            bits.append(f"{len(res.hidden_programs)} program(s) hidden from view beside a shortcut")
        if res.encrypted_unreadable:
            bits.append("encrypted member(s) could not be opened")
        elif res.password_used:
            bits.append(f"opened with password '{res.password_used}'")
        for lib in res.missing_support:
            how = f"install {lib}" if lib in _MISSING_TOOLS else f"pip install {lib}"
            bits.append(f"could not be opened: {how}")
        return "; ".join(bits) + "."
