"""Which files a scan picks up: by their name, or by what they hold (CR-40).

A name is only a label. A program saved as `update.dat`, a shortcut without an
extension or a script called `setup` does the same harm once something starts it. So a
type chosen for a scan (`file_extensions`) also covers files whose first bytes show that
type under another name. This holds only for files that run something: documents need their
extension to open at all, and are found by name alone. Programs that unpack archives go by
the content, but only a file with the extension of an archive reaches them: `invoice.r00`
that holds a RAR archive is found as `.rar` (CR-102).

Folder scans, the folder monitor and the evaluation tools share this one rule.
"""

from __future__ import annotations

import os
import re
import stat
from typing import Any, Collection, Tuple

from detectors.container_extractor import container_kinds, is_archive_ending
from detectors.elf_analysis import ELF_MAGIC
from detectors.embedded_content import CHM_MAGIC, OLE_MAGIC, ONENOTE_MAGIC, sniff
from detectors.pe_analysis import is_pe

from .fsutil import open_regular

LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"        # header size, start of the class ID
_SHELL_SCRIPT = re.compile(rb"#![^\n]{0,100}?\b(?:ba|da|k|z|a)?sh\b")
_BY_START = ((ELF_MAGIC, ".elf"), (LNK_MAGIC, ".lnk"), (ONENOTE_MAGIC, ".one"),
             (CHM_MAGIC, ".chm"))
# The types that content alone can show; a scan that chose none of them opens nothing.
BY_CONTENT = frozenset({".exe", ".msi", ".sh", *(ext for _, ext in _BY_START)})
_ENDINGS = {"udf": ".iso"}                     # the kinds of archives that are not called like their extension
# A browser's name for a download that is still running: the finished file is renamed.
_IN_PROGRESS = (".crdownload", ".part", ".partial", ".opdownload")
# A placeholder of a file kept in the cloud: reading it would download the whole file.
_WINDOWS_NOT_LOCAL = 0x1000 | 0x40000 | 0x400000      # OFFLINE, RECALL_ON_OPEN / _DATA_ACCESS
_MACOS_DATALESS = 0x40000000


def _only_in_the_cloud(st: Any) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _WINDOWS_NOT_LOCAL
                or getattr(st, "st_flags", 0) & _MACOS_DATALESS)


def by_content(path: str, extensions: Collection[str]) -> bool:
    """Whether a file that is none of these types by its name can be one by its content."""
    return (is_archive_ending(os.path.splitext(path)[1].lower())
            or not BY_CONTENT.isdisjoint(extensions))


def content_extension(path: str) -> str:
    """The extension of the runnable type the file's first bytes show, or of the archive that a
    file with another archive's extension is, else ''."""
    if path.lower().endswith(_IN_PROGRESS):
        return ""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or _only_in_the_cloud(st):
            return ""
        fh = open_regular(path)
        if fh is None:
            return ""
        with fh:
            head = fh.read(128)
    except OSError:
        return ""
    for magic, ext in _BY_START:
        if head.startswith(magic):
            return ext
    if head.startswith(b"MZ"):
        return ".exe" if is_pe(path) else ""
    if head.startswith(OLE_MAGIC):
        return ".msi" if sniff(path) == "msi" else ""
    if _SHELL_SCRIPT.match(head):
        return ".sh"
    return next((_ENDINGS.get(kind, "." + kind) for kind in container_kinds(path)), "")


def is_chosen(path: str, extensions: Tuple[str, ...]) -> bool:
    """Whether a scan of these types (lower case, with the dot) takes the file."""
    if path.lower().endswith(extensions):
        return True
    return by_content(path, extensions) and content_extension(path) in extensions
