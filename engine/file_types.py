"""Which files a scan picks up: by their name, or by what they hold (CR-40).

A name is only a label. A program saved as `update.dat`, a shortcut without an
extension or a script called `setup` does the same harm once something starts it. So a
type chosen for a scan (`file_extensions`) also covers files whose first bytes show that
type under another name. This holds only for files that run something: documents and
archives need their extension to open at all, and are found by name alone.

Folder scans, the folder monitor and the evaluation tools share this one rule.
"""

from __future__ import annotations

import os
import re
import stat
from typing import Any, Tuple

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
# A browser's name for a download that is still running: the finished file is renamed.
_IN_PROGRESS = (".crdownload", ".part", ".partial", ".opdownload")
# A placeholder of a file kept in the cloud: reading it would download the whole file.
_WINDOWS_NOT_LOCAL = 0x1000 | 0x40000 | 0x400000      # OFFLINE, RECALL_ON_OPEN / _DATA_ACCESS
_MACOS_DATALESS = 0x40000000


def _only_in_the_cloud(st: Any) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _WINDOWS_NOT_LOCAL
                or getattr(st, "st_flags", 0) & _MACOS_DATALESS)


def content_extension(path: str) -> str:
    """The extension of the runnable type the file's first bytes show, else ''."""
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
    return ".sh" if _SHELL_SCRIPT.match(head) else ""


def is_chosen(path: str, extensions: Tuple[str, ...]) -> bool:
    """Whether a scan of these types (lower case, with the dot) takes the file."""
    if path.lower().endswith(extensions):
        return True
    return not BY_CONTENT.isdisjoint(extensions) and content_extension(path) in extensions
