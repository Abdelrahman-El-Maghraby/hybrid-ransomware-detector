"""What a name or an address written in a document starts, or reaches for.

Shared by the readers of PDF actions, Office fields and ribbons. Nothing is started and no
address is contacted.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from urllib.parse import unquote

from .container_extractor import EXECUTABLE_EXTENSIONS, ContainerExtractor, windows_name
from .web_address import address, by_number

# Programs of the system that run what they are given.
COMMANDS = frozenset({
    "cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil",
    "bitsadmin", "msiexec", "forfiles", "wmic", "bash", "sh", "osascript", "curl", "explorer",
    "installutil", "regasm", "regsvcs", "msbuild", "hh", "control", "schtasks", "conhost",
    "scriptrunner", "odbcconf", "cmstp", "pcalua", "wsl", "ssh"})
_COMMAND_IN = re.compile(
    r"(?:^|[\\/\s\"'|=(])(?:" + "|".join(sorted(COMMANDS)) + r")(?:\.exe)?(?![\w.\-])"
    r"|\.(?:com|bat|cmd|scr|hta|jse?|vb[es]|wsf|ps1|lnk)(?!\w)", re.I)
# A name starts where a run of these characters starts, or right after another ".exe": without
# that, each character of a long run without ".exe" was tried as a start (quadratic time).
_PROGRAM_IN = re.compile(r"(?:(?<![\w\-])|(?<=\.exe))([\w\-]+)\.exe(?!\w)", re.I)
_OFFICE = frozenset({"excel", "winword", "msaccess", "powerpnt", "mspub", "outlook", "visio", "onenote",
                     "soffice", "acrobat", "acrord32"})


LINK_LIMIT = 8192
DOCUMENT_TARGETS = frozenset({
    ".elf", ".macho", ".msc", ".sct", ".wsc", ".settingcontent-ms", ".library-ms", ".search-ms",
    ".jnlp", ".appinstaller", ".application", ".diagcab", ".inf", ".pyw", ".gadget"})
_DOWNLOADS = EXECUTABLE_EXTENSIONS | DOCUMENT_TARGETS | ContainerExtractor.SUPPORTED_EXTENSIONS


def download_link(target: str) -> bool:
    """A web link to a program or archive on a literal IP. No DNS, no request."""
    link = address(target)
    if link is None or not link.kind.startswith("http") or len(link.path) >= LINK_LIMIT or not by_number(link.host):
        return False
    name = unquote(link.path).rsplit("/", 1)[-1].rstrip(" .")
    return PurePosixPath(name).suffix.lower() in _DOWNLOADS


def runs(target: str) -> bool:
    """A program, a script or a command of the system."""
    name = PurePosixPath(windows_name(target.replace("\\", "/")))
    return name.suffix.lower() in EXECUTABLE_EXTENSIONS or name.name.lower() in COMMANDS


def reaches_out(target: str, by_itself: bool) -> bool:
    """A Windows share: Windows sends the user's name and password hash there. A link to the
    company's file server is ordinary until the document follows it by itself; one to a bare
    address or a web server is not."""
    share = address(target)
    return (share is not None and share.kind == "share"
            and (by_itself or "@" in share.host or by_number(share.host)))


def command_in(text: str, any_program: bool = True) -> bool:
    """A command line in a text: a command of the system, a script, or (`any_program`) the
    path of any program other than Office itself."""
    return bool(_COMMAND_IN.search(text)) or any_program and any(
        name.lower() not in _OFFICE for name in _PROGRAM_IN.findall(text))
