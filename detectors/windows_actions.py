"""Static actions in Windows descriptors and spreadsheet cells (CR-68).

Only read the fields that the corresponding handler uses. Never resolve a path,
open a referenced file, evaluate a formula or invoke a system handler.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import Dict, Iterator, Optional, Tuple
from urllib.parse import urlsplit
from xml.etree.ElementTree import ParseError

from .launch_targets import command_in, reaches_out

NAMES = {
    ".library-ms": "Windows library", ".settingcontent-ms": "Windows settings",
    ".url": "Internet shortcut", ".scf": "Shell command file", ".iqy": "Excel web query",
    ".csv": "Spreadsheet", ".rdp": "Remote Desktop", ".reg": "Registry import",
    ".sct": "Windows scriptlet", ".jnlp": "Java application", ".appinstaller": "App Installer",
}
_XML = {".library-ms", ".settingcontent-ms", ".sct", ".jnlp", ".appinstaller"}
_LAUNCH = "launch_action"
_REMOTE = "external_action"
_DDE = re.compile(r"""\A[=+@-]\s*['"]?(?:[^|\r\n]{0,240}[\\/])?(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)(?:\.exe)?['"]?\s*\|""", re.I)
_RUN = re.compile(r"\\(?:policies\\explorer\\run|currentversion\\run(?:once(?:ex)?)?)\]\Z", re.I)
_PANEL = re.compile(r'(?:%windir%\\system32\\)?control(?:\.exe)?\s+[\w-]+\.cpl', re.I)
_XML_DECL = re.compile(r"\A<\?xml\b", re.I)


def _remote(value: str) -> bool:
    return reaches_out(value, True) or value.lower().startswith(("http://", "https://"))


def _untrusted(value: str) -> bool:
    """A bare address, network share or insecure transport. Never consult DNS."""
    if reaches_out(value, True) or value.lower().startswith("http://"):
        return True
    if not value.lower().startswith("https://"):
        return False
    host = urlsplit(value).hostname
    if not host:
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _xml(ext: str, text: str) -> Optional[Tuple[str, str]]:
    import defusedxml.ElementTree as safe_xml

    root = safe_xml.fromstring(_XML_DECL.sub("<?xml", text, count=1))
    privileged = remote = jar = False
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1].lower()
        value = (element.text or "").strip()
        if ext == ".library-ms" and name == "url" and _remote(value):
            return _REMOTE, "library opens a remote folder"
        if ext == ".settingcontent-ms" and name == "deeplink":
            if not _PANEL.fullmatch(value) and (command_in(value) or _remote(value)):
                return _LAUNCH, "settings link starts a program or command"
        if ext == ".sct" and name == "script" and (value or element.get("src")):
            return _LAUNCH, "scriptlet contains a script"
        if ext == ".jnlp":
            privileged |= name == "all-permissions"
            remote |= _remote(element.get("codebase", "")) or _remote(element.get("href", ""))
            jar |= name == "jar" and bool(element.get("href"))
        if ext == ".appinstaller" and name in ("mainpackage", "mainbundle"):
            if _untrusted(element.get("Uri", "")):
                return _LAUNCH, "installer loads a package from an insecure or numeric address"
    if privileged and remote and jar:
        return _LAUNCH, "remote Java application requests all permissions"
    return None


def _lines(text: str) -> Iterator[str]:
    for raw in io.StringIO(text, newline=None):
        line = raw.strip()
        if line and not line.startswith((";", "#")):
            yield line


def _formula(text: str) -> bool:
    if "|" not in text:
        return False
    header = text[:2048].partition("\n")[0]
    separator = max((",", ";", "\t"), key=header.count)
    rows = csv.reader(io.StringIO(text, newline=""), delimiter=separator, skipinitialspace=True)
    return any(_DDE.match(cell.lstrip()) and "!" in cell for row in rows for cell in row)


def _action(ext: str, text: str) -> Optional[Tuple[str, str]]:
    if ext in _XML:
        return _xml(ext, text)
    if ext == ".csv":
        return (_LAUNCH, "spreadsheet formula invokes a command via DDE") if _formula(text) else None
    lines = _lines(text)
    if ext == ".iqy":
        if next(lines, "").lower() == "web" and next(lines, "").isdigit() and _untrusted(next(lines, "")):
            return _REMOTE, "web query reads from an insecure or numeric address"
    elif ext == ".rdp":
        fields: Dict[str, str] = {}
        for line in lines:
            key, _, payload = line.partition(":")
            if key.lower() in ("full address", "remoteapplicationmode", "remoteapplicationprogram",
                               "drivestoredirect", "redirectdrives", "redirectsmartcards"):
                fields[key.lower()] = payload.partition(":")[2].strip()
        if (fields.get("full address") and fields.get("remoteapplicationmode") == "1"
                and fields.get("remoteapplicationprogram") and (fields.get("drivestoredirect")
                or fields.get("redirectdrives") == "1" or fields.get("redirectsmartcards") == "1")):
            return _LAUNCH, "remote application with drive or smart card redirection"
    elif ext == ".reg":
        start = False
        for line in lines:
            if line.startswith("["):
                start = line.lower().startswith(("[hkey_", "[hklm\\", "[hkcu\\")) and bool(_RUN.search(line))
            elif start and line.startswith(('"', "@")):
                _, _, data = line.partition("=")
                if data.strip() not in ("", "-", '""'):
                    return _LAUNCH, "registry value starts a program at sign-in"
    else:
        for line in lines:
            key, _, value = line.partition("=")
            key = key.strip().lower()
            if key in ("iconfile", "workingdirectory") and _remote(value.strip(' "\t')):
                return _REMOTE, "remote shortcut icon or working directory"
    return None


def inspect_action(ext: str, text: str) -> Optional[Tuple[str, str]]:
    """Bad input is an inspection gap, not a negative result."""
    try:
        return _action(ext, text.lstrip("\ufeff \r\n\t"))
    except (ValueError, ImportError, ParseError, csv.Error) as exc:
        raise ValueError("could not read the action fields") from exc
