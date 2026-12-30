"""Static actions in Windows descriptors and spreadsheet cells (CR-68).

Only read the fields that the corresponding handler uses. Never resolve a path,
open a referenced file, evaluate a formula or invoke a system handler.
"""

from __future__ import annotations

import csv
import io
import re
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Tuple
from xml.etree.ElementTree import ParseError

from .container_extractor import EXECUTABLE_EXTENSIONS, windows_name
from .launch_targets import COMMANDS, command_in
from .office_commands import in_sheet
from .script_commands import registry_uses
from .script_markers import lowered
from .web_address import address, by_number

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
_RUN = re.compile(
    r"\A(?:hkey_local_machine|hkey_current_user|hklm|hkcu|(?:hkey_users|hku)\\[^\\]+)\\software\\(?:wow6432node\\)?"
    r"microsoft\\windows\\currentversion\\(?:policies\\explorer\\run|run(?:once)?|runonceex(?:\\[^\\]+)?)\Z", re.I)
_REG_DATA = re.compile(r'\A(?:@|"(?:[^"\\]|\\.)*")\s*=')
# A remark may follow a value, and the backslash that continues a list of bytes in the next line.
_REG_TEXT = re.compile(r'\A"((?:[^"\\]|\\.)*)"\s*(?:;.*)?\Z')
_REG_NEXT = re.compile(r",[ \t]*\\[ \t]*(?:;[^\r\n]*)?(?:\r?\n[ \t]*(?:;[^\r\n]*)?(?=[\r\n]))*\r?\n[ \t]*")
_PANEL = re.compile(r'(?:%windir%\\system32\\)?control(?:\.exe)?\s+[\w-]+\.cpl', re.I)
_XML_DECL = re.compile(r"\A<\?xml\b", re.I)

# A partial archive cannot establish that the named program is absent.
_CARRIED: ContextVar[Optional[FrozenSet[str]]] = ContextVar("carried_programs", default=frozenset())
_PERSISTENCE = ("persistence", "registry entry requests a program at sign-in")
_STARTED = (_LAUNCH, "registry entry starts a command or remote program at sign-in")
_ONE_TIME = ("one_time_start", "RunOnce requests one local program at sign-in (program not verified)")
_CODE_EXTENSIONS = EXECUTABLE_EXTENSIONS | {".msc", ".inf", ".py", ".pyw", ".sct", ".xsl", ".jnlp"}
_CODE_ARGUMENT = re.compile(r"(?:" + "|".join(map(re.escape, sorted(_CODE_EXTENSIONS))) + r")(?!\w)")
_WRITABLE = frozenset({
    "users", "documents and settings", "appdata", "application data", "local settings", "programdata",
    "public", "downloads", "desktop", "documents", "roaming", "startup", "recycle.bin", "$recycle.bin",
})
# Also keep the ordinary persistence weight for interpreters and launchers
# not covered by the stronger, shared command signal.
_LAUNCHERS = COMMANDS | {
    "powershell_ise", "cmdkey", "command", "reg", "regedit", "regedt32", "runas", "winrs", "tscon",
    "msdt", "msdeploy", "msxsl", "msconfig", "msra", "mmc", "taskeng", "taskhostw",
    "dllhost", "infdefaultinstall", "presentationhost", "dfsvc", "ieexec", "ie4uinit",
    "rundll", "sc", "at", "start", "scrcons", "mavinject", "expand", "dotnet", "csi", "csc",
    "jsc", "vbc", "java", "javaw", "jshell", "javaws", "node", "nodejs", "deno", "bun", "py", "pyw",
    "ruby", "rubyw", "perl", "php", "lua", "tclsh", "wish", "autoit3", "autohotkey", "wslhost",
    "zsh", "dash", "ksh", "wt", "windowsterminal", "msedge", "chrome", "firefox", "iexplore",
}


@contextmanager
def archive_programs(names: Iterable[str], complete: bool) -> Iterator[None]:
    """Compare names across the whole listing, independently of member scan order."""
    parent = _CARRIED.get()
    carried = None
    if complete and parent is not None:
        basenames = (windows_name(n.replace("\\", "/").rsplit("/", 1)[-1]).casefold() for n in names)
        carried = parent.union(name for name in basenames if name.endswith(".exe"))
    token = _CARRIED.set(carried)
    try:
        yield
    finally:
        _CARRIED.reset(token)


def _single_program(value: str) -> bool:
    """Only lower a single, unambiguous executable reference. Never expand or open it."""
    carried = _CARRIED.get()
    if carried is None or len(value) > 4096:
        return False
    line = value.casefold().replace("\\", "/")
    if line.startswith('"'):
        target, quote, args = line[1:].partition('"')
        if not quote or (args and not args[0].isspace()):
            return False
    else:
        fields = line.split(None, 1)
        target, args = fields[0], fields[1] if len(fields) > 1 else ""
    if ("//" in line or "davwwwroot" in line or any(c in line for c in "|&<>^~")
            or ":" in args or "%" in args or _CODE_ARGUMENT.search(args)):
        return False
    parts = target.split("/")
    if len(parts) > 1:
        root = parts.pop(0)
        if not re.fullmatch(r"[a-z]:|%(?:windir|systemroot|programfiles(?:\(x86\))?|programw6432)%", root):
            return False
    if any(not part or part != windows_name(part) or part in _WRITABLE
           or any(c in part for c in '%:"*?') for part in parts):
        return False
    name = parts[-1]
    return (name.endswith(".exe") and len(name) > 4 and name not in carried
            and name[:-4] not in _LAUNCHERS and not name.startswith(("python", "pypy")))


def _remote(value: str) -> bool:
    return address(value) is not None


def _untrusted(value: str) -> bool:
    """A bare address, network share or insecure transport. Never consult DNS."""
    where = address(value)
    return where is not None and (where.kind != "https" or not where.host or by_number(where.host))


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
    # Whatever separates the cells: that is a setting of Windows, or `sep=#`.
    if any(kind != "unread" for kind, _ in in_sheet(text)):
        return True
    header = text[:2048].partition("\n")[0]
    separator = max((",", ";", "\t"), key=header.count)
    rows = csv.reader(io.StringIO(text, newline=""), delimiter=separator, skipinitialspace=True)
    return any(_DDE.match(cell.lstrip()) and "!" in cell for row in rows for cell in row)


def _unescaped(text: str) -> str:
    return re.sub(r'\\([\\"])', r"\1", text)


def _written(data: str, coding: str) -> str:
    """A value of a registry file as text: strings without expanding variables, numbers in digits."""
    text = _REG_TEXT.match(data)
    if text:
        return _unescaped(text.group(1)).strip()
    kind, _, digits = data.partition(";")[0].strip().partition(":")
    kind = kind.lower()
    if kind == "dword":
        return str(int(digits, 16)) if re.fullmatch(r"\s*[0-9a-f]{1,8}\s*", digits, re.I) else ""
    if not kind.startswith("hex"):
        return ""
    if len(data) > 65536:
        raise ValueError("start command exceeds the inspection limit")
    raw = bytes.fromhex(digits.replace(",", " "))
    if kind in ("hex(1)", "hex(2)"):
        return raw.decode(coding).partition("\0")[0].strip()
    return str(int.from_bytes(raw, "big" if kind == "hex(5)" else "little")) if 0 < len(raw) <= 8 else ""


class _Value(NamedTuple):
    name: str
    text: Optional[str]                          # None: could not be read
    gone: bool = False


class RegistryFile(NamedTuple):
    actions: List[Tuple[str, str]]               # what the import does
    commands: List[str]                          # in its values, in whatever key they stand
    unread: str = ""


def _keys(text: str) -> Iterator[Tuple[str, List[_Value]]]:
    """The keys of a registry file with their values; a key that is removed starts with "-"."""
    key, values = "", []                         # type: str, List[_Value]
    coding = "latin-1" if text[:8].upper() == "REGEDIT4" else "utf-16-le"        # of texts in bytes
    for line in _lines(_REG_NEXT.sub(",", text)):
        if line.startswith("["):
            if "]" in line and not line[1].isspace():    # any other line is skipped and ends no key
                yield key, values
                key, values = line[1:line.rfind("]")], []
            continue
        match = _REG_DATA.match(line)
        if match:
            name, data = line[:match.end() - 1].rstrip(), line[match.end():].strip()
            written: Optional[str] = None
            try:
                written = _written(data, coding)
            except ValueError:                   # also of a text that is not UTF-16
                pass
            values.append(_Value("" if name == "@" else _unescaped(name[1:-1]), written, data[:1] == "-"))
    yield key, values


def _at_logon(key: str, values: List[_Value], complete: bool) -> Iterator[Tuple[str, str]]:
    """What the keys for programs at sign-in ask for."""
    for value in values if _RUN.fullmatch(key) else ():
        if value.text and not value.gone and not value.text.isdigit():
            if command_in(value.text, any_program=False) or _remote(value.text.lstrip('"')):
                yield _STARTED
            elif complete and key.casefold().endswith("\\runonce") and _single_program(value.text):
                yield _ONE_TIME
            else:
                yield _PERSISTENCE


def _told(key: str, values: List[_Value]) -> Iterator[Tuple[str, str]]:
    """What `reg` would be told for the same changes, and the text of each value."""
    if key.startswith("-"):
        yield f" delete {key[1:]} /f", ""
    for value in values:
        name = f"/v {value.name}" if value.name else "/ve"
        text = value.text or ""
        yield (f" delete {key} {name} /f", "") if value.gone else (f" add {key} {name} /t x /d {text} /f", text)


def read_registry(text: str, *, complete: bool = True) -> RegistryFile:
    """What a registry file (.reg) does. An import changes what `reg add` changes, so the rules
    for that command judge it (CR-136)."""
    logon: List[Tuple[str, str]] = []
    told: List[Tuple[str, str]] = []
    commands, unread = [], ""                    # type: List[str], str
    for key, values in _keys(text.lstrip("\ufeff \r\n\t")):
        if any(value.text is None for value in values) and _RUN.fullmatch(key):
            unread = "unreadable registry start value"
        logon.extend(_at_logon(key, values, complete))
        told.extend(_told(key, values))
        commands.extend(value.text for value in values if value.text and command_in(value.text, any_program=False))
    uses, cut = registry_uses([lowered(change) for change, _ in told])
    if cut:
        unread = unread or "more registry values than are judged"
    actions: Dict[Tuple[str, str], None] = {}
    if logon:                                    # the strongest entry counts
        once = logon == [_ONE_TIME] and not unread
        actions[_STARTED if _STARTED in logon else _ONE_TIME if once else _PERSISTENCE] = None
    for number, use in uses:
        value = told[number][1]
        if use.category != "persistence":
            actions[use.category, use.label] = None
        elif command_in(value, any_program=False) or _remote(value.lstrip('"')):
            actions[_LAUNCH, "registry entry starts a command or remote program"] = None
        elif value:                              # an empty value ends it
            actions[use.category, use.label] = None
    return RegistryFile(list(actions), commands, unread)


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
