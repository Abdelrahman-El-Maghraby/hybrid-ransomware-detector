"""
What a Windows shortcut (.lnk) starts, and what it hides from the person who opens it.

    cmd.exe   (four hundred blanks)   /c mshta http://...      the window shows only the blanks
    rundll32.exe documents.dll,Start                           a library beside the shortcut
    \\\\host@80\\DavWWWRoot\\Invoice.exe                           a program on somebody's web server

Shortcuts are ordinary: Windows makes one for every program and for every document that was
opened. So a program, a folder or a command line alone says nothing here. The command line goes
to the script check (script_analysis.py), which knows what commands do; the signs below are
those of the shortcut itself. shortcut_file.py reads the parts. Nothing is looked up or started.

Whose shortcut it is counts as well: people point their own to a program in a folder for temporary
files or on a server with a public number, and nobody sends such a one to others (CR-55).
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, Iterator, List, NamedTuple, Optional, Tuple, Union

from .cmd_reader import read_command
from .container_extractor import LURE_EXTENSIONS, RTLO, windows_name
from .file_integrity import detect_format
from .launch_targets import COMMANDS, runs
from .saved_files import NEAR
from .script_analysis import ScriptAnalyzer, ScriptResult
from .script_markers import HIDDEN
from .shortcut_file import FOLDERS, ShortcutParts, read_shortcut

LANGUAGE = "Windows shortcut"
MAX_SHOWN = 1000                         # characters of the arguments in a report
MAX_COMMANDS = 4                         # targets that are read together with the arguments
MANY_BLANKS = 40                         # in a row, in the arguments; the window shows 260 characters
MUCH_DATA = 512                          # bytes that belong to no part of a shortcut
MUCH_PADDING = 64 * 1024                 # empty bytes behind the end
MAX_TEXTS = 5                            # for one sign

# The signs. Their points are in indicators.yaml (W_SHORTCUT).
HIDDEN_PAYLOAD, REMOTE, DECEIVES, ODD_PLACE, CARRIES, CAME_ALONG, REMOTE_FOLDER, SCRIPT_BESIDE = (
    "hidden_payload", "remote", "deceives", "odd_place", "carries_data", "came_along", "remote_folder",
    "script_beside")

# Where a shortcut came from (engine/layers.py says so); "" for one of this computer.
PACKED = "packed"                        # together with other files: an archive, a disk image, a mail
INTERNET = "internet"
STARTUP = "startup"                      # it lies where Windows starts everything at each login

_WINDOWS = {"comspec": r"C:\Windows\System32\cmd.exe", "windir": r"C:\Windows",
            "systemroot": r"C:\Windows", "systemdrive": "C:"}
_VARIABLE = re.compile("%(" + "|".join(_WINDOWS) + ")%", re.I)
_RUNNABLE = r"\.(?:exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|dll|cpl|ocx)"
_RUNS, _RUNS_IN = re.compile(_RUNNABLE + r"\Z", re.I), re.compile(_RUNNABLE + r"\b", re.I)
_PROGRAM = re.compile(r"\.(?:exe|msi)\Z", re.I)                   # what people make shortcuts to
_STARTER = re.compile(r"\.(?:exe|msi|bat|cmd)\Z", re.I)           # what portable programs are started with
_WAY = re.compile(r"\A(?:\.{1,2}\\)+")               # from the folder of the shortcut to somewhere else
_MOVABLE = frozenset(map(str.lower, FOLDERS.values()))
_BLANKS = re.compile(r"[ \t\r\n\v\f]+")
_WORD = re.compile(r'"([^"]{1,1000})"|([^\s",;&|()=]{1,1000})')
_ONE_PATH = re.compile(r"\A(?:[a-z]:)?[^:&|;=]{1,1000}" + _RUNNABLE + r"\Z", re.I)
_INNER_WORD = re.compile(r"'([^']{1,1000})'|([^\s'&|;,()=]{1,1000})")
_SEPARATORS = re.compile(r"[&|;\n]+")
_ODD_CHARACTERS = re.compile("[\x00-\x1f\x7f\xa0\xad\u2000-\u200f\u2028-\u202f\u2060-\u206f\u2800\u3000\ufeff]")

# --- servers ---------------------------------------------------------------------------
_SERVER = re.compile(r"(?:file:[\\/]{2,5}|(?<![\\/\w])\\[\\/]|(?<![:\\/\w])/[\\/])(?![.?][\\/])"
                     r"([^\\/@:\s\"'<>|]{1,255})(@(?:ssl|\d{1,5})(?:@\d{1,5})?)?[\\/]", re.I)
_REST = re.compile(r"(?:(?![\s=][\\/]{2})[^\n\"'<>|&;]){0,1000}")
_NUMBER = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|\d{8,10}|0x[\da-f]{8}|[\da-f-]{2,39}\.ipv6-literal\.net", re.I)
_PRIVATE = re.compile(r"\A(?:(?:10|127)\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|fe80|f[cd][\da-f]{2}|0*-*1\."
                      r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)", re.I)
# A file server by its number, as Windows writes it; not a web server that is used as one.
_FILE_SERVER = re.compile(r"\A\\\\(?:\d{1,3}(?:\.\d{1,3}){3}|[\da-f-]{2,39}\.ipv6-literal\.net)\\(?!davwwwroot\b)", re.I)
_WEB = re.compile(rf"https?://(?!{NEAR})([^\s/?#:]{{1,255}})", re.I)
_PACKAGE = re.compile(r"\bmsiexec\b[^\n&|]{0,300}?" + _WEB.pattern, re.I)

# --- places ----------------------------------------------------------------------------
# A folder that nobody sees or opens: \_\, a name of blanks, the recycle bin.
_UNSEEN = re.compile("(?:^|[\\s\"'\\\\/=(])(?:_{1,9}|\\.{3,9}|[\xa0\u2000-\u200f\u2800\u3000\xad]{1,9}|(?<=\\\\) {1,9}"
                     "|\\$recycle\\.bin|recycler|system volume information|__macosx)[\\\\/](?=[^\\s\"'&|]{0,300}\\w)", re.I)
# Where a file waits to be deleted, or where every user may write.
_LEFT_BEHIND = re.compile(r"(?:\\appdata\\local\\temp|%te?mp%|%localappdata%\\temp|\\windows\\temp"
                          r"|(?:\\users\\public|%public%)(?:\\(?:music|pictures|videos|libraries|downloads))?(?=\\[^\\]{1,255}\Z))\\", re.I)
_INSTALLED = re.compile(r"(?:[a-z]:)?\\(?:windows|winnt|program files(?: \([^)\\]{1,9}\))?|progra~\d)\\"
                        r"|%(?:common)?program(?:files(?:\(x86\))?|w6432)%\\", re.I)
_HIDING = re.compile(r"(?:%|\$env:)(?:temp|tmp|appdata|localappdata|public|programdata|allusersprofile)\b"
                     r"|\\(?:temp|programdata|public|appdata)\\", re.I)

# --- commands --------------------------------------------------------------------------
_PUTS = re.compile(r"\b(?:x?copy|robocopy|move|tar|expand(?:-archive)?|copy-item|move-item|certutil|extrac32|7za?"
                   r"|findstr|type|more)\b", re.I)
# These read any file as code; Windows starts others by the ending of their name.
_READS_CODE = re.compile(r"\b(?:rundll32|regsvr32|[wc]script|mshta|powershell|pwsh|msiexec|iex|pythonw?|javaw?)\b", re.I)
_LNK = r"(?:\"[^\"\n]{1,300}\.lnk\"|[^\s\"&|<>]{0,300}\.lnk\b)"
_READS_ITSELF = re.compile(
    r"\b(?:findstr|find|type|more|certutil|tar|7za?|expand(?:-archive)?|get-content|gc|cat|readall\w{1,10}|openread|openbinary"
    r"|filestream|streamreader)\b[^\n&|]{0,300}?\.lnk\b"
    r"|\b(?:mshta|[wc]script|pythonw?|rundll32|regsvr32)(?:\.exe)?\"?(?:\s{1,9}[-/]{1,2}[\w:.]{1,30}){0,9}\s{1,9}" + _LNK
    + r"|\bfor\s{1,9}/f\b[^()\n]{0,200}\(\s{0,9}\"?[^'\")\n]{0,300}\.lnk\b", re.I)
_LISTS_SHORTCUTS = re.compile(r"\b(?:gci|dir|ls|get-childitem|get-item|gi)\b[^\n&|]{0,300}?\.lnk\b", re.I)
_LOADS = re.compile(r"(?<![\w.-])(rundll32|regsvr32|control)(?:\.exe)?\"?\s{1,99}([^\n&|]{1,2000})", re.I)
_READS_BYTES = re.compile(r"\breadall\w{1,10}|\bopenread\b|\bfilestream\b|\bstreamreader\b|\bget-content\b|\bgc\b|\bcat\b", re.I)
_LIBRARY = re.compile(r"\A(?:\s{0,9}[/-]\w{1,20}(?::[^\s,\"]{0,200})?(?=\s))*\s{0,9}(?:\"([^\"]{1,1000})\"|([^,\"]{1,1000}))")
_LIBRARY_NAME = re.compile(r"\.(?:dll|cpl|ocx|drv|ax|exe)\b", re.I)
# Functions of Windows' own libraries that start what they are given.
_PASSES_ON = re.compile(r"shellexec_rundll|control_rundll|launchapplication|routethecall|openurl|fileprotocolhandler"
                        r"|installhinfsection|launchinfsection|setupinfobject|runhtmlapplication|installscreensaver", re.I)
_OWN_LIBRARIES = frozenset(
    "actxprxy advapi32 advpack apphelp atl comctl32 credui cryptext cscui davclnt devmgr dfshim dsquery dsuiext fontext "
    "gameux hcproviders hotplug ieadvpack ieframe iernonce jscript keymgr mscoree mshtml msi msxml3 msxml6 ndfapi netplwiz "
    "netshell newdev ole32 oleaut32 pcwutl photoviewer pla pnidui powrprof printui quartz rasdlg scrobj scrrun setupapi "
    "shdocvw shell32 shimgvw shwebsvc softpub srchadmin stobject syssetup tapi32 themecpl themeui twext url urlmon user32 "
    "utcutil uxtheme van vbscript wdc werconcpl wininet wintrust wlanpref wlanui wpdshext wshom zipfldr".split())
_OWN_PANELS = frozenset(
    "access appwiz bthprops collab desk firewall hdwwiz inetcpl infocardcpl input intl irprops joy main mmsys ncpa netsetup "
    "nusrmgr powercfg sapi sysdm tabletpc telephon timedate wscui wuaucpl".split())

# --- what a person sees -----------------------------------------------------------------
_SCRIPT = re.compile(r"\.(?:vbs|vbe|js|jse|wsf|hta|ps1)\Z", re.I)               # Windows starts them by a program of its own
_DOCUMENT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|jpe?g|png)\Z", re.I)
# Words before the name of what a part of a command line starts.
_LEADS = re.compile(r"\A(?:(?:.*[\\/])?(?:cmd|powershell|pwsh|explorer|conhost)(?:\.exe)?|start|call|start-process|saps|ii"
                    r"|invoke-item|[/-].*|hidden|bypass|unrestricted|minimized)\Z", re.I)
_FORBIDDEN = re.compile(r"[<>|\"*\x00-\x1f]")
_SURE = re.compile(r"[\w .()+,;=@!#$&'{}\[\]-]{1,255}\.[a-z0-9]{2,4}", re.A)      # no short name (~1), variable or lost letter
_ICON_OF_INSTALLER = re.compile(r"\\installer\\\{[\da-f-]{36}\}\\", re.I)
_FALSE_NAME = re.compile(r"[^\s.]\s{0,99}(\.\w{3,4})\s{0,99}\.lnk\Z", re.I)
# "Type: PDF document, Size: 2.31 MB": what Windows itself shows for a document
_DETAILS = re.compile(r":\s{0,3}\d[\d.,]{0,11}\s{0,3}(?:bytes?|[kmg]i?b|[\u043a\u043c\u0433]\u0431|[kmg]o)\b", re.I)
_DOCUMENT_ICON = re.compile(r"\b(?:acrobat|acrord32|winword|excel|powerpnt|foxit\w{0,30}|wordpad|msedge|sumatrapdf|pdf\w{0,20}"
                            r"|wordicon|xlicons|pptico)\.(?:exe|ico|dll)\b|\.(?:pdf|docx?|xlsx?|pptx?|rtf|jpe?g|png)\b", re.I)


class _Target(NamedTuple):
    where: str                           # list, info, variable, relative
    path: str
    name: str                            # its last part, in lower case


class _View(NamedTuple):
    """A shortcut as the checks below see it."""
    parts: ShortcutParts
    targets: List[_Target]
    command: str                         # a program of Windows that runs what it is told, "" for others
    line: str                            # the command lines, as written and as cmd reads them, in lower case
    words: List[str]                     # of these lines, without the program
    name: str                            # of the file, as the person sees it
    origin: str
    companion: str                       # a program or script beside or below it that it starts itself, "" for others

    @property
    def homemade(self) -> bool:
        """Of this computer, and it starts its target without a program of Windows between."""
        return not self.origin and not self.command


@dataclass
class ShortcutResult:
    target: str = ""
    others: List[str] = field(default_factory=list)      # other targets that it names
    arguments: str = ""
    signs: Dict[str, List[str]] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)       # worth a sentence, and no sign of anything
    script: Optional[ScriptResult] = None                # what its command line does
    unread: str = ""
    detail: str = ""

    def add(self, sign: str, text: str, ordinary: bool = False) -> None:
        """`ordinary`: here it is only a note."""
        found, text = self.notes if ordinary else self.signs.setdefault(sign, []), plain(text)
        if text not in found and len(found) < MAX_TEXTS:
            found.append(text)

    def as_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"target": plain(self.target), "other_targets": [plain(one) for one in self.others],
               "arguments": plain(self.arguments[:MAX_SHOWN]), "signs": self.signs, "notes": self.notes,
               "detail": self.detail}
        if self.unread:
            out["not_checked"] = self.unread
        return out


def plain(text: str) -> str:
    """Characters that nobody sees, or that turn the text around, by their number."""
    return _ODD_CHARACTERS.sub(lambda m: f"[U+{ord(m.group()):04X}]", text)


def _name(path: str) -> str:
    return windows_name(path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]).lower()


def _stem(name: str) -> str:
    return name[:-4] if name.endswith((".exe", ".com")) else name


def _resolved(path: str) -> str:
    return _VARIABLE.sub(lambda m: _WINDOWS[m.group(1).lower()], path)


def _targets(parts: ShortcutParts) -> List[_Target]:
    """Every target that the file names. The specification does not say which one wins."""
    named = [("list", path) for one in parts.lists for path in (one.path, one.elsewhere)]
    named += [("info", path) for path in parts.info]
    named += [("variable", path) for path in parts.variable] + [("relative", parts.relative)]
    found = [(where, _resolved(path.strip().strip('"'))) for where, path in named]
    full = [path.lower() for _, path in found if not path.startswith(".")]
    return [_Target(where, path, _name(path)) for where, path in dict.fromkeys(found)
            if path and not _noted(path.lower(), full)]


def _noted(path: str, full: List[str]) -> bool:
    """Windows' own note of a target that another place names in full: the way to it from the
    folder of the shortcut (..\\..\\App\\a.exe), or from a folder of the user."""
    home, _, below = path.partition("\\")
    if home == "%userprofile%":
        if any(one[1:9] == ":\\users\\" and one[9:].partition("\\")[2] == below for one in full):
            return True
        folder, _, rest = below.partition("\\")                     # the desktop may have been moved
        return bool(rest) and f"{home}\\{folder}" in _MOVABLE and any(
            one.endswith("\\" + rest) and not one.startswith("%") and not _INSTALLED.match(one) for one in full)
    way = _WAY.sub("", path)
    return way != path and any(one.endswith("\\" + way) for one in full)


def servers(text: str) -> Iterator[Tuple[str, bool]]:
    """Servers of strangers in a path or a command line, and whether it is more than a folder
    that is opened. A company's file server has a name or a private number, and its web folders
    (SharePoint, a storage at home) hold no programs."""
    for found in _SERVER.finditer(text):
        host, port = found.group(1), found.group(2) or ""
        tail = _REST.match(text, found.end())
        rest = tail.group() if tail else ""
        web = bool(port) or rest.lower().startswith("davwwwroot")
        if _NUMBER.fullmatch(host):
            if not _PRIVATE.match(host):
                yield host + port, web or bool(_RUNS_IN.search(rest))
        elif web and _RUNS_IN.search(rest):
            yield host + port, True


def _words(line: str) -> Iterator[str]:
    """The words of a command line; a quoted one is a path, or a command line of its own."""
    for quoted, word in _WORD.findall(line):
        if " " in quoted and not _ONE_PATH.match(quoted):
            yield from (inner or piece for inner, piece in _INNER_WORD.findall(quoted))
        else:
            yield quoted or word


def _own(library: str) -> bool:
    """One of Windows' own, by its name alone."""
    stem, _, kind = _name(library).partition(".")
    return stem in (_OWN_PANELS if kind == "cpl" else _OWN_LIBRARIES) and kind in ("", "dll", "cpl", "ocx")


def _relative(word: str) -> str:
    """A path that starts at the folder of the shortcut, without that start; "" for others."""
    word = re.sub(r"\A(?:%cd%|\.)[\\/]", "", word)
    return "" if re.match(r"[a-z]:|[\\/%$'-]|\w+:", word, re.I) else word


def _beside(words: Iterable[str]) -> List[str]:
    """The programs and scripts that a command line looks for next to the shortcut."""
    return [word for word in filter(None, map(_relative, words)) if _RUNS.search(word)
            and ("\\" in word or "/" in word or not word.lower().endswith((".exe", ".com", ".dll", ".cpl")))]


def _companion(parts: ShortcutParts, command: str) -> str:
    """Windows looks there when the target is not where it was: for one from another computer."""
    path = _relative(parts.relative)
    return path if path and not command and not path.startswith("..") and _RUNS.search(path) else ""


def _first(part: str) -> str:
    """What one part of a command line starts or opens."""
    return next((word for word in _words(part) if not _LEADS.match(word)), "")


class ShortcutAnalyzer:
    def __init__(self, scripts: ScriptAnalyzer) -> None:
        self.scripts = scripts

    def analyze_file(self, path: Union[str, Path], data: Optional[bytes] = None, name: str = "",
                     origin: str = "") -> Optional[ShortcutResult]:
        """None: not a shortcut. `name`: the one that the person sees, where it counts.
        `origin`: where it came from, as far as that is known."""
        if data is not None:
            return self.analyze_stream(io.BytesIO(data), name, origin)
        with open(path, "rb") as stream:
            return self.analyze_stream(stream, name, origin)

    def analyze_stream(self, stream: BinaryIO, name: str = "", origin: str = "") -> Optional[ShortcutResult]:
        parts = read_shortcut(stream)
        if parts is None:
            return None
        targets = _targets(parts)
        paths = list(dict.fromkeys(target.path for target in targets))
        res = ShortcutResult(arguments=_BLANKS.sub(" ", parts.arguments).strip())
        res.target = paths[0] if paths else next((one.address or one.library for one in parts.lists), "")
        res.others = [path for path in paths[1:] if path.lower() != res.target.lower()][:MAX_TEXTS]
        if parts.broken:
            res.unread = "a part of the shortcut could not be read"
        elif not res.target and any(one.unknown for one in parts.lists):
            res.unread = "the target of the shortcut is written in a way that is not known"

        lines = self._command(res, targets)
        command = next((one.name for one in targets if _stem(one.name) in COMMANDS), "")
        view = _View(parts, targets, command, "\n".join(lines),
                     list(dict.fromkeys(word for one in lines for word in list(_words(one))[1:])), name, origin,
                     _companion(parts, command))
        _deceives(res, view)
        _neighbours(res, view)
        _libraries(res, view)
        _places(res, view)
        _strangers(res, view)
        _payload(res, view)
        _disguised(res, view)
        res.detail = _summary(res)
        return res

    def _command(self, res: ShortcutResult, targets: List[_Target]) -> List[str]:
        """Read each target with the arguments as Windows would, and hand them to the script
        check. Returns all these lines in lower case."""
        if not res.arguments:
            return []
        lines = []
        for name in list(dict.fromkeys(target.name for target in targets))[:MAX_COMMANDS] or [""]:
            line = f'"{name}" {res.arguments}' if " " in name else f"{name} {res.arguments}"
            read = read_command(line)[0]
            lines += [line] if read.split() == line.split() else [line, read]
            script = self.scripts.analyze_bytes(line.encode("utf-8", "replace"),
                                                ScriptResult(is_script=True, language=LANGUAGE))
            _habits(script, lines[-1].lower())
            if _stem(name) in ("rundll32", "regsvr32", "control") and set(script.categories) == {"execute"} \
                    and _ordinary_library(res.arguments):
                script.categories.clear()                           # it starts nothing else
            script.detail = self.scripts.summary(script)
            if res.script is None or _weight(script) > _weight(res.script):
                res.script = script
        return [line.lower() for line in lines]


def _weight(script: ScriptResult) -> Tuple[int, int, int]:
    return len(script.categories), int(script.encoded), len(script.obfuscation)


def _habits(script: ScriptResult, line: str) -> None:
    """Commands that are ordinary in a script and not in a shortcut."""
    does = script.categories
    if _PACKAGE.search(line):
        does.setdefault("download", ["installs a package from the web"])
        does.setdefault("execute", ["installs a package from the web"])
    put = False
    for part in _SEPARATORS.split(line):
        if not _HIDING.search(part):
            continue
        if put and any(_HIDING.search(word) and _RUNS.search(word) for word in _words(part)) or put and _READS_CODE.search(part):
            does.setdefault("unpack", ["puts a file into a folder for temporary or shared data"])
            does.setdefault("execute", ["starts the file that it put there"])
        # a copy from the company's server is how many offices hand out their programs
        put |= bool(_PUTS.search(part)) and (not _SERVER.search(part) or any(servers(part)))


def _library(arguments: str) -> Tuple[str, str]:
    """The library that rundll32, regsvr32 or control is told to load, and what follows it."""
    found = _LIBRARY.match(arguments)
    if found is None:
        return "", ""
    path, rest = _resolved((found.group(1) or found.group(2)).strip()), arguments[found.end():]
    if found.group(1) is None:
        ends = _LIBRARY_NAME.search(path)
        path = path[:ends.end()] if ends else path.split(" ")[0]
    return path, rest


def _ordinary_library(arguments: str) -> bool:
    """One of Windows or of an installed program, that does not pass on what it is given."""
    path, rest = _library(arguments)
    given = [word for word in _words(rest) if _RUNS.search(word) and "://" not in word]
    return bool("\\" not in path and _own(path) or _INSTALLED.match(path)) \
        and (all(map(_own, given)) or not _PASSES_ON.search(arguments))


def _libraries(res: ShortcutResult, view: _View) -> None:
    """A library that no one installed. Servers and script addresses are for others to judge."""
    for found in _LOADS.finditer(view.line):
        program, (path, _) = found.group(1), _library(found.group(2))
        if not path or _SERVER.match(path) or path.startswith(("javascript:", "{")) or _INSTALLED.match(path) \
                or "\\" not in path and _own(path) or program == "control" and not _LIBRARY_NAME.search(path):
            continue
        if "." in _name(path) and not _LIBRARY_NAME.search(_name(path)):
            res.add(ODD_PLACE, f"{program} loads {path}, which is not named as a library")
        elif _relative(path) and not (_INSTALLED.match(view.parts.folder) and "\\" not in path):
            res.add(ODD_PLACE, f"{program} loads the library {path} from the folder of the shortcut")


def _deceives(res: ShortcutResult, view: _View) -> None:
    """What makes a person, or the properties window, believe something else."""
    parts = view.parts
    blanks = max((len(m.group()) for m in _BLANKS.finditer(parts.arguments.rstrip())), default=0)
    if blanks >= MANY_BLANKS:
        res.add(DECEIVES, f"{blanks} blanks push its command out of sight")
    if res.script and HIDDEN in res.script.obfuscation:
        res.add(DECEIVES, "the name of a program in its command is put together from pieces")
    if parts.empty_variable and res.arguments:
        res.add(DECEIVES, "an empty path in it keeps Windows from showing its command")
    if any("." in one.name and re.search(r"[^\\. ][. ]+\Z", one.path) for one in view.targets if one.where != "relative"):
        res.add(DECEIVES, "a dot or a blank at the end of its target: Windows then gives no warning")
    for one in parts.lists:
        if any("\\" in part for part in one.names):
            res.add(DECEIVES, "a whole path stands where one name belongs: Windows then gives no warning")
        elif not one.rooted and len(one.names) == 1 and _stem(one.names[0].lower()) in COMMANDS:
            res.add(DECEIVES, "a program of Windows is named without its folder: Windows then gives no warning")
    names = dict.fromkeys(_FORBIDDEN.sub("", one.name) for one in view.targets
                          if one.where != "relative" and not _ICON_OF_INSTALLER.search(one.path))
    sure = [name for name in names if _SURE.fullmatch(name)]
    if len(sure) > 1 and (any(_stem(name) in COMMANDS for name in sure) or len(set(map(runs, sure))) > 1):
        res.add(DECEIVES, "it names different targets: " + ", ".join(sure[:3]))
    if _DETAILS.search(parts.name) and parts.name.count(":") > 1:
        res.add(DECEIVES, "its description imitates the details of a document")
    icon = next(filter(_DOCUMENT_ICON.search, parts.icons), "")
    beside = next(iter(_beside(view.words)), "") if view.command else ""
    if beside and icon:
        res.add(DECEIVES, f"it has the icon of a document ({_name(icon)}) and starts {beside}")
    if beside:
        opened = [_relative(_first(part)) for part in _SEPARATORS.split(view.line)]
        document = next((one for one in opened if _DOCUMENT.search(one) and one not in [t.name for t in view.targets]), "")
        if document and any(map(_RUNS.search, opened)):
            res.add(DECEIVES, f"it opens the document {document}, and starts {beside} as well")
    if text := _false_name(res, view):
        res.add(DECEIVES, text)


def _false_name(res: ShortcutResult, view: _View) -> str:
    """"Invoice.pdf.lnk" is what Windows calls its own note of an opened document, too."""
    found = _FALSE_NAME.search(windows_name(view.name.replace(RTLO, "")))
    kind = found.group(1).lower() if found else ""
    started = view.command or next((one.name for one in view.targets if runs(one.name)), "")
    if kind not in LURE_EXTENSIONS or not started:
        return ""
    if view.command in ("", "explorer.exe") and kind in res.arguments.lower():       # Acrobat.exe "C:\manual.pdf"
        return ""
    return f"it is named like a {kind} file and starts {started}"


def _disguised(res: ShortcutResult, view: _View) -> None:
    """The icon of a document on a program that lies in an odd place, or that came along. Programs
    that open documents have such icons, too: their own, or they are installed."""
    started = view.companion if view.origin in (PACKED, INTERNET) else ""
    if not started and (res.notes or {ODD_PLACE, REMOTE} & set(res.signs)):
        started = next((one.name for one in view.targets if _RUNS.search(one.path)), "")
    icon = next((one for one in view.parts.icons if _DOCUMENT_ICON.search(one)
                 and (_INSTALLED.match(one) or _DOCUMENT.search(one))), "")
    if started and icon and not view.command and _name(icon) != _name(started):
        res.add(DECEIVES, f"it has the icon of a document ({_name(icon)}) and starts {started}")


def _neighbours(res: ShortcutResult, view: _View) -> None:
    """Programs and scripts that lie beside the shortcut. Portable programs are started so, too:
    themselves, by a batch file of theirs, or by `start` and explorer."""
    if view.origin == PACKED:
        if view.companion:                   # what stands in its arguments is for the program that came along
            odd = "" if _STARTER.search(view.companion) else view.companion
        else:
            beside = _beside(view.words)
            helped = _stem(view.command) not in ("cmd", "explorer") or any(_stem(_name(word)) in COMMANDS for word in view.words)
            odd = next((one for one in beside if helped or not _PROGRAM.search(one)), "")
        if odd:
            res.add(CAME_ALONG, f"it starts {odd}, which came along with it")
        return
    relative = view.parts.relative if all(one.where == "relative" for one in view.targets) else ""
    script = next(iter(_beside([*view.words, "" if relative.startswith("..") else relative])), "")
    if _SCRIPT.search(script):
        res.add(SCRIPT_BESIDE, f"it starts the script {script} beside it")


def _places(res: ShortcutResult, view: _View) -> None:
    """Folders where no program belongs."""
    # A portable program was put together in a folder for temporary files; now it lies beside its shortcut.
    moved = view.origin in (PACKED, INTERNET) and _STARTER.search(view.companion)
    beside = "\\" + view.companion.lower() if moved else "\n"
    for target in view.targets:
        if target.name.endswith(".cpl") and "\\" in target.path and not _INSTALLED.match(target.path):
            res.add(ODD_PLACE, f"it is an item of the control panel from {target.path}")
        if _UNSEEN.search(target.path):
            res.add(ODD_PLACE, f"its target is in a folder that nobody sees: {target.path}")
        elif _LEFT_BEHIND.search(target.path) and _RUNS.search(target.path) and not target.path.lower().endswith(beside):
            res.add(ODD_PLACE, f"it starts {target.path}, from a folder for temporary or shared files",
                    view.homemade and bool(_PROGRAM.search(target.path)))
    for word in view.words:
        if _UNSEEN.search(word):
            res.add(ODD_PLACE, f"its command uses {word}, in a folder that nobody sees")
        elif _LEFT_BEHIND.search(word) and _RUNS.search(word):
            res.add(ODD_PLACE, f"its command uses {word}, from a folder for temporary or shared files",
                    view.homemade and bool(_PROGRAM.search(word)))
    for one in view.parts.lists:
        if one.library and not (_INSTALLED.match(one.library) and one.library.lower().endswith(".cpl")):
            res.add(ODD_PLACE, f"Windows loads {one.library} as soon as it shows the shortcut")


def _strangers(res: ShortcutResult, view: _View) -> None:
    """Servers of strangers. The computers of many universities and companies have public numbers:
    there, people have shortcuts to their own servers."""
    known = set()
    for target in view.targets:
        own = view.homemade and _FILE_SERVER.match(target.path) and (_PROGRAM.search(target.path)
                                                                     or not _RUNS_IN.search(target.path))
        for host, sure in servers(target.path):
            known.add(host.lower())
            res.add(REMOTE if sure else REMOTE_FOLDER, f"its target is on {host}", bool(own))
        known |= {found.group(1).lower() + (found.group(2) or "").lower() for found in _SERVER.finditer(target.path)}
    # Windows fetches the icon as soon as the folder is opened, and signs in there. A program of
    # Windows takes its libraries and helpers from the working folder.
    for what, path in [("icon", icon) for icon in view.parts.icons] + [("working folder", view.parts.folder)]:
        for found in _SERVER.finditer(path):
            host = (found.group(1) + (found.group(2) or "")).lower()
            number = _NUMBER.fullmatch(found.group(1)) and not _PRIVATE.match(found.group(1))
            if (number or found.group(2)) and host not in known:
                res.add(REMOTE, f"its {what} is on {host}")
    # `net use z: \\host\share` and `explorer \\host\share` only open a folder
    opens = view.command in ("", "explorer.exe") or "net use" in view.line or "net.exe use" in view.line
    starts = any(_RUNS.search(word) for word in view.words)
    for host, sure in servers(view.line):
        folder = opens and not sure and not starts
        res.add(REMOTE_FOLDER if folder else REMOTE, f"its command reaches for {host}",
                folder and not view.origin and "." in host)          # nobody writes 3405803785 without a reason
    for one in view.parts.lists:
        web = _WEB.match(one.address)
        if web and (_RUNS.search(one.address.split("?")[0]) or _NUMBER.fullmatch(web.group(1)) and not _PRIVATE.match(web.group(1))):
            res.add(REMOTE, f"its target is {one.address[:200]}")


def _payload(res: ShortcutResult, view: _View) -> None:
    """A shortcut has 1 to 4 KB. More than that is there for its command, or against scanners."""
    parts = view.parts
    if _READS_ITSELF.search(view.line) or _LISTS_SHORTCUTS.search(view.line) and _READS_BYTES.search(view.line):
        res.add(HIDDEN_PAYLOAD, "its command reads data out of a shortcut")
    size = parts.foreign + (parts.behind if parts.behind_start else 0)
    if size >= MUCH_DATA:
        kind = detect_format(parts.behind_start) if parts.behind_start else "unknown"
        text = f"{size:,} bytes that belong to no shortcut" + (f" ({kind})" if kind != "unknown" else "")
    elif parts.behind >= MUCH_PADDING:
        text = f"{parts.behind:,} empty bytes after its end"
    else:
        return
    res.add(HIDDEN_PAYLOAD if view.command and res.arguments else CARRIES, "it carries " + text)


def _summary(res: ShortcutResult) -> str:
    bits = [f"starts {plain(res.target)}" + (" with arguments" if res.arguments else "") if res.target else "names no target"]
    bits += [text for texts in (*res.signs.values(), res.notes) for text in texts]
    if res.script and res.script.categories:
        bits.append("its command: " + ", ".join(sorted(res.script.categories)))
    return "; ".join(bits)[:600] + "."
