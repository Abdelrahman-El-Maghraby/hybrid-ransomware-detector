"""
A script as Windows reads it: a second view of the text, in which script_analysis.py looks for
its words too. Obfuscation changes how a command is spelled, not what it does:

    batch                          v^ss%x%"adm"in, %k:~3,1%%k:~7,1%       cmd_reader.py
    PowerShell                     &("{1}{0}" -f'ex','i'), $a+$b, i`ex    constant_folding.py
    JScript, VBScript, HTA, WSF    s["R"+"un"], Chr(87)&Chr(83), Replace  constant_folding.py

A command line inside a script (`s.Run "cmd /c set x=..."`, `powershell -c "..."`) and code
kept in a text (`Execute "..."`, `iex '...'`) are read by their own rules. Nothing is run.
"""

from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Set, Tuple

from .cmd_reader import read_batch, read_command
from .constant_folding import fold

MAX_DEPTH = 3                            # code inside code inside code
MAX_TEXTS = 400                          # read for one script

BATCH, POWERSHELL, JSCRIPT, VBSCRIPT = "batch", "powershell", "jscript", "vbscript"
COMMAND = "command line"                 # one, that another program hands to cmd
Languages = Tuple[str, ...]
# How each kind of script is read, by the name script_analysis.py gives it; a page may hold two.
_PAGE = (VBSCRIPT, JSCRIPT)
READ_AS: Dict[str, Languages] = {
    "batch": (BATCH,), "PowerShell": (POWERSHELL,), "JScript": (JSCRIPT,), "JScript (encoded)": (JSCRIPT,),
    "VBScript": (VBSCRIPT,), "VBScript (encoded)": (VBSCRIPT,), "HTML Application": _PAGE,
    "Windows Script File": _PAGE, "Windows shortcut": (COMMAND,),
}

# Web pages and Node programs are JavaScript too. What drives Windows names its objects
# (ActiveXObject, WScript), or hides the names and builds them by one of the other means here.
# `Function("return this")` is what every bundle for the web does to find its window.
_WINDOWS_JS = re.compile(
    r"activex|wscript|\.shell\b|getobject\s*\(|createobject|@cc_on|\b_0x[0-9a-f]{3}"
    r"|(?:\\x[2-7][0-9a-f]){3}|\\u00(?:[46][1-9a-f]|[57][0-9a])|\beval\s*\(|\bthis\s*\[\s*[\"'(]|\bnew\s+this\s*\["
    r"|\[\s*[\"']constructor[\"']|\bconstructor\s*\(\s*[\"']|fromcharcode\s*\(\s*\d"
    r"|\bfunction\s*\(\s*(?![\"'](?:return this)?[\"'])[\"']", re.I)
_VBS_HINT = re.compile(r"createobject|vbscript|\bexecute|\bchrw?\s*\(|\bwscript\b|getobject", re.I)
_MARK_IN_WORD = re.compile(r"\w[\"^]{1,3}\w")
_CARET_IN_WORD = re.compile(r"\w\^\w")
_MARKS = str.maketrans("", "", '"^')
_PS_CALL = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?(?=[\s\"'/-])", re.I)
_PS_TYPED = str.maketrans({0x2013: "-", 0x2014: "-", 0x2015: "-", 0x2018: "'", 0x2019: "'",
                           0x201A: "'", 0x201B: "'", 0x201C: '"', 0x201D: '"', 0x201E: '"'})
_ALIAS = re.compile(r"\b(?:sal|nal|set-alias|new-alias)\s+(?:-name\s+)?['\"]?([\w-]{1,40})['\"]?\s+"
                    r"(?:-value\s+)?['\"]?([\w-]{2,60})", re.I)
# (gv '*mdr*').Name is "MaximumDriveCount", whose letters spell iex.
_DRIVES = re.compile(r"\(\s*(?:gv|get-variable|variable)\s+['\"]?\*mdr\*['\"]?\s*\)\s*\.\s*name", re.I)
# The class numbers under which Windows knows the objects a script asks for by name.
_CLASSES = {"72c24dd5-d70a-438b-8a42-98424b88afb8": "WScript.Shell",
            "f935dc22-1cf0-11d0-adb9-00c04fd58a0b": "WScript.Shell",
            "13709620-c279-11ce-a49e-444553540000": "Shell.Application",
            "f6d90f16-9c73-11d3-b32e-00c04f990bb4": "MSXML2.XMLHTTP",
            "0d43fe01-f093-11cf-8940-00a0c9054228": "Scripting.FileSystemObject"}
_CLASS = re.compile(r"(?:new:|clsid:)?\{?(" + "|".join(_CLASSES) + r")\}?", re.I)


class Reading(NamedTuple):
    text: str                            # what the script says, "" when that is the script itself
    long: List[str]                      # its constant texts of some length
    cut: bool                            # a limit stopped the reading


class _View:
    """What was read so far, and what is still worth reading."""

    def __init__(self) -> None:
        self.parts: List[str] = []
        self.long: List[str] = []
        self.seen: Set[int] = set()
        self.cut = False

    def read(self, text: str, language: str, depth: int = 0) -> None:
        if depth > MAX_DEPTH or len(self.seen) >= MAX_TEXTS or hash((text, language)) in self.seen:
            self.cut |= len(self.seen) >= MAX_TEXTS
            return
        self.seen.add(hash((text, language)))
        if language in (BATCH, COMMAND):
            self._batch(text, max(depth, 1) if language == COMMAND else depth)
        else:
            self._folded(text, language, depth)

    def _batch(self, text: str, depth: int) -> None:
        view, cut = read_batch(text) if depth == 0 else read_command(text)
        self.cut |= cut
        self.parts.append(view)
        for line in view.split("\n"):
            if _MARK_IN_WORD.search(line):                  # v"ssadm"in; "v^ssadmin" for a second cmd
                self.parts.append(line.translate(_MARKS))
            self._powershell_in(line, depth)

    def _powershell_in(self, line: str, depth: int) -> None:
        """`powershell -w hidden -c "..."`: what follows is PowerShell, its outer quotes are not."""
        call = _PS_CALL.search(line)
        if call is None:
            return
        rest = line[call.end():].replace('\\"', "\0")
        first, last = rest.find('"'), rest.rfind('"')
        if 0 <= first < last:
            rest = rest[:first] + " " + rest[first + 1:last] + " " + rest[last + 1:]
        self.read(rest.replace("\0", '"'), POWERSHELL, depth + 1)

    def _folded(self, text: str, language: str, depth: int) -> None:
        text = _CLASS.sub(lambda m: _CLASSES[m.group(1).lower()], text)
        if language == POWERSHELL:
            text = _DRIVES.sub("'MaximumDriveCount'", text.translate(_PS_TYPED))
        view, codes, long, cut = fold(text, language)
        self.long += long
        self.cut |= cut
        if language == POWERSHELL:
            for name, meaning in list(dict(_ALIAS.findall(view)).items())[:20]:
                view = re.sub(r"(?<![\w$.-])" + re.escape(name) + r"(?![\w-])", meaning, view, flags=re.I)
        self.parts.append(view)
        for code in codes:
            if _PS_CALL.search(code) or _CARET_IN_WORD.search(code) or "%" in code or "!" in code:
                self.read(code, BATCH, depth + 1)
            else:
                self.read(code, language, depth + 1)


def drives_windows(text: str) -> bool:
    """Is a JavaScript text one for Windows, or one that builds the code it runs?"""
    return bool(_WINDOWS_JS.search(text))


def spelled(text: str, languages: Languages) -> Reading:
    """The script with its words spelled out, and every command line and code text in it."""
    view = _View()
    for language in languages:
        if language == VBSCRIPT and len(languages) > 1 and not _VBS_HINT.search(text):
            continue
        if language != JSCRIPT or drives_windows(text):
            view.read(text, language)
    whole = "\n".join(part for part in view.parts if part)
    return Reading("" if whole.split() == text.split() else whole, view.long, view.cut)


_SPOKEN = (((POWERSHELL,), ("iex", "invoke-", "new-object", "[char", "-join", "start-process", "$env:", "param(")),
           ((JSCRIPT,), ("activexobject", "function", "var ", "eval(", "fromcharcode")),
           ((VBSCRIPT,), ("createobject", "chr(", "dim ", "execute")),
           ((POWERSHELL,), ("$",)))


def language_of(text: str, around: Languages = ()) -> Languages:
    """The language of a text that came out of an encoded one, by the words it uses. If they do
    not tell, it is a command line, or in a language of the script `around` it."""
    low = text[:20_000].lower()
    unclear = (BATCH, *(language for language in around if language not in (BATCH, COMMAND)))
    return next((spoken for spoken, words in _SPOKEN if any(word in low for word in words)), unclear)
