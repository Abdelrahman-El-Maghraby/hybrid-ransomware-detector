"""What the source of an Office macro does.

olevba looks for words, wherever they stand: "run" in a remark, "Shell" in "Shell Oil",
CreateObject for a list of names as well as for a command. Nearly every macro of an office has
one of them. This module reads the source before the words are looked for:

* `read(source)` leaves out what is no code (remarks), what is only prose (words in the texts for
  the user) and the objects that offices use every day, as long as nothing dangerous is done with
  them. It adds the signs of an attack that olevba has no word for.
* The same is read once more with its constant values worked out ("a" & Chr(46) & "bat"), and
  macro_deeds.py tells what the macro does to the user's files without asking.
* `stomped(disassembly, source)`: does the compiled macro, which is what Office runs, do
  something that its source does not show?

What cannot be judged counts: a class whose name is put together at run time, an object that is
handed on, a class that is not in the list.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import Callable, Dict, FrozenSet, Iterable, List, Match, Pattern, Set, Tuple

from detectors.constant_folding import fold
from detectors.macro_deeds import deeds
from detectors.shortcuts import servers

Finder = Callable[[str], Set[str]]

# ----------------------------------------------------------- the parts of the source

# A text, a name in brackets (Excel's ['Sheet 1'!A1]) and what is no code: remarks and the
# name of the module. A text without its closing mark ends with the line.
_PARTS = re.compile(
    r"""(?P<text>"[^"\r\n]*(?:""[^"\r\n]*)*"?)|(?P<name>\[[^\[\]\r\n]{0,255}\])"""
    r"""|(?:'|^[ \t]*Rem(?![^ \t\r\n]))[^\r\n\v\f\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]*"""
    r"""|^Attribute[ \t]+VB_Name[ \t]*=[ \t]*"[^"\r\n]*\"""", re.I | re.M)
_CONTINUED = re.compile(r"[ \t]_[ \t]*(?:\r\n|\r|\n)[ \t]*")
_AFTER_DOT = re.compile(r"\.[ \t]+(?=[\w\[])")
# The texts stand aside while the code is read; "7" in the code is then the eighth text.
_CHAIN = re.compile(r'"\d+"(?:[ \t]*[&+][ \t]*"\d+")+')
_PLACE = re.compile(r'"(\d+)"')
_GIVEN = re.compile(r'\b(\w+)[ \t]*=[ \t]*(?:"(\d+)")?')
_DIVIDES = re.compile(r":(?!=)|\b(?:then|else)\b")              # one statement from the next
# What constant_folding.py must not see, as it reads VBScript: the $ of Chr$(46), the type of a
# constant. A text keeps its quotes and stays in one line.
_FOR_FOLDING = re.compile(r'''(?P<text>"[^"\r\n]*(?:""[^"\r\n]*)*"?)'''
                          r"|(?P<line>\bChr[BW]?\$?[ \t]*\([ \t]*1[03][ \t]*\))"
                          r"|\$(?=[ \t]*\()|[ \t]As[ \t]+\w+(?=[ \t]*=)", re.I)
_QUOTE = "\x01"
_MADE = re.compile(r"\bCreateObject\('([^'\r\n]*)'\)", re.I)

# ----------------------------------------------------------- words that say nothing

# Words of olevba that ordinary macros are full of. They add nothing: what makes a macro
# dangerous has its own word or sign.
EVERYDAY: FrozenSet[str] = frozenset((
    "activeworkbook.saveas", "andy", "appactivate", "base64 strings", "binary", "call", "chr",
    "chrb", "chrw", "command", "copyfile", "copyfolder", "copyhere", "create", "createtextfile",
    "currentuser", "environ", "environment", "expandenvironmentstrings", "filecopy",
    "findwindow", "hex strings", "kill", "lib", "mkdir", "movefile", "open", "output",
    "print #", "put", "register", "rtlmovememory", "sendkeys", "settimer", "showwindow",
    "system", "vba stomping", "vbmaximizedfocus", "vbminimizedfocus", "vbminimizednofocus",
    "vbnormal", "vbnormalfocus", "vbnormalnofocus", "virtual", "windows", "write", "xor",
    ".variables"))
# ... but these do when the macro goes through a folder, or spells its texts in numbers.
_FILE_WORDS = frozenset(("binary", "kill", "movefile", "open", "output", "put"))
_FOLDER_LOOP = re.compile(
    r"\bDir\$?(?:[ \t]*\([ \t]*\))?[ \t]*(?:[\r\n:]|\Z)"
    r"|\bEach[ \t]+\w+[ \t]+In\b[^\r\n]{0,200}\.(?:Files|SubFolders)\b", re.I)
_DELETES = re.compile(r"(?:\bKill|\.DeleteFile|\.MoveFile)\b([^\r\n]{0,300})", re.I)
_SPELLED = re.compile(r"(?:\bChr[BW]?\$?[ \t]*\([^()\r\n]{1,20}\)[ \t]*&[ \t]*){6}", re.I)
_ON_BYTES = re.compile(r"\b(?:AscB?W?|C?Byte|MidB?)\b", re.I)

# Run, Exec and DoIt are methods; without a dot before them they are the macro's own names.
# Application.Run starts another macro. Shell is a function; without something after it, a
# variable.
_OWN_MACRO = re.compile(r"\bApplication\.\[?Run\b", re.I)
_ANOTHER_APPLICATION = re.compile(r"\bApplication[ \t]*(?:\([ \t]*\)[ \t]*)?(?:=|As\b)", re.I)
_NO_METHOD = re.compile(r"(?<![\w.\[])(?:DoIt|Exec|Run)\b", re.I)
_NO_CALL = re.compile(
    r"\b(?:Sub|Function)[ \t]+Shell\b"
    r"|(?<![\w.\[])Shell\b(?![ \t]*\(|[ \t]+(?!(?:And|As|Else|Eqv|Imp|In|Is|Like|Mod|Or|Step"
    r"|Then|To|Xor)\b)[\w\"@\[.])", re.I)
_SHOWN = re.compile(r"\bApplication\.Visible[ \t]*=[ \t]*True\b", re.I)
_PROSE = re.compile(r"(?<![\w.\\])(?:run|exec|shell)\b(?![\w\\:]|\.\w|[ \t]*\()", re.I)
_REMOTE = re.compile(r'\A"(?:(?:https?|ftp)://|\\\\[^\\"]*@)', re.I)       # \\server@80\share
_UNPROTECTED = re.compile(r'\A"(?:(?:http|ftp)://|https://\d+\.\d+|\\\\[^\\"]*@)', re.I)
# Excel 4 functions that only show or tell something: the toolbar, the number of pages, a cell
# of a closed workbook on this computer. Nothing else may stand inside them.
_FORMULA = re.compile(r'\bExecuteExcel4Macro([ \t]*(?:\([ \t]*)?(?:"(\d+)"|(\w+)\b(?![.(])))', re.I)
_PLAIN_FORMULA = re.compile(
    r"""\A"=?(?:'(?!\\\\|https?:)[^']*(?:'[^()]*)?"""
    r"""|(?:COUNTA|GET\.(?!WORKSPACE)[A-Z.]+|PAGE\.SETUP|SHOW\.TOOLBAR|UNREGISTER)\([^(]*)\Z""", re.I)
_LIBRARY_FORMULA = re.compile(r'\A"REGISTER\.ID\([^(]*\Z', re.I)

# ----------------------------------------------------------- objects of every day

_MAKES = re.compile(r'\b(Create|Get)Object[ \t]*(?:\([ \t]*)?(?:,[ \t]*)?"(\d+)"'
                    r"(?=[ \t]*(?:[,):\r\n]|\Z))", re.I)
_DIRECT = re.compile(r"\A[ \t]*\)\.\[?(\w+)")
_BOUND = re.compile(r"\bSet[ \t]+(\w{1,255})[ \t]*=[ \t]*\Z", re.I)
_METHOD = re.compile(r"\b(\w+)\.\[?(\w+)")
_HANDED_ON = re.compile(r"(?:=|\bWith\b)[ \t]*(\w+)\b(?!\.)", re.I)
_FILES_OF = re.compile(r"\bEach[ \t]+(\w+)[ \t]+In\b[^\r\n]{0,200}\.(?:Files|SubFolders)\b", re.I)

_DATA = re.compile(
    r"\A(?:Scripting\.Dictionary|System\.Collections\.\w+|VBScript\.RegExp|DAO\.\w+|ADOX\.\w+"
    r"|ADODB\.(?:Connection|Recordset|Command)|WScript\.Network|SAPI\.SpVoice"
    r"|new:\{?1C3B4210-F441-11CE-B9EA-00AA006B1A69\}?)(?:\.\d+)*\Z", re.I)     # the clipboard
_FILES = re.compile(r"\AScripting\.FileSystemObject\Z", re.I)
_OFFICE = re.compile(r"\A(?:Access|Excel|MSProject|OneNote|(Outlook)|PowerPoint|Publisher|Visio"
                     r"|Word)\.Application(?:\.\d+)*\Z", re.I)
_XML = re.compile(r"\A(?:MSXML\d?\.(?:FreeThreaded)?DOMDocument"
                  r"|Microsoft\.(?:FreeThreaded)?XMLDOM)(?:\.\d+)*\Z", re.I)
_SHELLS = re.compile(r"\A(?:WScript\.Shell|Shell\.Application)(?:\.\d+)*\Z", re.I)
_SHELL_USES = frozenset((
    "appactivate", "browseforfolder", "currentdirectory", "environment",
    "expandenvironmentstrings", "minimizeall", "namespace", "popup", "regread",
    "specialfolders", "undominimizeall"))
_SHELL_MISUSE = re.compile(r"\.\[?(?:CreateShortcut|FileRun|InvokeVerb(?:Ex)?|ParseName|RegDelete"
                           r"|RegWrite)\b", re.I)
# With one of these an Office program or a file of data becomes a way to run something, or to
# write to everybody in the address book.
_OFFICE_MISUSE = re.compile(
    r"\b(?:AddressEntries|AddressLists|AutomationSecurity|CodeModule|DDEInitiate"
    r"|ExecuteExcel4Macro|GetDefaultFolder[ \t]*\([ \t]*10[ \t]*\)|GetGlobalAddressList"
    r"|olFolderContacts|RegisterXLL|VBE|VBProject)", re.I)
_XML_MISUSE = re.compile(r"\b(?:nodeTypedValue|transformNode)", re.I)
_MOVES_FILES = re.compile(r"\.(?:DeleteFile|MoveFile|MoveFolder)\b|\bKill\b", re.I)
_CHANGES = frozenset(("delete", "move"))
_RENAMED = re.compile(r"(?:^|:|\bThen\b)[ \t]*(\w+)\.Name[ \t]*=", re.I | re.M)

# ----------------------------------------------------------- signs olevba has no word for

_LOADERS = re.compile(
    r"\b(?:URLDownloadTo(?:Cache)?File[AW]?|WinExec|CreateProcess(?:AsUser|WithLogon|WithToken)?[AW]?"
    r"|CreateRemoteThread(?:Ex)?|QueueUserAPC|(?:Nt|Zw)(?:AllocateVirtualMemory|CreateThreadEx"
    r"|ProtectVirtualMemory|QueueApcThread|WriteVirtualMemory)|xp_cmdshell"
    r"|Enum(?:DateFormats|SystemLanguageGroups|SystemLocales|TimeFormats|UILanguages)(?:Ex)*[AW]?)\b",
    re.I)
_WRITES = re.compile(
    r"\bFor[ \t]+(?:Append|Binary|Output|Random)\b|\bSave(?:Copy)?As2?\b"
    r"|(?:^|:|\bThen\b)[ \t]*Name[ \t]+(?![ \t=])"
    r"|\b(?:Copy(?:File|Folder)|CreateTextFile|FileCopy|Move(?:File|Folder)|OpenTextFile|SaveToFile)\b", re.I)
_OPENS_A_LINK = re.compile(r"\bFollowHyperlink\b", re.I)
_LOADS_A_LIBRARY = re.compile(r"\b(?:LoadLibrary(?:Ex)?[AW]?|RegisterXLL)\b", re.I)
_PROGRAM_FILE = re.compile(
    r"(?<!\*)\.(bat|cmd|cpl|dll|exe|hta|jar|jse?|msi|pif|ps1|scr|sct|vb[es]|wll|ws[fh]|xll)\"?\Z", re.I)
_CIPHER = re.compile(r"\bXor\b|\b(?:B?CryptEncrypt|CreateEncryptor)\b", re.I)
_REWRITES = re.compile(r"\b(?:Print|Put)[ \t]*#|\bSaveToFile\b|\.Write(?:Line)?\b", re.I)
_STARTUP = re.compile(r"\\Programs\\Startup\b|\\CurrentVersion\\Run(?:Once|Services)", re.I)
_STARTUP_NAME = re.compile(r'\A"(?:AllUsers)?Startup"?\Z', re.I)
_STARTUP_NUMBER = re.compile(r"\.Namespace[ \t]*\([ \t]*(?:7|24|&H(?:7|18))&?[ \t]*\)", re.I)
_PROCESS = re.compile(r"\bWin32_Process(?:Startup)?\b", re.I)
_CREATES = re.compile(r"\.\[?(?:Create|ExecMethod_?)\b", re.I)
_MONIKER = re.compile(r'\A"((?:javascript|new|script|scriptlet):)', re.I)
_DDE = re.compile(r'\A"(?:=[ \t]*)?(?:cmd|cscript|msbuild|mshta|msiexec|powershell|pwsh|regsvr32'
                  r'|rundll32|wscript)(?:\.exe)?(\||"?\Z)', re.I)
_EXCEL4 = re.compile(r"\b(?:CALL|REGISTER)[ \t]*\([ \t]*\"\"", re.I)
_ODD_PLACE = re.compile(r"\A\"(?:[^\"]*[\\%])?(PUBLIC|TE?MP)\b|\A\"(https?):", re.I)
_PROTECTION = re.compile(r"\bVirusProtection[ \t]*=[ \t]*(?:False|0)\b", re.I)
_PROTECTION_VALUE = re.compile(r"\b(?:AccessVBOM|VBAWarnings)\b", re.I)
_SETS_VALUE = re.compile(r"\b(?:PrivateProfileString|RegSetValue|RegWrite|SetDWORDValue)", re.I)

# What a name stands for: name = ..., name(1) = ..., Const name As String = ...
_ASSIGNED = re.compile(
    r"\b(\w+)(?:[ \t]*\([^()\n]{0,40}\))?(?:[ \t]+As[ \t]+\w+)?[ \t]*=((?:[^\n:]|:=)*)", re.I)
_PROCEDURE = re.compile(
    r"\b(?:Function|Property[ \t]+[GLS]et|Sub)[ \t]+(\w+)[ \t]*(?:\(([^\n]*)|$)", re.I | re.M)
_PARAMETER = re.compile(r"(?:\A|,)[ \t]*(?:(?:ByRef|ByVal|Optional|ParamArray)[ \t]+){0,3}(\w+)", re.I)
# An event of a form, a control or a sheet (cmdCancel_Click). Most of them wait for the user.
_EVENT = re.compile(r"\A\w+_(?!(?:Activate|BeforeClose|Calculate|Close|New|Open?|Paint(?:ed|ing))\Z)\w+\Z",
                    re.I)

# ----------------------------------------------------------- the compiled macro

_COMPILED_NAME = re.compile(
    r"^\t(?:ArgsCall|ArgsLd|ArgsMemCall|ArgsMemLd|Label|Ld|MemSt|St) (?:\(Call\) )?(\S+)", re.M)
_COMPILED_TEXT = re.compile(r'^\tLitStr 0x[0-9A-Fa-f]+ "(.*)"\r?$', re.M)
_WORD = re.compile(r"\w+")
_STARTS = frozenset((
    "callbyname", "createobject", "createthread", "exec",
    "executeexcel4macro", "getobject", "macscript", "run", "shell", "shellexecute",
    "shellexecutea", "urldownloadtofile", "urldownloadtofilea", "virtualalloc", "winexec"))
_ENOUGH_NAMES = 4               # fewer say nothing about how much of the source is missing


@dataclass(frozen=True)
class MacroCode:
    """The source as it should be searched for words, and what the words do not tell."""
    text: str
    signs: Tuple[str, ...] = ()
    everyday: FrozenSet[str] = EVERYDAY
    # {procedure in small letters: what its user would want to be asked about first}
    doubts: Dict[str, Tuple[str, ...]] = field(default_factory=dict)


def read(source: str, forms: Iterable[str] = ()) -> MacroCode:
    """What of the source is worth a look, and the signs that olevba has no word for.

    `forms`: the texts of the macro's own windows, where a command can be hidden as well."""
    macro, plain = Source(source, forms), Source(_worked_out(source), forms)
    macro.wildcard |= plain.wildcard
    macro.fetched |= plain.fetched
    signs: Dict[str, None] = {}
    doubts: Dict[str, Tuple[str, ...]] = {}
    for part in (macro, plain):
        done = deeds(part)
        signs.update(dict.fromkeys([*part.signs(), *done.signs]))
        for procedure, told in done.doubts.items():
            doubts[procedure] = tuple(dict.fromkeys(doubts.get(procedure, ()) + told))
    return MacroCode(macro.worth_a_look(), tuple(signs), EVERYDAY - macro.telling(), doubts)


def _worked_out(source: str) -> str:
    """The source with its constant values worked out: `"a" & Chr$(46) & "bat"` is "a.bat"."""
    def plain(part: Match[str]) -> str:
        if part.lastgroup == "text":
            return part[0][0] + part[0][1:].replace('""', _QUOTE)
        return '" "' if part.lastgroup == "line" else ""
    folded = fold(_FOR_FOLDING.sub(plain, source), "vbscript").text
    return _MADE.sub(r'CreateObject("\1")', folded).replace(_QUOTE, '""')


def _program_ending(text: str) -> Set[str]:
    return set(_PROGRAM_FILE.findall(text))


def _odd_place(text: str) -> Set[str]:
    return {"odd"} if _ODD_PLACE.search(text) else set()


def _on_the_internet(text: str) -> Set[str]:
    return {"server"} if any(servers(text)) else set()


class Source:
    """The code without its remarks, the texts set aside, and what is done in it."""

    STEPS = 6                       # how often a name is followed to another one

    def __init__(self, source: str, forms: Iterable[str]) -> None:
        self.texts: List[str] = []
        self._names: Dict[Finder, Dict[str, Set[str]]] = {}
        code = _PARTS.sub(lambda m: self._put(m[0]) if m.lastgroup == "text"
                          else m[0] if m.lastgroup else "", source)
        code = _AFTER_DOT.sub(".", _CONTINUED.sub(" ", code))
        code = _CHAIN.sub(lambda m: self._put('"' + "".join(
            text.strip('"') for text in self.texts_in(m[0])) + '"'), code)
        self.forms = "".join("\n" + self._put('"' + form.replace('"', '""') + '"') for form in forms)
        self.code = code + self.forms
        self.low = self.code.lower().replace("\r", "\n")
        self.by_name = "callbyname" in self.low
        self.opens = ".open" in self.low
        self.fetched = self.opens and any(_REMOTE.match(t) or _on_the_internet(t) for t in self.texts)
        self.folder_loop = _FOLDER_LOOP.search(self.code) is not None
        self.wildcard = any("*" in text for m in _DELETES.finditer(self.code)
                            for text in self.texts_in(m[1]))

    def _put(self, text: str) -> str:
        self.texts.append(text)
        return f'"{len(self.texts) - 1}"'

    def texts_in(self, code: str) -> List[str]:
        return [self.texts[int(place)] for place in _PLACE.findall(code)]

    def spelled(self, code: str) -> str:
        """This piece of `low` with its texts, to compare it with another one."""
        return "".join(_PLACE.sub(lambda m: self.texts[int(m[1])].lower(), code).split())

    def worth_a_look(self) -> str:
        kept = self.code if self.by_name else self._without_everyday_objects()
        # A macro of a document that was fetched from the internet is not the macro's own.
        if not self.fetched and not _ANOTHER_APPLICATION.search(self.code):
            kept = _OWN_MACRO.sub("Application.", kept)
        if "executeexcel4macro" in self.low:
            kept = self._without_plain_formulas(kept)
        kept = _SHOWN.sub("", _NO_CALL.sub(" ", _NO_METHOD.sub(" ", kept)))
        return _PLACE.sub(self._words_of, kept)

    def _words_of(self, place: Match[str]) -> str:
        text = self.texts[int(place[1])]
        if self.by_name and text.strip('"').lower() in ("exec", "run", "shell"):
            return text
        return _PROSE.sub(" ", text)

    def _without_plain_formulas(self, code: str) -> str:
        # The add-ins that come with Excel load the library that lies beside them.
        own_library = "librarypath" in self.low and not any(map(_ODD_PLACE.search, self.texts))

        def plain(place: str) -> bool:
            formula = self.texts[int(place)] if place else ""
            return _PLAIN_FORMULA.match(formula) is not None or (
                own_library and _LIBRARY_FORMULA.match(formula) is not None)
        given: Dict[str, bool] = {}
        for name, place in _GIVEN.findall(self.code):
            given[name.lower()] = given.get(name.lower(), True) and plain(place)

        def without(call: Match[str]) -> str:
            harmless = plain(call[2]) if call[2] else given.get(call[3].lower(), False)
            return call[1] if harmless else call[0]
        return _FORMULA.sub(without, code)

    def _without_everyday_objects(self) -> str:
        used: Dict[str, Set[str]] = {}
        for name, method in _METHOD.findall(self.code):
            used.setdefault(name.lower(), set()).add(method.lower())
        for name in _HANDED_ON.findall(self.code):
            used.pop(name.lower(), None)
        many_files = self._changes_many_files(used)
        office_misuse = _OFFICE_MISUSE.search(self.code) is not None
        xml_misuse = _XML_MISUSE.search(self.code) is not None
        shell_misuse = _SHELL_MISUSE.search(self.code) is not None

        def harmless(made: Match[str]) -> bool:
            name = self.texts[int(made[2])].strip('"')
            if _DATA.match(name):
                return True
            if _FILES.match(name):
                return not many_files
            office = _OFFICE.match(name)
            if office:
                return not office_misuse and (office[1] is not None or not self.fetched)
            if _XML.match(name):
                return not xml_misuse
            if shell_misuse or not _SHELLS.match(name):
                return False
            direct = _DIRECT.match(self.code[made.end():made.end() + 300])
            bound = _BOUND.search(self.code[max(0, made.start() - 300):made.start()])
            uses = {direct[1].lower()} if direct else used.get(bound[1].lower() if bound else "", set())
            return bool(uses) and uses <= _SHELL_USES
        return _MAKES.sub(lambda made: " " if harmless(made) else made[0], self.code)

    def _changes_many_files(self, used: Dict[str, Set[str]]) -> bool:
        if self.wildcard or ".deletefolder" in self.low:
            return True
        files = {name.lower() for name in _FILES_OF.findall(self.code)}
        return bool(files) and (
            _MOVES_FILES.search(self.code) is not None
            or any(_CHANGES & used.get(name, set()) for name in files)
            or any(name.lower() in files for name in _RENAMED.findall(self.code))
            or (_CIPHER.search(self.code) is not None and _REWRITES.search(self.code) is not None))

    def telling(self) -> Set[str]:
        """The words of every day that do say something in this macro."""
        telling: Set[str] = set()
        if self.folder_loop:
            telling |= _FILE_WORDS
        if self.wildcard:
            telling.add("kill")
        if _SPELLED.search(self.code):
            telling |= {"chr", "chrb", "chrw"}
        if _ON_BYTES.search(self.code):
            telling.add("xor")
        if "startuppath" in self.low:       # a macro virus saves itself where Office starts
            telling.add("activeworkbook.saveas")
        if self.opens and any(_UNPROTECTED.match(t) or _on_the_internet(t) for t in self.texts):
            telling.add("open")
        if any("^{esc}" in text.lower() for text in self.texts):    # the Start menu, by its keys
            telling.add("sendkeys")
        return telling

    @cached_property
    def procedures(self) -> Dict[str, str]:
        """{name: what stands behind its bracket}"""
        return dict(_PROCEDURE.findall(self.low))

    @cached_property
    def statements(self) -> List[Tuple[str, str]]:
        """(the procedure it stands in, one thing the macro does), in small letters."""
        statements: List[Tuple[str, str]] = []
        inside = ""
        for line in self.low.split("\n"):
            begins = _PROCEDURE.search(line)
            inside = begins[1] if begins else inside
            statements += [(inside, part.strip()) for part in _DIVIDES.split(line) if part.strip()]
        return statements

    @cached_property
    def origins(self) -> List[Tuple[str, str]]:
        """(name, code that its value comes from): assignments, and what a procedure is given."""
        origins = _ASSIGNED.findall(self.low)
        origins += [(name, procedure) for procedure, names in self.procedures.items()
                    for name in _PARAMETER.findall(names)]
        for number, line in enumerate(self.low.split("\n")):
            called = self.procedures.keys() & set(_WORD.findall(line))
            if called and not _PROCEDURE.search(line):
                call = f"{number}call"          # no name of VBA begins with a digit
                origins += [(call, line), *((name, call) for name in called)]
        return origins

    def finds(self, code: str, wanted: Finder) -> Set[str]:
        """What `wanted` finds in the texts of this code, and in those its names stand for.

        `wanted` tells its finds apart by a few words only, or the sets below grow without end."""
        if wanted not in self._names:
            self._names[wanted] = self._behind_names(wanted)
        names = self._names[wanted]
        return self._in_texts(code, wanted).union(*(names.get(word, ()) for word in set(_WORD.findall(code))))

    def _in_texts(self, code: str, wanted: Finder) -> Set[str]:
        return {find for text in self.texts_in(code) for find in wanted(text.lower())}

    def _behind_names(self, wanted: Finder) -> Dict[str, Set[str]]:
        behind: Dict[str, Set[str]] = {}
        for name, value in self.origins:
            behind.setdefault(name, set()).update(self._in_texts(value, wanted))
        words = [(name, set(_WORD.findall(value)) & behind.keys()) for name, value in self.origins]
        for _ in range(self.STEPS):
            for name, others in words:
                behind[name] = behind[name].union(*(behind[other] for other in others))
        return behind

    def _used_in(self, statement: Pattern[str], wanted: Finder, also: str = "") -> Set[str]:
        """What `wanted` finds in the statements of this kind."""
        used = {code for _, code in self.statements if statement.search(code)}
        return self._in_texts(also, wanted).union(*(self.finds(code, wanted) for code in used)) if used else set()

    def signs(self) -> List[str]:
        code, low = self.code, self.low
        signs = [m[0] for part in [code, *self.texts] for m in _LOADERS.finditer(part)]

        def any_text(pattern: Pattern[str]) -> bool:
            return any(pattern.search(text) for text in self.texts)

        for does, statement in (("writes", _WRITES), ("opens", _OPENS_A_LINK)):
            signs += [f"{does} a .{ending} file"
                      for ending in sorted(self._used_in(statement, _program_ending, self.forms))]
        if self._used_in(_WRITES, _on_the_internet):
            signs.append("uses a file server on the internet")
        if self.folder_loop and _CIPHER.search(code) and _REWRITES.search(code):
            signs.append("encrypts the files of a folder")
        if any_text(_STARTUP) or _STARTUP_NUMBER.search(code) or (
                "specialfolders" in low and any_text(_STARTUP_NAME)):
            signs.append("starts with Windows")
        if _CREATES.search(code) and any_text(_PROCESS):
            signs.append("Win32_Process.Create")
        for made in _MAKES.finditer(code):
            text = self.texts[int(made[2])]
            moniker = _MONIKER.match(text)
            if moniker and made[1].lower() == "get" and not _DATA.match(text.strip('"')):
                signs.append(f"GetObject({moniker[1]})")
        if any(m[1] == "|" or "ddeinitiate" in low for m in map(_DDE.match, self.texts) if m):
            signs.append("DDE command")
        if "executeexcel4macro" in low and any_text(_EXCEL4):
            signs.append("ExecuteExcel4Macro")
        if self._used_in(_LOADS_A_LIBRARY, _odd_place):
            signs.append("loads a library")
        if _PROTECTION.search(code) or (_SETS_VALUE.search(code) and any_text(_PROTECTION_VALUE)):
            signs.append("macro protection off")
        return signs


def by_event(trigger: str) -> bool:
    """An event such as cmdCancel_Click: no start of its own, most of them are a click."""
    return _EVENT.match(trigger) is not None


def stomped(disassembly: str, source: str) -> bool:
    """Does the compiled macro hold what its source does not show?

    A single odd name says nothing: Microsoft's own Solver add-in has one, in 56 of its 60
    language versions. A text that is missing, a missing word that starts something, or a
    source without half of the names does."""
    macro = Source(source, ())
    shown = {text.replace('"', "").lower() for text in macro.texts}
    if any(text.replace('"', "").lower() not in shown for text in _COMPILED_TEXT.findall(disassembly)):
        return True
    names = {word for name in _COMPILED_NAME.findall(disassembly)
             if not name.startswith("id_") for word in _WORD.findall(name.lower())}
    missing = names.difference(_WORD.findall(macro.low))
    return bool(missing & _STARTS) or (
        len(names) >= _ENOUGH_NAMES and len(missing) * 2 > len(names))
