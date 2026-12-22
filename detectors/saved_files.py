"""
A file that a script saves, followed to the command that starts it (script_commands.py).

    curl -o %TEMP%\\a.exe http://... && start "" %TEMP%\\a.exe
    Invoke-WebRequest $url -OutFile $p; & $p

The text is the script in lower case. Nothing is run.
"""

from __future__ import annotations

import re
from functools import cached_property
from typing import Dict, Generic, Iterator, List, TypeVar

MAX_FILES = 500                          # that are followed
MAX_PLACES = 50_000                      # at which they are named, all together
Note = TypeVar("Note")

# This computer, the address where a machine in the cloud finds its settings, or a name that only
# the own network knows (http://intranet/, http://repo.corp.local:8080/). It must end there:
# http://localhost.example.com/ and http://intranet@example.com/ lead elsewhere.
_INSIDE = r"[\w.-]{1,200}\.(?:local|lan|internal|intranet|corp)(?![\w.-])"
_NEAR = (r"(?:127(?:\.\d{1,3}){1,3}|169\.254(?:\.\d{1,3}){2}|[\[ ]::1[\] ]|(?!\d+(?![\w-])|0x)[\w-]+"
         rf"|{_INSIDE})(?::(?:\d{{0,5}}|\$\w{{1,60}}|[%!]\w{{1,60}}[%!]))?(?=[/?#\\\s\"'`)\]}}<>,;|&]|\Z)")
# An address that says nothing about its owner: plain http, or a bare number.
UNNAMED = (rf"(?:http://(?!{_NEAR})|https://(?:[^\s/?#@]{{0,200}}@)?"
           r"(?:\d{1,3}(?:\.\d{1,3}){3}|\d{8,10}|0x[\da-f]{8})(?![\w.-]))")
# The share of a server outside: \\files.example.com\s, \\host@80\s, not \\fileserver\s
SHARE = rf"\\\\(?!{_INSIDE})(?:[\w-]{{1,100}}\.[\w.-]{{1,200}}|[\w.-]{{1,200}}@\w{{2,5}}|[\w-]{{1,100}}\\davwwwroot\b)"

# A program in a folder of a web server: \\host@8080\share\a.exe, \\host@ssl\DavWWWRoot\a.exe
_RUNNABLE = r"\.(?:exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|dll|cpl)"
WEB_FOLDER = re.compile(r"\\\\[\w.-]{1,200}(?:@(?:ssl|\d{2,5})(?:@\d{1,5})?|\\{1,2}davwwwroot)\\"
                        r"[^\n\"'<>|]{0,200}?" + _RUNNABLE + r"\b")

_LOOSE = re.compile(r"[\s\"'`,()\[\]{}]+")
_UNNAMED = re.compile(UNNAMED)
_RUNS = re.compile(r".{1,100}" + _RUNNABLE + r"\Z")
_VARIABLE = re.compile(r"\$[\w:]{1,60}|%[^%\s]{1,60}%|![^!\s]{1,60}!")
_INTO = re.compile(r" (?:-out\w{0,5}|-dest\w{0,8}|--output(?:-document)?|-\w{0,6}?o|[12]?>{1,2}"
                   r"|out-file(?: -filepath)?|set-content(?: -path)?|tee(?: -a)?|of(?==))[ =:]?([^ >]+)")
_REDIRECTED = re.compile(r" [12]?>")
# Which of the words after these is the file.
_ARGUMENT = {"downloadfile": 1, "downloadfileasync": 1, "savetofile": 0, "writeallbytes": 0,
             "certutil": -1, "bitsadmin": -1}
# Where a program hides or waits to be deleted. Build scripts keep their tools in the project.
_FOLDER = r"(?:temp|tmp|appdata|localappdata|public|programdata|allusersprofile)"
_HIDES = re.compile(rf"[%:!]{_FOLDER}\b|\\{_FOLDER}\\|gettemppath")
_ONLY_A_FOLDER = re.compile(rf"(?:\$env:|[%!]){_FOLDER}[%!]?")

# These read any file as code. The others start it: Windows and `open` show a page or a picture then.
_READERS = frozenset(
    "powershell pwsh wscript cscript mshta rundll32 regsvr32 msiexec invoke-expression iex . sh bash zsh dash ksh "
    "eval source python python3 perl ruby php node java javaw osascript".split())
_STARTERS = frozenset(
    "start call do then else cmd explorer conhost forfiles start-process saps invoke-item ii ::start pcalua "
    "fileprotocolhandler shellexec_rundll routethecall "
    "exec nohup setsid sudo su env open time timeout nice ionice caffeinate busybox".split())
_IN_SHELL = frozenset("if while until elif !".split())
_SHOWN = re.compile(r"\A.{1,300}\.(?:html?|pdf|txt|log|md|csv|json|xml|png|jpe?g|gif|bmp|ico|svg|webp|mp[34]|docx|xlsx|pptx"
                    r"|zip|7z|rar|t?gz|cab)\Z")
_VALUES = frozenset("bypass unrestricted remotesigned hidden minimized normal runas".split())
_CALL = re.compile(r"\.(?:run|exec|shellexecute|create|start)\Z|\b(?:system|popen|spawn|execfile|proc_open)\Z")
# iex (gc a.ps1), sh -c "$(cat /tmp/x)", exec(open('/tmp/x').read()): the content counts.
_CONTENT = frozenset("cat type gc get-content".split())
_OPENED = re.compile(r"(\bexec\s{0,9}\(\s{0,9})?\bopen\s{0,9}\([\"'\s]{0,9}\Z")
# cat /tmp/x | sh, and not `| python3 count.py`, which reads data
_FED = re.compile(r"(?:\s{1,9}-\w{1,20})?[\"')\s]{0,9}\|\s{0,9}(?:sudo\s{1,9}(?:-\w\s{1,9}(?:\w{1,30}\s{1,9})?)?)?"
                  r"(?:[\w/\\:.%$-]{1,60}[/\\])?"
                  r"(?:iex|invoke-expression|cmd|powershell|pwsh|(?:ba|z|da|k)?sh|python3?|perl|osascript)\b"
                  r"(?!\s{1,9}(?:[\w.$~]|/(?:[ckr]\b\s{0,9}[^\s&|;]|\w{2})|-\w{0,6}[cem]\b))")
_TITLE = re.compile(r"\bstart\s{1,9}(?:/\w{1,12}\s{1,9}){0,6}\"[^\"\n]{0,200}\"")
_WITH_ARGUMENTS = re.compile(r"\.\w{2,4} ")
_TYPE = re.compile(r"\A\[[\w.]{1,80}(?:\[\])?\]\s{0,9}")        # [string]$path, in PowerShell
# What comes after the condition of a batch file is a command of its own.
_OPERAND = r"(?:\"[^\"\n]{0,150}\"|[^\s\"=]{1,150})"
_CONDITION = re.compile(rf"\bif\s{{1,9}}(?:/i\s{{1,9}})?(?:not\s{{1,9}})?(?:(?:exist|defined|errorlevel)\s{{1,9}}{_OPERAND}"
                        rf"|{_OPERAND}\s{{0,9}}(?:==|\b(?:equ|neq|lss|leq|gtr|geq)\b)\s{{0,9}}{_OPERAND})\s{{1,9}}")
# Started by a task, a service, by crontab, or at the next logon.
_LATER = re.compile(r"(?:[\"'\s](?:/tr|-execute|binpath=)|(?:[\"'\s][\d*/,-]{1,20}){5}|@reboot)[\"'\s]{0,9}\Z"
                    r"|(?:\badd\b|regwrite|setvalue|(?:set|new)-itemproperty\b)[^\n]{0,150}currentversion\\run\w{0,6}\b[^\n]{0,100}\Z")


def loose(text: str) -> str:
    """Quotes, brackets, commas and white space as one space."""
    return _LOOSE.sub(" ", text)


def end_of(line: str, through_pipes: bool = False) -> int:
    """Where a command ends, or the row of commands that hand their output on. A separator
    inside quotes belongs to an address or a name."""
    quote = ""
    for place, char in enumerate(line):
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'" and char in line[place + 1:]:
            quote = char
        elif char in "&|;":
            around = line[max(place - 1, 0):place + 2]
            if not through_pipes or char == ";" or char == "&" and ">" not in around or "||" in around:
                return place
    return len(line)


def _names(word: str, chosen: bool, shell: bool) -> Iterator[str]:
    """How a file is called later: by its name, its whole path, or the variable that holds it."""
    if word.startswith("/dev/"):
        return
    if chosen and _VARIABLE.fullmatch(word):
        if not _ONLY_A_FOLDER.fullmatch(word):
            yield word
        return
    path = word.split("?")[0].split("#")[0]
    if "://" in path:                                       # http://example.com names no file
        path = path.split("://", 1)[1].partition("/")[2]
    name = re.split(r"[\\/]", path)[-1]
    if _RUNS.match(name) or chosen and len(name) > 3:
        yield name
    elif chosen and name:                                   # too short to look for alone
        yield from ("/" + name, "sh " + name) if shell else (".\\" + name,)
    if chosen and len(name) < len(word) and "://" not in word:
        yield word


def _folder(command: str) -> int:
    """Where the folder begins, in a command that is cut before the name of a file."""
    cut = max(command.rfind(mark) for mark in " \t\"'(,=") + 1
    for quote in "\"'":
        opened = command.rfind(quote)
        inside = command[opened + 1:].lstrip()
        if command.count(quote) % 2 and (inside[:1] in tuple("%$\\./~!") or inside[1:2] == ":"):
            if not _WITH_ARGUMENTS.search(inside):          # "c:\program files\", not "c:\cmd.exe /c del "
                cut = min(cut, opened)
    return cut


class SavedFiles(Generic[Note]):
    """The files that the commands of one script write."""

    def __init__(self, low: str, shell: bool) -> None:
        self.low, self.shell = low, shell
        self.cut = False                                    # did a limit stop the search?
        self._places = MAX_PLACES
        self._files: Dict[str, Note] = {}

    @cached_property
    def _hides(self) -> bool:
        return bool(_HIDES.search(self.low))

    def add(self, name: str, line: str, download: bool, note: Note) -> None:
        """What the command `name` writes; `line`: what follows it."""
        for file in self._written(name, line, download):
            self.follow(file, note)

    def follow(self, file: str, note: Note) -> None:
        """A file that some command may start; a function may stand before the line that calls it."""
        if len(self._files) < MAX_FILES or file in self._files:
            self._files.setdefault(file, note)
        else:
            self.cut = True

    def _written(self, name: str, line: str, download: bool) -> List[str]:
        said = loose(line[:end_of(line)])
        words = said.split()
        if name in ("net", "net1"):                         # net use z: http://...; then z:\update.cmd
            return [word + "\\" for word in words if re.fullmatch("[a-z]:", word)]
        place = _ARGUMENT.get(name)
        named = (_INTO.findall(loose(line[:end_of(line, True)].replace("|", " "))) if place is None
                 else _REDIRECTED.split(said)[0].split()[place:][:1])
        if self.shell:                                      # wget keeps the name that the address has
            named += [word for word in words if "://" in word]
            words = []
        files = [file for word in (*named, *words) for file in _names(word, word in named, self.shell)]
        if self.shell or not download or _UNNAMED.search(said) or _HIDES.search(said):
            return files
        # A tool that is loaded from a named address into the project is part of a build.
        return [file for file in files if file[0] in "$%!" and self._hides]

    def started(self) -> List[Note]:
        """The notes of the files that a command starts."""
        return [note for file, note in self._files.items() if self._started(file)]

    def _started(self, file: str) -> bool:
        at = self.low.find(file)
        while at >= 0:
            self._places -= 1
            if self._places < 0:
                self.cut = True
                return False
            end = at + len(file)
            before, after = self.low[max(at - 200, 0):at], self.low[end:end + 1]
            at = self.low.find(file, end)
            if before[-1:].isalnum() and not before.endswith("%~dp0") and not file.startswith(("/", "sh ")):
                continue                                    # the end of a longer name
            if not file.endswith("\\") and (after.isalnum() or after in ("_", "-", ".")):
                continue
            if _FED.match(self.low, end) or self._starts(before.replace("${", "$"), file):
                return True
        return False

    def _starts(self, before: str, file: str) -> bool:
        """Is what stands in front of a file something that starts it, or nothing at all?"""
        place = max(before.rfind(mark) for mark in "\n;|{&")
        command = _TITLE.sub("start ", before[place + 1:])
        if not self.shell:
            command = _CONDITION.sub("", command)
        cut = _folder(command)
        command, folder = command[:cut], command[cut:].lstrip("\"' ")
        folder = folder if self.shell else _TYPE.sub("", folder)
        if ">" in folder or self.shell and command.rfind("[") > command.rfind("]"):
            return False                                    # written, or [ -f looked for ]
        if _LATER.search(command) or self.shell and command.rstrip().endswith("$("):
            return True
        opened = _OPENED.search(command)
        if opened:
            return bool(opened[1])
        shown, read, words = bool(_SHOWN.match(file)), False, loose(command).split()
        while words:
            word = words.pop().lstrip("@")
            if word == "+":                                 # $env:temp + "\a.exe"
                words = words[:-1]
            elif word in _CONTENT:
                read = True
            elif self.shell and (word.isdigit() or word in ("$", "<") or "=" in word[:-1]):
                continue                                    # timeout 9 /tmp/x, HOME=/tmp /tmp/x, sh < /tmp/x
            elif word and word not in _VALUES and word[0] != "-" and (self.shell or word[0] != "/"):
                word = re.split(r"[\\/]", word)[-1].replace(".exe", "")
                shown = shown and (word == "open" or not self.shell)
                return word in _READERS or not shown and not read and bool(
                    word in _STARTERS or self.shell and word in _IN_SHELL or _CALL.search(word))
        # PowerShell only shows a variable that stands alone; `& $p` starts what it names.
        return not read and (self.shell or not shown and (
            (folder + file)[0] != "$" or before[place:place + 1] == "&"))
