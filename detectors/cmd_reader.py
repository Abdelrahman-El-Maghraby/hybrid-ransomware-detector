"""
What a batch file says once cmd.exe has filled in its variables. Nothing is run.

    set a=vss&set b=admin           %a%%b% delete shadows          -> vssadmin delete shadows
    set k=abcdefghijklmnopqrstuvwxyz    %k:~15,1%%k:~14,1%%k:~22,1%  -> pow
    v^ss"adm"in  p%junk%ow%junk%ershell  !x:~4,1!  call %%x%%  cmd /v /c "set x=..&&!x!"

`read_batch` follows cmd's own order: percent signs for the whole line first, then carets,
quotes and the separators, then `!name!`, and `set` as each command is reached. Loops over a
plain list or a range of numbers are unrolled. Text it does not understand stays as written.

A line and a value are at most 8,191 characters long, as in cmd; the work and the output of
one call are limited (`Reader.cut` says that a limit stopped it).
"""

from __future__ import annotations

import re
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple

MAX_LINE = 8191                          # cmd's own limit
MAX_ROUNDS = 1000                        # of all loops together
MAX_COMMANDS = 300_000
MAX_EXTRA = 4 * 1024 * 1024              # characters more than the text itself
MAX_DEPTH = 20                           # commands inside commands
MAX_BLOCK = 200                          # lines of one loop body

# What these hold on every Windows, for tricks such as %COMSPEC:~-7,3%.
_USUAL = {
    "comspec": "C:\\WINDOWS\\system32\\cmd.exe", "systemroot": "C:\\WINDOWS",
    "windir": "C:\\WINDOWS", "systemdrive": "C:", "os": "Windows_NT",
    "programfiles": "C:\\Program Files", "programfiles(x86)": "C:\\Program Files (x86)",
    "programw6432": "C:\\Program Files", "commonprogramfiles": "C:\\Program Files\\Common Files",
    "programdata": "C:\\ProgramData", "allusersprofile": "C:\\ProgramData",
    "public": "C:\\Users\\Public", "processor_architecture": "AMD64",
    "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    "path": "C:\\WINDOWS\\system32;C:\\WINDOWS;C:\\WINDOWS\\System32\\Wbem;",
    "psmodulepath": "C:\\Program Files\\WindowsPowerShell\\Modules;"
                    "C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules",
}
# Different on every computer: the name says more than any value would.
_KEEP = frozenset({"temp", "tmp", "appdata", "localappdata", "userprofile", "username",
                   "homepath", "homedrive", "computername", "userdomain", "cd", "date", "time",
                   "random", "errorlevel", "onedrive"})

_PERCENT = re.compile(r"%(?:%|([^%:\n]{1,200})(?::([^%\n]*))?%)")
_BANG = re.compile(r"!([^!:\n]{1,200})(?::([^!\n]*))?!")
_ARGUMENT = re.compile(r"%(?:\*|~[a-z$:]*\d|\d)", re.I)
_PART = re.compile(r"~\s*(-?\d{1,5})?\s*(?:,\s*(-?\d{1,5}))?\s*\Z")
_SPECIAL = re.compile(r'["^&|()]')
_LEAD = " \t@,;=("
_SET = re.compile(r"\Aset(?=[\s\"/,;])[\s,;]*(?=[^\s,;])(/[ap](?=[\s\"])\s*(?=\S))?(\"?)"
                  r"([^=\"][^=]{0,300})=(.*)\Z", re.I | re.S)
_SUM = re.compile(r"\A\s*(-?\d{1,9})\s*(?:([-+*])\s*(\d{1,9})\s*)?\Z")
_FOR = re.compile(r"\Afor\s+(?=\S)(/[ldrf]\b)?[^%\n]{0,200}%{1,2}([^\s%])\s+in\s*\(", re.I)
_DO = re.compile(r"\s{0,200}do(?=[\s(@\"])", re.I)
_IF = re.compile(r"\Aif\s+(?:/i\s+)?(?:not\s+)?(?:(?:exist|defined|errorlevel|cmdextversion)\s+"
                 r"(?:\"[^\"\n]*\"|[^\s\"]+)|(?:\"[^\"\n]*\"|[^\s\"=]+)\s*(?:==|\s(?:equ|neq|lss|leq|gtr|geq)\s)"
                 r"\s*(?:\"[^\"\n]*\"|[^\s\"]+))\s*", re.I)
_CMD = re.compile(r"\A\"?(?:[^\s\"&|]*\\)?cmd(?:\.exe)?\"?(?=[\s/])((?:\s*/[a-z](?::\w+)?)*?)\s*/[ckr]\s*", re.I)
_EXIT = re.compile(r"\Aexit\s+(?:/b\s+)?(\d{1,3})\s*\Z", re.I)
_LATE = re.compile(r"enabledelayedexpansion", re.I)
_LATE_SWITCH = re.compile(r"/v(?!:off)", re.I)
_ITEM = re.compile(r"\"[^\"\n]*\"|[^\s,;=\"]+")


class Reader:
    """One reading of a batch text, or (`batch=False`) of one command line."""

    def __init__(self, batch: bool = True, values: Optional[Dict[str, str]] = None,
                 budget: int = MAX_EXTRA) -> None:
        self.batch = batch
        self.values: Dict[str, str] = dict(values or {})
        self.missed: Set[str] = set()              # names used before they were set
        self.grown: Set[str] = set()               # set x=%x%...: starts empty
        self.budget = budget
        self.rounds = MAX_ROUNDS
        self.commands = MAX_COMMANDS
        self.work = 8 * budget                     # characters looked at, loops included
        self.late = False                          # !name! is read
        self.cut = False
        self.depth = 0
        self.raw = ""                              # the line as written
        self.built: Dict[str, str] = {}            # values that no line shows as they are

    # ------------------------------------------------------------------ variables
    def value(self, name: str) -> Optional[str]:
        low = name.lower()
        known = self.values.get(low)
        return _USUAL.get(low) if known is None else known

    def _filled(self, whole: str, name: str, change: Optional[str]) -> str:
        """The text that `%name%` or `%name:change%` stands for."""
        value = self.value(name)
        if value is None:
            if name.lower() in _KEEP:
                return whole
            self.missed.add(name.lower())
            return ""
        if change is None:
            return value
        part = _PART.match(change)
        if part:
            first = int(part.group(1) or 0)
            start = max(len(value) + first, 0) if first < 0 else first
            if part.group(2) is None:
                return value[start:]
            count = int(part.group(2))
            return value[start:len(value) + count] if count < 0 else value[start:start + count]
        old, equals, new = change.partition("=")
        if not equals or not old:
            return value
        if old.startswith("*") and len(old) > 1:
            at = value.lower().find(old[1:].lower())
            return new + value[at + len(old) - 1:] if at >= 0 else value
        if len(new) > len(old) and len(value) // len(old) * len(new) > 4 * MAX_LINE:
            return value[:MAX_LINE]
        return re.sub(re.escape(old), lambda _m: new, value, flags=re.I)

    def percents(self, line: str) -> str:
        """`line` with its percent signs read, as cmd does before anything else."""
        if "%" not in line:
            return line
        out: List[str] = []
        size = pos = 0
        while pos < len(line) and size <= MAX_LINE:
            at = line.find("%", pos)
            if at < 0:
                at = len(line)
            piece = line[pos:at]
            if at < len(line):
                known = _ARGUMENT.match(line, at) if self.batch else None
                match = known or _PERCENT.match(line, at)
                if match is None:
                    piece, pos = piece + "%", at + 1
                elif known:
                    piece, pos = piece + match.group(0), match.end()
                elif match.group(1) is None:
                    piece, pos = piece + ("%" if self.batch else "%%"), match.end()
                elif self.batch or self.value(match.group(1)) is not None:
                    piece += self._filled(match.group(0), match.group(1), match.group(2))
                    pos = match.end()
                else:                                  # typed at the prompt: stays as it is
                    piece, pos = piece + "%", at + 1
            else:
                pos = at
            out.append(piece)
            size += len(piece)
        return "".join(out)[:MAX_LINE]

    def bangs(self, text: str) -> str:
        if not self.late or text.count("!") < 2:
            return text
        return _BANG.sub(lambda m: self._filled(m.group(0), m.group(1), m.group(2)), text)[:MAX_LINE]

    # ------------------------------------------------------------------- commands
    def line(self, text: str, more: Optional[Callable[[], Optional[str]]] = None) -> str:
        """One line whose percent signs are read already; `more` gives the lines after it."""
        self.work -= len(text)
        if self.depth >= MAX_DEPTH or self.work < 0:
            self.cut |= self.work < 0
            return text
        self.depth += 1
        out: List[str] = []
        for command, mark in _commands(text):
            self.commands -= 1
            if self.commands < 0:
                self.cut = True
                break
            out += [self.command(command, more), mark]
        self.depth -= 1
        while out and out[-1] in ("", "&", "&&", ")"):
            out.pop()
        return " ".join(piece for piece in out if piece)

    def command(self, text: str, more: Optional[Callable[[], Optional[str]]] = None) -> str:
        """The command with its values filled in; `set` is carried out, a loop is unrolled."""
        text = text.lstrip(_LEAD)
        first = text[:4].lower()
        if first.startswith("for"):                        # cmd reads `!name!` only later on
            loop = self._loop(text, more)
            if loop is not None:
                return loop
        elif first == "else" and text[4:].strip():
            return "else " + self.line(text[4:], more)
        elif first.startswith("if"):
            test = _IF.match(text)
            if test and test.end() < len(text):
                return self.bangs(test.group(0)) + self.line(text[test.end():], more)
        text = self.bangs(text)
        first = text[:5].lower()
        if first.startswith("set"):
            return self._set(text)
        text = text.rstrip()
        if first == "call ":
            return "call " + self.line(self.percents(text[5:]))
        if first.startswith("exit"):
            code = _EXIT.match(text)
            if code and 31 < int(code.group(1)) < 127:
                self.values["=exitcodeascii"] = chr(int(code.group(1)))
        return self._inner(text)

    def _inner(self, text: str) -> str:
        """cmd /c "...": the words after /c are a command line of their own."""
        inner = _CMD.match(text)
        if inner is None:
            return text
        rest = text[inner.end():]
        if rest.startswith('"') and rest.endswith('"') and len(rest) > 1:
            rest = rest[1:-1]
        batch, late = self.batch, self.late
        self.batch, self.late = False, self.late or bool(_LATE_SWITCH.search(inner.group(1)))
        result = "cmd /c " + self.line(self.percents(rest))
        self.batch, self.late = batch, late
        return result

    def _set(self, text: str) -> str:
        found = _SET.match(text)
        if not found:
            return text
        switch, quote, name, value = found.groups()
        if quote and '"' in value:
            value = value[:value.rfind('"')]
        name = name.lower()
        if switch and switch.lower() == "/p":              # typed in or read from a file
            self.values.pop(name, None)
            return text
        if switch:
            result = _total(value)
            if result is None:
                self.values.pop(name, None)
                return text
            value = result
        if name in self.missed and name not in self.values:
            written = self.raw.lower()
            if "%" + name in written or "!" + name in written:
                self.grown.add(name)
        value = self.values[name] = value[:MAX_LINE]
        if len(value) > 5 and value not in self.raw:
            self.built[name] = value
        return ""

    # ---------------------------------------------------------------------- loops
    def _loop(self, text: str, more: Optional[Callable[[], Optional[str]]]) -> Optional[str]:
        head = _FOR.match(text)
        if not head:
            return None
        end = _closing(text, head.end())
        do = _DO.match(text, end + 1) if end >= 0 else None
        if not do:
            return None
        kind, name = (head.group(1) or "").lower(), head.group(2)
        body = text[do.end():].strip()
        if more is not None and _open(body):
            depth, size, block = _depth(body), len(body), [body]
            while depth > 0 and len(block) <= MAX_BLOCK and size < 8 * MAX_LINE:
                following = more()
                if following is None:
                    break
                block.append(self.percents(following))
                depth += _depth(block[-1])
                size += len(block[-1])
            body = " & ".join(block)
        intro = text[:do.end()] + " "
        items = self._items(kind, text[head.end():end])
        if items is None:
            return intro + self.line(body)
        out: List[str] = []
        spoken = re.compile(r"%{1,2}(?:~[a-z$:]{0,9})?" + re.escape(name))
        for item in items:
            if self.rounds <= 0:
                self.cut = True
                break
            self.rounds -= 1
            out.append(self.line(spoken.sub(lambda _m, item=item: item, body)))  # type: ignore[misc]
        return " & ".join(piece for piece in out if piece)

    def _items(self, kind: str, inside: str) -> Optional[Iterator[str]]:
        """The values of a loop, or None when only Windows knows them."""
        if kind == "/l":
            numbers = [int(n) for n in re.findall(r"-?\d{1,9}", inside)][:3]
            if len(numbers) != 3 or numbers[1] == 0:
                return None
            start, step, stop = numbers
            return map(str, range(start, stop + (1 if step > 0 else -1), step))
        if kind or "*" in inside or "?" in inside:
            return None
        return (item.strip('"') for item in _ITEM.findall(self.bangs(inside)))


def _total(text: str) -> Optional[str]:
    """`set /a` of one number, or of two with an operator."""
    parts = _SUM.match(text.strip('"'))
    if not parts:
        return None
    left, sign, right = int(parts.group(1)), parts.group(2), int(parts.group(3) or 0)
    if sign == "*":
        return str(left * right)
    return str(left - right if sign == "-" else left + right)


def _closing(text: str, pos: int) -> int:
    """Where the bracket closes that was open before `pos`, or -1."""
    depth, quoted = 1, False
    for mark in _SPECIAL.finditer(text, pos):
        char = mark.group(0)
        if char == '"':
            quoted = not quoted
        elif not quoted and char in "()":
            depth += 1 if char == "(" else -1
            if depth == 0:
                return mark.start()
    return -1


def _open(body: str) -> bool:
    """A loop body that goes on in the next line: `do (` without its `)`."""
    return body.startswith("(") and _closing(body, 1) < 0


def _depth(text: str) -> int:
    """Brackets that `text` opens and does not close (quotes and carets are looked at)."""
    depth, quoted = 0, False
    for mark in _SPECIAL.finditer(text):
        char = mark.group(0)
        if char == '"':
            quoted = not quoted
        elif not quoted and char in "()":
            depth += 1 if char == "(" else -1
    return depth


def _commands(line: str) -> Iterator[Tuple[str, str]]:
    """(command without its carets, the separator after it). A `for` takes the rest of the line."""
    piece: List[str] = []
    pos = depth = 0
    quoted, fresh = False, True
    while pos <= len(line):
        if fresh:
            start = pos
            while pos < len(line) and line[pos] in _LEAD:
                depth += line[pos] == "("
                pos += 1
            if pos > start:
                piece.append(line[start:pos])
            if line[pos:pos + 4].lower() in ("for ", "for\t") or line[pos:pos + 3].lower() in ("if ", "if\t"):
                yield line[pos:].replace("^", ""), ""
                return
            fresh = False
        mark = _SPECIAL.search(line, pos)
        if mark is None:
            piece.append(line[pos:])
            break
        at, char = mark.start(), mark.group(0)
        piece.append(line[pos:at])
        pos = at + 1
        if char == '"':
            quoted = not quoted
            piece.append(char)
        elif quoted:
            piece.append(char)
        elif char == "^":                                  # the next character is text
            piece.append(line[pos:pos + 1])
            pos += 1
        elif char in "&|" or (char == ")" and depth):
            if char == ")":
                depth -= 1
            elif line.startswith(char, pos):
                char, pos = char * 2, pos + 1
            yield "".join(piece), char
            piece, fresh = [], True
        else:
            piece.append(char)
    yield "".join(piece), ""


_NOTE = re.compile(r"\A[\s@,;=(]*(?::|rem(?![^\s,;=/+]))", re.I)
_PLAIN = re.compile(r"[%!^\"&|]|\b(?:set|for|cmd|exit)\b", re.I)


def _pass(text: str, values: Dict[str, str]) -> Tuple[List[str], Reader]:
    reader = Reader(True, values, len(text) + MAX_EXTRA)
    reader.late = bool(_LATE.search(text))
    lines = iter(text.replace("\r", "").split("\n"))
    out: List[str] = []
    for line in lines:
        while line.endswith("^") and (len(line) - len(line.rstrip("^"))) % 2 and len(line) <= MAX_LINE:
            following = next(lines, None)
            if following is None:
                break
            line = line[:-1] + following
        if not line or _NOTE.match(line):
            continue
        reader.raw = line
        if _PLAIN.search(line):
            line = reader.line(reader.percents(line[:4 * MAX_LINE]), lambda: next(lines, None))
        if not line:
            continue
        reader.budget -= len(line)
        if reader.budget < 0 or reader.commands < 0:
            reader.cut = True
            break
        out.append(line)
    return out, reader


def read_batch(text: str) -> Tuple[str, bool]:
    """(the batch text as cmd would read it, whether a limit stopped the reading)."""
    lines, reader = _pass(text, {})
    known = {name: value for name, value in reader.values.items() if name not in reader.grown}
    if reader.missed & set(known):                 # used before it is set: blocks joined by goto
        lines, again = _pass(text, known)
        again.cut |= reader.cut
        reader = again
    lines += [f"{name}={value}" for name, value in reader.built.items()]
    return "\n".join(lines), reader.cut


def read_command(text: str) -> Tuple[str, bool]:
    """The same for one command line that another program hands to cmd."""
    reader = Reader(False, budget=len(text) + MAX_EXTRA)
    reader.raw = text
    return reader.line(reader.percents(text[:4 * MAX_LINE])), reader.cut
