"""
Text that a script puts together when it runs, worked out without running it.

    'Down'+'loadString'     "{1}{0}" -f 'ex','i'     "WSjunkcript".split("junk").join("")
    -join [char[]](105,101,120)     Chr(87) & Chr(&H53)     $a='ht'; "${a}tp"     x["Run"]

`fold` writes a PowerShell, JScript or VBScript text again with the value in the place of each
such expression and of each variable that holds one, `x["Run"]` as `x.Run`, and an object
variable as the call that created it. Only constant text and numbers are worked out, by the
few functions of constant_values.py. An unknown name or call stays as it is.

It is one pass over the tokens with a stack: an operator is carried out when the token after
its right side cannot bind tighter. Tokens, sizes and the work on long values are limited;
`Folder.cut` says that a limit stopped it.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from .constant_values import (
    CASTS,
    FUNCTIONS,
    METHODS,
    OPERATORS,
    PROPERTIES,
    STATICS,
    USUAL,
    Items,
    Pattern,
    character,
    each,
    joined,
    listed,
    pick,
    plus,
    size_of,
    text_of,
    weight,
)

MAX_TOKENS = 2_500_000
MAX_EXTRA = 4 * 1024 * 1024              # characters more than the script itself
MAX_WORK = 64 * 1024 * 1024              # characters of the values that calls work on
MAX_DEPTH = 4                            # "$( ... )" inside "$( ... )"
MAX_INSIDE = 2000                        # "$( ... )", how many and how long
MAX_CODES = 2000
LONG = 256                               # a value this long is written once

VALUE, NAME, SIGN, KIND = range(4)       # constant, word, operator or bracket, [type]
# what it is, its text or value, the white space before it, the variable it came from
Token = Tuple[int, Any, str, str]
Raw = Tuple[int, Any, str]

_MEMBER, _CAST, _UNARY = 100, 90, 85
_BINARY: Dict[str, Dict[str, int]] = {
    "jscript": {"*": 13, "/": 13, "%": 13, "+": 12, "-": 12, "&": 8, "^": 7, "|": 6, ",": 1},
    "vbscript": {"*": 13, "/": 13, "\\": 12, "mod": 11, "+": 10, "-": 10, "&": 9, "xor": 3, ",": 1},
    "powershell": {",": 80, "..": 70, "-f": 65, "*": 60, "/": 60, "%": 60, "+": 55, "-": 55,
                   "-join": 50, "-split": 50, "-csplit": 50, "-isplit": 50, "-replace": 50,
                   "-creplace": 50, "-ireplace": 50, "-bxor": 45, "-band": 45, "-bor": 45},
}
_PREFIX = {"jscript": {"-"}, "vbscript": {"-"}, "powershell": {"-", "-join", "-split"}}
_ENDS = {"jscript": {";", "}", ",", ")", ""}, "vbscript": {"\n", ":", ""},
         "powershell": {";", "}", ")", ""}}
_NOT_OPERANDS = frozenset({"return", "typeof", "in", "of", "case", "else", "new", "delete", "void",
                           "throw", "var", "and", "or", "not", "then", "if", "call", "elseif"})
_EACH = frozenset({"%", "foreach", "foreach-object"})
_CLOSED_BY = {"(": ")", "@(": ")", "$(": ")", "[": "]", "{": "}"}

# A repeated group costs memory for every round, so a text is read as long runs of plain
# characters, with a round only for each escape in it.
_JS = re.compile(r"""(?P<gap>\s+|//[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*(?:\*/)?)
 |(?P<text>"[^"\\\n]*(?:\\[\s\S][^"\\\n]*)*"?|'[^'\\\n]*(?:\\[\s\S][^'\\\n]*)*'?)
 |(?P<number>0x[0-9a-f]+|\d+(?:\.\d+)?)
 |(?P<word>[A-Za-z_$][\w$]*)
 |(?P<sign>[=!]==?|[<>&|+*/^-]=|&&|\|\||=>|\+\+|--|[\s\S])""", re.I | re.X)
_JS_PATTERN = re.compile(r"/((?:[^/\\\n\[*]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n]){1,200}\])"
                         r"(?:[^/\\\n\[]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n]){1,200}\]){0,200})/([gimuy]*)")
_VBS = re.compile(r"""(?P<gap>[^\S\n]+|_[^\S\n]*\n)
 |(?P<note>'[^\n]*|rem\b[^\n]*)
 |(?P<text>"[^"\n]*(?:""[^"\n]*)*"?)
 |(?P<number>&h[0-9a-f]+&?|\d+(?:\.\d+)?)
 |(?P<word>[A-Za-z_]\w*)
 |(?P<sign><>|<=|>=|[\s\S])""", re.I | re.X)
_PS = re.compile(r"""(?P<gap>\s+|`\r?\n|\#[^\n]*|<\#[^\#]*(?:\#(?!>)[^\#]*)*(?:\#>)?)
 |(?P<here>@'[^\S\n]*\n[^\n]*(?:\n(?!'@)[^\n]*)*(?:\n'@)?|@"[^\S\n]*\n[^\n]*(?:\n(?!"@)[^\n]*)*(?:\n"@)?)
 |(?P<text>'[^']*(?:''[^']*)*'?|"[^"`]*(?:(?:`[\s\S]|"")[^"`]*)*"?)
 |(?P<number>0x[0-9a-f]+|\d+(?:\.\d+)?)
 |(?P<kind>\[\s*[A-Za-z_`][\w.`]*(?:\[[,\s]*\])?\s*\])
 |(?P<word>\$(?:\{[^}\n]{1,100}\}|(?:\w+:(?=\w))?\w+|[?^$])|-?[A-Za-z_`][\w`]*(?:-(?=\w)[\w`]*)*)
 |(?P<sign>::|\.\.|\+=|@\(|\$\(|[\s\S])""", re.I | re.X)

_JS_ESCAPE = re.compile(r"\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|([0-3]?[0-7]{1,2})|(\r?\n)|([\s\S]))", re.I)
_ESCAPED = {"n": "\n", "r": "\n", "t": "\t", "b": "", "f": "", "v": "", "0": "", "a": ""}
_PS_PART = re.compile(r"`([\s\S])|\"\"|\$\{([^}\n]{1,100})\}|\$((?:\w+:(?=\w))?\w+)|\$(?=\()")
_SCOPE = re.compile(r"\A(?:script|global|local|private|variable|using):", re.I)
_WORD = re.compile(r"[A-Za-z_$][\w$]{0,60}\Z")
# What makes an object: CreateObject("WScript.Shell"), f("WScript.Shell"), New-Object -Com ...
_CREATES = re.compile(
    r"(?:\(\s*['\"]|new-object\s+(?:-com\w*\s+)?['\"]?)((?:wscript\.(?:shell|network)|shell\.application"
    r"|(?:msxml2|microsoft|winhttp)\.[\w.]{3,40}|adodb\.\w+|scripting\.filesystemobject"
    r"|(?:system\.)?net\.webclient)\b|winmgmts:[^'\"\n]{0,200})", re.I)
# A text that holds commands or an expression of its own.
CODE = re.compile(r"powershell|pwsh|\bcmd(?:\.exe)?\s*[/\"]|%comspec%|\biex\b|invoke-|\bchrw?\s*\(|\[char|fromcharcode"
                  r"|\beval\b|\bexecute|createobject|activexobject|-join|[\"']\s*[+&]\s*[\"']|\w\^\w|\w`\w", re.I)


_DOTS = ((SIGN, "."), (SIGN, "::"))


class Made(NamedTuple):
    """An object variable: the call that created what it holds."""
    text: str


class Folder:
    def __init__(self, language: str, values: Optional[Dict[str, Any]] = None,
                 budget: int = MAX_EXTRA, depth: int = 0) -> None:
        self.language = language
        self.binary = _BINARY[language]
        self.values: Dict[str, Any] = {} if values is None else values
        self.out: List[Token] = []
        self.brackets: List[int] = []                       # where the open ones are in `out`
        # the variable a statement sets: name, = or +=, where the value starts, brackets open there
        self.target: Optional[Tuple[str, str, int, int]] = None
        self.missed: Set[str] = set()                       # names used before they had a value
        self.newest = ""                                    # the one the last name added there
        self.codes: List[str] = []                          # texts that hold code of their own
        self.long: List[str] = []                           # the longer texts, whatever they hold
        self.budget, self.work, self.inside = budget, MAX_WORK, MAX_INSIDE
        self.shown: Set[int] = set()                        # long values written already
        self.depth = depth
        self.cut = False

    # --------------------------------------------------------------------- tokens
    def run(self, text: str) -> None:
        source = {"jscript": self._js, "vbscript": self._vbs, "powershell": self._ps}[self.language]
        for count, (kind, value, gap) in enumerate(source(text)):
            if count >= MAX_TOKENS:
                self.cut = True
                break
            self.feed(kind, value, gap)
        self.feed(SIGN, "", "")

    @staticmethod
    def _number(raw: str) -> Tuple[int, Any]:
        try:
            if raw[:2].lower() in ("0x", "&h"):
                return VALUE, int(raw[2:18].rstrip("&"), 16)
            return VALUE, int(raw[:18])
        except ValueError:                                  # 1.5
            return NAME, raw

    def _js(self, text: str) -> Iterator[Raw]:
        pos = misses = 0
        gap, operand = "", False
        while pos < len(text):
            match = _JS.match(text, pos)
            assert match is not None                        # `[\s\S]` takes any character
            what, raw = match.lastgroup, match.group()
            if what == "gap":
                gap, pos = "\n" if "\n" in raw or gap == "\n" else " ", match.end()
                continue
            if raw in ("/", "/=") and not operand and misses < 1000:
                pattern = _JS_PATTERN.match(text, pos)
                if pattern:
                    yield VALUE, Pattern(*pattern.groups()), gap
                    pos, gap, operand = pattern.end(), "", True
                    continue
                misses += 1
            pos = match.end()
            if what == "text":
                yield VALUE, _js_text(raw), gap
            elif what == "number":
                yield (*self._number(raw), gap)
            else:
                yield NAME if what == "word" else SIGN, raw, gap
            operand = what != "sign" and raw not in _NOT_OPERANDS or raw in (")", "]", "}")
            gap = ""

    def _vbs(self, text: str) -> Iterator[Raw]:
        gap = ""
        for match in _VBS.finditer(text):
            what, raw = match.lastgroup, match.group()
            if what == "gap":
                gap = " "
                continue
            if what == "note":
                continue
            if what == "text":
                closed = len(raw) > 1 and raw.endswith('"')
                yield VALUE, raw[1:-1 if closed else None].replace('""', '"'), gap
            elif what == "number":
                yield (*self._number(raw), gap)
            else:
                yield NAME if what == "word" else SIGN, raw, gap
            gap = ""

    def _ps(self, text: str) -> Iterator[Raw]:
        gap = ""
        for match in _PS.finditer(text):
            what, raw = match.lastgroup, match.group()
            if what == "gap":
                gap = "\n" if gap == "\n" or ("\n" in raw and raw[0] != "`") else " "
                continue
            if what == "here":
                body = raw[raw.find("\n") + 1:-3 if raw.endswith(raw[1] + "@") else None]
                yield VALUE, body if raw[1] == "'" else self.interpolated(body), gap
            elif what == "text":
                closed = len(raw) > 1 and raw.endswith(raw[0])
                body = raw[1:-1 if closed else None]
                yield VALUE, body.replace("''", "'") if raw[0] == "'" else self.interpolated(body), gap
            elif what == "number":
                yield (*self._number(raw), gap)
            elif what == "kind":
                name = "".join(raw[1:-1].split()).replace("`", "").lower()
                yield KIND, name[7:] if name.startswith("system.") else name, gap
            else:
                yield NAME if what == "word" else SIGN, raw if raw == "`" else raw.replace("`", ""), gap
            gap = ""

    def interpolated(self, body: str) -> str:
        """The text of a PowerShell "..." string: escapes, $name, ${name} and $(...)."""
        if "`" not in body and "$" not in body:
            return body.replace('""', '"')
        out: List[str] = []
        pos = 0
        while True:
            part = _PS_PART.search(body, pos)
            if part is None:
                out.append(body[pos:])
                return "".join(out)
            out.append(body[pos:part.start()])
            pos = part.end()
            escape, braced, name = part.groups()
            if escape is not None:
                out.append(_ESCAPED.get(escape, escape))
            elif braced or name:
                known = self.known("$" + (braced or name))
                out.append(part.group() if known is None or isinstance(known, Made)
                           or size_of(known) > 8192 else text_of(known))
            elif part.group() == '""':
                out.append('"')
            else:
                shown, pos = self._inside(body, pos)
                out.append(shown)

    def _inside(self, body: str, pos: int) -> Tuple[str, int]:
        """`$(...)` in a string: its value, or the text as it stands."""
        self.inside -= 1
        if self.inside < 0 or self.depth >= MAX_DEPTH:
            self.cut |= self.inside < 0
            return "$", pos
        depth, end = 0, pos
        for end in range(pos, min(len(body), pos + MAX_INSIDE)):
            depth += {"(": 1, ")": -1}.get(body[end], 0)
            if depth == 0:
                break
        if depth:
            return "$", pos
        inner = Folder(self.language, self.values, 0, self.depth + 1)
        inner.run(body[pos + 1:end])
        inner.out.pop()                                     # the end mark
        if len(inner.out) == 1 and inner.out[0][0] == VALUE:
            return text_of(inner.out[0][1]), end + 1
        return "$" + body[pos:end + 1], end + 1

    # ------------------------------------------------------------------ variables
    def key(self, name: str) -> str:
        """How the variable is stored; "" for a word that is no variable."""
        if self.language == "jscript":
            return name
        if self.language == "vbscript":
            return name.lower()
        if not name.startswith("$"):
            return ""
        return _SCOPE.sub("", name[1:].strip("{}").lower())

    def known(self, name: str) -> Any:
        key, self.newest = self.key(name), ""
        if not key:
            return None
        value = self.values.get(key)
        if value is None:
            if self.target is not None and self.target[0] == key:
                return None if self.language == "jscript" else ""       # x = x & "...", from nothing
            if key not in self.missed:
                self.missed.add(key)
                self.newest = key
            if self.language == "powershell":
                return USUAL.get(key)
        return value

    def _assign(self, sign: str, gap: str) -> None:
        """`name =` begins: remember the name until its value is complete."""
        self.target = None
        if self.out:
            kind, value, before, name = self.out[-1]
            if name:                                        # its old value was put there
                kind, value = NAME, name
                self.out[-1] = (NAME, name, before, "")
            key = self.key(value) if kind == NAME and not self._is(-2, ".", "::") else ""
            if key:
                if key == self.newest:                      # it is set here, not used
                    self.missed.discard(key)
                self.target = (key, sign, len(self.out) + 1, len(self.brackets))
        self.out.append((SIGN, sign, gap, ""))

    def _finish(self, sign: Optional[str], gap: str) -> None:
        """The statement may be over: give the variable its value, or forget the old one."""
        if self.target is None:
            return
        name, how, start, depth = self.target
        if len(self.brackets) > depth:
            return
        whole = len(self.out) == start + 1 and self.out[start][0] == VALUE
        last = self.out[-1]
        ready = self._operand(last) or (last[0] == SIGN and last[1] == "}")
        if sign not in _ENDS[self.language] and not (
                "\n" in gap and ready and self.language != "vbscript"):
            if whole and self.language == "vbscript":           # If x = "a" Then
                self.target = None
            return
        self.target = None
        if whole:
            value = self.out[start][1]
            if isinstance(value, Items) and value.open:
                value = Items(value)
            if how == "+=":
                value = self._operate("+", self.values.get(name), value)
            if value is not None:
                self.values[name] = value
                if size_of(value) >= LONG:                  # written where it is used, or at the end
                    self.out[start] = (NAME, "...", self.out[start][2], "")
                return
        elif len(self.out) - start <= 14 and all(size_of(token[1]) < LONG for token in self.out[start:]):
            made = _CREATES.search(self.write(self.out[start:], False))
            if made:
                self.values[name] = Made(f"CreateObject('{made.group(1)}')")
                return
        self.values.pop(name, None)

    # ------------------------------------------------------------------ the stack
    def _is(self, at: int, *signs: str) -> bool:
        return len(self.out) >= -at and self.out[at][0] == SIGN and self.out[at][1] in signs

    @staticmethod
    def _operand(token: Token) -> bool:
        if token[0] == SIGN:
            return token[1] in (")", "]")
        return token[0] == VALUE or (token[0] == NAME and token[1].lower() not in _NOT_OPERANDS)

    def _power(self, sign: str) -> int:
        """How tightly an operator binds. PowerShell's comma builds a list before anything
        else is worked out, but only parts the arguments in the call of a method."""
        if sign == "," and self.language == "powershell" and self.brackets and self._member(self.brackets[-1]):
            return 1
        return self.binary.get(sign.lower(), 0)

    def _tightness(self, kind: int, value: Any, gap: str) -> int:
        """How tightly the new token binds to what stands before it (0: not at all)."""
        if not self.out or kind in (VALUE, KIND) or not self._operand(self.out[-1]):
            return 0
        if gap == "\n" and self.language == "powershell":
            return 0                                        # a new statement
        if value in (".", "::", "[", "("):
            return _MEMBER if not gap or self.language != "powershell" else 0
        if value == "," and self.language == "jscript" and (
                not self.brackets or self.out[self.brackets[-1]][1] == "{"):
            return 0                                        # var a = 'x', b = 'y'
        return self._power(value)

    def feed(self, kind: int, value: Any, gap: str) -> None:
        if kind == SIGN and value in ("=", "+="):
            self._assign(value, gap)
            return
        tight = self._tightness(kind, value, gap)
        self._settle(tight, kind == SIGN and value == "(")
        if not tight:
            self._finish(value if kind == SIGN else None, gap)
        if kind == NAME:
            self.out.append(self._name(value, gap))
            self._named()
            return
        if kind == SIGN:
            if value in _CLOSED_BY:
                self.brackets.append(len(self.out))
            elif value in (")", "]", "}") and self.brackets and self._close(self.brackets.pop(), value):
                self._named()
                return
            elif value == ".":
                self._creator(len(self.out) - 1)
        self.out.append((kind, value, gap, ""))
        if kind == VALUE:
            self._named()

    def _creator(self, at: int) -> None:
        """`x.` of an object variable: write the call that created the object for `x`."""
        if at >= 0 and self.out[at][0] == NAME and not (at and self.out[at - 1][:2] in _DOTS):
            made = self.values.get(self.key(self.out[at][1]))
            if isinstance(made, Made):
                self.out[at] = (NAME, made.text, self.out[at][2], "")

    def _named(self) -> None:
        """A text after a dot names a member, after PowerShell's & or . a command."""
        kind, value, gap, _name = self.out[-1]
        if kind != VALUE or not isinstance(value, str) or not self._is(-2, "&", ".", "::"):
            return
        owned = (len(self.out) > 2 and self.out[-2][2] != "\n"
                 and (self._operand(self.out[-3]) or self.out[-3][0] == KIND))
        if owned and self.out[-2][1] != "&" and not gap and _WORD.match(value):
            self.out[-1] = (NAME, value, "", "")            # .'DownloadString'(
        elif not owned and self.language == "powershell" and 0 < len(value) < 200:
            self.out[-1] = (NAME, value, " ", "")           # & 'iex'

    def _name(self, name: str, gap: str) -> Token:
        if self._is(-1, ".", "::") and not gap:
            return NAME, name, gap, ""
        value = self.known(name)
        if value is None or isinstance(value, Made):
            return NAME, name, gap, ""
        return VALUE, value, gap, name

    def _put(self, base: int, value: Any) -> bool:
        """The tokens from `base` on become one value."""
        if value is None:
            return False
        self.out[base:] = [(VALUE, value, self.out[base][2], "")]
        return True

    def _settle(self, tight: int, call: bool) -> None:
        """Carry out what the next token cannot bind tighter than."""
        out = self.out
        if len(out) > 2 and out[-1][0] == NAME and not call and self._is(-2, ".") and out[-3][0] == VALUE:
            self._put(len(out) - 3, self._work(PROPERTIES.get(out[-1][1].lower()), out[-3][1]))
        while len(out) > 1 and out[-1][0] == VALUE:
            kind, sign = out[-2][0], out[-2][1]
            if kind == KIND:
                if tight > _CAST or not self._put(len(out) - 2, self._cast(sign, out[-1][1])):
                    return
                continue
            if kind == VALUE:
                return
            power = self._power(sign)
            if power and len(out) > 2 and out[-3][0] == VALUE:
                if power < tight or not self._alone(sign, power):
                    return
                value = self._operate(sign.lower(), out[-3][1], out[-1][1])
                if not self._put(len(out) - 3, value):
                    return
            elif sign.lower() in _PREFIX[self.language] and tight <= _UNARY and not (
                    len(out) > 2 and self._operand(out[-3])):
                if not self._put(len(out) - 2, self._operate("0" + sign.lower(), None, out[-1][1])):
                    return
            else:
                return

    def _alone(self, sign: str, power: int) -> bool:
        """The left side does not belong to an operator before it."""
        if len(self.out) < 4 or self.out[-4][0] in (VALUE, KIND):
            return True
        before = self.out[-4][1]
        other = self._power(before)
        if other < power:
            return True
        joins = {"+", "&"}
        return (other == power and sign in joins and before in joins
                and not isinstance(self.out[-3][1], int))

    # ------------------------------------------------------------- values and calls
    def _work(self, handler: Optional[Callable[..., Any]], *values: Any) -> Any:
        """`handler(*values)`, or None when it cannot be worked out or costs too much."""
        if handler is None:
            return None
        self.work -= 32 + sum(weight(value) for value in values)
        if self.work < 0:
            self.cut = True
            return None
        try:
            result = handler(*values)
        except (ValueError, IndexError, TypeError, ArithmeticError, AttributeError, re.error):
            return None
        self.work -= weight(result)
        return result

    def _operate(self, sign: str, left: Any, right: Any) -> Any:
        handler = OPERATORS[self.language].get(sign)
        if handler is None or (sign != "," and (isinstance(left, Pattern) or isinstance(right, Pattern))):
            return None
        if handler in (plus, joined, listed):               # ropes and lists: nothing is copied
            return handler("" if left is None else left, right)
        return self._work(handler, left, right)

    def _cast(self, kind: str, value: Any) -> Any:
        return self._work(CASTS.get(kind), value)

    def _close(self, start: int, bracket: str) -> bool:
        """A bracket closes: carry out the call, index or group when all in it is constant."""
        out = self.out
        opener = out[start][1]
        if _CLOSED_BY.get(opener) != bracket:
            return False
        if bracket == "}":
            return self.language == "powershell" and self._block(start)
        inner = len(out) - start - 1
        if inner > 1 or (inner == 1 and out[-1][0] != VALUE):
            return False
        args: List[Any] = []
        if inner:
            value = out[-1][1]
            args = list(value) if isinstance(value, Items) and value.open else [value]
        before = out[start - 1] if start else None
        near = before is not None and self._operand(before) and (
            self.language != "powershell" or not out[start][2])
        if opener == "[":
            return self._index(start, args, near)
        if opener != "(":                                   # @( ... )  $( ... )
            whole = args[0] if len(args) == 1 and opener == "$(" else Items(args)
            return self._put(start, whole)
        if near and before is not None and before[0] == VALUE:
            return self._put(start - 1, self._work(pick, before[1], args))
        if near and not (self.language == "powershell" and not self._member(start)):
            return self._call(start, args)
        return bool(args) and self._put(start, args[0] if len(args) == 1 else Items(args))

    def _member(self, start: int) -> bool:
        return start > 1 and self.out[start - 2][0] == SIGN and self.out[start - 2][1] in (".", "::")

    def _index(self, start: int, args: List[Any], near: bool) -> bool:
        out = self.out
        if not near:
            return self.language == "jscript" and self._put(start, Items(args))
        if len(args) == 1 and isinstance(args[0], str) and _WORD.match(args[0]):
            out[start:] = [(SIGN, ".", "", ""), (NAME, args[0], "", "")]         # x["Run"]
            self._creator(start - 1)
            return True
        if out[start - 1][0] != VALUE or not args:
            return False
        return self._put(start - 1, self._work(pick, out[start - 1][1], args))

    def _call(self, start: int, args: List[Any]) -> bool:
        out = self.out
        if out[start - 1][0] != NAME:
            return False
        name = out[start - 1][1].lower()
        if self._member(start):
            owner = out[start - 3] if start > 2 else None
            if owner is not None and owner[0] == VALUE:
                return self._put(start - 3, self._work(METHODS.get(name), owner[1], *args))
            if owner is not None and owner[0] == KIND and out[start - 2][1] == "::":
                if (owner[1], name) == ("array", "reverse") and args and out[-1][3]:
                    self.values[self.key(out[-1][3])] = Items(each(args[0])[::-1])
                    return False
                return self._put(start - 3, self._work(STATICS.get(owner[1], {}).get(name), *args))
        function = FUNCTIONS[self.language].get(name)
        if function is None:
            return False
        base = start - 1
        while base > 1 and out[base - 1][0] == SIGN and out[base - 1][1] in (".", "::"):
            if out[base - 2][0] not in (NAME, KIND):
                return False
            base -= 2                                       # String.fromCharCode(
        return self._put(base, self._work(function, *args))

    # ----------------------------------------------------- loops that decode a list
    def _block(self, start: int) -> bool:
        """`LIST | % { [char]($_ -bxor 5) }` and `foreach ($c in LIST) { $r += [char]$c }`."""
        out = self.out
        if start < 3 or len(out) - start > 40:
            return False
        before = out[start - 1]
        if before[0] in (NAME, SIGN) and before[1].lower() in _EACH and out[start - 2][:2] == (SIGN, "|") \
                and out[start - 3][0] == VALUE:
            body = self.write(out[start + 1:], False)
            return self._put(start - 3, self._work(decoded, each(out[start - 3][1]), body))
        if start > 5 and before[1] == ")" and out[start - 2][0] == VALUE and out[start - 3][1] == "in" \
                and out[start - 4][0] == NAME and out[start - 6][1].lower() == "foreach":
            body = "".join(self.write(out[start + 1:], False).split()).rstrip(";").lower()
            grows = _GROWS.match(body)
            if grows:
                rule = grows.group(2).replace(out[start - 4][1].lower(), "$_")
                more = self._work(decoded, each(out[start - 2][1]), rule)
                key = self.key("$" + grows.group(1))
                whole = self._operate("+", self.values.get(key), "".join(map(text_of, more or ())))
                if more and whole is not None:
                    self.values[key] = whole
        return False

    # ----------------------------------------------------------------- the new text
    def write(self, tokens: List[Token], final: bool = True) -> str:
        parts: List[str] = []
        for kind, value, gap, name in tokens:
            parts.append(gap)
            if kind == VALUE:
                parts.append(name if final and not self._worth(value) else self._shown(value, final))
            else:
                parts.append(f"[{value}]" if kind == KIND else value)
        return "".join(parts)

    def _worth(self, value: Any) -> bool:
        """Is there room for the value, and was it not written before?"""
        size = size_of(value) * (8 if isinstance(value, list) else 1)
        if size < LONG:
            self.budget -= size
            return self.budget >= 0 or size < 16
        if id(value) in self.shown:
            return False
        if size > self.budget:
            self.cut = True
            return False
        self.budget -= size
        self.shown.add(id(value))
        return True

    def text(self) -> str:
        """The whole script, and the long values that no line of it shows."""
        parts = [self.write(self.out)]
        for name, value in self.values.items():
            if not isinstance(value, Made) and size_of(value) >= LONG and id(value) not in self.shown:
                parts += [f"\n{name} = ", self.write([(VALUE, value, "", "")])]
        return "".join(parts)

    def _shown(self, value: Any, final: bool) -> str:
        if isinstance(value, Items):
            shown = ", ".join(self._shown(item, final) for item in value)
            return shown if value.open else f"({shown})"
        if isinstance(value, Pattern):
            return f"/{value.source}/{value.flags}"
        if isinstance(value, int):
            return str(value)
        text = str(value)
        if final and len(text) > 7 and len(self.codes) < MAX_CODES and CODE.search(text):
            self.codes.append(text)
        if final and len(text) > 23:
            self.long.append(text)
        quote = '"' if self.language == "vbscript" else "'"
        return quote + text + quote


_GROWS = re.compile(r"\A\$(\w+)(?:\+=|=\$\1\+)(.+)\Z")
_RULE = re.compile(r"\A(?:\[\w+\]|\()*\$_(?:\.value)?\)*(?:(-bxor|[-+*/])\(*'?((?:0x)?[0-9a-f]{1,8})'?)?\)*\Z")
_BASED = re.compile(r"\A(?:\[\w+\]|\()*\[convert\]::to\w+\(\(*\$_(?:\.tostring\(\)|\.value)?\)*,(2|8|10|16)\)+"
                    r"(?:(-bxor|[-+*/])\(*'?((?:0x)?[0-9a-f]{1,8})'?)?\)*\Z")


def decoded(values: List[Any], body: str) -> Optional[Items]:
    """What `{ body }` makes of each value: a change of number, a character, or both."""
    body = "".join(body.split()).lower()
    base, rule = 0, _RULE.match(body)
    if rule is None:
        rule = _BASED.match(body)
        if rule is None:
            return None
        base = int(rule.group(1))
    sign, amount = rule.groups()[-2:]
    by = int(amount, 16 if amount.startswith("0x") else 10) if sign else 0
    if not sign and not base and "[char]" not in body:
        return Items(values)
    numbers = [value if isinstance(value, int) else ord(value) if "[char]$_" in body and len(value) == 1
               else int(text_of(value), base or 10) for value in values]
    changes: Dict[str, Callable[[int], int]] = {
        "-bxor": lambda n: n ^ by, "-": lambda n: n - by, "+": lambda n: n + by,
        "*": lambda n: n * by, "/": lambda n: n // by}
    if sign:
        numbers = [changes[sign](number) for number in numbers]
    return Items([character(number) for number in numbers] if "[char]" in body else numbers)


def _js_text(raw: str) -> str:
    body = raw[1:-1] if len(raw) > 1 and raw[-1] == raw[0] else raw[1:]
    if "\\" not in body:
        return body

    def plain(match: re.Match[str]) -> str:
        hexa, wide, octal, newline, char = match.groups()
        if hexa or wide:
            return character(int(hexa or wide, 16))
        if octal:
            return character(int(octal, 8))
        return "" if newline else _ESCAPED.get(char, char)
    return _JS_ESCAPE.sub(plain, body)


class Folded(NamedTuple):
    text: str                            # with its constant expressions worked out
    codes: List[str]                     # constant texts in it that hold code of their own
    long: List[str]                      # constant texts of 24 characters or more
    cut: bool                            # a limit stopped the reading


def fold(text: str, language: str) -> Folded:
    first = Folder(language, {}, len(text) + MAX_EXTRA)
    first.run(text)
    last = first
    known = {name: value for name, value in first.values.items() if name in first.missed}
    if known:                                   # used in a function above the line that sets it
        first.out = []                          # a token takes some 90 bytes
        last = Folder(language, dict(known), len(text) + MAX_EXTRA)
        last.run(text)
    return Folded(last.text(), last.codes, last.long, first.cut or last.cut)
