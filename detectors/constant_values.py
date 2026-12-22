"""
The values constant_folding.py works with, and the harmless functions it knows.

A value is a text, a whole number, a list (`Items`), a text under construction (`Rope`) or a
search pattern (`Pattern`). The tables give, for PowerShell, JScript and VBScript, what an
operator, function, method, property or cast makes of constant values. A handler answers None,
or raises one of the errors its caller expects, when it cannot say.

Everything here is text handling: no handler opens, starts or reads anything, and a search
pattern taken from a script is used only when it is too simple to be slow.
"""

from __future__ import annotations

import re
from html import unescape as html_unescape
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Union
from urllib.parse import unquote, unquote_plus

MAX_VALUE = 2 * 1024 * 1024              # characters of one text
MAX_ITEMS = 100_000                      # of one list

Handler = Callable[..., Any]


class Items(List[Any]):
    """A list. `open`: its commas are still being read, so the next value joins it."""
    open = False


class Char(str):
    """One character: PowerShell's [int] gives its code, not the digit it shows."""


class Pattern(NamedTuple):
    source: str
    flags: str = ""                      # g: every place; i: capitals or not


class Rope:
    """A long text under construction (`x = x & "..."`), joined only when it is used."""
    __slots__ = ("left", "right", "size")

    def __init__(self, left: Union[str, Rope], right: Union[str, Rope]) -> None:
        self.left, self.right = left, right
        self.size = len(left) + len(right)

    def __len__(self) -> int:
        return self.size

    def __str__(self) -> str:
        if self.right or not isinstance(self.left, str):
            parts: List[str] = []
            todo: List[Union[str, Rope]] = [self]
            while todo:
                part = todo.pop()
                if isinstance(part, Rope):
                    todo += (part.left, part.right)
                else:
                    parts.append(part)
            self.left, self.right = "".join(reversed(parts)), ""
        return str(self.left)


def size_of(value: Any) -> int:
    return len(value) if isinstance(value, (str, Rope, list)) else 1


def weight(value: Any) -> int:
    """About how much memory it takes: a number in a list as much as 40 characters."""
    return 40 * len(value) if isinstance(value, list) else size_of(value)


def text_of(value: Any) -> str:
    if isinstance(value, list):                     # PowerShell shows a list with spaces
        return " ".join(map(text_of, value))
    return str(value)


def character(code: int) -> str:
    """The character of a code; nothing for 0, one mark for half of a surrogate pair."""
    if not 0 < code < 0x110000:
        return ""
    return Char("\ufffd" if 0xD800 <= code < 0xE000 else chr(code))


def each(value: Any) -> List[Any]:
    """The elements of a list, the characters of a text."""
    if isinstance(value, list):
        return value
    if isinstance(value, int):
        return [value]
    return [Char(char) for char in str(value)[:MAX_ITEMS]]


def number(value: Any, base: int = 10) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, Char) and base == 10:
        return ord(value)
    text = str(value).strip().lower()[:40]
    if text.startswith("&h"):
        return int(text[2:].rstrip("&"), 16)
    if text.startswith("0x"):
        return int(text, 16)
    return int(text, base)


# ------------------------------------------------------------------------ joining
def joined(left: Any, right: Any) -> Any:
    """Two texts as one."""
    left = left if isinstance(left, (str, Rope)) else text_of(left)
    right = right if isinstance(right, (str, Rope)) else text_of(right)
    size = len(left) + len(right)
    if size > MAX_VALUE:
        return None
    return str(left) + str(right) if size < 2048 else Rope(left, right)


def plus(left: Any, right: Any) -> Any:
    if isinstance(left, int) and isinstance(right, int):
        return left + right
    if isinstance(left, Items):
        more = right if isinstance(right, Items) else [right]
        return Items(left + more) if len(left) + len(more) <= 4096 else None
    return joined(left, right)


def listed(left: Any, right: Any) -> Any:
    if not (isinstance(left, Items) and left.open):
        left = Items([left])
        left.open = True
    elif len(left) >= MAX_ITEMS:
        return None
    left.append(right)
    return left


def glue(values: Any, separator: Any = "") -> str:
    return text_of(separator).join(map(text_of, each(values) if isinstance(values, list) else [values]))


def _numbers(action: Callable[[int, int], int]) -> Handler:
    def handler(left: Any, right: Any) -> Any:
        return action(number(left), number(right))
    return handler


def _over(left: Any, right: Any) -> Any:
    top, bottom = number(left), number(right)
    return top // bottom if bottom and top % bottom == 0 else None


def _times(left: Any, right: Any) -> Any:
    if isinstance(left, int):
        return left * number(right)
    count = number(right)
    if isinstance(left, list) or not 0 <= count * len(left) <= MAX_VALUE:
        return None
    return str(left) * count


def _range(left: Any, right: Any) -> Any:
    first, last = number(left), number(right)
    if abs(first - last) >= MAX_ITEMS:
        return None
    return Items(range(first, last + 1) if last >= first else range(first, last - 1, -1))


# --------------------------------------------------------------------- patterns
_CHOICE = r"(?:\\[^\n]|[^\]\\\n]){1,60}\]"             # what follows the [ of a set
_ONE = r"(?:\\[^\n]|[^\\()\[\]{}*+?^$|\n]|\[\^?" + _CHOICE + ")"
_SIMPLE = re.compile(r"\A(?:" + _ONE + r"\+?|(?:" + _ONE + r"|\|)*)\Z")
_SET = re.compile(r"(\[\^?)(" + _CHOICE + ")")
_IN_SET = re.compile(r"(\\.)|([\[&~|]|(?<=.-)-)")


def _finder(pattern: Any, fold: bool = False) -> Optional[re.Pattern[str]]:
    """The pattern, when it has no repetition that could be slow."""
    source = pattern.source if isinstance(pattern, Pattern) else text_of(pattern)
    if not source or len(source) > 2000 or not _SIMPLE.match(source):
        return None
    # Python keeps [[ && || ~~ -- for sets of sets, and warns; here they are characters.
    source = _SET.sub(lambda found: found[1] + _IN_SET.sub(lambda char: char[1] or "\\" + char[2], found[2]), source)
    return re.compile(source, re.I if fold else 0)


def _swap(value: Any, pattern: Any, new: Any = "", fold: bool = True) -> Any:
    """PowerShell's -replace: a pattern, every place."""
    finder = _finder(pattern, fold)
    return None if finder is None else limited(finder.sub(lambda _m: text_of(new), text_of(value)))


def _swap_from(value: Any, change: Any) -> Any:
    old, new = (change[0], change[1]) if isinstance(change, list) else (change, "")
    return _swap(value, old, new)


def _swap_from_exact(value: Any, change: Any) -> Any:
    old, new = (change[0], change[1]) if isinstance(change, list) else (change, "")
    return _swap(value, old, new, False)


def _split_at(value: Any, pattern: Any) -> Any:
    finder = _finder(pattern[0] if isinstance(pattern, list) else pattern, True)
    text = text_of(value)
    if finder is None or len(text) > MAX_VALUE:
        return None
    return few(finder.split(text))


def limited(text: str) -> Optional[str]:
    return text if len(text) <= MAX_VALUE else None


def few(values: List[Any]) -> Optional[Items]:
    return Items(values) if len(values) <= MAX_ITEMS else None


_FIELD = re.compile(r"\{\{|\}\}|\{(\d{1,4})(?:,-?\d{1,4})?(?::([^{}\n]{0,20}))?\}")


def formatted(pattern: Any, values: Any) -> Any:
    """PowerShell's -f: "{1}{0}" -f 'ex','i'."""
    args = values if isinstance(values, list) else [values]

    def field(match: re.Match[str]) -> str:
        if match.group(1) is None:
            return match.group()[0]
        value = args[int(match.group(1))]
        if match.group(2) and match.group(2)[0] in "xX":
            return format(number(value), match.group(2)[0])
        return text_of(value)
    return limited(_FIELD.sub(field, text_of(pattern)))


# ------------------------------------------------------------------ parts of a text
def pick(value: Any, places: List[Any]) -> Any:
    """x[3], x[-1], x[3,11,2], x[-1..-9]"""
    source = value if isinstance(value, list) else str(value)
    wanted: List[int] = []
    for place in places:
        wanted += [number(one) for one in place] if isinstance(place, list) else [number(place)]
    found = [source[at] if isinstance(value, list) else Char(source[at])
             for at in wanted if -len(source) <= at < len(source)]
    if len(places) == 1 and not isinstance(places[0], list):
        return found[0] if found else None
    return Items(found)


def _slice(value: Any, start: Any = 0, end: Any = None) -> Any:
    source = value if isinstance(value, list) else str(value)
    part = source[number(start):None if end is None else number(end)]
    return Items(part) if isinstance(value, list) else part


def _substring(value: Any, start: Any, end: Any = None) -> Any:           # JavaScript
    text = str(value)
    first, last = max(number(start), 0), len(text) if end is None else max(number(end), 0)
    return text[min(first, last):max(first, last)]


def _substr(value: Any, start: Any, count: Any = None) -> Any:
    text, first = str(value), number(start)
    first = max(len(text) + first, 0) if first < 0 else first
    return text[first:None if count is None else first + max(number(count), 0)]


def _replaced(value: Any, old: Any, new: Any = "") -> Any:
    """JavaScript's .replace: a text once, a pattern as its flags say."""
    if isinstance(old, Pattern):
        finder = _finder(old, "i" in old.flags)
        if finder is None:
            return None
        return limited(finder.sub(lambda _m: text_of(new), str(value), count=0 if "g" in old.flags else 1))
    return limited(str(value).replace(text_of(old), text_of(new)))


def _pieces(value: Any, *marks: Any) -> Any:
    """.split of a text or of any of several characters."""
    if isinstance(value, list) or not marks or isinstance(marks[0], Pattern):
        return _split_at(value, marks[0]) if marks and isinstance(marks[0], Pattern) else None
    text = str(value)
    first = marks[0]
    if isinstance(first, list):
        ends = [text_of(mark) for mark in first if text_of(mark)]
        return few(re.split("|".join(map(re.escape, ends)), text)) if ends else None
    mark = text_of(first)
    return few(text.split(mark)) if mark else few([Char(char) for char in text[:MAX_ITEMS + 1]])


def _joined_list(value: Any, separator: Any = ",") -> Any:
    return limited(glue(value, separator)) if isinstance(value, list) else None


def _reverse(value: Any) -> Any:
    return Items(value[::-1]) if isinstance(value, list) else None


def _concat(value: Any, *more: Any) -> Any:
    for one in more:
        value = plus(value, one)
    return value


def _codes(*values: Any) -> str:
    """String.fromCharCode(...), and GetString of a list of bytes."""
    codes = values[0] if len(values) == 1 and isinstance(values[0], list) else values
    return "".join(character(number(code) & 0xFFFF) for code in codes)


def _of_text(action: Callable[[str], Any]) -> Handler:
    def handler(value: Any, *_rest: Any) -> Any:
        return None if isinstance(value, (list, Pattern)) else action(str(value))
    return handler


_WIDE = re.compile(r"%u([0-9a-f]{4})", re.I)


def _unescape(value: Any) -> str:
    return unquote(_WIDE.sub(lambda m: character(int(m.group(1), 16)), str(value)))


def _mid(value: Any, start: Any, count: Any = None) -> str:
    first = max(number(start) - 1, 0)
    return str(value)[first:None if count is None else first + number(count)]


def _vb_split(value: Any, mark: Any = " ", *_rest: Any) -> Any:
    return few(str(value).split(text_of(mark))) if text_of(mark) else None


def _vb_replace(value: Any, old: Any, new: Any, *_rest: Any) -> Any:
    return limited(re.sub(re.escape(text_of(old)), lambda _m: text_of(new), str(value))) if text_of(old) else None


def _whole(value: Any, base: Any = 10) -> int:
    return number(value, number(base))


def _parse_int(value: Any, base: Any = 0) -> int:
    digits = re.match(r"\s*(-?(?:0x[0-9a-f]+|[0-9a-z]+))", text_of(value), re.I)
    text = digits.group(1) if digits else ""
    return int(text, 16 if text.lower().startswith("0x") else number(base) or 10)


# ----------------------------------------------------------------------- the tables
_TEXT_ACTIONS: Dict[str, Handler] = {
    "tolower": _of_text(str.lower), "tolowerinvariant": _of_text(str.lower),
    "tolowercase": _of_text(str.lower), "toupper": _of_text(str.upper),
    "touppercase": _of_text(str.upper), "tostring": lambda value, *_rest: text_of(value),
    "tochararray": _of_text(each), "normalize": _of_text(str),
}
METHODS: Dict[str, Handler] = {
    **_TEXT_ACTIONS,
    "trim": lambda value, *marks: str(value).strip(glue(Items(marks)) or None),
    "trimstart": lambda value, *marks: str(value).lstrip(glue(Items(marks)) or None),
    "trimend": lambda value, *marks: str(value).rstrip(glue(Items(marks)) or None),
    "replace": _replaced, "split": _pieces, "join": _joined_list, "reverse": _reverse,
    "substring": lambda value, start, end=None: _substring(value, start, end),
    "substr": _substr, "slice": _slice, "concat": _concat,
    "insert": lambda value, at, new: str(value)[:number(at)] + text_of(new) + str(value)[number(at):],
    "remove": lambda value, at, count=MAX_VALUE: str(value)[:number(at)] + str(value)[number(at) + number(count):],
    "charat": lambda value, at=0: pick(str(value), [at]), "chars": lambda value, at: pick(str(value), [at]),
    "charcodeat": lambda value, at=0: ord(str(value)[number(at)]),
    "valueof": lambda value: value,
}
PROPERTIES: Dict[str, Handler] = {"length": size_of, "count": size_of}

_PLAIN: Dict[str, Handler] = {
    "+": plus, "-": _numbers(lambda a, b: a - b), "*": _times, "/": _over, ",": listed,
    "0-": lambda _none, value: -number(value),
}
OPERATORS: Dict[str, Dict[str, Handler]] = {
    "jscript": {**_PLAIN, "%": _numbers(lambda a, b: a % b), "&": _numbers(lambda a, b: a & b),
                "^": _numbers(lambda a, b: a ^ b), "|": _numbers(lambda a, b: a | b)},
    "vbscript": {**_PLAIN, "&": joined, "\\": _numbers(lambda a, b: a // b),
                 "mod": _numbers(lambda a, b: a % b), "xor": _numbers(lambda a, b: a ^ b)},
    "powershell": {
        **_PLAIN, "%": _numbers(lambda a, b: a % b), "..": _range, "-f": formatted,
        "-bxor": _numbers(lambda a, b: a ^ b), "-band": _numbers(lambda a, b: a & b),
        "-bor": _numbers(lambda a, b: a | b), "-join": lambda left, right: limited(glue(left, right)),
        "-split": _split_at, "-csplit": _split_at, "-isplit": _split_at,
        "-replace": _swap_from, "-ireplace": _swap_from, "-creplace": _swap_from_exact,
        "0-join": lambda _none, value: limited(glue(value)),
        "0-split": lambda _none, value: few(text_of(value).split()),
    },
}

_VBS_FUNCTIONS: Dict[str, Handler] = {
    "chr": lambda code: character(number(code)), "chrw": lambda code: character(number(code) & 0xFFFF),
    "chrb": lambda code: character(number(code)), "asc": lambda text: ord(str(text)[0]),
    "ascw": lambda text: ord(str(text)[0]), "strreverse": _of_text(lambda text: text[::-1]),
    "replace": _vb_replace, "split": _vb_split, "join": lambda values, mark=" ": _joined_list(values, mark),
    "array": lambda *values: Items(values), "mid": _mid,
    "left": lambda text, count: str(text)[:number(count)],
    "right": lambda text, count: str(text)[-number(count):] if number(count) else "",
    "lcase": _of_text(str.lower), "ucase": _of_text(str.upper), "trim": _of_text(str.strip),
    "ltrim": _of_text(str.lstrip), "rtrim": _of_text(str.rstrip), "cstr": text_of,
    "cint": number, "clng": number, "cbyte": number, "cdbl": number, "len": size_of,
    "hex": lambda value: format(number(value), "X"), "unescape": _unescape,
    "string": lambda count, char: _times(text_of(char)[:1], number(count)),
    "space": lambda count: _times(" ", number(count)),
}
FUNCTIONS: Dict[str, Dict[str, Handler]] = {
    "jscript": {"fromcharcode": _codes, "unescape": _unescape, "decodeuricomponent": _unescape,
                "decodeuri": _unescape, "parseint": _parse_int, "number": _parse_int,
                "string": text_of, "array": lambda *values: Items(values)},
    "vbscript": _VBS_FUNCTIONS,
    "powershell": {"getstring": _codes},
}


def _numbered(value: Any) -> Items:
    return Items([number(one) for one in each(value)])


CASTS: Dict[str, Handler] = {
    "char": lambda value: character(value) if isinstance(value, int) else (
        Char(value) if len(value) == 1 else None),
    "char[]": lambda value: Items([character(one) if isinstance(one, int) else Char(one[:1])
                                   for one in each(value)]),
    "string": lambda value: str(value) if isinstance(value, Rope) else text_of(value),
    "string[]": lambda value: Items(map(text_of, each(value) if isinstance(value, list) else [value])),
    "byte[]": _numbered, "int[]": _numbered, "array": lambda value: Items(each(value)),
    "object[]": lambda value: Items(each(value)), "regex": text_of,
    **{kind: number for kind in ("int", "int16", "int32", "int64", "uint16", "uint32", "uint64",
                                 "byte", "sbyte", "long", "decimal", "double")},
}


def _join_all(separator: Any, *values: Any) -> Any:
    parts = values[0] if len(values) == 1 and isinstance(values[0], list) else list(values)
    return limited(glue(Items(parts), separator))


def _matches(value: Any, pattern: Any, option: Any = "") -> Any:
    """[regex]::Matches($x, '.', 'RightToLeft'): the characters, backwards."""
    if text_of(pattern) != ".":
        return None
    chars = each(str(value))
    return Items(chars[::-1] if text_of(option).lower() == "righttoleft" else chars)


_CONVERT: Dict[str, Handler] = {
    **{name: _whole for name in ("toint16", "toint32", "toint64", "tobyte", "touint16", "touint32")},
    "tochar": lambda code: character(number(code)), "tostring": text_of,
}
_REGEX: Dict[str, Handler] = {
    "replace": lambda value, old, new="": _swap(value, old, new, False),
    "unescape": _of_text(lambda text: re.sub(r"\\(.)", r"\1", text)),
    "split": _split_at, "matches": _matches,
}
STATICS: Dict[str, Dict[str, Handler]] = {
    "string": {"join": _join_all, "concat": lambda *values: _join_all("", *values),
               "format": lambda pattern, *values: formatted(
                   pattern, values[0] if len(values) == 1 and isinstance(values[0], list) else list(values))},
    "char": {"convertfromutf32": lambda code: character(number(code)), "tostring": text_of},
    "convert": _CONVERT, "regex": _REGEX,
    "uri": {"unescapedatastring": _of_text(unquote)},
    "net.webutility": {"urldecode": _of_text(unquote_plus), "htmldecode": _of_text(html_unescape)},
    "web.httputility": {"urldecode": _of_text(unquote_plus), "htmldecode": _of_text(html_unescape)},
}

# What these PowerShell variables hold on every Windows, for $env:comspec[4,15,25] and the like.
USUAL: Dict[str, Any] = {
    "env:comspec": "C:\\WINDOWS\\system32\\cmd.exe", "env:windir": "C:\\WINDOWS",
    "env:systemroot": "C:\\WINDOWS", "env:systemdrive": "C:", "env:public": "C:\\Users\\Public",
    "env:programdata": "C:\\ProgramData", "env:programfiles": "C:\\Program Files",
    "pshome": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0", "shellid": "Microsoft.PowerShell",
    "verbosepreference": "SilentlyContinue",
}
