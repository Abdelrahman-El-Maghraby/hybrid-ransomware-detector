"""
Static triage of script attachments: JavaScript / JScript, VBScript, HTA, WSF,
PowerShell and batch files of Windows, and the shell scripts of macOS and Linux.

WHY THIS EXISTS
---------------
After Office macros were blocked by default for files from the internet, script
files became one of the most common first stages: a `.js` or `.vbs` in a ZIP,
an `.hta` opened by mshta, a `.ps1` or `.bat` launched by a shortcut. Windows
runs them with a double-click (wscript / mshta / cmd), and their job is nearly
always the same: download the next stage and run it, sometimes after turning
off defences or deleting backups.

WHAT IS CHECKED (nothing is executed)
-------------------------------------
Behaviour markers on the script text (script_markers.py) and what its commands are told
to do (script_commands.py), in categories:

* download         - XMLHTTP / WinHttp / ADODB.Stream, WebClient, HttpClient, Invoke-WebRequest,
                     BITS, certutil -urlcache, curl/wget to a URL
* execute          - WScript.Shell Run/Exec, ShellExecute, Start-Process, Invoke-Expression,
                     powershell -enc, mshta/rundll32/regsvr32, WMI process creation, a file
                     that the script saved
* recovery         - shadow copies, backups or snapshots deleted, boot recovery disabled
                     (MITRE T1490: what ransomware does right before it encrypts)
* ransom_note      - ransom-note wording
* protection_off   - Defender, User Account Control or Gatekeeper switched off or bypassed
* defence_evasion  - that, and exclusions, the firewall, logs, AMSI
* persistence      - Run keys, scheduled tasks, the Startup folder, WMI events
* remote_shell     - a command line for whoever answers on the other side
* credential_theft - asks for the password of the user and sends it or tries it, or copies
                     the passwords that Windows or a browser keeps
* carries_program  - a Windows program in the data of the script; shellcode likewise
* unpack           - a file or a command written from the data of the script
* upload           - data sent to a server that shows no name

Obfuscation markers (eval/Execute, long Chr()/fromCharCode chains, string
reversal, PowerShell backtick and -join [char] tricks, Script Encoder `#@~^`
output). PowerShell `-EncodedCommand` payloads and `FromBase64String('...')`
literals are decoded one level and analysed together with the outer script.

The same words are looked for in the script as Windows would read it: variables
filled in, split texts joined, data unpacked (script_spelling.py, script_data.py).
A command that shows only there was hidden on purpose, and is reported as such.

A download alone or an execute alone is common in admin scripts; the scoring
gives the combination (a dropper) far more weight than either part.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
from collections import deque
from dataclasses import dataclass, field
from heapq import heappop, heappush
from pathlib import Path
from typing import Deque, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple, Union

from .known_installers import without_installers
from .script_commands import Use, commands_in, js_link_fields_only
from .script_data import carried, text_in, unpacked
from .script_markers import (
    CARRIES,
    HIDDEN,
    MARKERS,
    OBFUSCATION,
    SHELLCODE,
    WRITES,
    drops,
    found,
    lowered,
    put_together,
    words_of,
)
from .script_spelling import READ_AS, Languages, drives_windows, language_of, spelled
from .windows_actions import NAMES as ACTIONS
from .windows_actions import RegistryFile, inspect_action, read_registry

logger = logging.getLogger("RansomwareScanner.script")

PathLike = Union[str, Path]

SCRIPT_EXTENSIONS = frozenset({".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta",
                               ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".command"})
SHELL = "shell script"                   # of macOS and Linux
_LANG = {".js": "JScript", ".jse": "JScript (encoded)", ".vbs": "VBScript",
         ".vbe": "VBScript (encoded)", ".wsf": "Windows Script File", ".wsh": "Windows Script File",
         ".hta": "HTML Application", ".ps1": "PowerShell", ".psm1": "PowerShell",
         ".bat": "batch", ".cmd": "batch", ".sh": SHELL, ".command": SHELL}

# What a command does that counts wherever it stands. A registry file often names a program to
# start, so starting something is not enough there.
_BY_ITSELF = frozenset({
    "destructive_encryption", "recovery", "dropper", "shellcode", "remote_shell", "protection_off",
    "ransom_note", "carries_program", "credential_theft", "defence_evasion"})

MAX_READ = 5 * 1024 * 1024
MAX_DECODED = 1024 * 1024
MAX_URLS = 20                            # in the report

_I = re.I
# A non-capturing regular expression group listing words is not a shell pipeline.
_WORD_ALTERNATIVES = re.compile(r"\(\?:[\w-]{1,50}(?:\|[\w-]{1,50}){1,40}\)")
_ENCODED_SCRIPT = re.compile(rb"#@~\^[A-Za-z0-9+/]{6}==")
# PowerShell takes any beginning of -EncodedCommand, "/" or a long dash for "-", and quotes.
_PS_ENC = re.compile(r"[\s\"',][-/\u2013-\u2015](?:e|ec|en|enc[odecman]{0,11})[\s\"',]{1,9}([a-z0-9+/]{16,}={0,2})", _I)
_FROM_B64 = re.compile(r"frombase64string\s*\(\s*['\"]([a-z0-9+/]{16,}={0,2})['\"]", _I)
_URL = re.compile(r"https?://[^\s'\"<>)]{4,200}", _I)


# ---------------------------------------------------------------- Script Encoder
# Windows Script Encoder (screnc) output, as in .vbe / .jse files and encoded
# blocks inside .hta / .wsf. The substitution table and the 64-step selector
# below are the published decoding tables (Didier Stevens, decode-vbe.py, public
# domain). Row r gives the plain character for codes 9 and 32..127 when the
# selector picks r.
_SE_CODES = [9] + list(range(32, 128))
_SE_ROWS = (
    'W.GzVBj/&IA42[vrC89pEhqO\tbD#uJ~J^@wJa]"KoN;LPg*}tT+-,0nkf5%!dMRc?{x)(sY3\x7fmUS|:_eFX1ilZH\'\\=$y7`Q 6',
    'n-uR`q^I\\b})6 |z\x7fkc3+hQfv1dTCL:L~LE,*t\'7DyY/o&rj9{?8wgSG4x]0#Z[lHUpi.L!$NP\tVs5aKX;W"mM%(FJ2A=_OBe',
    '{20!)[83=X:5e9\\VsfNEkbYx^}JmqA`AS@B\'Hru17MR"TjGd- \x7f.L]~loytC&v%$+(#A4\t*D?w;UiacPgQIOFh|6pnz/_KZ,W',
)
_SE_TABLE = {code: tuple(row[i] for row in _SE_ROWS) for i, code in enumerate(_SE_CODES)}
_SE_PICK = "0120121221210212021200122102122100212120200120210212001220012021"
# M22: `start(.*?)end` rescanned to the end of the text from every start
# marker when no end marker followed; a start is now paired with the first end
# after it, and the search stops when none is left (the same blocks).
_SE_START = re.compile(r"#@~\^[A-Za-z0-9+/]{6}==")
_SE_END = re.compile(r"[A-Za-z0-9+/]{6}==\^#~@")
_SE_ESCAPES = (("@&", "\n"), ("@#", "\r"), ("@*", ">"), ("@!", "<"), ("@$", "@"))


def _se_bodies(text: str) -> Iterator[str]:
    pos = 0
    while True:
        start = _SE_START.search(text, pos)
        end = _SE_END.search(text, start.end()) if start else None
        if start is None or end is None:
            return
        yield text[start.end():end.start()]
        pos = end.end()


def decode_script_encoder(text: str) -> str:
    """Plain source of every Script Encoder block in `text` ('' if there is none)."""
    out = []
    for data in _se_bodies(text):
        for esc, plain in _SE_ESCAPES:
            data = data.replace(esc, plain)
        chars, index = [], -1
        for ch in data:
            code = ord(ch)
            if code < 128:
                index += 1
            if (code == 9 or 31 < code < 128) and code not in (60, 62, 64):
                ch = _SE_TABLE[code][int(_SE_PICK[index % 64])]
            chars.append(ch)
        out.append("".join(chars))
    return "\n".join(out)


# ---------------------------------------------------------------- deobfuscation
# Each transform takes a text and returns the texts it can recover from it. The
# analyzer applies every transform to every recovered text again, so layered
# obfuscation (base64 of a Chr() chain of a reversed string ...) is unwound up to
# MAX_LAYERS deep. Nothing is evaluated: only literal patterns are decoded.
MAX_LAYERS = 5
MAX_FRAGMENTS = 400
MANY = 20                                # more texts than this from one kind of decoding are one text
MAX_TOTAL_DECODED = 8 * 1024 * 1024
MAX_READINGS = 200                       # texts that are read as Windows reads them

_STR = r"(?:\"((?:[^\"\\\n]|\\.){1,20000})\"|'((?:[^'\\\n]|\\.){1,20000})')"
_CONCAT = re.compile(r"([\"'])\s*(?:\+|&)\s*(?:_\s*\r?\n\s*)?\1")
_B64_LITERAL = re.compile(r"[\"']([A-Za-z0-9+/]{40,}={0,2})[\"']")
_ATOB = re.compile(r"\batob\s*\(\s*" + _STR, re.I)
# H5: every white-space run has exactly one owner (the old adjacent `\s*`
# could split one run in many ways, so three tokens and a failure took
# polynomial time: ~165 bytes held a worker for the full scan limit).
# `_[^\S\n]*\n\s*` splits a VB line continuation at its first newline.
_CHR_RUN = re.compile(r"(?:chrw?\s*\(\s*\d{1,5}\s*\)\s*(?:[&+]\s*)?(?:_[^\S\n]*\n\s*)?){4,}", re.I)
_CHR_ONE = re.compile(r"chrw?\s*\(\s*(\d{1,5})\s*\)", re.I)
_FROMCC = re.compile(r"fromcharcode\s*\(\s*((?:\d{1,5}\s*,\s*){3,}\d{1,5})\s*\)", re.I)
_PSCHAR_ARR = re.compile(r"\[char\[\]\]\s*\(\s*((?:\d{1,5}\s*,\s*){3,}\d{1,5})\s*\)", re.I)
_PSCHAR_RUN = re.compile(r"(?:\[char\]\s*(?:\(\s*)?\d{1,5}\s*(?:\)\s*)?(?:\+\s*)?){4,}", re.I)
_PSCHAR_ONE = re.compile(r"\[char\]\s*(?:\(\s*)?(\d{1,5})", re.I)
_HEX_RUN = re.compile(r"(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}){8,}", re.I)
_PCT_RUN = re.compile(r"(?:%[0-9a-f]{2}|%u[0-9a-f]{4}){8,}", re.I)
_REVERSE_VB = re.compile(r"strreverse\s*\(\s*" + _STR, re.I)
# M22: `_STR` + suffix, tried by `finditer` at every quote, rescanned a long
# literal from each escaped quote inside it. These two are matched by
# `_literal_matches` below with the same results; the suffixes stay patterns.
_REVERSE_JS_TAIL = re.compile(r"\s*\.split\(\s*(?:\"\"|'')\s*\)\s*\.reverse\(\s*\)\s*\.join\(", re.I)
_REPLACE_DOT_MID = re.compile(r"\s*\.replace\s*\(\s*", re.I)
_REPLACE_DOT_TAIL = re.compile(r"\s*,\s*(?:\"\"|'')\s*\)")
_QUOTE = re.compile(r"[\"']")
_STR_MAX_UNITS = 20000
_PLAIN_RUN = {'"': re.compile(r'[^"\\\n]*'), "'": re.compile(r"[^'\\\n]*")}
_REPLACE_VB = re.compile(r"\breplace\s*\(\s*" + _STR + r"\s*,\s*" + _STR + r"\s*,\s*\"\"\s*\)", re.I)
_BACKTICK = re.compile(r"`(?=[a-z])", re.I)


class _Literals:
    """Where the string literal of `_STR` that opens at a quote closes (M22).

    The content of a literal is a sequence of units, `[^q\\\n]` or `\\.`, so it
    closes at the first unescaped quote of its kind. A literal that opens at an
    escaped quote inside a longer one of the same kind continues exactly as
    that longer one from the next character, so each run is scanned once."""

    def __init__(self, text: str):
        self.text = text
        self.tail: Dict[Tuple[str, int], Tuple[int, int]] = {}    # (q, pos) -> (close, units)

    def close(self, p: int) -> int:
        """Index of the closing quote of the literal opening at `p`, or -1."""
        text, q = self.text, self.text[p]
        i, units, marks = p + 1, 0, []
        while True:
            known = self.tail.get((q, i))
            if known is not None:
                close, rest = known
                units += rest
                break
            run = _PLAIN_RUN[q].match(text, i)            # skip ordinary units in C
            plain = run.end() if run else i
            units += plain - i
            i = plain
            c = text[i] if i < len(text) else "\n"
            if c == q:
                close = i
                break
            if c == "\n" or (c == "\\" and (i + 1 >= len(text) or text[i + 1] == "\n")):
                close = -1
                break
            units += 1
            if c == "\\":
                i += 2
                if text[i - 1] == q:
                    marks.append((i, units))
            else:
                i += 1
        for pos, before in marks:
            self.tail[(q, pos)] = (close, units - before)
        return close if close >= 0 and 1 <= units <= _STR_MAX_UNITS else -1


def _literal_matches(text: str, kind: str) -> List[Tuple[str, str]]:
    """`_lit` values of `finditer` with the old `_REVERSE_JS` (kind "reverse") or
    `_REPLACE_DOT` (kind "replace") pattern: [(first literal, second literal)]."""
    lits = _Literals(text)
    out: List[Tuple[str, str]] = []
    pos = 0
    while True:
        q = _QUOTE.search(text, pos)
        if q is None:
            return out
        p = q.start()
        end, found = -1, None
        close = lits.close(p)
        if close >= 0:
            first = text[p + 1:close]
            if kind == "reverse":
                tail = _REVERSE_JS_TAIL.match(text, close + 1)
                if tail:
                    end, found = tail.end(), (first, "")
            else:
                mid = _REPLACE_DOT_MID.match(text, close + 1)
                p2 = mid.end() if mid else -1
                if mid and p2 < len(text) and text[p2] in "\"'":
                    close2 = lits.close(p2)
                    tail = _REPLACE_DOT_TAIL.match(text, close2 + 1) if close2 >= 0 else None
                    if tail:
                        end, found = tail.end(), (first, text[p2 + 1:close2])
        if found is not None:
            out.append(found)
            pos = end
        else:
            pos = p + 1


def _lit(m, i=1) -> str:
    return m.group(i) if m.group(i) is not None else (m.group(i + 1) or "")


def _codes_to_text(codes) -> str:
    try:
        return "".join(chr(int(c)) for c in codes if 0 < int(c) < 0x110000)
    except ValueError:
        return ""


def _t_joined(text: str) -> List[str]:
    """The whole text again, without the seams of split strings and without backticks."""
    joined = _CONCAT.sub("", text)
    if len(joined) >= len(text) - 8:
        joined = text
    if joined.count("`") >= 4:
        joined = _BACKTICK.sub("", joined)
    return [joined] if joined != text else []


def _fitting(texts: Iterable[str]) -> List[str]:
    """The texts, up to the first character over MAX_TOTAL_DECODED: _unwind sees by it that some
    are left out. The longest go first, or a text made to fill the room would hide a short one."""
    kept: Dict[int, str] = {}
    longest: List[Tuple[int, int]] = []
    size = 0
    for place, text in enumerate(texts):
        kept[place] = text
        size += len(text)
        heappush(longest, (-len(text), place))
        while size + longest[0][0] > MAX_TOTAL_DECODED:
            less, place = heappop(longest)
            size += less
            del kept[place]
    return list(kept.values())


def _t_base64(text: str) -> List[str]:
    """Packed data in base64 may unpack to a thousand times its size."""
    def found() -> Iterator[str]:
        for m in _PS_ENC.finditer(text):
            yield _decode_b64_text(m.group(1), utf16=True)
        for rx in (_FROM_B64, _B64_LITERAL):
            for m in rx.finditer(text):
                yield _decode_b64_text(m.group(1), utf16=False)
        for m in _ATOB.finditer(text):
            yield _decode_b64_text(_lit(m), utf16=False)
    return _fitting(found())


def _t_char_codes(text):
    out = [_codes_to_text(_CHR_ONE.findall(m.group(0))) for m in _CHR_RUN.finditer(text)]
    out += [_codes_to_text(re.split(r"\s*,\s*", m.group(1))) for m in _FROMCC.finditer(text)]
    out += [_codes_to_text(re.split(r"\s*,\s*", m.group(1))) for m in _PSCHAR_ARR.finditer(text)]
    out += [_codes_to_text(_PSCHAR_ONE.findall(m.group(0))) for m in _PSCHAR_RUN.finditer(text)]
    return out


def _t_escapes(text):
    out = []
    for m in _HEX_RUN.finditer(text):
        out.append(re.sub(r"\\x([0-9a-f]{2})|\\u([0-9a-f]{4})",
                          lambda e: chr(int(e.group(1) or e.group(2), 16)), m.group(0), flags=re.I))
    for m in _PCT_RUN.finditer(text):
        out.append(re.sub(r"%u([0-9a-f]{4})|%([0-9a-f]{2})",
                          lambda e: chr(int(e.group(1) or e.group(2), 16)), m.group(0), flags=re.I))
    return out


def _t_reverse_replace(text):
    out = [_lit(m)[::-1] for m in _REVERSE_VB.finditer(text)]
    out += [first[::-1] for first, _ in _literal_matches(text, "reverse")]
    out += [first.replace(second, "") for first, second in _literal_matches(text, "replace") if second]
    out += [_lit(m, 1).replace(_lit(m, 3), "") for m in _REPLACE_VB.finditer(text) if _lit(m, 3)]
    return out


_TRANSFORMS = (_t_joined, _t_base64, _t_char_codes, _t_escapes, _t_reverse_replace)


def deobfuscate(text: str, max_layers: int = MAX_LAYERS) -> Tuple[List[str], int]:
    """Texts recovered from `text` (not including it) and the deepest layer reached."""
    unwound = _unwind(text, max_layers)
    return unwound.texts, unwound.depth


class Unwound(NamedTuple):
    texts: List[str]                         # recovered from the text, in the order found
    depth: int                               # the deepest layer reached
    fresh: List[str]                         # those that are not the text itself, joined up
    packed: List[str]                        # those in base64 or from the Script Encoder
    cut: bool                                # a limit left something encoded


class _Layer(NamedTuple):
    text: str
    level: int
    again: bool                              # the text itself, only joined up
    packed: bool                             # as many programs store a text, so not hidden


def _together(texts: List[str]) -> List[str]:
    """Many short texts, the escaped words of a translation, as a few long ones."""
    groups: List[List[str]] = [[]]
    size = 0
    for text in texts:
        if size and size + len(text) > MAX_DECODED:
            groups.append([])
            size = 0
        groups[-1].append(text)
        size += len(text) + 1
    return ["\n".join(group) for group in groups]


def _next_layer(text: str, level: int, same: bool) -> Iterator[_Layer]:
    """All that `text` decodes to."""
    for transform in _TRANSFORMS:
        again = same and transform is _t_joined
        texts = transform(text)
        if len(texts) > MANY:
            texts = _together(texts)
        for decoded in texts:
            yield _Layer(decoded, max(level, 1) if again else level + 1, again, transform is _t_base64)


def _unwind(text: str, max_layers: int = MAX_LAYERS, whole: bool = True) -> Unwound:
    """`whole`: look at the text joined up too, unless it is joined up already."""
    first = decode_script_encoder(text)
    found: List[str] = []
    fresh: List[str] = []
    packed: List[str] = []
    seen = {hash(text)}
    frontier = deque([_Layer(first, 1, False, True)] if first else [])
    frontier += (layer for layer in _next_layer(text, 0, True) if whole or not layer.again)
    depth = total = 0
    cut = False
    while frontier:
        cand, level, same, plain = frontier.popleft()
        if not cand or len(cand) < 4 or hash(cand) in seen:
            continue
        seen.add(hash(cand))
        if level > max_layers or total + len(cand) > MAX_TOTAL_DECODED or len(found) >= MAX_FRAGMENTS:
            cut = True                                      # a shorter one may still fit
            continue
        total += len(cand)
        found.append(cand)
        if not same:
            fresh.append(cand)
        if plain:
            packed.append(cand)
        depth = max(depth, level)
        frontier += _next_layer(cand, level, same)
    return Unwound(found, depth, fresh, packed, cut)


class Shown(NamedTuple):
    """What a script and the texts decoded from it say when they are read as Windows does."""
    texts: List[str]
    packed: List[str]                        # those that stood there in plain base64
    programs: List[str]                      # the kinds of programs in its data
    cut: bool


def _shown(text: str, fragments: List[str], languages: Languages) -> Shown:
    """No languages: a shell script. Its data are unpacked, its words stand as they are."""
    texts: List[str] = []
    packed: List[str] = []
    programs: List[str] = []
    todo: Deque[Tuple[str, Languages, int]] = deque([(text, languages, 0)])
    # the short ones first, or a text made to fill the room would hide them
    todo += [(part, languages and language_of(part, languages), 1) for part in sorted(fragments, key=len)]
    seen: Set[int] = {hash(part) for part, _languages, _level in todo}
    room, cut = MAX_TOTAL_DECODED + len(text), False

    def add(more: List[str], level: int, spoken: Languages) -> None:
        nonlocal cut
        for part in sorted(more, key=len):
            if len(part) > 3 and hash(part) not in seen:
                seen.add(hash(part))
                texts.append(part)
                if level > MAX_LAYERS:
                    cut = True
                else:
                    todo.append((part, spoken and language_of(part, spoken), level))

    for _count in range(MAX_READINGS):
        if not todo:
            break
        part, spoken, level = todo.popleft()
        if len(part) > room:                                # a shorter one may still fit
            cut = True
            continue
        if spoken == READ_AS["JScript"] and not drives_windows(part):
            continue                                        # a web page's or Node's own script
        reading = spelled(part, spoken)
        data = carried(part, reading.long)
        programs += data.programs
        packed += data.packed
        add(data.texts, level + 1, spoken)
        cut |= reading.cut or data.cut
        room -= len(part) + len(reading.text)
        if reading.text and hash(reading.text) not in seen:
            seen.add(hash(reading.text))
            texts.append(reading.text)
            unwound, data = _unwind(reading.text, whole=False), carried(reading.text)
            programs += data.programs
            packed += unwound.packed + data.packed
            add(unwound.fresh + data.texts, level + 1, spoken)
            cut |= unwound.cut or data.cut
    return Shown(texts, packed, sorted(set(programs)), cut or bool(todo))


@dataclass
class ScriptResult:
    is_script: bool = False
    language: str = ""
    encoded: bool = False                    # Script Encoder output (.vbe / .jse style)
    decoded_layers: int = 0                  # deepest layer of encoding unwound
    decoded_fragments: int = 0               # texts recovered across all layers
    categories: Dict[str, List[str]] = field(default_factory=dict)
    obfuscation: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    truncated: bool = False
    cut: bool = False                        # a limit left a part of it encoded or unread
    detail: str = ""
    unread: str = ""

    @property
    def dropper(self) -> bool:
        return drops(self.categories)

    def as_dict(self) -> Dict:
        out = {"language": self.language, "encoded": self.encoded,
               "decoded_layers": self.decoded_layers,
               "decoded_fragments": self.decoded_fragments, "behaviour": self.categories,
               "dropper": self.dropper, "obfuscation": self.obfuscation,
               "urls": self.urls[:10], "truncated": self.truncated, "detail": self.detail}
        if self.unread:
            out["not_checked"] = self.unread
        elif self.truncated:      # audit D7: the scan must not read as complete
            out["not_checked"] = (f"script text after the first {MAX_READ // (1024 * 1024)} MiB "
                                  "not analysed")
        elif self.cut:          # CR-47: nor when a limit stopped the decoding
            out["not_checked"] = "script text that is encoded too deeply or too large to decode in full"
        return out


def _suffix(path: PathLike) -> str:
    """M24: the extension of the name Windows saves (trailing dots and spaces dropped)."""
    return Path(Path(path).name.rstrip(". ") or ".").suffix.lower()


def is_script(path: PathLike) -> bool:
    return _suffix(path) in SCRIPT_EXTENSIONS


def is_action(path: PathLike) -> bool:
    return _suffix(path) in ACTIONS


def _decode_b64_text(blob: str, utf16: bool) -> str:
    blob = blob + "=" * (-len(blob) % 4)
    try:
        raw = base64.b64decode(blob, validate=True)[:MAX_DECODED]
    except (binascii.Error, ValueError):
        return ""
    return text_in(raw, utf16) or text_in(unpacked(raw), utf16)


def _text_of(raw: bytes) -> str:
    """The script as text. cmd and mshta pass over zero bytes. A mark that promises two bytes a
    character (FF FE) before a text of single bytes only hides it, so that is read both ways."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
        if 4 * raw.count(0) < len(raw):
            text += "\n" + raw[2:].decode("latin-1")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            # latin-1 keeps different letters different, for names such as %\xe9\xe8%
            text = raw.decode("utf-8", errors="ignore") if error.start > len(raw) - 4 else raw.decode("latin-1")
    return text.replace("\0", "")


class ScriptAnalyzer:
    def __init__(self, max_read: int = MAX_READ):
        self.max_read = max_read

    def analyze_file(self, path: PathLike, data: Optional[bytes] = None, language: str = "") -> ScriptResult:
        """`language`: of a script that its content shows, whatever its name."""
        p = Path(path)
        ext = _suffix(p)
        language = language or _LANG.get(ext, ACTIONS.get(ext, ""))
        res = ScriptResult(is_script=bool(language), language=language)
        if not res.is_script:
            res.detail = "Not a script file."
            return res
        if data is not None:
            raw = data[: self.max_read + 1]
        else:
            try:
                with open(p, "rb") as fh:
                    raw = fh.read(self.max_read + 1)
            except OSError as e:
                res.detail = res.unread = f"Could not read script: {e}"
                return res
        if len(raw) > self.max_read:
            raw, res.truncated = raw[: self.max_read], True
        if ext in ACTIONS and language == ACTIONS[ext]:
            text = _text_of(raw)
            try:
                if ext == ".reg":
                    found = read_registry(text, complete=not res.truncated)
                else:
                    action = inspect_action(ext, text)
                    found = RegistryFile([action] if action else [], [])
            except ValueError:
                res.detail = res.unread = f"Could not read {language} action fields"
                return res
            res.unread = found.unread
            for category, label in found.actions:
                res.categories.setdefault(category, []).append(label)
            for category, labels in self._carried(found.commands).items():
                res.categories.setdefault(category, []).extend(labels)
            res.detail = self.summary(res)
            return res
        return self.analyze_bytes(raw, res)

    def _carried(self, commands: List[str]) -> Dict[str, List[str]]:
        """What the commands in the values of a registry file do. Each stands for itself: one that
        fetches something and another one that starts something are no pair."""
        alone: Dict[str, List[str]] = {}
        parts, left = [commands], 3 * sum(map(len, commands)) + 10_000
        while parts:
            part = parts.pop()
            left -= sum(map(len, part))
            does = self.analyze_bytes("\n".join(part).encode(), ScriptResult(True, _LANG[".bat"])).categories
            alone.update({category: does[category] for category in _BY_ITSELF.intersection(does)})
            if drops(does):
                if len(part) == 1 or left < 0:
                    return {**does, **alone}
                half = len(part) // 2
                parts += [part[half:], part[:half]]
        return alone

    def analyze_bytes(self, raw: bytes, res: ScriptResult) -> ScriptResult:
        res.encoded = bool(_ENCODED_SCRIPT.search(raw))
        text = _text_of(raw)

        # unwind layered encodings (Script Encoder, base64 / -enc, char codes, escapes,
        # split strings, reversal, junk replacement) and analyse every layer
        unwound = _unwind(text)
        res.decoded_layers, res.decoded_fragments = unwound.depth, len(unwound.texts)
        written = "\n".join([text] + unwound.texts)
        # and every one of these texts once more, as Windows would read it
        shell = res.language == SHELL
        try:
            shown = _shown(text, unwound.fresh, () if shell else READ_AS.get(res.language) or language_of(text))
        except Exception:       # what the script says as it is written still counts
            logger.warning("A script could not be read as Windows reads it", exc_info=True)
            shown = Shown([], [], [], True)
        full = "\n".join([written] + shown.texts)

        low_text = lowered(text)
        # A view made by joining strings and stripping escape marks is
        # useful for finding commands but no longer has JavaScript syntax.
        sources: List[str] = []
        if (res.language.startswith("JScript") and res.decoded_layers < 2
                and not (res.truncated or res.encoded or res.unread or unwound.cut or unwound.packed
                         or shown.cut or shown.programs or shown.packed)
                and not any("://" in part for part in unwound.fresh)):
            sources = [text, *unwound.fresh, *shown.texts]
        needed, cut = self._behaviour(res, full, shell, sources)
        res.cut = unwound.cut or shown.cut or cut
        for kind in shown.programs:
            res.categories[SHELLCODE if kind == SHELLCODE else CARRIES] = [f"{kind} in its data"]
        plain = "\n".join([low_text] + [lowered(part) for part in unwound.packed + shown.packed]) if needed else ""
        hidden = any(put_together(words, plain) for words in needed)
        res.obfuscation = [label for label, rx in OBFUSCATION if not shell and found(rx, text, low_text)]
        if res.encoded:
            res.obfuscation.insert(0, "Script Encoder output (#@~^)")
        if res.decoded_layers >= 2:
            res.obfuscation.append(f"nested encoding ({res.decoded_layers} layers)")
        if hidden:
            res.obfuscation.insert(0, HIDDEN)
        res.urls = list(dict.fromkeys(_URL.findall(written)))[:MAX_URLS]
        for u in dict.fromkeys(_URL.findall("\n".join(shown.texts))):
            if len(res.urls) == MAX_URLS:
                break
            if not any(u.startswith(known) or known.startswith(u) for known in res.urls):
                res.urls.append(u)
        res.detail = self.summary(res)
        return res

    @staticmethod
    def _behaviour(res: ScriptResult, full: str, shell: bool, sources: List[str]) -> Tuple[Set[Tuple[str, ...]], bool]:
        """What the text does, into `res.categories`. Returns the words that this rests on, and
        whether a limit stopped the search."""
        full = without_installers(full)
        if res.language.startswith("JScript"):
            full = _WORD_ALTERNATIVES.sub(" ", full)
        low = lowered(full)
        uses, cut = commands_in(low, shell)
        uses += [Use(cat, label, (words_of(rx),)) for cat, pats in MARKERS if not shell or cat == "ransom_note"
                 for label, rx in pats if found(rx, full, low) and (label not in WRITES or WRITES[label].search(full))]
        if sources and not cut and not res.categories and js_link_fields_only(sources, low, uses):
            return set(), False
        for use in uses:
            labels = res.categories.setdefault(use.category, [])
            if use.label not in labels:
                labels.append(use.label)
        return {words for use in uses for words in use.words}, cut

    @staticmethod
    def summary(res: ScriptResult) -> str:
        bits = [res.language or "script"]
        if res.dropper:
            brings = ("downloads" if "download" in res.categories
                      else "carries a program" if CARRIES in res.categories else "unpacks a file")
            bits.append(f"{brings} and runs code (dropper)")
        if res.categories:
            bits.append("behaviour: " + ", ".join(sorted(res.categories)))
        if res.decoded_layers:
            bits.append(f"{res.decoded_layers} layer(s) of encoding unwound")
        if res.obfuscation:
            bits.append("obfuscation: " + ", ".join(res.obfuscation[:4]))
        if res.urls:
            bits.append(f"{len(res.urls)} URL(s)")
        if len(bits) == 1:
            bits.append("no download, execution or tampering markers")
        return "; ".join(bits) + "."
