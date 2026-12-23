"""
What a script carries as data: text that it decodes and runs, and whole programs.

    base64, over several lines, in `echo` lines, backwards    TVqQAAMAAAAEAAAA...
    the same packed with gzip or deflate                      FromBase64String + GzipStream
    hexadecimal digits, lists of numbers                      4D5A9000...  0x69,0x65,0x78  105-101-120
    all of them with one number added or XORed                [char]($_ -bxor 35)  Chr(c - 7)
    one character among several                               $s.Substring($i,1) with $i += 5

A text that took guessing (a number to subtract, a step, a direction) counts only when it holds
words that such a script needs (`TELLING`). Nothing is run, and every size is limited:
`Carried.cut` says that a limit stopped the search.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import zlib
from itertools import chain
from typing import Callable, Dict, Iterator, List, NamedTuple, Sequence, Set, Tuple

MAX_DECODED = 1024 * 1024                # bytes of one decoded piece
MAX_ROOM = 16 * 1024 * 1024              # of all pieces of one text together
MAX_LITERALS = 4 * 1024 * 1024           # characters that are thinned out in search of a text
MAX_NUMBERS = 65_536                     # of one list, searched for a number added to all
MAX_TEXTS = 50                           # after so many the rest is one text

# Words that such a script needs, as they are mostly written. Shorter ones turn up by chance.
_WORDS = ("http://", "https://", "PowerShell", "WScript.", "CreateObject", "ActiveXObject",
          "Invoke-", "New-Object", "Net.WebClient", "DownloadString", "DownloadFile", "vssadmin",
          "ShadowCopy", "cmd.exe", "cmd /c", "rundll32", "regsvr32", "mshta ", "FromBase64String",
          "Start-Process", "Reflection.Assembly", "VirtualAlloc", "GetProcAddress", "AmsiUtils",
          "certutil", "bitsadmin", "Scripting.FileSystemObject")
TELLING = tuple(word.lower() for word in _WORDS)
_BACKWARDS = tuple(word[::-1] for word in TELLING)

# The rounds of a repeated group are limited, since each costs memory: the rest of a longer
# row is found as a row of its own.
_BASE64 = re.compile(r"(?<![\w+/=])[A-Za-z0-9+/]{60,}={0,2}(?:\s{1,6}[A-Za-z0-9+/]{20,}={0,2}){0,20000}")
_BASE64_BACKWARDS = re.compile(r"(?<![\w+/=])={1,2}[A-Za-z0-9+/]{40,}(?![\w+/=])")
_ECHOED = re.compile(r"^[@ \t(]{0,20}(?:>{1,2}[^\s>]{1,200}[ \t]{1,9})?echo[ \t.(:]{1,9}([A-Za-z0-9+/=]{16,8000})"
                     r"[ \t]{0,9}\)?[ \t]{0,9}(?:>[^\n]*)?$", re.I | re.M)
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{32,}"
                  r"|[0-9A-Fa-f]{2}(?:[-, :_|][0-9A-Fa-f]{2}){15,20000})(?![0-9A-Za-z])")
_NUMBERS = re.compile(r"(?<![\w.])(?:0x[0-9A-Fa-f]{1,4}|\d{1,5})"
                      r"(?:(?:\W|_(?=\s)){1,8}(?:0x[0-9A-Fa-f]{1,4}|\d{1,5})(?!\w)){11,20000}")
_NUMBER = re.compile(r"0x[0-9A-Fa-f]{1,4}|\d{1,5}")
_NOT_HEX = re.compile(r"[^0-9A-Fa-f]")


class Carried(NamedTuple):
    texts: List[str]
    packed: List[str]                    # those in plain base64, which many programs use
    programs: List[str]                  # what kind each is
    cut: bool


# --------------------------------------------------------------- what bytes hold
def telling(text: str) -> bool:
    low = text.lower()
    return any(word in low for word in TELLING)


def _worth(text: str) -> bool:
    """Words, or data that is encoded once more; not a row of measured values."""
    sample = text[:4096]
    return telling(sample) or sum(char.isalnum() or char.isspace() for char in sample) > 0.72 * len(sample)


# How the machine code begins that an attack tool puts into a script.
_SHELLCODE = (b"\xfc\x48\x83\xe4\xf0", b"\xfc\xe8\x82\0\0\0", b"\xfc\xe8\x89\0\0\0", b"\xfc\xe8\x8f\0\0\0")


def program_in(raw: bytes) -> str:
    """The kind of program the bytes are, or ""."""
    if raw[:2] == b"MZ" and len(raw) > 64:
        header = int.from_bytes(raw[60:64], "little")
        if raw[header:header + 4] == b"PE\0\0" or b"This program " in raw[:512]:
            return "Windows program"
    if raw.startswith(_SHELLCODE):
        return "shellcode"
    return ""


def text_in(raw: bytes, wide: bool = False) -> str:
    """The text the bytes are, or "". `wide`: two bytes a character is tried first."""
    for encoding in (("utf-16-le", "utf-8") if wide else ("utf-8", "utf-16-le")):
        try:                                                # its end may be cut off within a character
            text = codecs.getincrementaldecoder(encoding)().decode(raw)
        except UnicodeDecodeError:
            continue
        sample = text[:4096]
        printable = sum(char.isprintable() or char in "\r\n\t" for char in sample)
        # any two bytes are a character: a script in it is mostly plain letters
        if sample and printable > 0.9 * len(sample) and (
                encoding == "utf-8" or 2 * sum(char < "\u0250" for char in sample) > len(sample)):
            return text
    return ""


def unpacked(raw: bytes) -> bytes:
    """The content of gzip, zlib or deflate data (at most MAX_DECODED of it), or nothing."""
    for start, bits in ((b"\x1f\x8b", 31), (b"\x78", 15), (b"", -15)):
        if raw.startswith(start) and len(raw) > 10:
            try:
                # deflate has no mark at its start, and any bytes give a little of something
                head = b"" if start else zlib.decompressobj(bits).decompress(raw, 65_536)
                if start or program_in(head) or telling(head.replace(b"\0", b"").decode("latin-1")):
                    return zlib.decompressobj(bits).decompress(raw, MAX_DECODED)
            except zlib.error:
                continue
    return b""


# One number added to every character, or XORed with it, leaves the step from each character to
# the next as it was: the steps of the words above are looked for, not every possible number.
def _added(raw: bytes) -> bytes:
    return bytes([(after - before) & 0xFF for before, after in zip(raw, raw[1:])])


def _xored(raw: bytes) -> bytes:
    size = len(raw) - 1
    return (int.from_bytes(raw[1:], "big") ^ int.from_bytes(raw[:-1], "big")).to_bytes(size, "big")


_SPELLINGS = tuple({spelled.encode(encoding) for word in _WORDS for spelled in (word, word.lower(), word.upper())
                    for encoding in ("ascii", "utf-16-le")})
_BY_KEY = tuple(bytes(value ^ key for value in range(256)) for key in range(256))
_BY_SUM = tuple(bytes((value + key) & 0xFF for value in range(256)) for key in range(256))


def _first_letters(steps: Callable[[bytes], bytes]) -> Dict[bytes, Set[int]]:
    """The steps of each word, and the letters it may begin with (capital or not)."""
    known: Dict[bytes, Set[int]] = {}
    for word in _SPELLINGS:
        known.setdefault(steps(word), set()).add(word[0])
    return known


_ADDED, _XORED = _first_letters(_added), _first_letters(_xored)


def unlocked(raw: bytes) -> Iterator[bytes]:
    """The bytes without the one number that may have been XORed with all of them or added to
    them: every number that gives one of the words above, or a program."""
    if len(raw) < 12:
        return
    for start in (b"MZ", *_SHELLCODE):
        key = _BY_KEY[raw[0] ^ start[0]]
        if raw[:len(start)].translate(key) == start:
            yield raw.translate(key)
    steps = _xored(raw)
    for word, letters in _XORED.items():
        at = steps.find(word)
        if at >= 0:
            yield from (raw.translate(_BY_KEY[raw[at] ^ letter]) for letter in letters)
    steps = _added(raw[:MAX_NUMBERS])
    for word, letters in _ADDED.items():
        at = steps.find(word)
        if at >= 0:
            yield from (raw.translate(_BY_SUM[(letter - raw[at]) & 0xFF]) for letter in letters)


def content(raw: bytes, opened: bytes) -> Tuple[str, str, bool]:
    """(the text in the bytes or in what they unpack to, the kind of program they are, was a
    number taken off them?)."""
    plain = ""
    for count, data in enumerate(chain((raw, opened), unlocked(raw))):
        kind = program_in(data)
        if kind:
            return "", kind, count > 1
        text = text_in(data) if len(data) > 3 else ""
        if telling(text):
            return text, "", count > 1
        plain = plain or text
    return (plain if _worth(plain) else ""), "", False


def from_base64(blob: str) -> bytes:
    """The bytes of base64 text, up to its padding; white space does not count."""
    blob = "".join(blob[:2 * MAX_DECODED].split()).split("=")[0]
    if len(blob) % 4 == 1:
        blob = blob[:-1]
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)[:MAX_DECODED]
    except (binascii.Error, ValueError):
        return b""


# ------------------------------------------------------------- where data stands
def _pieces(text: str) -> Iterator[Tuple[bytes, bool]]:
    """(the bytes, do they stand there as plain base64?) of every piece of data in the text."""
    for match in _BASE64.finditer(text):
        yield from_base64(match.group()), True
        back = from_base64(match.group()[::-1])
        if text_in(back) or program_in(back) or unpacked(back):
            yield back, False
    for match in _BASE64_BACKWARDS.finditer(text):
        yield from_base64(match.group()[::-1]), False
    echoed = "".join(match.group(1) for match in _ECHOED.finditer(text)) if "echo" in text.lower() else ""
    if len(echoed) >= 40:                                   # echo TVqQAA... >> a.txt
        yield from_base64(echoed), True
        if len(echoed) % 2 == 0 and not echoed.strip("0123456789abcdefABCDEF"):
            yield bytes.fromhex(echoed[:2 * MAX_DECODED]), False
    for match in _HEX.finditer(text):
        digits = _NOT_HEX.sub("", match.group()[:3 * MAX_DECODED])
        yield bytes.fromhex(digits[:len(digits) // 2 * 2]), False
    for match in _NUMBERS.finditer(text):
        values = [int(number, 16 if number[:2] == "0x" else 10)
                  for number in _NUMBER.findall(match.group()[:4 * MAX_DECODED])]
        low = min(values)
        if max(values) - low < 256:                         # one number added: taken off again below
            yield bytes(values if max(values) < 256 else [value - low for value in values]), False


def _thinned(literals: List[str]) -> str:
    """The text that every second to ninth character of the literals spells, or ""."""
    best, most = "", 8                                      # letters of the words found
    for step in range(2, 10):
        for start in range(step):
            thin = "\n".join([literal[start::step] for literal in literals])
            low = thin.lower()
            letters = sum(len(word) for word in TELLING if word in low)
            if letters > most:
                best, most = thin, letters
    return best


def _backwards(text: str) -> List[str]:
    if not any(word in text.lower() for word in _BACKWARDS):
        return []
    lines = [line for line in text.split("\n") if any(word in line.lower() for word in _BACKWARDS)]
    return ["\n".join(line[::-1] for line in lines)]


def carried(text: str, literals: Sequence[str] = ()) -> Carried:
    """The texts and programs in the data of a script. `literals`: its constant texts."""
    texts: List[str] = []
    packed: List[str] = []
    programs: List[str] = []
    room, cut = MAX_ROOM, False
    for raw, plain in _pieces(text):
        opened = unpacked(raw)
        size = len(raw) + len(opened) + 64
        if size > room:                                     # a shorter one may still fit
            cut = True
            continue
        room -= size
        found, kind, locked = content(raw, opened)
        cut |= len(opened) >= MAX_DECODED or len(raw) >= MAX_DECODED and bool(text_in(raw))
        if found:
            texts.append(found)
            if plain and not locked:
                packed.append(found)
        if kind and kind not in programs:
            programs.append(kind)
    if len(texts) > MAX_TEXTS:
        texts[MAX_TEXTS:] = ["\n".join(texts[MAX_TEXTS:])]
    long = [literal for literal in literals if len(literal) >= 24]
    fits, size = 0, 0
    while fits < len(long) and size < MAX_LITERALS:
        size += len(long[fits])
        fits += 1
    thin = _thinned(long[:fits]) if long else ""
    return Carried(texts + _backwards(text) + ([thin] if thin else []), packed, programs,
                   cut or fits < len(long))
