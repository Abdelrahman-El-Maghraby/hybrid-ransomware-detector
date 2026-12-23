"""
The parts of a Windows shortcut (.lnk): every place that names what it starts, its arguments,
its icons, and what stands behind its end. shortcuts.py judges them.

Written after [MS-SHLLINK]; the items of the target list after the notes of the libyal project
(libfwsi). Windows opens shortcuts that break these rules, so a part that makes no sense is
passed over. Nothing is looked up on the disk, contacted or started.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator, List, Optional

HEADER = 0x4C
MAGIC = b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"
MAX_PART = 1 << 20                       # bytes that are read at once
MAX_BLOCKS = 1000
MAX_NAMING = 8                           # blocks that name a target or an icon
LARGEST_BLOCK = 0xFFFF                   # Windows passes over a larger one

_LIST, _INFO, _NAME, _RELATIVE, _FOLDER, _ARGUMENTS, _ICON, _UNICODE = (1 << n for n in range(8))
_IGNORE_INFO = 0x100
_VARIABLE, _ICON_VARIABLE, _NEWER_LIST = 0xA0000001, 0xA0000007, 0xA000000C
_KNOWN_BLOCKS = range(0xA0000001, 0xA000000D)

# The kinds of items in a target list, by their first byte.
_ROOT, _SHELL_FOLDER, _PANEL, _ADDRESS, _DELEGATE, _VIEW = 0x1F, 0x2E, 0x71, 0x61, 0x74, 0x00
_LONG_NAME = b"\x04\0\xef\xbe"           # marks the block with a file's long name
_NAME_AT = {3: 20, 7: 38, 8: 42}         # where the name starts in it, by its version; else 46
# "All Control Panel Items" and the view by category
_CONTROL_PANEL = (bytes.fromhex("2020ec21ea3a6910a2dd08002b30309d"),
                  bytes.fromhex("6806ee260aa0d7449371beb064c98683"))
# Folders of the user that Windows names by a number, as Windows 11 and Server 2022 and 2025 write them.
# All but the first can be moved, to OneDrive or to another disk.
FOLDERS = {bytes.fromhex(number): "%USERPROFILE%" + folder for number, folder in (
    ("471a0359723fa74489c55595fe6b30ee", ""), ("3accbfb42cdb4c42b0297fe99a87c641", "\\Desktop"),
    ("922b16d365937a46956b92703aca08af", "\\Documents"), ("05398e082303024b98265d99428e115f", "\\Downloads"),
    ("90e24d373f126545916439c4925e467b", "\\Downloads"), ("96f2fd3decdbb44f81d16a3438bcf4de", "\\Music"),
    ("d43aad2469a5304598e1ab02f9417aa8", "\\Pictures"), ("aba36ff8d270c74f9c99fcbf05467f3a", "\\Videos"),
    ("e0d5b9bfa9c64c40b2b2ae6db6af4968", "\\Links"), ("54487856cbc62b46816988e350acb882", "\\Contacts"),
    ("ff325c4c9dbbb043b5b42d72e54eaaa4", "\\Saved Games"), ("61f77717ad688a4d87bd30b759fa33dd", "\\Favorites"))}
_BELOW_HOME = bytes.fromhex("eebbfe2300001000")          # the number of such a folder follows
_SERVER = bytes.fromhex("bbaf933b")                      # an item for the server alone
_SHOWN_NAME = bytes.fromhex("30f125b7ef471a10a5f102608c9eebac")          # in it, 17 bytes before its name
_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\[^\0\\/:*?\"<>|]{1,255}\\)[^\0]{1,1024}")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,30}:[^\0\s]{2,4096}")


@dataclass
class TargetList:
    """The items of a target list, from the desktop down to the file."""
    root: str = ""                                       # C:, \\server\share, %USERPROFILE%
    names: List[str] = field(default_factory=list)       # below it
    elsewhere: str = ""                                  # the same on another server that the list names
    rooted: bool = False                                 # it does not start on the desktop
    library: str = ""                                    # what Windows loads for an item of the control panel
    address: str = ""
    unknown: bool = False                                # there are items of other kinds

    @property
    def path(self) -> str:
        if not self.names:
            return self.root + "\\" if self.root.endswith(":") else self.root
        return "\\".join([self.root, *self.names] if self.root else self.names)


@dataclass
class ShortcutParts:
    lists: List[TargetList] = field(default_factory=list)
    info: List[str] = field(default_factory=list)
    variable: List[str] = field(default_factory=list)    # the path that may hold %variables%
    empty_variable: bool = False                         # there is a place for one, and it is empty
    relative: str = ""
    arguments: str = ""
    name: str = ""                                       # the description that Windows shows
    folder: str = ""
    icons: List[str] = field(default_factory=list)
    show: int = 1                                        # 7: minimised, behind the other windows
    foreign: int = 0                                     # bytes in blocks that Windows does not know
    behind: int = 0                                      # bytes after the end
    behind_at: int = 0                                   # where the first one that is not zero stands
    behind_start: bytes = b""                            # what stands there
    broken: bool = False                                 # it ends in the middle of a part, or has too many


def _number(raw: bytes, at: int, size: int = 4) -> int:
    return int.from_bytes(raw[at:at + size], "little") if 0 <= at <= len(raw) - size else 0


def _text(raw: bytes, at: int = 0) -> str:
    """Up to a zero, in the old one-byte characters."""
    return raw[at:].split(b"\0", 1)[0].decode("cp1252", "replace") if at < len(raw) else ""


def _wide(raw: bytes, at: int = 0) -> str:
    return raw[at:].decode("utf-16-le", "replace").split("\0", 1)[0] if at < len(raw) else ""


def _items(raw: bytes) -> Iterator[bytes]:
    at = 0
    while (size := _number(raw, at, 2)) > 2 and at + 2 < len(raw):
        yield raw[at + 2:at + size]
        at += size


def _both(text: str, old: str) -> List[str]:
    """A text, and its form in the old code page where that says something else: not the same with
    short names (PROGRA~1) or with letters that are lost there."""
    if text and (not old.isascii() or "~" in old or "?" in old or old.lower() == text.lower()):
        return [text]
    return [one for one in (text, old) if one]


def _file_entry(item: bytes) -> str:
    """The name of a file or folder: the long one, and the old one where there is no other."""
    short = _wide(item, 12) if item[0] & 0x34 == 0x34 else _text(item, 12)
    block = item.find(_LONG_NAME) - 4
    if block < 0:
        return short
    start = _number(item, block + 16, 2)
    if not 18 <= start < len(item) - block:
        start = _NAME_AT.get(_number(item, block + 2, 2), 46)
    return _wide(item, block + start) or short


def _server(item: bytes) -> str:
    at = item.find(_SHOWN_NAME)
    name = _wide(item, at + len(_SHOWN_NAME) + 17) if at >= 0 else ""
    return "\\\\" + name if name else ""


def _written_in(item: bytes, what: re.Pattern[str]) -> str:
    """The last text of a kind in an item whose fields are not all known."""
    found = [m for raw in (item, item[1:]) for m in what.findall(raw.decode("utf-16-le", "replace"))]
    found = found or what.findall(item.decode("cp1252", "replace"))
    return found[-1] if found else ""


def read_list(raw: bytes) -> TargetList:
    out = TargetList()
    panel, server = False, ""
    for item in _items(raw):
        kind = item[0]
        if any(number in item for number in _CONTROL_PANEL):
            panel = True
        if kind in (_ROOT, _SHELL_FOLDER, _PANEL):
            out.root, out.names, out.rooted = FOLDERS.get(item[2:18], ""), [], True
        elif kind & 0x70 == 0x20:                                   # a drive
            out.root, out.names, out.rooted = _text(item, 1)[:3].rstrip("\\"), [], True
        elif item[4:8] == _SERVER:
            server = _server(item)
            if not server:
                return TargetList(unknown=True)
            out.root, out.names, out.rooted = server, [], True
        elif kind & 0x70 == 0x40:                                   # \\server\share, or the share alone
            place = _text(item, 3)
            if server and not place.startswith("\\\\"):
                place = _joined(server, place)
            if place.startswith("\\\\"):
                out.root, out.names, out.rooted = place, [], True
        elif kind == _DELEGATE or kind & 0x70 == 0x30:
            out.names.append(_file_entry(item[10:] if kind == _DELEGATE and len(item) > 10 else item))
        elif kind == _ADDRESS:
            out.address = _written_in(item, _URL)
        elif panel and (path := _written_in(item, _PATH)):
            out.library = path
        elif item[4:12] == _BELOW_HOME and item[12:28] in FOLDERS:
            out.root, out.names = FOLDERS[item[12:28]], []
        elif kind != _VIEW:
            out.unknown = True
    if server and not (out.root + "\\").lower().startswith(server.lower() + "\\"):
        out.elsewhere = "\\".join([server, *out.names])
    return out


def read_info(raw: bytes) -> List[str]:
    """The paths of the link info. `raw` starts with its size, as all offsets do."""
    if len(raw) < 0x1C:
        return []
    header, kinds = _number(raw, 4), _number(raw, 8)
    network = _number(raw, 20)
    out = []
    if kinds & 1:
        old = _joined(_text(raw, _number(raw, 16)), _text(raw, _number(raw, 24)))
        out += _both(_joined(_wide(raw, _number(raw, 28)), _wide(raw, _number(raw, 32))) if header >= 0x24 else "", old)
    if kinds & 2 and network:
        out.append(_joined(_text(raw, network + _number(raw, network + 8)), _text(raw, _number(raw, 24))))
    return [path for path in out if path]


def _joined(start: str, rest: str) -> str:
    return start.rstrip("\\") + "\\" + rest if start and rest else start


class _Reader:
    """One part of the file after the other."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream

    def take(self, size: int) -> bytes:
        raw = self.stream.read(size)
        if len(raw) < size:
            raise EOFError
        return raw

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "little")

    def part(self, size: int) -> bytes:
        """A part of any size, of which the start is enough."""
        raw = self.take(min(size, MAX_PART))
        self.stream.seek(size - len(raw), 1)
        return raw

    def text(self, wide: bool) -> str:
        """A text after the number of its characters."""
        raw = self.take(self.number(2) * (2 if wide else 1))
        return raw.decode("utf-16-le" if wide else "cp1252", "replace").rstrip("\0")


def read_shortcut(stream: BinaryIO) -> Optional[ShortcutParts]:
    """None: not a shortcut, whatever its name."""
    head = stream.read(HEADER)
    if len(head) < HEADER or not head.startswith(MAGIC):
        return None
    out = ShortcutParts(show=_number(head, 60))
    reader = _Reader(stream)
    try:
        _read_parts(reader, _number(head, 20), out)
        _read_blocks(reader, out)
    except EOFError:
        out.broken = True
        return out
    start = stream.tell()
    out.behind = max(0, stream.seek(0, 2) - start)
    stream.seek(start)
    while chunk := stream.read(MAX_PART):
        if data := chunk.lstrip(b"\0"):
            out.behind_at, out.behind_start = stream.tell() - len(data), data[:4096]
            break
    return out


def _read_parts(reader: _Reader, flags: int, out: ShortcutParts) -> None:
    if flags & _LIST:
        out.lists.append(read_list(reader.take(reader.number(2))))
    if flags & _INFO:
        size = reader.number(4)
        if size >= 4:
            info = read_info(size.to_bytes(4, "little") + reader.part(size - 4))
            out.info = [] if flags & _IGNORE_INFO else info
    texts = {flag: reader.text(bool(flags & _UNICODE)) if flags & flag else ""
             for flag in (_NAME, _RELATIVE, _FOLDER, _ARGUMENTS, _ICON)}
    out.name, out.relative, out.folder = texts[_NAME], texts[_RELATIVE], texts[_FOLDER]
    out.arguments = texts[_ARGUMENTS]
    out.icons = [texts[_ICON]] if texts[_ICON] else []


def _read_blocks(reader: _Reader, out: ShortcutParts) -> None:
    """The blocks after the texts. A file that ends here has none, or left out the end mark."""
    stream, naming = reader.stream, 0
    for _count in range(MAX_BLOCKS):
        size = _number(stream.read(4), 0)
        if size < 4:
            return
        if size > LARGEST_BLOCK:
            place = stream.tell()
            if place + size - 4 > stream.seek(0, 2):                # no block, but data that somebody put there
                stream.seek(place - 4)
                return
            stream.seek(place + size - 4)
            out.foreign += size
            continue
        raw = stream.read(size - 4)                                 # the last one may be cut short
        kind = _number(raw, 0)
        if kind not in _KNOWN_BLOCKS:
            out.foreign += size
        elif kind in (_VARIABLE, _ICON_VARIABLE, _NEWER_LIST):
            naming += 1
            if naming > MAX_NAMING:
                break
            _read_naming(kind, raw, out)
    out.broken = True


def _read_naming(kind: int, raw: bytes, out: ShortcutParts) -> None:
    """A block with a target or an icon."""
    if kind == _NEWER_LIST:
        out.lists.append(read_list(raw[4:]))
        return
    paths = _both(_wide(raw[264:784]), _text(raw[4:264]))
    if kind == _ICON_VARIABLE:
        out.icons += paths
    else:
        out.variable += paths
        out.empty_variable |= not paths
