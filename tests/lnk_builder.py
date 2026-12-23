"""Inert Windows shortcuts, written byte by byte as [MS-SHLLINK] describes them; the items of the
target list as Windows 10 writes them. Nothing here starts anything: the servers are reserved
names and numbers (203.0.113.0/24, example.*, .invalid)."""

import re
import struct
from typing import Optional, Sequence, Tuple, Union

CLSID = bytes.fromhex("0114020000000000c000000000000046")
LIST, INFO, NAME, RELATIVE, FOLDER, ARGUMENTS, ICON, UNICODE = (1 << n for n in range(8))
IGNORE_INFO, VARIABLE, INSTALLER, ICON_VARIABLE = 0x100, 0x200, 0x1000, 0x4000

COMPUTER = bytes.fromhex("e04fd020ea3a6910a2d808002b30309d")
NETWORK = bytes.fromhex("0d1a2cf021be504388b07367fc96ef3c")
CONTROL_PANEL = bytes.fromhex("2020ec21ea3a6910a2dd08002b30309d")
APPLICATIONS = bytes.fromhex("9bd434424502f34db7803893943456e1")
RECYCLE_BIN = bytes.fromhex("40f05f6481501b109f0800aa002f954e")
INTERNET = bytes.fromhex("80531c87a0426910a2ea08002b30309d")
USER_FOLDER = bytes.fromhex("471a0359723fa74489c55595fe6b30ee")
DESKTOP = bytes.fromhex("3accbfb42cdb4c42b0297fe99a87c641")
LINKS = bytes.fromhex("e0d5b9bfa9c64c40b2b2ae6db6af4968")


# --- the items of the target list ----------------------------------------------------

def root(guid: bytes = COMPUTER) -> bytes:
    return b"\x1f\x50" + guid


def volume(letter: str = "C") -> bytes:
    return b"\x2f" + f"{letter}:\\".encode().ljust(22, b"\0")


def entry(name: str, folder: bool = False, version: int = 9, short: Optional[str] = None) -> bytes:
    """A file or a folder: its short name, then a block with the long one (version 0: none)."""
    plain = (short or name).encode("cp1252", "replace") + b"\0"
    item = (bytes([0x31 if folder else 0x32, 0]) + struct.pack("<IIH", 0, 0, 0x10 if folder else 0x20)
            + plain + b"\0" * (len(plain) % 2))
    if not version:
        return item
    start = {3: 20, 7: 38, 8: 42, 9: 46}[version]
    long = name.encode("utf-16-le") + b"\0\0"
    block = struct.pack("<HHIIIH", start + len(long) + 2, version, 0xBEEF0004, 0, 0, start)
    return item + block.ljust(start, b"\0") + long + struct.pack("<H", len(item) + 2)


def entry_of_user_folder(name: str, folder: bool = True) -> bytes:
    """What follows root(USER_FOLDER): the same data inside an item of another kind."""
    inner = entry(name, folder, version=0)
    long = entry(name, folder)[len(inner):]
    return (b"\x74\0" + struct.pack("<H", len(inner) + 6) + b"CFSF" + struct.pack("<H", len(inner)) + inner
            + bytes.fromhex("741a595e96dfd3488d671733bcee28bac5cdfadf9f6756418947c5c76bc0b67f") + long)


def numbered_folder(guid: bytes) -> bytes:
    """What follows root(USER_FOLDER) for one of its folders that Windows knows by a number."""
    return bytes.fromhex("00001a00eebbfe2300001000") + guid + b"\0\0"


def server(name: str) -> bytes:
    """What Windows writes before the shared folder: three stores of one value each; the second has the name."""
    def store(group: str, number: int, kind: int, value: bytes) -> bytes:
        one = struct.pack("<IIBI", 13 + len(value), number, 0, kind) + value
        return struct.pack("<I", 28 + len(one)) + b"1SPS" + bytes.fromhex(group) + one + b"\0" * 4

    wide = name.encode("utf-16-le") + b"\0\0"
    wide += b"\0" * (-len(wide) % 4)
    stores = (store("7343e50abe43ad4f85e469dc8633986e", 11, 11, b"\xff\xff\0\0")
              + store("30f125b7ef471a10a5f102608c9eebac", 10, 31, struct.pack("<I", len(name) + 1) + wide)
              + store("3aa4bddeb337834391e74498da2995ab", 3, 19, b"\0" * 4) + b"\0" * 4)
    return struct.pack("<HHIHHI", 0, len(stores) + 14, 0x3B93AFBB, len(stores), 4, 0) + stores + b"\0\0"


def share(name: str) -> bytes:
    return b"\xc3\0\xc5" + name.encode("cp1252") + b"\0Microsoft Network\0Default share\0\x02\0"


def control_panel_file(path: str) -> bytes:
    """An item of the control panel that names its file."""
    text = path.encode("utf-16-le") + b"\0\0"
    names = "Name".encode("utf-16-le") + b"\0\0"
    return (b"\0\0" + b"\0" * 20)[:22] + text + names + names


def address(url: str) -> bytes:
    return b"\x61\x80" + struct.pack("<H", 0) + url.encode("utf-16-le") + b"\0\0"


def items(path: str, version: int = 9) -> Sequence[bytes]:
    """The list of a target as Windows writes it."""
    if path.startswith("\\\\"):
        host, _, rest = path[2:].partition("\\")
        folder, _, rest = rest.partition("\\")
        out = [b"\x1f\x58" + NETWORK, server(host)] + ([share(f"\\\\{host}\\{folder}")] if folder else [])
    else:
        out, rest = [root(), volume(path[0])], path[3:]
    names = [name for name in rest.split("\\") if name]
    return out + [entry(name, folder=n < len(names) - 1, version=version) for n, name in enumerate(names)]


def target_list(parts: Sequence[bytes]) -> bytes:
    body = b"".join(struct.pack("<H", len(part) + 2) + part for part in parts) + b"\0\0"
    return struct.pack("<H", len(body)) + body


# --- link info and the blocks behind the texts ---------------------------------------

def link_info(path: str, wide: bool = False) -> bytes:
    if path.startswith("\\\\"):
        server, _, rest = path[2:].partition("\\")
        folder, _, rest = rest.partition("\\")
        name = f"\\\\{server}\\{folder}".encode("cp1252", "replace") + b"\0"
        link = struct.pack("<IIIII", 0x14 + len(name), 2, 0x14, 0, 0x20000) + name
        suffix = rest.encode("cp1252", "replace") + b"\0"
        head = struct.pack("<IIIII", 0x1C, 2, 0, 0, 0x1C) + struct.pack("<I", 0x1C + len(link))
        body = head + link + suffix
        return struct.pack("<I", len(body) + 4) + body
    disk = struct.pack("<IIII", 0x11, 3, 0, 0x10) + b"\0"
    size = 0x24 if wide else 0x1C
    base = path.encode("cp1252", "replace") + b"\0"
    at = size + len(disk)
    fields = [size, 1, size, at, 0, at + len(base)]
    body = disk + base + b"\0"
    if wide:
        text = path.encode("utf-16-le") + b"\0\0"
        fields += [size + len(body), size + len(body) + len(text)]
        body += text + b"\0\0"
    head = struct.pack(f"<{len(fields)}I", *fields)
    return struct.pack("<I", len(head) + len(body) + 4) + head + body


def block(signature: int, data: bytes) -> bytes:
    return struct.pack("<II", len(data) + 8, 0xA0000000 | signature) + data


def path_block(path: str, wide: Optional[str] = None, signature: int = 1) -> bytes:
    """A path that may hold %variables%, twice: in the code page and in Unicode."""
    wide = path if wide is None else wide
    return block(signature, path.encode("cp1252", "replace")[:259].ljust(260, b"\0")
                 + wide.encode("utf-16-le")[:518].ljust(520, b"\0"))


# --- the whole file ------------------------------------------------------------------

Paths = Union[str, Tuple[str, str]]


def shortcut(target: str = "", arguments: str = "", *, listed: Union[str, Sequence[bytes], None] = None,
             info: Optional[str] = None, variable: Optional[Paths] = None, relative: str = "",
             name: str = "", folder: str = "", icon: str = "", icon_variable: str = "", show: int = 1,
             flags: int = 0, blocks: bytes = b"", behind: bytes = b"", end: bytes = b"\0\0\0\0",
             wide: bool = True) -> bytes:
    """`target` stands where Windows writes it, in the list and in the link info. `listed`,
    `info` and `variable` put something else (or "", nothing) in one of the places."""
    listed = target if listed is None else listed
    info = target if info is None else info
    body = b""
    if listed:
        flags |= LIST
        body += target_list(items(listed) if isinstance(listed, str) else listed)
    if info:
        flags |= INFO
        body += link_info(info)
    if wide:
        flags |= UNICODE
    for flag, text in ((NAME, name), (RELATIVE, relative), (FOLDER, folder), (ARGUMENTS, arguments), (ICON, icon)):
        if text:
            flags |= flag
            body += struct.pack("<H", len(text)) + (text.encode("utf-16-le", "surrogatepass") if wide
                                                    else text.encode("cp1252", "replace"))
    if variable is not None:
        flags |= VARIABLE
        body += path_block(*((variable,) if isinstance(variable, str) else variable))
    if icon_variable:
        flags |= ICON_VARIABLE
        body += path_block(icon_variable, signature=7)
    head = (struct.pack("<I", 0x4C) + CLSID + struct.pack("<II", flags, 0x20) + b"\0" * 24
            + struct.pack("<IiIH", 0, 0, show, 0) + b"\0" * 10)
    assert len(head) == 0x4C
    return head + body + blocks + end + behind


VALUES = {"%windir%": "C:\\Windows", "%systemroot%": "C:\\Windows", "%systemdrive%": "C:",
          "%comspec%": "C:\\Windows\\System32\\cmd.exe", "%programfiles%": "C:\\Program Files",
          "%localappdata%": "C:\\Users\\anna\\AppData\\Local", "%appdata%": "C:\\Users\\anna\\AppData\\Roaming"}


def made_by_windows(target: str, arguments: str = "", **more: object) -> bytes:
    """As the shell writes it when a user makes a shortcut: a target with a variable is
    kept as it was typed, in a block of its own, and the list names the file. The list of
    a target on a server stands in the block for newer versions."""
    path = re.sub(r"%\w+%", lambda m: VALUES.get(m.group(0).lower(), m.group(0)), target)
    if path != target or path.startswith("\\\\"):
        more.setdefault("variable", target)
    if path.startswith("\\\\"):
        more.setdefault("listed", "")
        more["blocks"] = block(0xC, target_list(items(path))[2:]) + more.get("blocks", b"")  # type: ignore[operator]
    return shortcut(path, arguments, **more)  # type: ignore[arg-type]
