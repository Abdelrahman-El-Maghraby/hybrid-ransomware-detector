"""Disc images made block by block: ISO 9660 records and UDF entries as no program that makes discs writes them, all
sums correct. 7-Zip reads them (tests/test_disc_images.py)."""
import binascii
import struct
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

BLOCK = 2048


def _padded(raw: bytes) -> bytes:
    return raw + bytes(-len(raw) % BLOCK)


# ---------- ISO 9660
def _both(kind: str, n: int) -> bytes:
    return struct.pack("<" + kind, n) + struct.pack(">" + kind, n)


def record(name, place: int, size: int, flags: int = 0, unix: bytes = b"", extended: int = 0, unit: int = 0,
           gap: int = 0) -> bytes:
    """An entry of a folder. A name for Windows (Joliet) is given as `wide(name)`."""
    raw = name if isinstance(name, bytes) else name.encode()
    body = _both("I", place) + _both("I", size) + bytes([126, 1, 1, 0, 0, 0, 0, flags, unit, gap]) + _both("H", 1)
    body += bytes([len(raw)]) + raw + bytes(1 - len(raw) % 2) + unix
    body += bytes(len(body) % 2)
    return bytes([len(body) + 2, extended]) + body


def wide(name: str) -> bytes:
    return name.encode("utf-16-be")


def unix(name: str = "", mode: int = 0o100644, link: str = "", moved: int = 0) -> bytes:
    """What Rock Ridge adds to a record."""
    out = b"PX\x24\1" + _both("I", mode) + _both("I", 1) + _both("I", 0) + _both("I", 0)
    if name:
        out += b"NM" + bytes([5 + len(name), 1, 0]) + name.encode()
    if link:
        out += b"SL" + bytes([7 + len(link), 1, 0, 0, len(link)]) + link.encode()
    return out + (b"CL\x0c\1" + _both("I", moved) if moved else b"")


def iso(files: Callable[[int], List[bytes]], joliet: Optional[Callable[[int], List[bytes]]] = None,
        blocks: Optional[Dict[int, bytes]] = None, rock: bool = False, block: int = 100) -> bytes:
    """`files` and `joliet` get the block at which `blocks` begin, and give the records of the first folder."""
    def volume(kind, root, for_windows):
        def text(at, length):
            v[at:at + length] = b"".ljust(length, b"\0" if for_windows else b" ")
        v = bytearray(BLOCK)
        v[0:7] = bytes([kind]) + b"CD001\1"
        for at, length in ((8, 32), (40, 32), (190, 128), (318, 128), (446, 128), (574, 128), (702, 111)):
            text(at, length)
        v[80:88] = _both("I", block)
        v[88:91] = b"%/E" if for_windows else b"\0\0\0"
        v[120:132] = _both("H", 1) + _both("H", 1) + _both("H", BLOCK)
        v[132:140], v[140:144], v[148:152] = _both("I", 10), struct.pack("<I", 22), struct.pack(">I", 23)
        v[156:190] = record(b"\0", root, BLOCK, 2)
        for at in (813, 830, 847, 864):
            v[at:at + 17] = b"0" * 16 + b"\0"
        v[881] = 1
        return bytes(v)

    def folder(place, records, for_unix):
        start = b"SP\7\1\xbe\xef\0" + unix("", 0o040755) if for_unix else b""
        up = unix("", 0o040755) if for_unix else b""
        return record(b"\0", place, BLOCK, 2, start) + record(b"\1", place, BLOCK, 2, up) + b"".join(records)

    parts = {16: volume(1, 20, False), 17: b"\xffCD001\1", 20: folder(20, files(40), rock),
             22: struct.pack("<BBIH", 1, 0, 20, 1) + b"\0\0", 23: struct.pack(">BBIH", 1, 0, 20, 1) + b"\0\0"}
    if joliet:
        parts.update({17: volume(2, 21, True), 18: b"\xffCD001\1", 21: folder(21, joliet(40), False)})
    parts.update({40 + at: data for at, data in (blocks or {}).items()})
    out = bytearray(block * BLOCK)
    for at, data in parts.items():
        out[at * BLOCK:at * BLOCK + len(data)] = data
    return bytes(out)


# ---------- UDF
class Item(NamedTuple):
    """`content`: bytes, or the items of a folder. `how` the content is laid out: "" in one piece, "inside" the
    entry, in "pieces" that lie apart, with a list that "goes on" elsewhere, or with a "hole" before it."""
    name: str
    content: Union[bytes, Sequence["Item"]]
    how: str = ""
    mark: int = 0                               # 1: hidden, 4: deleted


def _tagged(kind: int, place: int, body: bytes) -> bytes:
    tag = struct.pack("<HHBBHHHI", kind, 3, 0, 0, 1, binascii.crc_hqx(body, 0), len(body), place)
    return tag[:4] + bytes([sum(tag) & 255]) + tag[5:] + body


def _text(length: int, text: str) -> bytes:
    return (b"\x08" + text.encode()).ljust(length - 1, b"\0") + bytes([len(text) + 1])


def _known(text: str) -> bytes:                 # an identifier of who made something
    return b"\0" + text.encode().ljust(23, b"\0") + b"\x50\x02".ljust(8, b"\0")


START = 260                                     # of the partition


class _Disc:
    def __init__(self, metadata: int, extended: bool):
        self.metadata, self.extended = metadata, extended
        self.blocks: Dict[int, bytes] = {}      # of the image
        self.next = [300, 0]                    # free blocks of the plain partition, and of that for metadata

    def at(self, ref: int, block: int) -> int:
        """The metadata lie in one piece, or in two of which the second lies before the first."""
        return START + (block if not ref else 10 + block if self.metadata == 1 else 40 + block if block < 6 else 4 + block)

    def take(self, ref: int, count: int = 1) -> int:
        self.next[ref] += count
        return self.next[ref] - count

    def put(self, ref: int, block: int, raw: bytes) -> None:
        for n in range(0, max(1, len(raw)), BLOCK):
            self.blocks[self.at(ref, block + n // BLOCK)] = raw[n:n + BLOCK]

    def entry(self, ref: int, block: int, kind: int, content: bytes, how: str = "", data: int = 0) -> None:
        """Write a file (kind 5) or folder (4): its entry at `block`, its content into the partition `data`."""
        long = data != ref
        step, size = 16 if long else 8, len(content)
        def piece(at, length, what=0):
            return struct.pack("<II", length | what << 30, at) + (struct.pack("<HIH", data, 0, 0) if long else b"")
        out = b""
        if how == "inside":
            out = content
        elif how in ("pieces", "goes on"):
            for n in range(0, size, BLOCK):
                at = self.take(data, 2)
                self.put(data, at, content[n:n + BLOCK])
                out += piece(at, len(content[n:n + BLOCK]))
        else:
            at = self.take(data, max(1, (size + BLOCK - 1) // BLOCK))
            self.put(data, at, content)
            if how == "hole":
                out, size = piece(0, BLOCK, 2), size + BLOCK
            out += piece(at, len(content))
        if how == "goes on":                    # one piece here, the others in blocks of their own
            rest, out, before = out[step:], out[:step], None
            while rest:
                there = self.take(data)
                link = piece(there, BLOCK, 3)
                if before is None:
                    out += link
                else:
                    self.put(data, before[0], self.list_block(before[0], before[1] + link))
                before, rest = (there, rest[:step]), rest[step:]
            self.put(data, before[0], self.list_block(*before))
        times = b"\0\x10\xea\x07\x0c\x1d\0\0\0\0\0\0"
        body = struct.pack("<IHHHBBIHH", 0, 4, 0, 1, 0, kind, 0, 0, 3 if how == "inside" else int(long))
        body += struct.pack("<IIIHBBIQ", 0, 0, 0x7fff, 1, 0, 0, 0, size)
        body += struct.pack("<Q", size) if self.extended else b""
        body += struct.pack("<Q", (size + BLOCK - 1) // BLOCK) + times * (4 if self.extended else 3) + struct.pack("<I", 1)
        body += bytes(4 if self.extended else 0) + bytes(32 if self.extended else 16) + _known("*test")
        body += struct.pack("<QII", 0, 0, len(out)) + out
        self.put(ref, block, _tagged(266 if self.extended else 261, block, body))

    @staticmethod
    def list_block(place: int, pieces: bytes) -> bytes:
        return _tagged(258, place, struct.pack("<II", 0, len(pieces)) + pieces)

    def folder(self, items: Sequence[Item], block: int, above: int) -> None:
        ref = int(self.metadata > 0)
        rows = [(b"", 10, above)]
        for item in items:
            there = self.take(ref)
            name = b"\x10" + item.name.encode("utf-16-be") if not item.name.isascii() else b"\x08" + item.name.encode()
            rows.append((name, item.mark | (0 if isinstance(item.content, bytes) else 2), there))
            if isinstance(item.content, bytes):
                self.entry(ref, there, 5, item.content, item.how)
            else:
                self.folder(item.content, there, block)
        raw = b""
        for name, mark, there in rows:
            body = struct.pack("<HBBIIHHIH", 1, mark, len(name), BLOCK, there, ref, 0, 0, 0) + name
            raw += _tagged(257, 0, body + bytes(-(16 + len(body)) % 4))
        self.entry(ref, block, 4, raw, data=ref)


def udf(items: Sequence[Item], *, metadata: int = 0, extended: bool = False, anchors: Sequence[int] = (256, -1),
        partition: str = "*UDF Metadata Partition", more: Sequence[Tuple[int, bytes]] = (), count: int = 1200) -> bytes:
    """`metadata`: folders and entries lie in a partition of their own, as on discs of UDF 2.50, made of so many
    pieces (1 or 2; 7-Zip reads only one). `partition`: the kind of that one. `anchors`: where the image says where the list of its volumes is. `more`: blocks to put in."""
    disc = _Disc(metadata, extended)
    ref = int(metadata > 0)
    start, root = disc.take(ref, 2), disc.take(ref)
    disc.folder(items, root, root)
    where = struct.pack("<IIHHI", BLOCK, root, ref, 0, 0)
    times = b"\0\x10\xea\x07\x0c\x1d\0\0\0\0\0\0"
    charset = b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")
    disc.put(ref, start, _tagged(256, start, times + struct.pack("<HHIIII", 3, 3, 1, 1, 0, 0) + charset
                                 + _text(128, "disc") + charset + _text(32, "disc") + bytes(64) + where
                                 + _known("*OSTA UDF Compliant") + bytes(16 + 48)))
    disc.put(ref, start + 1, _tagged(8, start + 1, bytes(496)))
    maps = struct.pack("<BBHH", 1, 6, 1, 0)
    if metadata:
        maps += struct.pack("<BBH", 2, 64, 0) + _known(partition) + struct.pack("<HHIIIIHB5x", 1, 0, 2, 3, 0xffffffff, 1, 1, 0)
        for place, kind in ((2, 250), (3, 251)):
            pieces = struct.pack("<II", 36 * BLOCK, 10) if metadata == 1 else struct.pack("<IIII", 6 * BLOCK, 40, 30 * BLOCK, 10)
            size = 36 * BLOCK
            body = struct.pack("<IHHHBBIHHIIIHBBIQQQ", 0, 4, 0, 1, 0, kind, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, size, size, 36)
            body += times * 4 + struct.pack("<I", 1) + bytes(4 + 32) + _known("*test") + struct.pack("<QII", 0, 0, len(pieces))
            disc.put(0, place, _tagged(266, place, body + pieces))
    volumes = [
        _tagged(1, 32, struct.pack("<II", 1, 0) + _text(32, "disc") + struct.pack("<HHHHII", 1, 1, 2, 2, 1, 1)
                + _text(128, "disc") + charset + charset + bytes(16) + _known("*test") + times + _known("*test")
                + bytes(64 + 4 + 2 + 22)),
        _tagged(5, 33, struct.pack("<IHH", 2, 1, 0) + b"\0+NSR03".ljust(32, b"\0") + bytes(128)
                + struct.pack("<III", 1, START, count - START - 1) + _known("*test") + bytes(128 + 156)),
        _tagged(6, 34, struct.pack("<I", 3) + charset + _text(128, "disc") + struct.pack("<I", BLOCK)
                + _known("*OSTA UDF Compliant") + struct.pack("<IIHHI", BLOCK, start, ref, 0, 0)
                + struct.pack("<II", len(maps), 1 + ref) + _known("*test") + bytes(128) + struct.pack("<II", BLOCK, 64)
                + maps),
        _tagged(8, 35, bytes(496))]
    out = bytearray(count * BLOCK)
    sums = struct.pack("<II", 1 + ref, 0) + struct.pack("<I", 0) * (1 + ref) + struct.pack("<I", count - START) * (1 + ref)
    places = {16: b"\0BEA01\1", 17: b"\0NSR03\1", 18: b"\0TEA01\1",
              64: _tagged(9, 64, times + struct.pack("<I", 1) + bytes(8 + 32) + sums), **disc.blocks, **dict(more)}
    for n in anchors:
        places[n % count] = _tagged(2, n % count, struct.pack("<IIII", 16 * BLOCK, 32, 16 * BLOCK, 48) + bytes(480))
    for n, raw in enumerate(volumes):
        places[32 + n] = places[48 + n] = raw
    for n, raw in places.items():
        out[n * BLOCK:n * BLOCK + len(raw)] = raw
    return bytes(out)
