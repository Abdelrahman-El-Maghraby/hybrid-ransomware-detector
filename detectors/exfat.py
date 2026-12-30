"""The files of an exFAT volume (CR-124). Windows opens this filesystem and 7-Zip does not read it."""

from __future__ import annotations

from typing import Callable, Iterator, List, NamedTuple, Set, Tuple

_FOLDERS = 32 << 20                          # so much is read of all folders
_CHUNK = 1 << 20
_END = 0xfffffff7                            # from here on a number is no cluster


class Item(NamedTuple):
    name: str
    size: int
    written: int                             # bytes behind these are read as zeros
    first: int
    in_row: bool                             # its clusters follow each other, no table names them


class ExFat:
    """`read(place, size)` gives the bytes of the disk, and zeros where it has none."""

    def __init__(self, read: Callable[[int, int], bytes], offset: int):
        boot = read(offset, 512)
        if not 9 <= boot[108] <= 12 or boot[108] + boot[109] > 25:
            raise ValueError("invalid exFAT volume")
        self.read, self.cluster = read, 1 << boot[108] + boot[109]
        table, _, heap, self.count, self.root = (int.from_bytes(boot[at:at + 4], "little")
                                                 for at in range(80, 100, 4))
        self.table, self.heap = offset + (table << boot[108]), offset + (heap << boot[108])

    def _chunks(self, first: int, size: int, in_row: bool) -> Iterator[bytes]:
        number = first
        while size > 0 and 2 <= number < min(self.count + 2, _END):
            place = self.heap + (number - 2) * self.cluster
            for at in range(0, min(size, self.cluster), _CHUNK):
                yield self.read(place + at, min(_CHUNK, size - at, self.cluster - at))
            size -= self.cluster
            number = number + 1 if in_row else int.from_bytes(self.read(self.table + 4 * number, 4), "little")

    def content(self, item: Item) -> Iterator[bytes]:
        yield from self._chunks(item.first, min(item.size, item.written), item.in_row)
        for at in range(min(item.size, item.written), item.size, _CHUNK):
            yield bytes(min(_CHUNK, item.size - at))

    def files(self) -> Iterator[Item]:
        folders: List[Tuple[str, int, int, bool]] = [("", self.root, _FOLDERS, False)]
        seen: Set[int] = set()
        left = _FOLDERS
        while folders:
            above, first, size, in_row = folders.pop()
            if first in seen:
                continue
            seen.add(first)
            if left <= 0:
                raise ValueError("more folders than this reader supports")
            data = b"".join(self._chunks(first, min(size, left), in_row))
            left -= max(len(data), self.cluster)
            for folder, item in _listing(data):
                name = f"{above}/{item.name}" if above else item.name
                if folder:
                    folders.append((name, item.first, item.size, item.in_row))
                else:
                    yield item._replace(name=name)


def _listing(data: bytes) -> Iterator[Tuple[bool, Item]]:
    """Each file is a row of records of 32 bytes: its kind, its place, and its name in pieces."""
    pos = 0
    while pos < len(data) and data[pos]:
        rows = data[pos:pos + 32 * (1 + data[pos + 1])] if data[pos] == 0x85 else b""
        pos += max(len(rows), 32)
        if len(rows) < 96 or rows[32] != 0xc0:
            continue
        name = b"".join(rows[at + 2:at + 32] for at in range(64, len(rows), 32) if rows[at] == 0xc1)
        written, _, first, size = (int.from_bytes(rows[32 + at:32 + at + n], "little")
                                   for at, n in ((8, 8), (16, 4), (20, 4), (24, 8)))
        yield bool(rows[4] & 16), Item(name[:2 * rows[35]].decode("utf-16-le", "replace"), size, written, first,
                                       bool(rows[33] & 2))
