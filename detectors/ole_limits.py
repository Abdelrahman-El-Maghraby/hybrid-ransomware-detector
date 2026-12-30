"""What olefile lacks: a bound for the streams (B4) and a way through long chains of entries (CR-116).

Never read an OLE stream past the size of the file that holds it (B4).

olefile reads a stream by following its FAT chain for size / sector_size
sectors. When the declared size is larger than the FAT it only logs a defect,
and a chain that loops back re-reads the same sector, so a 7 KB file whose
stream claims 4 GiB made olefile allocate about 2.3 times that (olevba reads
every stream of every OLE file it sees; the .msg reader reads its property
streams). A stream stores each of its sectors once inside the file, so its real
content never exceeds the file size: capping the read there keeps every byte
the file holds, and a valid chain still stops at its end marker as before.

The entries of a folder form a tree, and olefile calls itself for each of them.
A thousand empty entries that hang in one chain ended that with a RecursionError
in every reader: a macro and an attached program beside them were not seen (CR-116).
"""

from __future__ import annotations

import inspect
from typing import Any, List, Tuple

try:
    import olefile
except ImportError:  # pragma: no cover - optional dependency
    olefile = None


def _bounded_open(original):
    def _open(self, start, size=None, force_FAT=False):
        if size is None:
            return original(self, start, force_FAT=force_FAT)
        filesize = getattr(self, "_filesize", None)
        # UNKNOWN_SIZE (0x7FFFFFFF, also when a file declares it) makes olefile read
        # len(fat) sectors, and olefile already cuts the FAT to the file: left as is
        if filesize is not None and filesize < size != olefile.olefile.UNKNOWN_SIZE:
            # the declared size picked the table: a stream at or over the cutoff is
            # in the FAT even when the file is smaller than the cutoff
            force_FAT = force_FAT or size >= self.minisectorcutoff
            size = filesize
        return original(self, start, size, force_FAT)
    _open.aegis_bounded = True                  # type: ignore[attr-defined]
    _open.aegis_original = original             # type: ignore[attr-defined]
    return _open


MAX_FOLDERS = 100               # folders in folders that are listed; Office looks for nothing below


def _tree(self: Any) -> None:
    """OleDirectoryEntry.build_storage_tree() without a call for each entry; the order is the same."""
    ole, nothing = self.olefile, olefile.olefile.NOSTREAM
    folders: List[Tuple[Any, int]] = [(self, 0)]
    while folders:
        folder, depth = folders.pop()
        at = folder.sid_child
        waiting: List[Any] = []
        while waiting or at != nothing:
            if at != nothing:                               # first all that is left of it
                entry = _entry(ole, at)
                at = entry.sid_left if entry else nothing
                waiting += [entry] if entry else []
                continue
            entry = waiting.pop()
            folder.kids.append(entry)
            folder.kids_dict[entry.name.lower()] = entry
            if depth < MAX_FOLDERS:
                folders.append((entry, depth + 1))
            at = entry.sid_right
        folder.kids.sort()


def _entry(ole: Any, number: int) -> Any:
    """The entry with this number; None when there is none, or when it hangs somewhere else already."""
    if not 0 <= number < len(ole.direntries) or ole.direntries[number] is not None:
        return None
    entry = ole._load_direntry(number)
    entry.used = True
    return entry


def _expected_signature(method) -> bool:
    """The wrapper copies olefile 0.47's _open(start, size, force_FAT); another
    signature is left alone (and the tests that require the bound fail)."""
    try:
        return list(inspect.signature(method).parameters) == ["self", "start", "size", "force_FAT"]
    except (TypeError, ValueError):
        return False


if (olefile is not None and not getattr(olefile.OleFileIO._open, "aegis_bounded", False)
        and _expected_signature(olefile.OleFileIO._open)):
    olefile.OleFileIO._open = _bounded_open(olefile.OleFileIO._open)
    _tree.aegis_original = olefile.olefile.OleDirectoryEntry.build_storage_tree          # type: ignore[attr-defined]
    olefile.olefile.OleDirectoryEntry.build_storage_tree = _tree
