r"""The objects of an RTF document: the hexadecimal text after \objdata (CR-42, CR-45).

Word is generous when it reads that text, and attackers use it: spaces, braces, unknown
control words and \'hh between the digits hide a class name from a search in the file. The
text is read here as Word reads it, in one pass. Groups inside the text are the unclear
case, so there are two readings: their digits count unless the group opens a destination of
its own (as oletools reads it), or they never count. The one that is an object is used.
"""

from __future__ import annotations

import binascii
import re
import struct
from typing import FrozenSet, Iterator, List, Optional, Tuple

OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
MAX_DIGITS = 60 * 1024 * 1024            # of one object: 30 MB

_OBJDATA = re.compile(rb"\\objdata(?![A-Za-z])(?:-?\d+)? ?")
_TOKEN = re.compile(rb"([{}])|\\([A-Za-z]{1,250})(-?\d{1,250})? ?|\\'.{0,2}|\\.?|[^{}\\]+", re.S)
_NOT_HEX = bytes(set(range(256)) - set(b"0123456789abcdefABCDEF"))


class _Digits:
    """Hexadecimal digits from many pieces of text."""

    def __init__(self) -> None:
        self.parts: List[bytes] = []
        self.count = 0

    def add(self, text: bytes) -> None:
        digits = text.translate(None, _NOT_HEX)
        if digits and self.count < MAX_DIGITS:
            self.parts.append(digits)
            self.count += len(digits)

    def even(self) -> None:
        """Word drops a digit that has no partner: at the end, and before \\'hh."""
        if self.count % 2:
            self.count -= 1
            self.parts[-1] = self.parts[-1][:-1]
            if not self.parts[-1]:
                self.parts.pop()

    def data(self) -> bytes:
        self.even()
        return binascii.unhexlify(b"".join(self.parts))


def _destinations() -> FrozenSet[bytes]:
    try:
        from oletools.rtfobj import DESTINATION_CONTROL_WORDS
        return frozenset(DESTINATION_CONTROL_WORDS)
    except ImportError:                    # the short list: what Word itself writes there
        return frozenset({b"objclass", b"objname", b"result", b"pict", b"blipuid"})


def _read(data: bytes, at: int, known: FrozenSet[bytes]) -> Tuple[_Digits, _Digits, int]:
    """Both readings of the object that starts at `at`, and where it ends."""
    grouped, outer = _Digits(), _Digits()
    depth = 0                 # groups opened inside the object
    ignored: Optional[int] = None         # the depth whose text belongs to something else
    while at < len(data):
        m = _TOKEN.match(data, at)
        if m is None:         # not possible: every byte starts a token
            break
        at = m.end()
        brace, word, number = m.groups()
        piece = b""
        if brace == b"{":
            depth += 1
        elif brace:
            if ignored == depth:
                ignored = None
            if depth == 0:
                break
            depth -= 1
        elif word == b"bin":
            size = max(0, int(number or 0))
            piece = binascii.hexlify(data[at:at + min(size, MAX_DIGITS // 2)])
            at += size
        elif word:
            if word in known and ignored is None:
                ignored = depth
        elif data[m.start():m.start() + 2] == b"\\'":
            grouped.even()
            outer.even()
        elif data[m.start()] != 0x5C:
            piece = m.group()
        if piece and ignored is None:
            grouped.add(piece)
        if piece and depth == 0:
            outer.add(piece)
    return grouped, outer, at


def ole1_object(raw: bytes) -> Optional[Tuple[str, bytes]]:
    """(class name in lower case, its data) of an OLE 1.0 object, or None."""
    try:
        if struct.unpack_from("<I", raw, 4)[0] not in (1, 2):      # linked, embedded
            return None
        size = struct.unpack_from("<I", raw, 8)[0]
        if not 0 < size <= 256:
            return None
        name = raw[12:12 + size].split(b"\0")[0].decode("latin-1").lower()
        at = 12 + size
        for _ in range(2):                                          # topic, item
            at += 4 + struct.unpack_from("<I", raw, at)[0]
        length = struct.unpack_from("<I", raw, at)[0]
    except struct.error:
        return None
    return name, raw[at + 4:at + 4 + length]


def rtf_objects(data: bytes, limit: int) -> Iterator[bytes]:
    """The bytes of every object, at most `limit` of them."""
    known = _destinations()
    at = 0
    for _ in range(limit):
        m = _OBJDATA.search(data, at)
        if m is None:
            return
        grouped, outer, at = _read(data, m.end(), known)
        readings = [grouped.data(), outer.data()]
        yield next((raw for raw in readings if ole1_object(raw)),
                   next((raw for raw in readings if OLE_MAGIC in raw), readings[0]))
