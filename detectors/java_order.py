"""Which classes come first when a package holds more than can be read.

Classes that do nothing cost an attacker nothing. A class file keeps the names that it uses as plain text, so
its bytes show, without reading it, whether it can start a program or load code, and whom it calls.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Sequence, Set, Tuple

from .java_library import NAMED

_KEPT = 48 << 20             # bytes of classes that are held to search them a second time
_ACTORS = 64                 # classes whose callers are searched for
# Where a program, its code or its address can come from.
_FEEDS = (b"://", b"java/net/", b"javax/net/", b"javax/crypto/", b"java/util/Base64", b"getResource")


def _text(value: str) -> bytes:
    """As a class file holds it, so that a longer name with this one inside does not count."""
    data = value.encode()
    return b"\x01" + len(data).to_bytes(2, "big") + data


_WAYS = [tuple(map(_text, names)) for names in NAMED[0]]
_PLACES = tuple(prefix.encode() for prefix in NAMED[1])


def acts(data: bytes) -> bool:
    """Whether the class names a way to start a program or to load, make or hide code."""
    return any(all(name in data for name in names) for names in _WAYS) or any(place in data for place in _PLACES)


def rank(names: Sequence[str], load: Callable[[int], bytes]) -> Tuple[List[int], Set[int]]:
    """The classes that matter, the most important ones first, and those of them that act or call one that
    does. `names`: what the classes are called; `load` gives the bytes of one, or nothing."""
    acting: List[Tuple[bool, int, int]] = []
    feeding: List[Tuple[int, int]] = []
    kept: Dict[int, bytes] = {}
    room = _KEPT
    for n in range(len(names)):
        data = load(n)
        feeds = any(name in data for name in _FEEDS)
        if acts(data):
            acting.append((not feeds, len(data), n))
        elif feeds:
            feeding.append((len(data), n))
        if len(data) <= room:
            room -= len(data)
            kept[n] = data
    acting.sort()
    called = [_text(names[n]) for *_, n in acting[:_ACTORS]]
    callers = sorted((len(data), n) for n, data in kept.items() if any(name in data for name in called))
    first = [n for *_, n in acting]
    taken = set(first)
    first += [n for _, n in callers if n not in taken]
    taken.update(first)
    return first + [n for _, n in sorted(feeding) if n not in taken], taken
