"""Temporary folders made by this scanner process (CR-32).

The folder monitor must not rescan the scanner's own unpack and worker folders, but
it must scan anything else, including a folder another program named like ours
(`<temp>/hrd_evil/`). So the folders are recorded when they are made, by path, and
the monitor skips only those and what is inside them.
"""

from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Optional, Set

_LOCK = threading.Lock()
_MADE: Set[str] = set()
_PRUNE_AT = 1024          # drop folders that no longer exist once the set grows past this


def _key(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def make(prefix: str, dir: Optional[str] = None) -> Path:
    """tempfile.mkdtemp (mode 700), recorded as one of this scanner's folders."""
    path = tempfile.mkdtemp(prefix=prefix, dir=dir)
    key = _key(path)
    with _LOCK:
        if len(_MADE) >= _PRUNE_AT:
            _MADE.difference_update([p for p in _MADE if not os.path.isdir(p)])
        _MADE.add(key)
    return Path(path)


def contains(real: str) -> bool:
    """True when `real` (an already resolved, normcased path) is inside a folder that
    this process made with make()."""
    with _LOCK:
        made = list(_MADE)
    for root in made:
        try:
            if os.path.commonpath([real, root]) == root:
                return True
        except ValueError:                # different drives on Windows
            continue
    return False
