"""
A harmless ransomware *behaviour* simulator for testing runtime protection.

It overwrites throwaway files with random bytes, one after another, the way an
encryptor does, and can drop a ransom-note-named text file. It is not malware:
no key, no real cipher, no spreading, no persistence, no network, and it only
works inside a folder that

* is under the system temporary folder (tempfile.gettempdir()), and
* contains the marker file `.aegis-simulator-ok` that the caller created.

Anything else is refused. Use it only on files made for the test.

    python tools/encryption_simulator.py FOLDER [--delay 0.01] [--hold 0.02]
                                                [--note] [--rename] [--walk]

--delay  seconds to wait between files (a slower encryptor)
--hold   seconds to keep each file open while writing it in pieces (lets the
         open-files lookup of the best-effort source see the writer)
--note   write HOW_TO_DECRYPT.txt first, as many families do
--rename append ".locked" after overwriting
--walk   overwrite each file as the folder listing reaches it, keeping the
         folder open meanwhile (as encryptors that walk folders do); by
         default the folder is listed first and closed
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from typing import Iterator, List, Optional

MARKER = ".aegis-simulator-ok"
NOTE = "HOW_TO_DECRYPT.txt"


def allowed(folder: str) -> str:
    """The folder's real path when the simulator may touch it, else ''."""
    real = os.path.realpath(folder)
    temp = os.path.realpath(tempfile.gettempdir())
    inside = os.path.normcase(real).startswith(os.path.normcase(temp.rstrip(os.sep) + os.sep))
    if not (inside and os.path.isdir(real) and os.path.isfile(os.path.join(real, MARKER))):
        return ""
    return real


def _target(folder: str, name: str) -> str:
    path = os.path.join(folder, name)
    if name in (MARKER, NOTE) or name.endswith(".locked") or not os.path.isfile(path) \
            or os.path.islink(path):
        return ""
    return path


def targets(folder: str) -> List[str]:
    return [p for p in (_target(folder, n) for n in sorted(os.listdir(folder))) if p]


def walk(folder: str) -> Iterator[str]:
    """Targets in listing order while the folder stays open."""
    with os.scandir(folder) as it:
        for entry in it:
            path = _target(folder, entry.name)
            if path:
                yield path


def scramble(path: str, hold: float) -> None:
    size = max(os.path.getsize(path), 4096)
    pieces = 4 if hold > 0 else 1
    chunk = -(-size // pieces)
    with open(path, "r+b") as fh:
        for i in range(pieces):
            fh.seek(i * chunk)
            fh.write(os.urandom(min(chunk, size - i * chunk)))
            if hold > 0:
                fh.flush()
                time.sleep(hold / pieces)
        fh.truncate(size)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("folder")
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--hold", type=float, default=0.0)
    ap.add_argument("--note", action="store_true")
    ap.add_argument("--rename", action="store_true")
    ap.add_argument("--walk", action="store_true")
    args = ap.parse_args(argv)
    folder = allowed(args.folder)
    if not folder:
        print(f"refused: {args.folder} must be under {tempfile.gettempdir()} and contain "
              f"{MARKER}", file=sys.stderr)
        return 2
    if args.note:
        with open(os.path.join(folder, NOTE), "w", encoding="utf-8") as fh:
            fh.write("SIMULATION. Nothing was encrypted with a key; these test files were "
                     "overwritten with random bytes by tools/encryption_simulator.py.\n")
    done = 0
    for path in (walk(folder) if args.walk else targets(folder)):
        scramble(path, args.hold)
        if args.rename:
            os.replace(path, path + ".locked")
        done += 1
        if args.delay > 0:
            time.sleep(args.delay)
    print(f"overwrote {done} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
