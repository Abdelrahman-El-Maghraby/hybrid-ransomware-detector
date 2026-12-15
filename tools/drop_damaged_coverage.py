"""Drop worker coverage data files that can't be read (CI, part 5.7 / A1).

A scan worker stopped while it was still writing its coverage data leaves a
damaged ``.coverage.*`` file. ``coverage combine`` skips such a file but exits 1
with "No usable data files" when it was the only one left, which failed the
coverage job of a run whose tests all passed. The CI job runs this before it
combines, so a damaged file is reported as a warning and the rest is combined.

Usage: python -m tools.drop_damaged_coverage [folder]
"""

from __future__ import annotations

import sys
from pathlib import Path


def _readable(path: Path) -> str:
    """Empty when coverage.py can read ``path``, else the reason it can't."""
    from coverage import CoverageData

    try:
        data = CoverageData(basename=str(path))
        data.read()
        data.measured_files()
    except Exception as exc:  # damaged or half-written data file
        return str(exc) or type(exc).__name__
    return ""


def drop_damaged(folder: Path) -> list[str]:
    """Delete the unreadable ``.coverage.*`` files in ``folder``; return their names."""
    dropped = []
    for path in sorted(folder.glob(".coverage.*")):
        reason = _readable(path)
        if reason:
            print(f"::warning title=coverage data::dropped {path.name}: {reason}")
            path.unlink()
            dropped.append(path.name)
    return dropped


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    drop_damaged(Path(args[0]) if args else Path("."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
