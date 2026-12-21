#!/usr/bin/env python3
"""mypy --strict as a ratchet: the count of strict errors per package may only
go down.

    python tools/mypy_strict_ratchet.py            # check against the baseline
    python tools/mypy_strict_ratchet.py --update   # write the current counts

The plain `mypy` run (pyproject.toml) stays the gate for real type errors. This
one counts what `--strict` adds (missing annotations, bare generics, Any
returns) per top-level package, compares it with tools/mypy_strict_baseline.json
and fails when any package has more than its baseline. A package that improves
is reported, so the baseline can be lowered with --update in the same pull
request.

The counts depend on the mypy version, on the system and on the installed packages:
mypy sees a missing package as Any and counts other errors. The baseline is what the
CI job counts: the mypy version it names, Linux, the packages of requirements.lock.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess  # nosec B404
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "tools" / "mypy_strict_baseline.json"
LINE = re.compile(r"^(?P<path>[^:\s][^:]*\.py):\d+(?::\d+)?: error: .*\[(?P<code>[a-z0-9-]+)\]\s*$")


def package_of(path: str) -> str:
    """The top-level folder (engine, core, ...) or the file for a top-level module."""
    return Path(path.replace("\\", "/")).parts[0]


def count(lines: Iterable[str]) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Errors per package and per error code, from mypy's output lines."""
    packages: Counter[str] = Counter()
    codes: Counter[str] = Counter()
    for line in lines:
        m = LINE.match(line.strip())
        if m:
            packages[package_of(m.group("path"))] += 1
            codes[m.group("code")] += 1
    return dict(sorted(packages.items())), dict(codes.most_common())


def compare(current: Dict[str, int], baseline: Dict[str, int]) -> Tuple[List[str], List[str]]:
    """(worse, better): one line per package whose count went up or down."""
    worse, better = [], []
    for pkg in sorted(set(current) | set(baseline)):
        now, before = current.get(pkg, 0), baseline.get(pkg, 0)
        if now > before:
            worse.append(f"{pkg}: {before} -> {now} (+{now - before})")
        elif now < before:
            better.append(f"{pkg}: {before} -> {now} (-{before - now})")
    return worse, better


def run_mypy() -> Tuple[List[str], str]:
    version = subprocess.run([sys.executable, "-m", "mypy", "--version"], capture_output=True,
                             text=True, check=True).stdout.split()[1]
    # --platform linux: the CI job's system, so a Mac or a Windows PC counts the same
    out = subprocess.run([sys.executable, "-m", "mypy", "--strict", "--platform", "linux",
                          "--no-error-summary", "--hide-error-context", "--no-pretty",
                          "--show-error-codes"],
                         cwd=ROOT, capture_output=True, text=True)   # nosec B603
    if out.returncode not in (0, 1) or (out.returncode == 1 and not out.stdout.strip()):
        raise RuntimeError(f"mypy failed to run:\n{out.stdout}\n{out.stderr}")
    return out.stdout.splitlines(), version


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--update", action="store_true", help="write the current counts as the baseline")
    args = ap.parse_args(argv)
    lines, version = run_mypy()
    packages, codes = count(lines)
    total = sum(packages.values())
    print(f"mypy {version} --strict: {total} errors")
    for pkg, n in packages.items():
        print(f"  {pkg:<24} {n}")
    print("by code: " + ", ".join(f"{c} {n}" for c, n in codes.items()))
    if args.update:
        BASELINE.write_text(json.dumps({"mypy": version, "total": total, "packages": packages},
                                       indent=2) + "\n", encoding="utf-8")
        print(f"baseline written: {BASELINE.relative_to(ROOT)}")
        return 0
    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    if base.get("mypy") != version:
        print(f"note: the baseline was made with mypy {base.get('mypy')}; this is {version}")
    worse, better = compare(packages, base["packages"])
    for line in better:
        print(f"better  {line}  (lower the baseline: python tools/mypy_strict_ratchet.py --update)")
    for line in worse:
        print(f"WORSE   {line}")
    if worse:
        print("New code should pass mypy --strict: annotate it, or run with --update only if "
              "the owner agrees to raise the baseline.\nWithout the packages of "
              "requirements.lock the counts are higher than the baseline: install them first.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
