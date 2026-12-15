#!/usr/bin/env python3
"""Replay runtime-guard event traces and say whether each one did what it
expects (core/runtime_replay.py; docs/RUNTIME_PROTECTION.md).

    python tools/replay_events.py tests/data/replay
    python tools/replay_events.py my-trace.jsonl --set runtime_guard_encrypted_files=5

Exit code 1 when a trace's result differs from its "expect", 2 when a trace
cannot be read. Nothing is read from or written to protected folders, and no
process is started or stopped.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.runtime_replay import TraceError, load, replay, summary_table, trace_files


def _setting(text: str) -> tuple:
    key, sep, value = text.partition("=")
    if not sep or not key:
        raise argparse.ArgumentTypeError("use KEY=VALUE")
    try:
        return key, float(value) if "." in value else int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{key}: a number is needed") from None


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Replay runtime-guard event traces.")
    ap.add_argument("paths", nargs="+", help="trace files (.jsonl) or folders of them")
    ap.add_argument("--set", type=_setting, action="append", default=[], metavar="KEY=VALUE",
                    help="override a guard setting, e.g. runtime_guard_window_seconds=20")
    args = ap.parse_args(argv)
    config: Dict[str, Any] = dict(args.set)
    logging.getLogger("RansomwareScanner.runtime").disabled = True   # the table says it all
    files = trace_files(args.paths)
    if not files:
        print("no traces found", file=sys.stderr)
        return 2
    results = []
    for path in files:
        try:
            results.append(replay(load(path), config))
        except (OSError, TraceError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    print(summary_table(results))
    bad = [r for r in results if not r.ok]
    print(f"\n{len(results) - len(bad)} of {len(results)} traces as expected"
          + (f"; {sum(1 for r in results if r.trace.known_gap)} record a known gap"
             if any(r.trace.known_gap for r in results) else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
