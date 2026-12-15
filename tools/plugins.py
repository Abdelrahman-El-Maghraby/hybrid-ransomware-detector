#!/usr/bin/env python3
"""
Detector plugins (engine/plugins.py): what is installed, and does it load?

    python tools/plugins.py                        # installed plugins, and PLUGINS
    python tools/plugins.py --try NAME [FILE ...]  # load one; run it on files

--try loads the plugin the way the scanner does (same checks), then runs it on
each FILE outside the scanner and prints its finding as JSON. It reads no .env
and starts no scan. Exit status: 0 when every requested plugin loaded and ran,
1 otherwise.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import plugins  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--try", dest="name", help="load this plugin and run it on FILEs")
    ap.add_argument("files", nargs="*", help="files to run the plugin on (with --try)")
    a = ap.parse_args(argv)
    if a.files and not a.name:
        ap.error("files need --try NAME")
    if not a.name:
        found = plugins.available()
        listed = plugins.requested({"plugins": os.environ.get("PLUGINS", "")})
        print(f"API version {plugins.API_VERSION}, entry point group {plugins.ENTRY_POINT_GROUP}")
        if not found:
            print("no detector plugins installed")
        for name, target in sorted(found.items()):
            print(f"  {name:24s} {target}{'  (in PLUGINS)' if name in listed else ''}")
        for name in listed:
            if name not in found:
                print(f"  {name:24s} listed in PLUGINS but not installed")
        return 0
    loaded, problems = plugins.load([a.name.strip().lower()])
    for problem in problems:
        print(f"problem: {problem}", file=sys.stderr)
    if not loaded:
        return 1
    plugin, ok = loaded[0], True
    for path in a.files:
        try:
            data = Path(path).read_bytes()
        except OSError as e:
            print(f"{path}: cannot read ({e})", file=sys.stderr)
            ok = False
            continue
        item = plugins.PluginInput(path=path, display=path, size=len(data),
                                   sha256=hashlib.sha256(data).hexdigest(), depth=0,
                                   data=data)
        try:
            if not plugin.applies(item):
                print(json.dumps({"file": path, "applies": False}))
                continue
            finding = plugins.check_finding(plugin.inspect(item))
        except Exception as e:      # report the plugin's error the way the scan would
            print(f"{path}: {type(e).__name__}: {e}", file=sys.stderr)
            ok = False
            continue
        print(json.dumps({"file": path, "applies": True, **asdict(finding)}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
