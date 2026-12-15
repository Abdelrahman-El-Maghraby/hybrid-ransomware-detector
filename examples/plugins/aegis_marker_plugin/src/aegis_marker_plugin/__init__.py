"""An example detector plugin for Aegis Sentinel.

It rates a file "high" when it contains the inert test marker below, so a
plugin can be tried end to end without any real malware. Install it into the
scanner's environment with `pip install examples/plugins/aegis_marker_plugin`
and set PLUGINS=marker.

The plugin imports nothing from the scanner: it only needs objects with the
attributes engine/plugins.py reads. Importing PluginFinding from the scanner
works too when the scanner is importable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

MARKER = b"AEGIS-PLUGIN-TEST-MARKER"


@dataclass
class Finding:
    level: str = "none"
    reasons: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)


class MarkerPlugin:
    name = "marker"
    api_version = 1
    heavy = False

    def applies(self, item: Any) -> bool:
        return item.size > 0

    def inspect(self, item: Any) -> Any:
        try:
            from engine.plugins import PluginFinding as Out
        except ImportError:             # tried outside the scanner
            Out = Finding
        if item.data is not None:
            offset = item.data.find(MARKER)
        else:                           # over 64 MiB: read the file in chunks
            offset, tail = -1, b""
            with open(item.path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    window = tail + chunk
                    if MARKER in window:
                        offset = 0      # found; the exact offset is not tracked here
                        break
                    tail = window[-len(MARKER):]
        if offset >= 0:
            return Out(level="high", reasons=["contains the plugin test marker"],
                       details={"marker_found": True})
        return Out()
