"""
Detector plugins: extra detection layers that come from installed Python
packages, without editing the scanner.

A plugin is a class with a `name` and an `inspect()` method (DetectorPlugin
below). A package offers it through the entry point group
`aegis_sentinel.detectors`; the scanner loads it only when its name is listed
in PLUGINS, so installing a package never adds code to scans by itself.

Each loaded plugin runs as one pipeline layer named `plugin:<name>`:

  * its finding is kept under `scan_results["plugin:<name>"]` and in the
    report's provenance like any other layer;
  * an exception, a wrong return value or a finding that cannot be stored is
    that layer's error (`scan_results.layer_errors`), never the scan's;
  * its signal goes to `Signals.extra` as a PluginSignal. It is scored only when
    PLUGIN_MAX_POINTS is above 0 (default 0: report only), as the
    `detector_plugin` indicator in the statistical category. That category is
    capped at 20 points together with the ML layer, and statistical evidence
    alone never goes above Medium, so a plugin cannot make a file High by
    itself.

Fast plugins run after the built-in fast layers and before the first slow one;
slow plugins (`heavy = True`) run with the slow layers, before the sandbox,
which stays last. See docs/PLUGINS.md.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Sequence, Tuple

from detectors.signals import PluginSignal

from .layers import Layer, pipeline_order_problems

if TYPE_CHECKING:  # pragma: no cover
    from .layers import ScanContext
    from .scanner import RansomwareScanner

logger = logging.getLogger("RansomwareScanner")

API_VERSION = 1
ENTRY_POINT_GROUP = "aegis_sentinel.detectors"
PREFIX = "plugin:"
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
# what share of PLUGIN_MAX_POINTS each level gets
LEVELS: Dict[str, float] = {"none": 0.0, "low": 0.25, "medium": 0.5, "high": 1.0}
MAX_POINTS_LIMIT = 20.0         # the statistical category's cap (detectors/indicators.yaml)
MAX_REASONS = 10
MAX_REASON_CHARS = 200
MAX_DETAILS_BYTES = 8 * 1024


@dataclass(frozen=True)
class PluginInput:
    """What a plugin gets for one file. `data` is the whole file when it is at
    most 64 MiB, else None (read `path` yourself, in chunks)."""
    path: str                    # where the bytes are (a sandbox path for members)
    display: str                 # what the report calls it ("mail.eml!/invoice.pdf")
    size: int
    sha256: str
    depth: int                   # 0 for a top-level file, +1 per container level
    data: Optional[bytes] = None


@dataclass
class PluginFinding:
    """What a plugin returns. `level` is one of LEVELS; `reasons` are short
    sentences for the report; `details` must be JSON (at most 8 KiB)."""
    level: str = "none"
    reasons: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)


class DetectorPlugin:
    """Subclass this (or write a class with the same attributes) in your package.

    `name`: lower-case letters, digits, '-' and '_', at most 40 characters.
    `api_version`: the API_VERSION the plugin was written for.
    `heavy`: True for a slow plugin (a model, a network call).
    `applies()`: return False to skip a file cheaply (the layer is then
    "not applicable" in the report).
    """

    name = ""
    api_version = API_VERSION
    heavy = False

    def applies(self, item: PluginInput) -> bool:
        return True

    def inspect(self, item: PluginInput) -> PluginFinding:
        raise NotImplementedError


class PluginLayer(Layer):
    """Runs one DetectorPlugin as a pipeline layer."""

    def __init__(self, plugin: Any, max_points: float = 0.0):
        self.plugin = plugin
        self.name = PREFIX + str(plugin.name)
        self.heavy = bool(getattr(plugin, "heavy", False))
        self.max_points = max(0.0, min(float(max_points), MAX_POINTS_LIMIT))

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        item = PluginInput(path=ctx.path, display=ctx.display,
                           size=int(ctx.result.get("file_size") or 0),
                           sha256=str(ctx.hashes.get("sha256", "")), depth=ctx.depth,
                           data=ctx.data())
        if not self.plugin.applies(item):
            return
        finding = check_finding(self.plugin.inspect(item))
        points = self.max_points * LEVELS[finding.level]
        ctx.scan_results[self.name] = {
            "level": finding.level,
            "reasons": finding.reasons,
            "details": finding.details,
            "scored_points": round(points, 2),
        }
        ctx.signals.extra[self.name] = PluginSignal(
            plugin=str(self.plugin.name), level=finding.level, points=points,
            reasons=list(finding.reasons))


def check_finding(finding: Any) -> PluginFinding:
    """The plugin's return value, checked and trimmed. Raises ValueError for a
    value the report cannot hold (the layer's error, not the scan's)."""
    if not isinstance(finding, PluginFinding):
        raise ValueError(f"inspect() returned {type(finding).__name__}, not PluginFinding")
    level = str(finding.level).lower()
    if level not in LEVELS:
        raise ValueError(f"level {finding.level!r} is not one of {', '.join(LEVELS)}")
    reasons = [str(r)[:MAX_REASON_CHARS] for r in list(finding.reasons or [])[:MAX_REASONS]]
    details = dict(finding.details or {})
    try:
        size = len(json.dumps(details, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError) as e:
        raise ValueError(f"details are not JSON: {e}") from None
    if size > MAX_DETAILS_BYTES:
        details = {"dropped": f"details were {size} bytes, over {MAX_DETAILS_BYTES}"}
    return PluginFinding(level=level, reasons=reasons, details=details)


# ------------------------------------------------------------------ discovery
def _entry_points() -> List[Any]:
    """The installed entry points of ENTRY_POINT_GROUP (Python 3.9 and newer)."""
    from importlib import metadata
    found = metadata.entry_points()
    if hasattr(found, "select"):
        return list(found.select(group=ENTRY_POINT_GROUP))
    return list(found.get(ENTRY_POINT_GROUP, []))       # type: ignore[attr-defined]


def available() -> Dict[str, str]:
    """{entry point name: "module:attr"} for every installed plugin, loaded or not."""
    return {ep.name: ep.value for ep in _entry_points()}


def requested(config: Dict[str, Any]) -> List[str]:
    raw = config.get("plugins") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    names = [str(n).strip().lower() for n in raw if str(n).strip()]
    return list(dict.fromkeys(names))


def load(names: Sequence[str], builtin: Iterable[str] = ()) -> Tuple[List[Any], List[str]]:
    """(plugin objects, problems) for the listed names. A name that is not
    installed, does not load, has the wrong API version or a bad shape is a
    problem; the rest still load."""
    eps: Dict[str, Any] = {}
    for ep in _entry_points():
        eps.setdefault(ep.name.lower(), ep)
    taken = {str(n) for n in builtin}
    plugins: List[Any] = []
    problems: List[str] = []
    for name in names:
        if not NAME_RE.match(name):
            problems.append(f"{name!r}: not a valid plugin name")
            continue
        ep = eps.get(name)
        if ep is None:
            problems.append(f"{name}: no installed package offers it "
                            f"(entry point group {ENTRY_POINT_GROUP})")
            continue
        try:
            target = ep.load()
            plugin = target() if isinstance(target, type) else target
        except Exception as e:      # a broken package costs its plugin, not the scanner
            problems.append(f"{name}: failed to load ({type(e).__name__}: {str(e)[:200]})")
            continue
        problem = _shape_problem(name, plugin)
        if problem:
            problems.append(problem)
            continue
        if PREFIX + name in taken:
            problems.append(f"{name}: listed twice")
            continue
        taken.add(PREFIX + name)
        plugins.append(plugin)
    return plugins, problems


def _shape_problem(name: str, plugin: Any) -> str:
    if str(getattr(plugin, "name", "")) != name:
        return (f"{name}: the plugin calls itself {getattr(plugin, 'name', '')!r}; "
                "the entry point name and the plugin's name must match")
    version = getattr(plugin, "api_version", None)
    if version != API_VERSION:
        return f"{name}: written for plugin API {version!r}, this scanner has {API_VERSION}"
    for method in ("applies", "inspect"):
        if not callable(getattr(plugin, method, None)):
            return f"{name}: has no {method}() method"
    return ""


def place(pipeline: List[Layer], layers: Sequence[PluginLayer]) -> List[Layer]:
    """The pipeline with the plugin layers added: fast ones before the first slow
    built-in layer, slow ones before the sandbox (which must stay last)."""
    out = list(pipeline)
    heavy_at = next((i for i, layer in enumerate(out) if layer.heavy), len(out))
    fast = [p for p in layers if not p.heavy]
    out[heavy_at:heavy_at] = fast
    slow = [p for p in layers if p.heavy]
    sandbox_at = next((i for i, layer in enumerate(out) if layer.name == "sandbox"), len(out))
    out[sandbox_at:sandbox_at] = slow
    problems = pipeline_order_problems(out)
    if problems:                    # cannot happen with the rules above; keep the built-ins
        raise RuntimeError("plugin placement broke the pipeline order: " + "; ".join(problems))
    return out


def with_plugins(pipeline: List[Layer], config: Dict[str, Any]) -> Tuple[List[Layer], List[str]]:
    """The scanner's pipeline with the plugins in PLUGINS added, and the problems
    met while loading them (each also logged as a warning)."""
    names = requested(config)
    if not names:
        return pipeline, []
    plugins, problems = load(names, builtin=[layer.name for layer in pipeline])
    for problem in problems:
        logger.warning("Plugin %s", problem, extra={"event": "plugin_problem"})
    points = float(config.get("plugin_max_points") or 0)
    layers = [PluginLayer(p, points) for p in plugins]
    if layers:
        logger.info("Detector plugins loaded: %s (scored: %s)",
                    ", ".join(layer.name for layer in layers),
                    f"up to {points:g} points" if points > 0 else "no, report only",
                    extra={"event": "plugins_loaded"})
    return place(pipeline, layers), problems
