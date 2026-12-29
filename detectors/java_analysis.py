"""Read JVM records directly, within the containing archive's safety limits.

The class pass is independent of general member selection. It streams at
most one class at a time and never creates a path from a class name. Its
coverage describes class bytes only. It cannot certify other resources or
override any container warning. This module does not assign points.
"""
from __future__ import annotations

import time
import zipfile
from dataclasses import dataclass, field
from typing import AbstractSet, Any, Callable, Dict, Mapping, Optional, Set

from engine.zip_reader import is_folder

from . import java_class
from .java_graph import CallGraph, label
from .java_launch import class_path
from .java_limits import Budget, Stopped
from .java_limits import Limits as Limits
from .java_values import Program


@dataclass
class _Coverage:
    total: int = 0
    checked: int = 0
    unreadable: int = 0
    size: int = 0
    extra: int = 0
    stop: str = ""
    failed_class: str = ""
    simple: bool = False
    references: Set[str] = field(default_factory=set)
    calls: Set[str] = field(default_factory=set)
    powers: Set[str] = field(default_factory=set)
    names: Set[str] = field(default_factory=set)

    def damaged(self, reason: str, member: str) -> None:
        self.unreadable += 1
        self.stop = self.stop or reason
        self.failed_class = self.failed_class or label(member.removesuffix(".class"))

    def report(self, limited: bool) -> Dict[str, Any]:
        complete = not self.stop and self.total == self.checked
        return {
            "class_count": self.total, "checked": self.checked, "unreadable": self.unreadable,
            "class_bytes": self.size, "additional_bytes": self.extra,
            "class_complete": complete, "stop": self.stop, "failed_class": self.failed_class,
            "limited": limited or not complete,
            "references": sorted(java_class.related(self.references)), "calls": sorted(self.calls),
            "powers": sorted(self.powers),
            "simple": self.simple and not limited and complete and self.total == 1,
        }


def _read(zf: Any, item: Any, path: Optional[str], result: _Coverage, budget: Budget,
          allowance: int, ratio: float) -> bytes:
    size, packed = item.file_size, item.compress_size
    if size <= 0 or packed <= 0 or item.flag_bits & 1:       # Java reads a member that is marked as a link
        raise ValueError("unavailable member")
    if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ValueError("unsupported compression")
    if max(size, packed) > java_class.MAX_CLASS_BYTES or result.size + size > budget.limits.bytes:
        raise Stopped("class bytes limit")
    if size > ratio * packed:
        raise Stopped("expansion ratio")
    # Raw data, attribute slices, decoded text and bounded ZIP buffers.
    budget.scratch = (256 << 10) + 16 * size + 2 * packed
    budget.check()
    if path is None and result.extra + size > allowance:
        raise Stopped("parent bytes limit")
    result.size += size
    if path is not None:
        with open(path, "rb") as stream:
            data = stream.read(size + 1)
    else:
        # Charge before touching the compressed data, including failed reads.
        result.extra += size
        with zf.open(item) as src:
            data = src.read(size + 1)
    if len(data) != size or len(data) < 10:
        raise ValueError("truncated record")
    budget.scratch += 256 * int.from_bytes(data[8:10], "big")
    budget.check()
    return data


def read_archive(zf: Any, launchers: AbstractSet[str], *, extracted: Optional[Mapping[int, str]] = None,
                 limited: bool = False, blocked: bool = False, allowance: Optional[int] = None,
                 ratio: float = 100.0, limits: Optional[Limits] = None,
                 clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """Inspect one open ZIP. The optional paths refer only to parent-created sandbox files."""
    limits = limits or Limits(bytes=java_class.MAX_PACKAGE_BYTES)
    budget = Budget(limits, clock)
    result = _Coverage()
    graph = CallGraph(budget)
    values = Program(graph)
    graph_complete = values_complete = False
    class_complete = False
    graph_report: Dict[str, Any] = {}
    paths = extracted or {}
    remaining = limits.bytes if allowance is None else max(0, allowance)
    current = ""
    try:
        if blocked:
            raise Stopped("unsafe archive")
        items = zf.infolist()
        if len(items) > limits.entries:
            raise Stopped("directory limit")
        records = []
        for item in items:
            budget.check()
            if is_folder(item):
                continue
            name = item.filename.rstrip("/")         # Java finds "a/B.class/" as a/B.class
            if name.lower().endswith(".class"):
                budget.keep(24)
                records.append((name, item))
            else:
                values.resource(name)
        result.total = len(records)
        for i, (name, item) in enumerate(records):
            current = name
            if i >= limits.classes:
                raise Stopped("class count limit")
            if len(name) > 1024:
                raise Stopped("class name limit")
            budget.keep(512 + 12 * len(name))
            key = name.casefold()
            if key in result.names:
                result.damaged("ambiguous class identity", name)
                continue
            result.names.add(key)
            try:
                data = _read(zf, item, paths.get(item.header_offset), result, budget, remaining, ratio)
                details = java_class.ClassCode(reserve=budget.temporary)
                info = java_class.inspect_class(data, check=budget.check, details=details)
                del data
                if class_path(name) != info.name + ".class":
                    result.damaged("class name mismatch", name)
                    continue
                graph.add(info, details)
                values.add(info.name, details)
                del details
            except (Stopped, MemoryError):
                raise
            except Exception:  # ZIP implementations have different CRC and stream exceptions
                result.damaged("unreadable class", name)
                continue
            finally:
                budget.scratch = 0
            result.checked += 1
            result.references.update(info.references)
            result.calls.update(info.calls)
            result.powers.update(info.powers)
            result.simple = info.passive and item.filename == info.name + ".class" and launchers == {name}
        current = ""
        budget.check()
        class_complete = not result.stop and result.checked == result.total
        graph_report = graph.report(launchers, class_complete)
        budget.check()
        graph_complete = class_complete
        graph_report.update(values.report())
        budget.check()
        if graph_report["argument_error"]:
            raise Stopped(graph_report["argument_error"])
        values_complete = graph_complete
        if graph_report["unresolved"]:
            result.simple = False
    except Stopped as stop:
        result.stop = str(stop)
    except MemoryError:
        result.stop = "memory limit"
    if current:
        result.failed_class = label(current.removesuffix(".class"))
    # Of several names the one that is in the file, as far as it was read.
    launcher = min((path for path in launchers if path), key=lambda p: (p.casefold() not in result.names, p), default="")
    return {**result.report(limited), **graph_report, "main_class": label(launcher.removesuffix(".class")),
            "class_complete": class_complete,
            "graph_complete": graph_complete, "values_complete": values_complete}
