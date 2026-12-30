"""Read JVM records directly, within the containing archive's safety limits.

The class pass is independent of general member selection. It streams at
most one class at a time and never creates a path from a class name. Its
coverage describes class bytes only. It cannot certify other resources or
override any container warning. This module does not assign points.

One odd class never keeps the others from being read, and a limit never
drops what was found before it (CR-122).
"""
from __future__ import annotations

import time
import zipfile
from collections import deque
from dataclasses import dataclass, field, replace
from typing import AbstractSet, Any, Callable, Deque, Dict, List, Mapping, Optional, Set, Tuple

from engine.zip_reader import is_folder

from . import java_class, java_order, java_reach
from .java_graph import CallGraph, label
from .java_launch import class_path
from .java_limits import Budget, Stopped
from .java_limits import Limits as Limits
from .java_values import Program

_LONG = 1024                 # characters of a name that is kept
_READING = 0.75              # of the time and the memory; the rest is for the judgement


class _Refused(Exception):
    """This class is over a limit. Smaller ones can still be read."""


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


class _Reader:
    """The classes of one package, as they lie in it or, if they are too many, the important ones first."""

    def __init__(self, zf: Any, paths: Mapping[int, str], budget: Budget, allowance: int, look: int) -> None:
        self.zf = zf
        self.paths = paths
        self.budget = budget
        self.allowance = allowance
        self.look = look
        self.result = _Coverage()
        self.graph = CallGraph(budget)
        self.values = Program(self.graph)
        self.records: List[Tuple[str, Any]] = []
        self.unread: Set[int] = set()        # those that matter, until they are read

    def list(self) -> None:
        items = self.zf.infolist()
        if len(items) > self.budget.limits.entries:
            self.result.stop = "directory limit"
        same: Dict[str, List[int]] = {}
        for item in items[:self.budget.limits.entries]:
            self.budget.check()
            if is_folder(item):
                continue
            name = item.filename.rstrip("/")         # Java finds "a/B.class/" as a/B.class
            if name.lower().endswith(".class"):
                self.budget.keep(24)
                same.setdefault(name, []).append(len(self.records))
                self.records.append((name, item))
            else:
                self.values.resource(name)
        self.result.total = len(self.records)
        for places in same.values():                 # of one name twice Java takes the last
            if len(places) > 1:
                self.result.stop = self.result.stop or "ambiguous class identity"
                self.result.failed_class = label(self.records[places[0]][0].removesuffix(".class"))
                for place, record in zip(places, [self.records[n] for n in reversed(places)]):
                    self.records[place] = record

    def _bytes(self, item: Any) -> bytes:
        """The class, from the copy that the parent unpacked or from the package."""
        size, packed, path = item.file_size, item.compress_size, self.paths.get(item.header_offset)
        if size <= 0 or packed <= 0 or item.flag_bits & 1:       # Java reads a member that is marked as a link
            raise ValueError("unavailable member")
        if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError("unsupported compression")
        if max(size, packed) > java_class.MAX_CLASS_BYTES:
            raise _Refused("class bytes limit")
        if path is not None:
            with open(path, "rb") as stream:
                data = stream.read(size + 1)
        else:
            # Charge before touching the compressed data, including failed reads.
            if self.result.extra + size > self.allowance:
                raise _Refused("parent bytes limit")
            self.result.extra += size
            with self.zf.open(item) as src:
                data = src.read(size + 1)
        if len(data) != size or len(data) < 10:
            raise ValueError("truncated record")
        return data

    def _glance(self, n: int) -> bytes:
        """Its bytes only to search them, which is counted apart."""
        self.budget.check()
        allowed, before = self.allowance, self.result.extra
        self.allowance = before + self.look
        try:
            return self._bytes(self.records[n][1])
        except (Stopped, MemoryError):
            raise
        except Exception:
            return b""
        finally:
            self.look -= self.result.extra - before
            self.allowance = allowed + self.result.extra - before

    def order(self) -> List[int]:
        """All, or those that matter if not all of them fit."""
        limits, size = self.budget.limits, sum(max(0, item.file_size) for _, item in self.records)
        everything = list(range(len(self.records)))
        if self.look <= 0 or len(everything) <= limits.classes and size <= min(limits.bytes, self.allowance):
            return everything
        first, taken = java_order.rank([class_path(name).removesuffix(".class") for name, _ in self.records],
                                       self._glance)
        self.unread |= taken
        return first

    def read(self) -> None:
        self.list()
        wanted = deque(self.order())
        linked: Deque[int] = deque()
        rest = deque(range(len(self.records))) if len(wanted) < len(self.records) else deque()
        crowded = bool(rest)
        done: Set[int] = set()
        places = {class_path(name): n for n, (name, _) in enumerate(self.records)} if crowded else {}
        while wanted or linked or rest:
            n = (wanted or linked or rest).popleft()
            if n in done:
                continue
            if len(done) >= self.budget.limits.classes:
                self.result.stop = self.result.stop or "class count limit"
                self.result.failed_class = self.result.failed_class or label(self.records[n][0].removesuffix(".class"))
                break
            done.add(n)
            pool = self._class(n)
            if crowded and pool:
                named = (pool.entries[e.first].text + ".class" for e in pool.entries if e.tag == 7)
                linked.extend(places[name] for name in named if name in places)

    def _class(self, n: int) -> Optional[java_class.ConstantPool]:
        """Read one class into the graph."""
        name, item = self.records[n]
        budget, result = self.budget, self.result
        held, data = budget.retained, b""
        details = java_class.ClassCode(reserve=budget.temporary)
        owner = ""
        try:
            budget.keep(512 + 4 * min(len(name), _LONG))
            size, packed = item.file_size, item.compress_size
            if result.size + size > budget.limits.bytes:
                raise _Refused("class bytes limit")
            # Raw data, code and decoded text, and bounded ZIP buffers.
            budget.temporary((256 << 10) + 4 * max(0, size) + 2 * max(0, packed))
            data = self._bytes(item)
            result.size += size
            budget.temporary(256 * int.from_bytes(data[8:10], "big"))
            info = java_class.inspect_class(data, check=budget.check, details=details)
            own, owner = info.name + ".class", self.graph.free(info.name)
            self.graph.add(replace(info, name=owner), details)
            self.values.add(owner, details)
        except (_Refused, Stopped, MemoryError) as stop:
            self._forget(n, data, owner, details, held)
            if str(stop) == "time limit":
                raise
            result.damaged(str(stop) or "memory limit", name)
            return None
        except Exception:  # ZIP implementations have different CRC and stream exceptions
            self._forget(n, data, owner, details, held)
            result.damaged("unreadable class", name)
            return None
        finally:
            budget.scratch = 0
        self.unread.discard(n)
        if len(name) <= _LONG:
            result.names.add(name.casefold())
        result.references.update(info.references)
        result.calls.update(info.calls)
        result.powers.update(info.powers)
        path = class_path(name)
        if path != own and not path.endswith("/" + own):       # some programs keep their classes in a folder
            result.damaged("class name mismatch", name)
        else:
            result.checked += 1
        result.simple = info.passive and item.filename == own
        return details.pool

    def _forget(self, n: int, data: bytes, owner: str, details: java_class.ClassCode, held: int) -> None:
        """Half of a class in the graph would be worse than none. Whether it mattered, its bytes say, and
        no ordinary class is over the limit for a single one."""
        if owner:
            self.graph.drop(owner, details)
            self.values.drop(owner, details)
        self.budget.retained, self.budget.scratch = held, 0
        if self.records[n][1].file_size > java_class.MAX_CLASS_BYTES or java_order.acts(data or self._glance(n)):
            self.unread.add(n)


def read_archive(zf: Any, launchers: AbstractSet[str], *, extracted: Optional[Mapping[int, str]] = None,
                 limited: bool = False, blocked: bool = False, allowance: Optional[int] = None,
                 look: Optional[int] = None, limits: Optional[Limits] = None,
                 clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """Inspect one open ZIP. The optional paths refer only to parent-created sandbox files.
    `allowance`, `look`: how much may be decompressed to read the classes, and to choose among them."""
    limits = limits or Limits(bytes=java_class.MAX_PACKAGE_BYTES)
    budget = Budget(limits, clock)
    if look is None:
        look = limits.look if allowance is None else 0
    reader = _Reader(zf, extracted or {}, budget, limits.bytes if allowance is None else max(0, allowance), look)
    result, graph = reader.result, reader.graph
    report: Dict[str, Any] = {}
    complete: List[bool] = []
    broken = False

    def attempt(step: Callable[[], Optional[Dict[str, Any]]], needed: bool = True) -> None:
        nonlocal broken
        cut = ""
        try:
            report.update(step() or {})
            cut = report.pop("cut", "")
            budget.check()
        except Stopped as stop:
            cut = cut or str(stop)
        except MemoryError:
            cut = cut or "memory limit"
        except Exception:                     # it must neither end the scan nor pass for a complete reading
            cut, broken = "unexpected error", True
        if needed:
            result.stop = result.stop or cut
            complete.append(not result.stop and result.checked == result.total)

    if blocked:
        result.stop = "unsafe archive"
        complete = [False] * 3
    else:
        budget.share(_READING)
        attempt(reader.read)
        budget.share(1)
        attempt(lambda: graph.report(launchers, complete[0]))
        attempt(reader.values.report)
        attempt(lambda: java_reach.search(reader.values, report.get("flows", [])), needed=False)
        result.stop = result.stop or report.get("argument_error", "")
        complete[2] = complete[2] and not result.stop
        result.simple = result.simple and not report.get("unresolved")
    result.simple = result.simple and launchers == {name for name, _ in reader.records}
    # Of several names the one that is in the file, as far as it was read.
    launcher = min((path for path in launchers if path), key=lambda p: (p.casefold() not in result.names, p), default="")
    # A search that did not even get to know what matters says nothing about code that names a way to start something.
    unread = 0 if blocked else len(reader.unread) + report.pop("untraced", int(bool(result.powers)))
    return {**result.report(limited), **report, "main_class": label(launcher.removesuffix(".class")),
            "class_complete": complete[0], "graph_complete": complete[1], "values_complete": complete[2],
            "unread": unread, "late": budget.late, "partial": bool(unread or budget.late or broken)}
