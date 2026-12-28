"""Bounded symbolic values for JVM method arguments.

Only literals, a small set of pure transformations, and unambiguous
package-local calls are modeled. No target method, class or bootstrap
code is ever run. Unknowns remain visible even if a different call to
the same API has a literal. These facts alone do not establish safety.
"""
from __future__ import annotations

from collections import defaultdict
from typing import AbstractSet, Any, Dict, FrozenSet, List, NamedTuple, Optional, Set, Tuple, Union
from urllib.parse import urlsplit

from . import java_blocks, java_network
from . import java_class as jvm
from .java_flow import Flow, Point, Source, Value
from .java_graph import CallGraph, Edge, Key, bootstrap, label
from .java_limits import Budget
from .java_paths import Paths

_TEXT = 1024
_OPERANDS = 64
_DEPTH = 8
_MAX_SITES = 32
Site = Tuple[Key, int]
Literal = Union[int, str]


class Opaque(Exception):
    """Unsupported data or control flow. The call graph still describes the site."""


class Recipe(NamedTuple):
    descriptor: str
    template: str
    fixed: Tuple[str, ...]


class Body(NamedTuple):
    code: bytes
    handlers: bytes
    literals: Dict[int, Literal]
    recipes: Dict[int, Recipe]


def _signature(desc: str) -> Tuple[int, bool]:
    """Count category-one arguments. Wide intermediates require a different stack."""
    if not desc.startswith("(") or len(desc) > _TEXT:
        raise Opaque
    count, pos = 0, 1
    while pos < len(desc) and desc[pos] != ")":
        start = pos
        while pos < len(desc) and desc[pos] == "[":
            pos += 1
        if pos == len(desc) or count >= _OPERANDS:
            raise Opaque
        if desc[pos] == "L":
            end = desc.find(";", pos)
            if end <= pos + 1:
                raise Opaque
            pos = end + 1
        elif desc[pos] in "BCFISZ" or (pos != start and desc[pos] in "JD"):
            pos += 1
        else:
            raise Opaque
        count += 1
    if pos + 1 >= len(desc) or desc[pos + 1] in "JD":
        raise Opaque
    return count, desc[pos + 1] != "V"


def _combine(parts: List[Optional[str]], budget: Budget) -> Optional[str]:
    if any(v is None for v in parts):
        return None
    size = sum(len(v) for v in parts if v is not None)
    if size > _TEXT:
        return None
    budget.temporary(96 + 4 * size)
    return "".join(v for v in parts if v is not None)


def _concat(recipe: Recipe, args: List[Value], budget: Budget) -> Value:
    parts: List[Optional[str]] = []
    args_it, fixed_it = iter(args), iter(recipe.fixed)
    for char in recipe.template:
        if char == "\x01":
            parts.append(next(args_it).text)
        elif char == "\x02":
            parts.append(next(fixed_it))
        else:
            parts.append(char)
    return Value(_combine(parts, budget))


def _recipe(pool: jvm.ConstantPool, index: int,
            table: List[Tuple[int, Tuple[int, ...]]]) -> Optional[Recipe]:
    dynamic = pool.get(index, 18)
    if dynamic.first >= len(table):
        return None
    handle, args = table[dynamic.first]
    link = pool.get(handle, 15)
    owner, name, _ = pool.member(pool.get(link.second, 10, 11))
    if owner != "java/lang/invoke/StringConcatFactory" or link.first != 6:
        return None
    desc = pool.text(pool.get(dynamic.second, 12).second)
    try:
        size, returns = _signature(desc)
    except Opaque:
        return None
    if not returns or not desc.endswith(")Ljava/lang/String;"):
        return None
    if name == "makeConcat" and not args:
        return Recipe(desc, "\x01" * size, ())
    if name != "makeConcatWithConstants" or not 1 <= len(args) <= _OPERANDS:
        return None
    if any(pool.entries[arg].tag != 8 for arg in args):
        return None
    template, *fixed = (pool.text(pool.get(arg, 8).first) for arg in args)
    if len(template) + sum(map(len, fixed)) > _TEXT:
        return None
    if template.count("\x01") != size or template.count("\x02") != len(fixed):
        return None
    return Recipe(desc, template, tuple(fixed))


def _name(text: str) -> Optional[str]:
    if not 0 < len(text) <= 140 or not text.isascii():
        return None
    return text if all(c.isalnum() or c in "$._-" for c in text) else None


def _display(kind: str, value: Value) -> Optional[str]:
    """Show an origin, type or short program name. Omit user info, paths and arguments."""
    words = value.words()
    if not words or not words[0] or any(not word.isprintable() for word in words):
        return None
    text = words[0]
    if kind in ("download", "network send") and value.destination:
        return text
    if kind == "download":
        try:
            addr = urlsplit(text)
            host = _name(addr.hostname or "")
            if addr.scheme in ("http", "https") and host:
                port = f":{addr.port}" if addr.port is not None else ""
                return f"{addr.scheme}://{host}{port}"
        except ValueError:
            return None
    if kind in {"native", "process"}:
        if kind == "process" and value.elements is None:
            text = text.strip()
            if text.startswith(("'", '"')):
                text, sep, _ = text[1:].partition(text[0])
                if not sep:
                    return None
            elif text:
                text = text.split(maxsplit=1)[0]
        return _name(text.replace("\\", "/").rsplit("/", 1)[-1])
    if kind in {"code loading", "reflection"}:
        return _name(text.replace("/", "."))
    return None


def _argument(target: Key, receiver: Value, args: List[Value]) -> Value:
    owner, name, _ = target
    if owner.startswith(("java/net/", "javax/net/")):
        address = java_network.operand(target, receiver, args)
        if address is not None:
            return address
    if owner == "java/lang/ProcessBuilder" and name == "start":
        return receiver
    if owner.startswith(("java/net/", "javax/net/")) and name not in {"send", "sendAsync", "<init>"}:
        return receiver
    if name in ("defineClass", "defineHiddenClass") and len(args) < 2:
        return Value()
    if owner == "java/lang/Class" and name == "forName" and len(args) == 2:
        return args[1]
    return args[0] if args else Value()


def _modeled(target: Key, obj: Value, args: List[Value], budget: Budget) -> Optional[Value]:
    """Only propagate results for the modeled overloads. Every other result is unknown."""
    owner, name, desc = target
    arg = args[0] if args else Value()
    if owner == "java/lang/String" and name == "concat" and len(args) == 1:
        return Value(_combine([obj.text, arg.text], budget))
    if owner == "java/lang/StringBuilder":
        if name == "<init>":
            obj.text = "" if desc in ("()V", "(I)V") else arg.text
            return obj
        if name == "append" and len(args) == 1:
            obj.text = _combine([obj.text, arg.text], budget)
            return obj
        if name == "toString" and not args:
            return Value(obj.text)
    if owner == "java/lang/ProcessBuilder" and len(args) == 1:
        if name in ("<init>", "command"):
            obj.elements = list(arg.elements) if arg.elements is not None else [arg.text]
            return obj
        if name in ("redirectErrorStream", "redirectError", "redirectInput", "redirectOutput"):
            return obj
    if owner == "java/util/List" and name == "of":
        if len(args) == 1 and arg.elements is not None:
            return Value(elements=list(arg.elements), mutable=True)
        return Value(elements=[item.text for item in args], mutable=True)
    if owner in ("java/net/URI", "java/net/URL"):
        if name == "<init>" and len(args) == 1:
            obj.text = arg.text
            return obj
        if name == "create" and len(args) == 1:
            return Value(arg.text)
        if name in ("openConnection", "toURL") and not args:
            return Value(obj.text)
    if owner == "java/lang/Class" and name == "getName" and not args and obj.text:
        return Value(obj.text.replace("/", "."))
    return None


class Program:
    """Index literal operands with their owner's bytecode, dropping the rest of each pool."""

    def __init__(self, graph: CallGraph):
        self.graph = graph
        self.budget = graph.budget
        self.bodies: Dict[Key, Body] = {}
        self.duplicates: Set[Key] = set()
        self.resources: Dict[str, int] = {}

    def resource(self, path: str) -> None:
        if len(path) <= _TEXT:
            self.budget.keep(160 + 4 * len(path))
            self.resources[path] = self.resources.get(path, 0) + 1

    def add(self, owner: str, record: jvm.ClassCode) -> None:
        pool = record.pool
        if pool is None:
            raise ValueError("missing constants")
        literals: Dict[int, Literal] = {}
        recipes: Dict[int, Recipe] = {}
        table = bootstrap(record)
        for method in record.methods:
            if not method.code or (not method.sites and method.descriptor.endswith(")V")):
                continue
            key = owner, method.name, method.descriptor
            self.budget.keep(352 + len(method.code) + len(method.handlers))
            if key in self.bodies:
                self.duplicates.add(key)
                continue
            for index in method.literals:
                if index in literals:
                    continue
                entry = pool.get(index, 3, 4, 7, 8, 15, 16, 17)
                if entry.tag in (7, 8):
                    value = pool.text(entry.first)
                    if len(value) <= _TEXT:
                        self.budget.keep(192 + 4 * len(value))
                        literals[index] = value
                if entry.tag == 3:
                    self.budget.keep(128)
                    literals[index] = entry.first
            for _, opcode, index in method.sites:
                if opcode == 186 and index not in recipes:
                    recipe = _recipe(pool, index, table)
                    if recipe:
                        self.budget.keep(512 + 4 * (len(recipe.descriptor) + len(recipe.template)) +
                                         sum(128 + 4 * len(v) for v in recipe.fixed))
                        recipes[index] = recipe
            self.bodies[key] = Body(method.code, method.handlers, literals, recipes)

    def report(self) -> Dict[str, Any]:
        return _Analysis(self).report()


class _Observation(NamedTuple):
    shown: Optional[str]
    # Exact argument equality is checked before displaying a summary.
    # Raw operands are never serialized.
    words: Optional[Tuple[str, ...]]


class _Scalar(NamedTuple):
    text: Optional[str]
    number: Optional[int]

    @classmethod
    def capture(cls, value: Value) -> Optional[_Scalar]:
        if (value.mutable or value.path is not None or value.source or value.elements is not None
                or value.mode is not None or value.destination is not None):
            return None
        return cls(value.text, value.number)


_Invocation = Tuple[Key, int, Tuple[_Scalar, ...]]


class _Summary(NamedTuple):
    result: _Scalar
    queried: FrozenSet[Key]
    blocked: FrozenSet[Key]


class _Analysis:
    def __init__(self, program: Program):
        self.program = program
        self.graph = program.graph
        self.budget = program.budget
        self.observed: Dict[Site, _Observation] = {}
        self.active: Set[Key] = set()
        self.summaries: Dict[_Invocation, _Summary] = {}
        self.queries: Set[Key] = set()
        self.layouts: Dict[Key, java_blocks.Plan] = {}
        self.damaged = False
        self.paths: Optional[Paths] = None
        self.flow = Flow(self.graph)
        self.flow.resources = {name for name, count in program.resources.items() if count == 1}

    def _observe(self, key: Key, edge: Edge, receiver: Value, args: List[Value]) -> None:
        for kind in jvm.capabilities(*edge.target[:2]):
            site = key, edge.offset
            value = _argument(edge.target, receiver, args)
            words = value.words()
            shown = _display(kind, value)
            if kind == "process" and not words and value.elements:
                # A fixed executable and dynamic switches are still an
                # unresolved invocation. The program can be named separately.
                shown = _display(kind, Value(elements=[value.elements[0]]))
            operands = tuple(words) if shown and words else None
            previous = self.observed.get(site)
            if previous is None:
                self.budget.keep(512 + sum(96 + 4 * len(word) for word in operands or ()))
            elif previous != (shown, operands):
                if previous.shown != shown:
                    shown = None
                operands = None
            self.observed[site] = _Observation(shown, operands)

    def _context(self, target: Key, given: List[Value]) -> Optional[_Invocation]:
        if self.paths or self.flow.files or self.flow.changes:
            return None
        items = []
        for value in given:
            item = _Scalar.capture(value)
            if item is None:
                return None
            items.append(item)
        return target, len(self.active), tuple(items)

    def layout(self, key: Key, body: Body) -> java_blocks.Plan:
        """A branch layout depends on bytecode, never on operand values."""
        if key not in self.layouts:
            start = self.budget.scratch
            plan = java_blocks.plan(body.code, body.handlers, self.budget)
            cost = self.budget.scratch - start
            self.budget.scratch = start
            self.budget.keep(cost + 192)
            self.layouts[key] = plan
        return self.layouts[key]

    def _include(self, queries: AbstractSet[Key]) -> None:
        for key in queries:
            if len(self.queries) > _OPERANDS:
                break
            self.queries.add(key)

    def _local(self, target: Key, given: List[Value]) -> Value:
        # A completed invocation already recorded all its call sites.
        # Repeat only for a different input or analysis context. Never
        # copy an object, an origin or a file effect between traces.
        context = self._context(target, given)
        previous = self.summaries.get(context) if context else None
        # Only ancestors tested during the earlier walk can change a
        # recursion decision. Include the child's tests in its caller.
        if previous and self.active.intersection(previous.queried) == previous.blocked:
            self._include(previous.queried)
            return Value(*previous.result)
        if not context or previous:
            return self._walk(target, given)
        outer, self.queries = self.queries, set()
        try:
            value = self._walk(target, given)
        finally:
            queries, self.queries = self.queries, outer
            self._include(queries)
        if len(queries) <= _OPERANDS and not self.flow.files and not self.flow.changes:
            result = _Scalar.capture(value)
            if result is not None and context == self._context(target, given):
                cost = 1792 + 96 * len(queries) + sum(192 + 4 * len(v.text or "") for v in (*context[2], result))
                self.budget.keep(cost)
                self.summaries[context] = _Summary(result, frozenset(queries), frozenset(self.active & queries))
        return value

    def _invoke(self, key: Key, edge: Edge, obj: Value, args: List[Value]) -> Value:
        if not self.paths:
            self._observe(key, edge, obj, args)
        target = edge.target
        callee = self.graph.implementation(edge)
        if callee is not None:
            if self.paths and callee not in self.paths.roles:
                return Value()
            if len(self.active) < _DEPTH and len(self.queries) <= _OPERANDS:
                self.queries.add(callee)
            if len(self.active) < _DEPTH and callee not in self.active:
                given = args if edge.opcode == 184 else [obj] + args
                try:
                    return self._local(callee, given)
                except Opaque:
                    pass
        elif target not in self.graph.methods:
            if target[0].startswith(("java/net/", "javax/net/")):
                if java_network.reads_socket(target):
                    return Value(mutable=True, source=Source("network", Point(key, edge)))
                network = java_network.observe(target, obj, args)
                if network is not None:
                    return network
            model = self.flow.observe(key, edge, obj, args)
            if model is None:
                model = _modeled(target, obj, args, self.budget)
            if model is not None:
                return model
        for v in [obj] + args:
            v.escape()
        return Value()

    def _walk(self, key: Key, given: List[Value]) -> Value:
        body = self.program.bodies.get(key)
        if not body or key in self.program.duplicates:
            raise Opaque
        # The frame and its offset index live only for this invocation.
        # Transferred arrays, strings and branch states are still charged
        # until the enclosing trace ends.
        frame_cost = 8192 + 96 * len(self.graph.methods[key].calls)
        self.budget.temporary(frame_cost)
        self.active.add(key)
        try:
            frame = _Frame(self, key, body)
            if self.paths:
                return frame.possible(self.paths, given)
            return frame.evaluate(given)
        except (ValueError, IndexError, StopIteration) as exc:
            self.damaged = True
            raise Opaque from exc
        finally:
            self.active.remove(key)
            self.budget.scratch -= frame_cost

    def _targets(self) -> Tuple[List[Tuple[Key, Edge, str]], Set[Key]]:
        sites: List[Tuple[Key, Edge, str]] = []
        selected: Set[Key] = set()
        parents: Dict[Key, Optional[Key]] = {}
        for key, method in self.graph.methods.items():
            self.budget.check()
            for edge in method.calls:
                self.budget.edge()
                for kind in sorted(jvm.capabilities(*edge.target[:2])):
                    self.budget.keep(320)
                    sites.append((key, edge, kind))
                    selected.add(key)
                child = self.graph.implementation(edge)
                if child:
                    if child in parents:
                        parents[child] = None
                    else:
                        self.budget.keep(144)
                        parents[child] = key
        # Prefer a single static caller to a free parameter. Stop at any
        # alternative caller or ambiguous edge. Do not guess a predecessor.
        roots: Set[Key] = set()
        for key in sorted(selected):
            for _ in range(_DEPTH - 1):
                parent = parents.get(key)
                if parent is None or parent not in self.graph.known:
                    break
                key = parent
            roots.add(key)
        return sites, roots

    def _trace(self, key: Key) -> None:
        self.flow.boundary()
        saved = self.budget.scratch
        try:
            self._walk(key, [])
        except Opaque:
            # Every unvisited site is still included in the unknown totals.
            pass
        finally:
            self.budget.scratch = saved

    def _resources(self) -> List[Dict[str, Any]]:
        if not self.flow.resources or "embedded launch" in self.flow.findings:
            return []
        saved, first = self.budget.scratch, self.flow
        try:
            self.paths = Paths(self.graph)
            self.flow = Flow(self.graph, possible=True)
            self.flow.resources = first.resources
            for key in self.paths.roots():
                self._trace(key)
                if self.flow.findings:
                    break
            return list(self.flow.findings.values())
        finally:
            self.budget.scratch = saved
            self.flow, self.paths = first, None

    def report(self) -> Dict[str, Any]:
        sites, roots = self._targets()
        for key in sorted(roots):
            self._trace(key)
        missed = {key for key, edge, _ in sites if (key, edge.offset) not in self.observed}
        for key in sorted(missed - roots):
            self._trace(key)
        counts: Dict[str, Dict[str, int]] = defaultdict(lambda: {"constant": 0, "unknown": 0})
        examples: Dict[Tuple[str, bool], Dict[str, Any]] = {}
        for key, edge, kind in sites:
            self.budget.edge()
            fact = self.observed.get((key, edge.offset))
            value = fact.shown if fact else None
            resolved = bool(fact and fact.words)
            counts[kind]["constant" if resolved else "unknown"] += 1
            slot = kind, resolved
            if slot in examples and (examples[slot]["level"] == "reachable" or key not in self.graph.known):
                continue
            examples[slot] = {
                "kind": kind, "class": label(key[0]), "method": label(key[1]),
                "offset": edge.offset, "target": label(edge.target[0]) + "." + label(edge.target[1]),
                "resolved": resolved, "value": value, "level": "reachable" if key in self.graph.known
                else "possible" if self.graph.problems else "instruction",
            }
        return {"arguments": dict(counts), "actions": list(examples.values())[:_MAX_SITES],
                "flows": [self.flow.findings[k] for k in sorted(self.flow.findings)],
                "resource_paths": self._resources(),
                "argument_error": "invalid control flow" if self.damaged else ""}


def _literal(item: Value) -> Value:
    return Value() if item.mutable else item


def _agree(a: Value, b: Value) -> Value:
    if (a.mutable or b.mutable or a.text != b.text or a.number != b.number
            or a.source != b.source or a.path != b.path or a.destination != b.destination):
        return Value()
    return a


class _State(NamedTuple):
    stack: List[Value]
    slots: Dict[int, Value]

    def join(self, incoming: _State) -> _State:
        stack = ([_agree(a, b) for a, b in zip(self.stack, incoming.stack)]
                 if len(self.stack) == len(incoming.stack) else [])
        slots = {i: _agree(v, incoming.slots[i]) for i, v in self.slots.items() if i in incoming.slots}
        return _State(stack, slots)


class _Frame:
    """An abstract interpreter with a small operand stack and bounded call depth."""

    def __init__(self, analysis: _Analysis, key: Key, body: Body):
        self.analysis = analysis
        self.key = key
        self.body = body
        self.budget = analysis.budget
        calls = analysis.graph.methods[key].calls
        self.calls = {call.offset: call for call in calls}
        self.src = jvm.Cursor(body.code)
        self.stack: List[Value] = []

    def _call(self, op: int, offset: int) -> None:
        index = self.src.number()
        if op in (185, 186):
            self.src.read(2)
        edge = self.calls.get(offset)
        if edge is None or edge.opcode != op:
            raise Opaque
        recipe = self.body.recipes.get(index) if op == 186 else None
        if op == 186 and not recipe:
            raise Opaque
        size, returns = _signature(recipe.descriptor if recipe else edge.target[2])
        args = [self.stack.pop() for _ in range(size)][::-1]
        if recipe:
            result = _concat(recipe, args, self.budget)
        else:
            obj = Value() if op == 184 else self.stack.pop()
            result = self.analysis._invoke(self.key, edge, obj, args)
        if returns:
            self.stack.append(result)

    def _array(self, op: int) -> None:
        src, stack = self.src, self.stack
        if op == 50:  # aaload
            idx, array = stack.pop().number, stack.pop().elements
            stack.append(Value(array[idx]) if array and idx is not None and 0 <= idx < len(array) else Value())
        elif op == 83:  # aastore
            item, idx, arr = stack.pop().text, stack.pop().number, stack.pop()
            if arr.elements and idx is not None and 0 <= idx < len(arr.elements):
                arr.elements[idx] = item
            else:
                arr.escape()
        elif op in (188, 189):
            src.read(1 if op == 188 else 2)
            size = stack.pop().number
            if size is not None and 0 <= size <= _OPERANDS:
                self.budget.temporary(96 + size * 8)
                stack.append(Value(elements=[None] * size, mutable=True))
            else:
                # The contents need no allocation, but another method
                # can still replace them through an alias.
                stack.append(Value(mutable=True))

    def _operate(self, slots: Dict[int, Value], op: int, offset: int) -> None:
        stack, src = self.stack, self.src
        if op == 0:
            return
        if op == 1:
            stack.append(Value())
        elif 2 <= op <= 8:
            stack.append(Value(number=op - 3))
        elif op in (16, 17):
            stack.append(Value(number=int.from_bytes(src.read(op - 15), "big", signed=True)))
        elif op in (18, 19):
            value = self.body.literals.get(src.number(op - 17))
            stack.append(Value(value) if isinstance(value, str) else Value(number=value))
        elif op in (21, 25) or 26 <= op <= 29 or 42 <= op <= 45:
            slot = src.number(1) if op in (21, 25) else op - (26 if op < 30 else 42)
            stack.append(slots.get(slot, Value()))
        elif op in (54, 58) or 59 <= op <= 62 or 75 <= op <= 78:
            slot = src.number(1) if op in (54, 58) else op - (59 if op < 63 else 75)
            slots[slot] = stack.pop()
        elif op in (50, 83, 188, 189):
            self._array(op)
        elif op == 87:
            stack.pop()
        elif op == 89:
            stack.append(stack[-1])
        elif op in (178, 180):
            src.read(2)
            if op == 180:
                stack.pop()
            stack.append(Value())
        elif 182 <= op <= 186:
            self._call(op, offset)
        elif op == 187:
            src.read(2)
            stack.append(Value(mutable=True))
        elif op == 190:
            items = stack.pop().elements
            stack.append(Value(number=len(items) if items is not None else None))
        elif op == 192:
            src.read(2)
        else:
            raise Opaque

    def _save(self, slots: Dict[int, Value]) -> _State:
        self.budget.temporary(512 + 256 * (len(slots) + len(self.stack)))
        return _State([_literal(item) for item in self.stack],
                      {i: _literal(value) for i, value in slots.items()})

    def possible(self, paths: Paths, given: List[Value]) -> Value:
        slots = dict(enumerate(given))
        path = paths.offsets(self.key, self.body.code, self.body.handlers, self.calls)
        if not path:
            raise Opaque
        if path[0] != 0:
            # A handler starts with an opaque exception, not a caller's arguments.
            self.stack, slots = [Value()], {}
        for pc in path:
            self.budget.step()
            if len(self.stack) > _OPERANDS or len(slots) > _OPERANDS:
                raise Opaque
            self.src.at = pc
            op = self.src.number(1)
            if 172 <= op <= 177:
                return self.stack.pop() if op == 176 else Value()
            if op in (167, 200):
                continue
            if 153 <= op <= 166 or op in (170, 171, 198, 199):
                del self.stack[-2 if 159 <= op <= 166 else -1:]
                continue
            self._operate(slots, op, pc)
        raise Opaque

    def evaluate(self, given: List[Value]) -> Value:
        plan = self.analysis.layout(self.key, self.body)
        pending: Dict[int, _State] = {}
        slots = dict(enumerate(given))
        src = self.src
        result: Optional[Value] = None
        live = True
        while src.at < len(src.data):
            self.budget.step()
            if len(self.stack) > _OPERANDS or len(slots) > _OPERANDS:
                raise Opaque
            offset = src.at
            incoming = pending.pop(offset, None)
            if offset in plan.reset or incoming is not None:
                self.analysis.flow.boundary()
            if offset in plan.reset:
                self.stack, slots, live = [], {}, True
            elif incoming is not None:
                self.stack, slots = incoming.join(self._save(slots)) if live else incoming
                live = True
            op = jvm.instruction(src)
            end = src.at
            if not live:
                continue
            jump = plan.jumps.get(offset)
            if jump is not None:
                if 172 <= op <= 177:
                    returned = self.stack[-1] if op in (172, 176) and self.stack else Value()
                    result = returned if result is None else _agree(result, returned)
                if jump.targets or op == 191:
                    self.analysis.flow.boundary()
                if jump.discard:
                    del self.stack[-jump.discard:]
                for target in jump.targets:
                    if target not in plan.reset:
                        state = self._save(slots)
                        pending[target] = pending[target].join(state) if target in pending else state
                live = jump.falls
                continue
            src.at = offset + 1
            try:
                self._operate(slots, op, offset)
            except (IndexError, Opaque):
                # After an unknown transformation no stack prefix, alias
                # or local can establish a constant. New literals still can.
                self.analysis.flow.boundary()
                for item in given:
                    item.escape()
                self.stack, slots = [], {}
            src.at = end
        return result if result is not None else Value()
