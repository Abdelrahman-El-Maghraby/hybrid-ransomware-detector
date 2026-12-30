"""Connect dangerous actions across a whole package, wherever their parts lie.

java_values follows one order of events from a known start. A plug-in declares no start, and an address can be
set in one class, handed over by a second and used in a third. This search walks every method that matters,
hands the values of a caller to the method that it calls, and keeps fields and files for the whole package.

What it finds can happen. It is not proven that it does, so each finding is called possible. At a join the value
that says more is kept: a harmless one in another branch must not hide it. Nothing is loaded or run.
"""
from __future__ import annotations

import re
import struct
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from . import java_class as jvm
from . import java_network
from .java_flow import AWAY, REMOTE, STARTED, Flow, Identity, Point, Source, Value
from .java_graph import Edge, Key
from .java_limits import Enough, Stopped
from .java_values import (
    _DEPTH,
    Analysis,
    Body,
    Frame,
    Opaque,
    Program,
    Recipe,
    State,
    given,
    signature,
    types,
    width,
)

# An ordinary package unpacks its own native library and loads it, so a packed resource is no reason here.
WANTED = frozenset({"downloaded code loading", "decoded code loading", "hidden Java name", "download and launch",
                    "decoded launch", "remote command", "bulk encryption"})
_ROUNDS = 4
_LEVELS = 7                                   # callers above a method that matters
_PART = 1 / 3                                 # of all steps
_MOST = 8192                                  # methods in one round
_TARGETS = 4                                  # methods that one call can end in
_SETS = re.compile(rb"(?s)(?=[\xb3\xb5](..))")                     # putstatic and putfield, wherever they may begin
_BYTES = ("[B", "[C", "Ljava/io/InputStream;", "Ljava/io/Reader;", "Ljava/io/BufferedReader;",
          "Ljava/nio/ByteBuffer;", "Ljava/nio/channels/ReadableByteChannel;")
_GIVES = ("I", "[B", "[C", "Stream;", "Reader;", "Channel;", "Buffer;", "URL;", "URI;", "HttpRequest;", "String;",
          "CharSequence;")
_HOLDS = ("File;", "Path;", "OutputStream;", "Writer;", "Channel;", "BodyHandler;")
_LOCAL = re.compile(r"(?:localhost|127\.[\d.]+|0\.0\.0\.0|\[?::1\]?)?\Z")
_DECODES = ("decode", "decrypt", "parsebase64", "parsehex")
_PLACES = {("java/io/File", "<init>"), ("java/nio/file/Path", "of"), ("java/nio/file/Paths", "get"),
           ("java/nio/file/Path", "resolve"), ("java/nio/file/Path", "resolveSibling")}
Fact = Union[Key, Identity]


def rank(value: Value) -> int:
    """How much a value says about where it comes from or leads to."""
    if value.source and value.source.kind in AWAY:
        return 4
    if value.source or value.path is not None or value.destination or REMOTE.match(value.text or ""):
        return 3
    if value.text is None and value.number is None and value.elements is None:
        return 0
    return 2 if value.hidden else 1


def either(a: Value, b: Value) -> Value:
    return a if a is b or rank(a) > rank(b) else b


def _merge(a: State, b: State) -> State:
    size = min(len(a.stack), len(b.stack))
    stack = [either(x, y) for x, y in zip(a.stack[len(a.stack) - size:], b.stack[len(b.stack) - size:])]
    slots = dict(a.slots)
    for at, value in b.slots.items():
        slots[at] = either(slots[at], value) if at in slots else value
    return State(stack, slots)


def _remote(value: Value) -> Optional[str]:
    return next((v for v in (value.path, value.text) if isinstance(v, str) and REMOTE.match(v)), None)


def _file(value: Value) -> Optional[Identity]:
    return None if _remote(value) else value.path


def _away(value: Value) -> Optional[Source]:
    return value.source if value.source and value.source.kind in AWAY else None


class _Files(Flow):
    """What the package writes into files, whichever method does it. Of two orders the real one is not known, so
    nothing is forgotten. A file is known by its last name, because its folder is often asked for at run time."""

    def __init__(self, search: Search):
        super().__init__(search.graph, WANTED)
        self.search = search

    def boundary(self) -> None:
        """Another branch or method does not undo what was written."""

    def _forget(self, path: Identity) -> None:
        """See above."""

    @staticmethod
    def _name(path: Identity) -> Identity:
        return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold() if isinstance(path, str) else path

    def _origin(self, path: Optional[Identity]) -> Optional[Source]:
        if path is None:
            return None
        self.search.look(self._name(path))
        return self.files.get(self._name(path))

    def _write(self, point: Point, path: Optional[Identity], source: Optional[Source]) -> None:
        if path is None or not source:
            return
        name = self._name(path)
        before = self.files.get(name)
        if before is None or (source.kind in AWAY and before.kind not in AWAY):
            self.graph.budget.keep(1024)
            self.files[name] = source._replace(via=point)
        if source.kind == "encrypted" and source.item is not None:
            self.changes[source.item] = (path, source._replace(via=point))

    def _change(self, point: Point, original: Optional[Identity]) -> None:
        if original in self.changes:
            self._record("bulk encryption", point, self.changes[original][1])

    def _launch(self, point: Point, command: Value, process: bool) -> None:
        words: List[Identity] = []
        if process:
            if command.source and command.source.kind == "network":
                self._record("remote command", point, command.source)
            texts = [command.text or "", *(v for v in command.elements or () if isinstance(v, str))]
            words = [word.strip("'\"") for text in texts for word in text.split()]
        for place in (command.identity(), *words):
            source = self._origin(place)
            if source and source.kind in STARTED:
                self._record(STARTED[source.kind], point, source)

    def _paths(self, point: Point, obj: Value, args: List[Value]) -> Optional[Value]:
        if point.edge.target[:2] not in _PLACES:
            return super()._paths(point, obj, args)
        made = obj if point.edge.target[1] == "<init>" else Value()
        last = args[-1] if args else Value()
        if last.elements == [] and len(args) > 1:
            last = args[-2]
        names = [last.path, last.text, *reversed([v for v in last.elements or () if isinstance(v, str)])]
        place = next((name for name in names if name), None)
        if place is None:                                          # an unknown name in a known folder
            folder = next((v.identity() for v in (obj, *args) if v is not made and v.identity()), None)
            place = self._fresh() if folder is None else f"{self._name(folder)}?"
        made.path = place
        made.source = made.source or next((v.source for v in args if v.source), None)
        return made

    def observe(self, caller: Key, edge: Edge, obj: Value, args: List[Value]) -> Optional[Value]:
        owner, _, desc = edge.target
        kinds = (f"L{owner};", *types(desc)[0])
        for value, kind in zip((obj, *args), kinds):
            # A file that nobody knows is still the same file when it is started.
            if kind in ("Ljava/io/File;", "Ljava/nio/file/Path;") and value.mutable and value.identity() is None:
                value.path = self._fresh() if edge.target[1] != "<init>" else None
        return super().observe(caller, edge, obj, args)

    def spread(self, point: Point, obj: Value, args: List[Value]) -> Value:
        """A call that is not modeled: its result, its object and its arrays keep where its parts come from."""
        owner, name, desc = point.edge.target
        kinds, back = types(desc)
        parts = [(obj, "")] + [*zip(args, kinds)]
        source = self._fetched(point, parts, back) or next((v.source for v, _ in parts if v.source), None)
        place = next((p for v, _ in parts if (p := _file(v)) is not None), None)
        if place is None:
            place = next((p for v, _ in parts if (p := _remote(v))), None)
        if back == "[B" and not source and name.casefold().startswith(_DECODES):
            source = Source("decoded", point)
        if name == "<init>" or obj.mutable:
            obj.source, obj.path = _away(obj) or source, obj.path if obj.path is not None else place
        for value, kind in zip(args, kinds):
            if kind[0] == "[" and value.mutable:
                value.source = _away(value) or source
        if back in ("V", "Z", "J", "F", "D"):
            return Value()
        return Value(source=source) if len(back) == 1 else Value(mutable=True, source=source, path=place)

    def _fetched(self, point: Point, parts: List[Tuple[Value, str]], back: str) -> Optional[Source]:
        """Where bytes come from that a call hands on. What it puts into a file is written there."""
        given = [(v, k) for v, k in parts if not k or k.endswith(_GIVES)]
        source = next((s for v, _ in given if (s := _away(v))), None)
        held = [(v, k) for v, k in parts if k.endswith(_HOLDS) or not k]
        kind, place = next(((k, p) for v, k in held if (p := _file(v)) is not None and not _away(v)), ("", None))
        owner = point.edge.target[0]
        if not source and not owner.startswith("java/lang/") and any(_remote(v) for v, _ in given):
            if back in _BYTES or kind or owner == "java/net/http/HttpClient":
                source = Source("network", point)
        if source and place is not None:
            self._write(point, place, source)
        return source


class _Loose(Frame):
    """Straight through the code, and once more through every loop."""
    analysis: Search

    def _slot(self, slots: Dict[int, Value], at: int) -> Value:
        return slots.setdefault(at, Value(mutable=True))

    def _field(self, op: int) -> None:
        name = self.analysis.graph.field(self.body.fields[self.src.number()])
        size = width(name[2])
        if op in (179, 181):
            value = self.stack[-size]
            del self.stack[-size - (op == 181):]
            self.analysis.put(name, value)
        else:
            if op == 180:
                self.stack.pop()
            self.stack += [self.analysis.get(name)] + [Value()] * (size - 1)

    def _array(self, op: int) -> None:
        array = self.stack[-2] if op in (50, 51, 52) and len(self.stack) > 1 else None
        super()._array(op)
        if array and (array.source or array.path is not None):
            item = self.stack.pop()
            path = array.path if item.text is None else None
            self.stack.append(Value(item.text, item.number, item.hidden, path=path, source=array.source))

    def _linked(self, edge: Edge, recipe: Recipe, args: List[Value]) -> Value:
        if recipe.template is not None:
            return super()._linked(edge, recipe, args)
        words = [v for arg, size in zip(args, signature(recipe.descriptor)[0]) for v in (arg, Value())[:size]]
        made = self.analysis.enter(edge.target, words)             # it stands for what it gives back
        return Value(mutable=True, source=made.source, path=made.path)

    def _operate(self, slots: Dict[int, Value], op: int, offset: int) -> None:
        mixed = next((v.source for v in self.stack[-2:] if v.source), None) if op == 130 else None
        super()._operate(slots, op, offset)
        if mixed:                                                  # bytes that were read are changed one by one
            kept = mixed if mixed.kind in AWAY else Source("decoded", Point(self.key, Edge(offset, op, ("", "", ""))))
            self.stack[-1] = Value(number=self.stack[-1].number, source=kept)

    def evaluate(self, given: List[Value]) -> Value:
        plan = self.analysis.layout(self.key, self.body)
        pending: Dict[int, State] = {}
        turned: Set[int] = set()
        slots = dict(enumerate(given))
        src, live = self.src, True
        result = Value(mutable=True)
        while src.at < len(src.data):
            self.budget.step()
            offset = src.at
            incoming = pending.pop(offset, None)
            if incoming is not None:
                self.stack, slots = _merge(incoming, State(self.stack, slots)) if live else incoming
            elif not live:
                self.stack = [Value(mutable=True)]                 # the start of a handler
            live = True
            op = jvm.instruction(src)
            end = src.at
            jump = plan.jumps.get(offset)
            if jump is None:
                src.at = offset + 1
                try:
                    self._operate(slots, op, offset)
                except (IndexError, Opaque):
                    self.stack = []
                src.at = end
                continue
            if op == 176 and self.stack:
                result = either(result, self.stack[-1])
            if jump.discard:
                del self.stack[-jump.discard:]
            live = jump.falls
            for target in jump.targets:
                if target > offset:
                    self.budget.copied(len(slots) + len(self.stack), 64)
                    state = State(list(self.stack), dict(slots))
                    pending[target] = _merge(pending[target], state) if target in pending else state
                elif offset not in turned:
                    turned.add(offset)
                    src.at, live = target, True
        return result


class Search(Analysis):
    def __init__(self, program: Program):
        super().__init__(program)
        self.frame = _Loose
        self.reserve = 1
        self.flow: _Files = _Files(self)
        self.fields: Dict[Key, Value] = {}
        self.asked: Dict[Fact, Dict[Key, int]] = defaultdict(dict)     # who looked at it, and what it said then
        self.callers: Dict[Key, Dict[Key, None]] = defaultdict(dict)
        self.memo: Dict[Any, Tuple[Value, List[Tuple[Any, ...]]]] = {}
        self.relevant: Set[Key] = set()
        self.done: Set[Key] = set()
        self.root: Key = ("", "", "")
        self.short = False

    # What holds for the whole package
    def _level(self, fact: Fact) -> int:
        if isinstance(fact, tuple):
            return rank(self.fields[fact]) if fact in self.fields else 0
        found = self.flow.files.get(fact)
        return 0 if found is None else 4 if found.kind in AWAY else 3

    def look(self, fact: Fact) -> None:
        if self.root not in self.asked[fact]:
            self.budget.keep(224)
        self.asked[fact][self.root] = self._level(fact)

    def get(self, name: Key) -> Value:
        self.look(name)
        if name not in self.fields:
            self.budget.keep(512)
            self.fields[name] = Value(mutable=True)
        return self.fields[name]

    def put(self, name: Key, value: Value) -> None:
        if name not in self.fields or rank(value) > rank(self.fields[name]):
            self.budget.keep(512 + 4 * len(value.text or "") + 16 * len(value.elements or ()))
            self.fields[name] = value

    # Calls
    def own(self, edge: Edge) -> Tuple[Key, ...]:
        if edge.target[0] not in self.graph.parents:
            return ()
        found: Dict[Key, None] = {}
        for owner in self.graph.copies(edge.target[0]):
            called = edge._replace(target=(owner, *edge.target[1:]))
            only = self.graph.implementation(called)
            if only:
                found[only] = None
            elif edge.opcode != 184:
                found.update(dict.fromkeys(self.graph.virtual(called.target)[:_TARGETS]))
        return tuple(found)

    def _outside(self, key: Key, edge: Edge, obj: Value, args: List[Value]) -> Optional[Value]:
        if java_network.reads_socket(self.graph.outside(edge.target)):
            if _LOCAL.match(obj.destination.host if obj.destination else ""):
                return Value(mutable=True)                         # programs also talk to their own parts
        return super()._outside(key, edge, obj, args)

    def invoke(self, key: Key, edge: Edge, obj: Value, args: List[Value]) -> Value:
        targets = self.own(edge)
        if not targets and edge.target not in self.graph.methods:
            model = self._outside(key, edge, obj, args)
            edge = edge._replace(target=self.graph.outside(edge.target))
            return self.flow.spread(Point(key, edge), obj, args) if model is None else model
        words, result = given(edge, obj, args), Value(mutable=True)
        known = any(rank(word) >= 3 for word in words) or types(edge.target[2])[1].startswith(("Ljava/", "["))
        for target in targets:
            if known or target in self.relevant:
                result = either(result, self.enter(target, words))
        return result

    @staticmethod
    def _state(value: Value) -> Tuple[Any, ...]:
        elements = None if value.elements is None else tuple(value.elements)
        return (value.text, value.number, value.hidden, elements, value.mutable, value.path, value.source,
                value.mode, value.destination)

    def enter(self, target: Key, words: List[Value]) -> Value:
        """Walk an own method with these arguments. The same ones have the same effect."""
        if target not in self.program.bodies or target in self.active or len(self.active) >= _DEPTH:
            return Value(mutable=True)
        call = target, tuple(map(self._state, words))
        if call in self.memo:
            result, after = self.memo[call]
            for word, state in zip(words, after):
                if word.mutable:
                    (word.text, word.number, word.hidden, elements, _, word.path, word.source, word.mode,
                     word.destination) = state
                    word.elements = None if elements is None else list(elements)
            return result
        budget = self.budget
        floor = budget.floor
        budget.floor = budget.steps - (budget.steps - floor) // 2      # what it calls must not use up its share
        try:
            result = self._walk(target, words)
        except (Opaque, Enough) as end:
            self.short = self.short or isinstance(end, Enough)
            result = Value(mutable=True)
        finally:
            budget.floor = floor
        budget.keep(768 + 256 * len(words))
        self.memo[call] = result, [self._state(word) for word in words]
        return result

    def _trace(self, key: Key, share: int = 0) -> bool:
        self.root, self.short = key, False
        if super()._trace(key, share) and not self.short:
            self.done.add(key)
            return True
        return False

    # Which methods, and in which order
    def _role(self, key: Key, calls: List[Edge]) -> int:
        """0 fetches or decodes something, 1 starts a program or loads code, 2 asks for something by its name."""
        roles = set()
        for edge in calls:
            self.budget.edge()
            for own in self.own(edge):
                self.callers[own][key] = None
            owner, name, _ = self.graph.outside(edge.target)
            signs = jvm.capabilities(owner, name)
            if signs & {"process", "native", "script"} or name.startswith("define") or owner == "java/net/URLClassLoader":
                roles.add(1)
            elif signs & {"download", "decode", "cipher"}:
                roles.add(0)
            elif signs & {"reflection", "code loading"}:
                roles.add(2)
        return 1 if 1 in roles else min(roles, default=3)

    def _addresses(self, body: Body) -> bool:
        return any(bytes((19, at >> 8, at & 255)) in body.code or (at < 256 and bytes((18, at)) in body.code)
                   for at, text in body.literals.items() if isinstance(text, str) and REMOTE.match(text))

    def _above(self, keys: Iterable[Key], levels: int) -> List[Key]:
        """These methods, then their callers level by level, short ones first."""
        order = dict.fromkeys(key for key in keys if key in self.program.bodies)
        last = list(order)
        for _ in range(levels):
            level = dict.fromkeys(caller for key in last for caller in self.callers.get(key, ()) if caller not in order)
            last = sorted((key for key in level if key in self.program.bodies),
                          key=lambda key: len(self.program.bodies[key].code))
            order.update(dict.fromkeys(last))
        return list(order)[:_MOST]

    def _writers(self, acting: Set[Key]) -> List[Key]:
        """The methods that set a field which these ones use, and of which only its name was seen so far."""
        wanted = {fact for fact, seen in self.asked.items()
                  if isinstance(fact, tuple) and not self._level(fact) and not acting.isdisjoint(seen)}
        places: Dict[int, Set[bytes]] = {}                         # the methods of a class share its table of fields
        found = []
        for key, body in self.program.bodies.items():
            self.budget.edge()
            if id(body.fields) not in places:
                places[id(body.fields)] = {struct.pack(">H", at) for at, name in body.fields.items()
                                           if self.graph.field(name) in wanted}
            if not places[id(body.fields)].isdisjoint(_SETS.findall(body.code)):
                found.append(key)
        return found

    def run(self) -> int:
        """Returns how many of the methods that matter were not walked to the end."""
        roles: Dict[int, List[Key]] = {0: [], 1: [], 2: [], 3: []}
        named: List[Key] = []                                      # they only hold the address of something
        for key, method in self.graph.methods.items():
            self.budget.check()
            body = self.program.bodies.get(key)
            if body:
                role = self._role(key, method.calls)
                (named if role > 1 and self._addresses(body) else roles[role]).append(key)
        acting = [*roles[1], *roles[0]] if roles[1] else []
        try:
            keys = list(dict.fromkeys([*(self._above([*acting, *named], _LEVELS) if acting else ()),
                                       *self._above(roles[2], 1)]))
            self.relevant = set(keys)
            self.reserve = max(1, self.budget.steps - int(_PART * self.budget.limits.steps))
            self.trace(acting)                                     # whether they can be read at all counts most
            for turn in range(_ROUNDS):
                if not keys:
                    break
                self.trace(keys)
                self.memo.clear()
                again = {key: None for fact, seen in self.asked.items() for key, level in seen.items()
                         if self._level(fact) > level}
                setters = self._above(self._writers({*acting, *named, *roles[2]}), 3) if turn == 0 else ()
                keys = [*again, *(key for key in setters if key not in self.done)]
        except Stopped:
            pass
        return sum(key not in self.done for key in acting)


def search(program: Program, found: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Add what only the whole package shows to the findings of java_values."""
    hunt = Search(program)
    left = hunt.run()
    kinds = {item["kind"] for item in found}
    return {"flows": found + [hunt.flow.findings[kind] for kind in sorted(hunt.flow.findings) if kind not in kinds],
            "untraced": left}
