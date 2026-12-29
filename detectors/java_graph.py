"""Package-local JVM call graph. No class loading or reflection is performed.

A method reference, a call site and a possible path from a root are
different evidence. We overapproximate dispatch. An unknown path makes
all remaining bodies possible, but never turns them into proven edges.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from typing import AbstractSet, Any, Dict, List, NamedTuple, Optional, Set, Tuple

from . import java_class as jvm
from .java_limits import Budget

Key = Tuple[str, str, str]  # declaring type, method, descriptor
_BOOTSTRAP = "java/lang/invoke/LambdaMetafactory"
_THREAD = "java/lang/Thread"
_RUN = ("run", "()V")
_MAIN = ("main", "([Ljava/lang/String;)V")


def label(value: str) -> str:
    """Only a bounded identifier, never a raw attribute or constant string."""
    return "".join(c if c.isascii() and (c.isalnum() or c in "$_.<>") else "?"
                   for c in value[:140].replace("/", "."))


class Edge(NamedTuple):
    offset: int
    opcode: int
    target: Key


class Method(NamedTuple):
    flags: int
    calls: List[Edge]


def bootstrap(data: jvm.ClassCode) -> List[Tuple[int, Tuple[int, ...]]]:
    tables = [blob for name, blob in data.attributes if name == "BootstrapMethods"]
    if not tables:
        return []
    if len(tables) != 1:
        raise ValueError("duplicate bootstrap table")
    reader = jvm.Cursor(tables[0])
    rows = []
    for _ in range(reader.number()):
        handle = reader.number()
        args = tuple(reader.number() for _ in range(reader.number()))
        rows.append((handle, args))
    reader.finish()
    return rows


def _dynamic(pool: jvm.ConstantPool, index: int, table: List[Tuple[int, Tuple[int, ...]]]) -> Key:
    number = pool.get(index, 18).first
    if number < len(table):
        handle, args = table[number]
        entry = pool.get(handle, 15)
        owner, method, _ = pool.member(pool.get(entry.second, 10, 11))
        if owner == _BOOTSTRAP and method in ("metafactory", "altMetafactory") and len(args) >= 3:
            target = pool.get(args[1], 15)
            return pool.member(pool.get(target.second, 10, 11))
    return ("", "<dynamic>", "")


def _known(target: Key) -> bool:
    """External effects modeled by the reader. This does not rate their safety."""
    owner, name, _ = target
    if owner == "java/lang/Object" and name == "<init>":
        return True
    if owner == "java/io/PrintStream" and name in ("print", "println"):
        return True
    if owner in ("java/lang/String", "java/lang/StringBuilder") and name in (
            "<init>", "append", "concat", "toString"):
        return True
    signs = jvm.capabilities(owner, name)
    return bool(signs and not signs.intersection({
        "reflection", "type inspection", "array access", "code loading", "native", "script"}))


def _priority(kind: str, target: Key) -> int:
    """At equal reachability show invocation before lookup and loading before setup."""
    owner, name, _ = target
    if kind == "reflection":
        return int((owner, name) in {("java/lang/reflect/Method", "invoke"),
                                     ("java/lang/reflect/Constructor", "newInstance")}
                   or (owner.startswith("java/lang/invoke/MethodHandle") and name.startswith("invoke")))
    if kind == "code loading":
        return int(name in ("defineClass", "defineHiddenClass", "loadClass", "findClass"))
    if kind == "file output":
        return int(name != "<init>")
    return 0


class CallGraph:
    def __init__(self, budget: Budget) -> None:
        self.budget = budget
        self.methods: Dict[Key, Method] = {}
        self.parents: Dict[str, Tuple[str, ...]] = {}
        self.children: Dict[str, List[str]] = defaultdict(list)
        self.origins: Dict[str, Tuple[str, Key]] = {}
        self.dispatch: Dict[Key, Tuple[Key, ...]] = {}
        self.problems: Set[str] = set()
        self.known: Set[Key] = set()
        self.roots: List[Key] = []
        self.routes: Counter[str] = Counter()
        self.unknown_sites: Dict[str, Dict[str, Any]] = {}

    def add(self, info: jvm.ClassInfo, data: jvm.ClassCode) -> None:
        pool = data.pool
        if pool is None:
            raise ValueError("missing pool")
        owner = info.name
        if owner in self.parents:
            self.problems.add("multiple class definitions")
        parents = tuple(data.interfaces) + ((data.parent,) if data.parent else ())
        self.budget.keep(1024 + 4 * len(owner) + sum(160 + 4 * len(p) for p in parents))
        self.parents[owner] = parents
        for parent in parents:
            self.children[parent].append(owner)
        for entry in pool.entries:
            if entry.tag in (10, 11):
                ref = pool.member(entry)
                for kind in jvm.capabilities(*ref[:2]):
                    self.origins.setdefault(kind, (owner, ref))
        table = bootstrap(data)
        for body in data.methods:
            key = owner, body.name, body.descriptor
            if key in self.methods:
                self.problems.add("multiple method definitions")
            self.budget.keep(896 + 4 * (len(key[1]) + len(key[2])))
            edges: List[Edge] = []
            for offset, op, index in body.sites:
                if op == 186:
                    target = _dynamic(pool, index, table)
                else:
                    target = pool.member(pool.get(index, 10, 11))
                self.budget.keep(208 + 2 * sum(map(len, target)))
                edges.append(Edge(offset, op, target))
            if key in self.methods:
                # Different runtime versions can select different bodies.
                # Keep the union. The ambiguity itself bars a reduction.
                self.methods[key].calls.extend(edges)
            else:
                self.methods[key] = Method(body.flags, edges)
            if body.name == "<clinit>":
                self.roots.append(key)
                self.routes["initializer"] += 1

    def _ancestors(self, owner: str) -> Set[str]:
        pending = list(self.parents.get(owner, ()))
        seen: Set[str] = set()
        while pending:
            self.budget.edge()
            base = pending.pop()
            if base not in seen:
                seen.add(base)
                pending.extend(self.parents.get(base, ()))
        return seen

    def _virtual(self, target: Key) -> Tuple[Key, ...]:
        if target in self.dispatch:
            return self.dispatch[target]
        owner, name, desc = target
        found: Dict[Key, None] = {}
        # A subclass can implement an interface through an inherited
        # method. Ascend from each concrete receiver independently.
        # Descending from its ancestor would also pull in siblings.
        pending = [owner]
        seen: Set[str] = set()
        while pending:
            self.budget.edge()
            kind = pending.pop()
            if kind in seen:
                continue
            seen.add(kind)
            sources = [kind] if (kind, name, desc) in self.methods else sorted(self._ancestors(kind))
            for source in sources:
                candidate = (source, name, desc)
                method = self.methods.get(candidate)
                if method is not None and not method.flags & (0x400 | 0x008 | 0x002) and candidate not in found:
                    self.budget.keep(176)
                    found[candidate] = None
            pending.extend(self.children.get(kind, ()))
        self.budget.keep(192)
        self.dispatch[target] = tuple(found)
        return self.dispatch[target]

    def implementation(self, edge: Edge) -> Optional[Key]:
        """A single local callee for argument transfer, if dispatch permits it.

        The reachability graph still keeps every target. A lambda factory
        does not call its implementation with the factory's own arguments.
        """
        if edge.opcode in (183, 184) and edge.target in self.methods:
            return edge.target
        if edge.opcode in (182, 185):
            targets = self.dispatch.get(edge.target, ())
            if len(targets) == 1:
                return targets[0]
        return None

    def _unknown(self, caller: Key, edge: Edge, reason: str) -> None:
        self.problems.add(reason)
        # One witness per reason. Repetition must not obscure later dynamic calls.
        if reason not in self.unknown_sites and len(self.unknown_sites) < 8:
            owner, method, _ = edge.target
            self.unknown_sites[reason] = {
                "reason": reason, "class": label(caller[0]), "method": label(caller[1]),
                "target": label(owner) + "." + label(method) if owner else "invokedynamic",
                "offset": edge.offset,
            }

    def _destinations(self, caller: Key, edge: Edge) -> Tuple[Key, ...]:
        owner, name, desc = target = edge.target
        if (name == "start" and (owner == _THREAD or _THREAD in self._ancestors(owner))) or (
                owner.startswith("java/util/concurrent/") and name in ("execute", "submit")):
            self.routes["thread"] += 1
            workers = self._virtual((_THREAD, *_RUN)) + self._virtual(("java/lang/Runnable", *_RUN))
            if name == "submit":
                workers += self._virtual(("java/util/concurrent/Callable", "call", "()Ljava/lang/Object;"))
            if not workers:
                self._unknown(caller, edge, "unresolved thread")
            # Thread.start and executor methods can themselves be overridden.
            return workers + self._virtual(target)
        if edge.opcode == 186:
            self.routes["lambda" if owner else "dynamic"] += 1
            if not owner:
                self._unknown(caller, edge, "unresolved dynamic call")
                return ()
        if edge.opcode in (182, 185, 186):
            targets = self._virtual(target)
            if targets:
                if edge.opcode == 185:
                    self.routes["interface"] += 1
                if edge.opcode == 182 and any(k[0] != owner for k in targets):
                    self.routes["override"] += 1
                return targets
        if target in self.methods:
            self.routes["static" if edge.opcode == 184 else "direct"] += 1
            return (target,)
        if not _known(target):
            kinds = jvm.capabilities(owner, name)
            reason = "unmodeled platform call" if owner.startswith(("java/", "javax/")) else "missing implementation"
            for effect in ("reflection", "code loading", "native", "script"):
                if effect in kinds:
                    reason = effect
                    break
            self._unknown(caller, edge, reason)
        return ()

    def _walk(self, launchers: AbstractSet[str], complete: bool) -> None:
        if not complete:
            self.problems.add("incomplete class inspection")
        entry = False
        for path in sorted(launchers):
            key = (path.removesuffix(".class"), *_MAIN)
            if key in self.methods and self.methods[key].flags & 9 == 9:
                entry = True
                self.roots.append(key)
            elif path:
                self.problems.add("missing entry point")
        if self.methods and not entry:
            self.problems.add("external entry possible")
        self.known.update(self.roots)
        pending = deque(self.roots)
        while pending:
            self.budget.check()
            key = pending.popleft()
            method = self.methods[key]
            if method.flags & (0x100 | 0x400):
                self.problems.add("native or abstract body")
            for edge in method.calls:
                self.budget.edge()
                for next_key in self._destinations(key, edge):
                    self.budget.edge()
                    if next_key not in self.known:
                        self.known.add(next_key)
                        pending.append(next_key)

    def report(self, launchers: AbstractSet[str], complete: bool) -> Dict[str, Any]:
        self._walk(launchers, complete)
        # A finite witness per capability keeps the public result small.
        evidence: Dict[str, Dict[str, Any]] = {}
        ranks: Dict[str, Tuple[int, int]] = {}
        reachable: Set[str] = set()
        for key, method in self.methods.items():
            self.budget.check()
            rank = 3 if key in self.known else (2 if self.problems else 1)
            for edge in method.calls:
                self.budget.edge()
                kinds = jvm.capabilities(*edge.target[:2]) if edge.target[0] else {"dynamic dispatch"}
                for kind in sorted(kinds):
                    if rank > 1:
                        reachable.add(kind)
                    priority = rank, _priority(kind, edge.target)
                    if priority > ranks.get(kind, (0, 0)):
                        ranks[kind] = priority
                        evidence[kind] = {
                            "capability": kind, "level": ("", "instruction", "possible", "reachable")[rank],
                            "class": label(key[0]), "method": label(key[1]),
                            "target": label(edge.target[0]) + "." + label(edge.target[1]) if edge.target[0]
                            else "invokedynamic", "offset": edge.offset,
                        }
        for kind, (owner, target) in self.origins.items():
            evidence.setdefault(kind, {"capability": kind, "level": "reference", "class": label(owner),
                                       "target": label(target[0]) + "." + label(target[1])})
        return {
            "methods": len(self.methods), "reachable_methods": len(self.known),
            "possible_methods": len(self.methods) - len(self.known) if self.problems else 0,
            "reachable": sorted(jvm.related(reachable)), "unresolved": sorted(self.problems),
            "unknown_sites": list(self.unknown_sites.values()),
            "routes": dict(self.routes), "evidence": [evidence[k] for k in sorted(evidence)],
        }
