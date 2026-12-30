"""Package-local JVM call graph. No class loading or reflection is performed.

A method reference, a call site and a possible path from a root are
different evidence. We overapproximate dispatch. An unknown path makes
all remaining bodies possible, but never turns them into proven edges.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from typing import AbstractSet, Any, Dict, List, NamedTuple, Optional, Set, Tuple

from . import java_class as jvm
from .java_limits import Budget, Stopped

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
        self.above: Dict[str, Set[str]] = {}
        self.problems: Set[str] = set()
        self.known: Set[Key] = set()
        self.roots: List[Key] = []
        self.routes: Counter[str] = Counter()
        self.unknown_sites: Dict[str, Dict[str, Any]] = {}
        self.same: Dict[str, List[str]] = {}        # classes of one name: Java's version decides which one it takes

    def free(self, owner: str) -> str:
        """The name for the next class. Another one of the same name is read under a name that Java forbids."""
        if owner not in self.parents:
            return owner
        self.problems.add("multiple class definitions")
        same = self.same.setdefault(owner, [owner])
        same.append(f"{owner};{len(same) + 1}")
        return same[-1]

    def copies(self, owner: str) -> List[str]:
        """All classes of this name."""
        same = self.same.get(owner)
        if same is None:
            return [owner]
        self.budget.edge(8 * len(same))
        return same

    def drop(self, owner: str, data: jvm.ClassCode) -> None:
        """Take back the last class, which was added in part."""
        for parent in self.parents.pop(owner, ()):
            if self.children[parent][-1:] == [owner]:
                self.children[parent].pop()
        for body in data.methods:
            self.methods.pop((owner, body.name, body.descriptor), None)
        while self.roots and self.roots[-1][0] == owner:
            self.roots.pop()

    def add(self, info: jvm.ClassInfo, data: jvm.ClassCode) -> None:
        pool = data.pool
        if pool is None:
            raise ValueError("missing pool")
        owner, name = info.name, info.name.partition(";")[0]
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
                    if name != owner and target[0] == name:
                        target = (owner, *target[1:])          # it calls itself, not the first of that name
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

    def ancestors(self, owner: str) -> Set[str]:
        if owner in self.above:
            return self.above[owner]
        pending = list(self.parents.get(owner, ()))
        seen: Set[str] = set()
        while pending:
            self.budget.edge()
            base = pending.pop()
            if base not in seen:
                seen.add(base)
                pending.extend(self.parents.get(base, ()))
        if len(seen) <= 64:                                    # asked for at every call of an inherited method
            self.budget.keep(128 + 64 * len(seen))
            self.above[owner] = seen
        return seen

    def resolve(self, target: Key) -> Optional[Key]:
        """The method itself, or the one that its class inherits."""
        if target in self.methods:
            return target
        if target[0] not in self.parents:
            return None
        return next((key for base in sorted(self.ancestors(target[0]))
                     if (key := (base, *target[1:])) in self.methods), None)

    def field(self, name: Key) -> Key:
        """A field can be named after any class that inherits it: here it is always the topmost one of the package."""
        owner = name[0]
        for _ in range(16):
            if not self.parents.get(owner) or self.parents[owner][-1] not in self.parents:
                break
            owner = self.parents[owner][-1]
        return owner, name[1], name[2]

    def outside(self, target: Key) -> Key:
        """What a class inherits from Java is called under the name of the class itself. Returns the method of Java."""
        if target[0] not in self.parents:
            return target
        for owner in self.copies(target[0]):
            if not self.resolve((owner, *target[1:])):
                for base in sorted(self.ancestors(owner)):
                    if base not in self.parents and jvm.capabilities(base, target[1]):
                        return (base, *target[1:])
        return target

    def virtual(self, target: Key) -> Tuple[Key, ...]:
        """Every method of the package that a call of this one can end in."""
        if target in self.dispatch:
            return self.dispatch[target]
        owner, name, desc = target
        own = self.methods.get(target)
        if own is not None and own.flags & 0x00A == 0x002:     # nobody can replace a private one
            return (target,)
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
            sources = [kind] if (kind, name, desc) in self.methods else sorted(self.ancestors(kind))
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
        target = edge.target
        if edge.opcode in (183, 184):
            return self.resolve(target)
        if edge.opcode in (182, 185):
            own = self.methods.get(target)
            targets = (target,) if own is not None and own.flags & 0x00A == 0x002 else self.dispatch.get(target, ())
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
        if (name == "start" and (owner == _THREAD or _THREAD in self.ancestors(owner))) or (
                owner.startswith("java/util/concurrent/") and name in ("execute", "submit")):
            self.routes["thread"] += 1
            workers = self.virtual((_THREAD, *_RUN)) + self.virtual(("java/lang/Runnable", *_RUN))
            if name == "submit":
                workers += self.virtual(("java/util/concurrent/Callable", "call", "()Ljava/lang/Object;"))
            if not workers:
                self._unknown(caller, edge, "unresolved thread")
            # Thread.start and executor methods can themselves be overridden.
            return workers + self.virtual(target)
        if edge.opcode == 186:
            self.routes["lambda" if owner else "dynamic"] += 1
            if not owner:
                self._unknown(caller, edge, "unresolved dynamic call")
                return ()
        if edge.opcode in (182, 185, 186):
            targets = self.virtual(target)
            if targets:
                if edge.opcode == 185:
                    self.routes["interface"] += 1
                if edge.opcode == 182 and any(k[0] != owner for k in targets):
                    self.routes["override"] += 1
                return targets
        inherited = self.resolve(target)
        if inherited is not None:
            self.routes["static" if edge.opcode == 184 else "direct"] += 1
            return (inherited,)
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
        cut = ""
        try:
            self._walk(launchers, complete)
        except Stopped as stop:                                # what was read is judged all the same
            cut = str(stop)
            self.problems.add("incomplete class inspection")
            self.budget.edges = self.budget.limits.edges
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
            "routes": dict(self.routes), "evidence": [evidence[k] for k in sorted(evidence)], "cut": cut,
        }
