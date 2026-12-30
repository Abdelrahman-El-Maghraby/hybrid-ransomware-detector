"""Find a bounded possible path through resource reads, writes and launches.

An edge mask selects methods to inspect. It never establishes a flow.
Each candidate must also pass an operand walk over one connected path.
A branch condition is not assumed true for all runs. Exception entries
and loop iterations give possible paths only. No JVM is involved.
"""
from __future__ import annotations

from collections import deque
from typing import Dict, List, Optional, Set, Tuple

from . import java_blocks
from . import java_class as jvm
from .java_graph import CallGraph, Edge, Key
from .java_limits import Budget

_READ, _WRITE, _USE = 1, 2, 4
_ALL = _READ | _WRITE | _USE
_State = Tuple[int, int]  # byte offset, operations visited


def _role(key: Key) -> int:
    owner, name, _ = key
    if owner in {"java/lang/Class", "java/lang/ClassLoader"} and name in ("getResource", "getResourceAsStream"):
        return _READ
    if (owner == "java/nio/file/Files" and name in ("write", "copy", "writeString")) or (
            owner.startswith("java/io/") and name in ("write", "transferTo")):
        return _WRITE
    if ((owner, name) in {("java/lang/System", "load"), ("java/lang/Runtime", "load"),
                          ("java/lang/Runtime", "exec"), ("java/lang/ProcessBuilder", "start")}
            or owner.startswith("javax/script/") and name == "eval"):
        return _USE
    return 0


def _role_map(graph: CallGraph) -> Dict[Key, int]:
    """Propagate evidence upwards through a finite set of explicit call edges."""
    budget = graph.budget
    present = 0
    for record in graph.methods.values():
        for edge in record.calls:
            budget.edge()
            present |= _role(edge.target)
        if present == _ALL:
            break
    if present != _ALL:
        return {}
    parents: Dict[Key, Set[Key]] = {}
    roles: Dict[Key, int] = {}
    for key, method in graph.methods.items():
        tag = 0
        for edge in method.calls:
            budget.edge()
            tag |= _role(edge.target)
            child = graph.implementation(edge)
            if child is not None:
                if child not in parents:
                    budget.temporary(512)
                budget.temporary(96)
                parents.setdefault(child, set()).add(key)
        if tag:
            budget.temporary(192)
            roles[key] = tag
    work = deque(roles)
    while work:
        child = work.popleft()
        for parent in parents.get(child, set()):
            budget.edge()
            previous = roles.get(parent, 0)
            if roles[child] & ~previous:
                budget.temporary(160)
                roles[parent] = previous | roles[child]
                work.append(parent)
    return roles


def _goal(code: bytes, handlers: bytes, budget: Budget, required: int,
          sites: Dict[int, int]) -> Tuple[Optional[_State], Dict[_State, Optional[_State]]]:
    plan = java_blocks.plan(code, handlers, budget)
    # Starting a separate trace at a handler is conservative. No caller's
    # prior stack or file evidence is carried into it.
    entries = [0]
    table = jvm.Cursor(handlers)
    while table.at < len(handlers):
        table.read(4)
        entries.append(table.number())
        table.read(2)
    prev: Dict[_State, Optional[_State]] = {(0, 0): None}
    todo = deque(prev)
    handlers_left = deque(entries[1:])
    src = jvm.Cursor(code)
    while todo or handlers_left:
        budget.step()
        if not todo:
            # A short catch block lacks the caller's incoming operands.
            # Search from normal entry before trying isolated handlers.
            entry = handlers_left.popleft(), 0
            if entry in prev:
                continue
            prev[entry] = None
            todo.append(entry)
        state = todo.popleft()
        pc, mask = state
        src.at = pc
        op = jvm.instruction(src)
        if op in (168, 169, 201) or (op == 196 and code[pc + 1] == 169):
            continue  # do not bind a caller to a guessed subroutine return
        mask |= sites.get(pc, 0)
        if 172 <= op <= 177 and mask & required == required:
            return state, prev
        jump = plan.jumps.get(pc)
        follow = jump.targets if jump else ()
        if (not jump or jump.falls) and src.at < len(code):
            follow += (src.at,)
        for target in follow:
            budget.edge()
            step = (target, mask)
            if step not in prev:
                budget.temporary(256)
                prev[step] = state
                todo.append(step)
    return None, prev


class Paths:
    def __init__(self, graph: CallGraph):
        self.graph = graph
        self.roles = _role_map(graph)
        self.budget = graph.budget

    def roots(self) -> List[Key]:
        return sorted(k for k, mask in self.roles.items() if mask == _ALL)

    def offsets(self, key: Key, code: bytes, handlers: bytes, calls: Dict[int, Edge]) -> List[int]:
        saved = self.budget.scratch
        sites = {pc: _role(e.target) | self.roles.get(self.graph.implementation(e) or e.target, 0)
                 for pc, e in calls.items()}
        goal, parents = _goal(code, handlers, self.budget, self.roles[key], sites)
        path = []
        while goal is not None:
            path.append(goal[0])
            goal = parents[goal]
        self.budget.scratch = saved
        self.budget.temporary(96 + 48 * len(path))
        path.reverse()
        return path
