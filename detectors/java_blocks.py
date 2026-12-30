"""Non-recursive JVM branch layout for conservative constant propagation.

A single forward pass joins agreeing predecessors. A loop header or
exception entry starts with unknown values. We never unroll a loop or
treat one observed branch as the only possible continuation.
"""
from __future__ import annotations

from typing import Dict, List, NamedTuple, Set, Tuple

from . import java_class as jvm
from .java_limits import Budget


class Jump(NamedTuple):
    targets: Tuple[int, ...]
    discard: int
    falls: bool


class Plan(NamedTuple):
    jumps: Dict[int, Jump]
    reset: Set[int]


def _offset(data: bytes) -> int:
    return int.from_bytes(data, "big", signed=True)


def _switch(code: bytes, offset: int, end: int, op: int, budget: Budget) -> Jump:
    start = offset + 1 + (-(offset + 1) % 4)
    targets = [offset + _offset(code[start:start + 4])]
    width = 4 if op == 170 else 8
    # tableswitch has low and high bounds. lookupswitch has a pair
    # count and then interleaves each match key with its displacement.
    for i in range(start + 12, end, width):
        budget.step()
        budget.temporary(80)
        targets.append(offset + _offset(code[i:i + 4]))
    return Jump(tuple(targets), 1, False)


def plan(code: bytes, handlers: bytes, budget: Budget) -> Plan:
    src = jvm.Cursor(code)
    jumps: Dict[int, Jump] = {}
    reset: Set[int] = set()
    budget.temporary(len(code) + 512)
    starts = bytearray(len(code))
    returns = subroutines = False
    while src.at < len(code):
        budget.step()
        start = src.at
        starts[start] = 1
        op = jvm.instruction(src)
        if op in (168, 201):  # jsr and jsr_w in older class versions
            # Return addresses can be shared by several callers. Explore
            # each continuation with unknown values instead of inlining a
            # subroutine or carrying the first caller's locals into it.
            target = start + _offset(code[start + 1:src.at])
            if src.at == len(code):
                raise ValueError("missing subroutine continuation")
            reset.update((src.at, target))
            subroutines = True
            jumps[start] = Jump((target,), 0, False)
        elif op == 169 or (op == 196 and code[start + 1] == 169):
            returns = True
            jumps[start] = Jump((), 0, False)
        elif 153 <= op <= 167 or op in (198, 199, 200):
            target = start + _offset(code[start + 1:src.at])
            falls = op not in (167, 200)
            discard = (2 if 159 <= op <= 166 else 1) if falls else 0
            jumps[start] = Jump((target,), discard, falls)
        elif op in (170, 171):
            jumps[start] = _switch(code, start, src.at, op, budget)
        elif 172 <= op <= 177 or op == 191:
            jumps[start] = Jump((), 0, False)
        else:
            continue
        budget.temporary(320)
    if returns and not subroutines:
        raise ValueError("return without subroutine")
    for offset, jump in jumps.items():
        for dst in jump.targets:
            if not 0 <= dst < len(code) or not starts[dst]:
                raise ValueError("invalid branch target")
            if dst <= offset:
                reset.add(dst)
    table = jvm.Cursor(handlers)
    catch: List[int] = []
    while table.at < len(handlers):
        budget.step()
        begin, end, pc = table.number(), table.number(), table.number()
        table.read(2)
        if not (begin < end <= len(code) and starts[begin] and (end == len(code) or starts[end])
                and pc < len(code) and starts[pc]):
            raise ValueError("invalid exception interval")
        budget.temporary(128)
        catch.append(pc)
    reset.update(catch)
    return Plan(jumps, reset)
