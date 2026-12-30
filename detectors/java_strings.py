"""What a Java program makes of the texts and numbers that its classes hold.

A text is marked as hidden when no file shows it as such: a name that is cut between two of its letters, spelled
in numbers, decoded, turned around, or cleaned of fillers. Unknown parts are never guessed.
"""
from __future__ import annotations

import operator
from typing import List, Optional

from .java_flow import REMOTE, Value
from .java_graph import Key
from .java_limits import Budget

LONGEST = 1024
_BUILDERS = ("java/lang/StringBuilder", "java/lang/StringBuffer")
_SEPARATORS = {"/", ".", "\\", "$", "_", "-", ":"}
_BYTES = ("([B)V", "([BLjava/lang/String;)V", "([BLjava/nio/charset/Charset;)V")
_TWO = {96: operator.add, 100: operator.sub, 104: operator.mul, 126: operator.and_, 128: operator.or_, 130: operator.xor,
        120: lambda a, b: a << (b & 31), 122: lambda a, b: a >> (b & 31), 124: lambda a, b: (a % 2 ** 32) >> (b & 31)}
_ONE = {116: operator.neg, 145: lambda n: (n + 128) % 256 - 128, 146: lambda n: n % 65536,
        147: lambda n: (n + 32768) % 65536 - 32768}
ARITHMETIC = frozenset({*_ONE, *_TWO})


def calculate(op: int, stack: List[Value]) -> Value:
    """The result of an operation on whole numbers, as wide as Java keeps it."""
    last = stack.pop().number
    if op in _ONE:
        return Value(number=None if last is None else (_ONE[op](last) + 2 ** 31) % 2 ** 32 - 2 ** 31)
    first = stack.pop().number
    if first is None or last is None:
        return Value()
    return Value(number=(_TWO[op](first, last) + 2 ** 31) % 2 ** 32 - 2 ** 31)


def join(parts: List[Value], budget: Budget) -> Value:
    """Texts that are put together. One unknown part makes the result unknown, but not where it comes from."""
    source = next((part.source for part in parts if part.source), None)
    texts = [part.text for part in parts if part.text is not None and part.text != ""]
    size = sum(map(len, texts))
    if size > LONGEST or any(part.text is None for part in parts):
        start = parts[0].path or parts[0].text                     # the beginning of an address says where it leads
        return Value(source=source, path=start if isinstance(start, str) and REMOTE.match(start) else None)
    budget.temporary(96 + 4 * size)
    cut = any(a[-1].isalnum() and b[0].isalnum() for a, b in zip(texts, texts[1:]))
    return Value("".join(texts), hidden=cut or any(part.hidden for part in parts), source=source)


def _character(value: Value) -> Value:
    return Value(None if value.number is None else chr(value.number % 65536))


def _spelled(array: Value, wide: int) -> Value:
    """The text of an array whose every number is known."""
    numbers = [v for v in array.elements or () if isinstance(v, int)]
    if not numbers or len(numbers) != len(array.elements or ()):
        return Value(source=array.source)
    return Value("".join(chr(v % wide) for v in numbers), hidden=True, source=array.source)


def _given(desc: str, arg: Value) -> Value:
    """The text of an argument: characters and their arrays are numbers to Java."""
    if desc.startswith("(C)"):
        return _character(arg)
    return _spelled(arg, 65536) if desc.startswith("([C)") else arg


def _builder(name: str, desc: str, obj: Value, args: List[Value], budget: Budget) -> Optional[Value]:
    if name == "<init>":
        result = Value("") if desc in ("()V", "(I)V") else args[0] if args else Value()
    elif name == "append" and len(args) == 1:
        result = join([obj, _given(desc, args[0])], budget)
    elif name == "reverse":
        result = Value(obj.text and obj.text[::-1], hidden=True, source=obj.source)
    elif name == "toString":
        return Value(obj.text, hidden=obj.hidden, path=obj.path, source=obj.source)
    else:
        return None
    obj.text, obj.hidden, obj.path, obj.source = result.text, result.hidden, result.path, result.source
    return obj


def text_call(target: Key, obj: Value, args: List[Value], budget: Budget) -> Optional[Value]:
    """The result of a method of a text or a builder of texts, or None for one that is not followed."""
    owner, name, desc = target
    if owner in _BUILDERS:
        return _builder(name, desc, obj, args, budget)
    if owner != "java/lang/String":
        return None
    if name == "<init>" and desc in (*_BYTES, "([C)V", "(Ljava/lang/String;)V"):
        result = _spelled(args[0], 256) if desc in _BYTES else _given(desc, args[0])
        obj.text, obj.hidden, obj.source, obj.mutable = result.text, result.hidden, result.source, False
        return obj
    if name in ("valueOf", "copyValueOf") and desc.startswith(("([C)", "(C)")):
        return _given(desc, args[0])
    if name == "concat":
        return join([obj, *args], budget)
    if name in ("toString", "intern", "trim"):
        return Value(obj.text and obj.text.strip() if name == "trim" else obj.text, hidden=obj.hidden, source=obj.source)
    if name in ("getBytes", "toCharArray") and obj.text is not None and len(obj.text) <= LONGEST:
        budget.temporary(96 + 8 * len(obj.text))
        return Value(elements=[ord(c) for c in obj.text], mutable=True)
    if name == "substring" and obj.text is not None and all(v.number is not None and v.number >= 0 for v in args):
        return Value(obj.text[slice(*(v.number for v in [*args, Value(number=LONGEST)][:2]))], hidden=True)
    if name == "replace" and len(args) == 2:
        old, by = (_character(v) if desc.startswith("(CC)") else v for v in args)
        if obj.text is None or not old.text or by.text is None:
            return Value(source=obj.source)
        ordinary = old.text in _SEPARATORS and by.text in _SEPARATORS
        changed = Value(obj.text.replace(old.text, by.text), hidden=obj.hidden or not ordinary, source=obj.source)
        return join([changed], budget)
    return None
