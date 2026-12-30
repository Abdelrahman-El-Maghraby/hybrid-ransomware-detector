"""Bounded symbolic inspection of JVM class records (JVMS chapter 4).

A constant pool can describe actions that are never reached. Report those
references separately from the very small set of method bodies understood
in full. This reader never loads, verifies with a JVM or invokes a class.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, FrozenSet, List, Match, NamedTuple, Optional, Set, Tuple

from .java_library import power

MAX_CLASS_BYTES = 16 * 1024 * 1024       # the largest of 231,764 ordinary classes has 0.7 MB
MAX_PACKAGE_BYTES = 32 * 1024 * 1024
_MAIN = ("main", "([Ljava/lang/String;)V")


@dataclass(frozen=True)
class ClassInfo:
    name: str
    main: bool
    references: FrozenSet[str]
    calls: FrozenSet[str]
    passive: bool
    powers: FrozenSet[str] = frozenset()


class Cursor:
    def __init__(self, raw: bytes, check: Optional[Callable[[], None]] = None):
        self.check = check
        self.data = raw
        self.at = 0

    def read(self, count: int) -> bytes:
        end = self.at + count
        if end > len(self.data):
            raise ValueError("truncated class")
        data = self.data[self.at:end]
        self.at = end
        return data

    def skip(self, count: int) -> None:
        self.at += count
        if self.at > len(self.data):
            raise ValueError("truncated class")

    def number(self, size: int = 2) -> int:
        return int.from_bytes(self.read(size), "big")

    def finish(self) -> None:
        if self.at != len(self.data):
            raise ValueError("unparsed class data")


class _Entry(NamedTuple):
    tag: int
    first: int = 0
    second: int = 0
    text: str = ""


# Up to class version 47 Java takes a letter in more bytes than it needs (is_legal_utf8 in its utf8.cpp).
_LONGER = re.compile(b"[\xc0-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}")


def _shortest(letter: Match[bytes]) -> bytes:
    first, *rest = letter.group()
    value = first & (0x0F if len(rest) == 2 else 0x1F)
    for byte in rest:
        value = value << 6 | byte & 0x3F
    return chr(value).encode("utf-8", "surrogatepass")


def _constant(src: Cursor) -> _Entry:
    tag = src.number(1)
    if tag == 1:
        data = src.read(src.number())
        odd = b"\x00" in data or (not data.isascii() and max(data) >= 0xF0)
        data = data.replace(b"\xc0\x80", b"\x00")
        try:
            return _Entry(tag, odd, text=data.decode("utf-8", "surrogatepass"))
        except UnicodeDecodeError:
            return _Entry(tag, 1, text=_LONGER.sub(_shortest, data).decode("utf-8", "replace"))
    if tag == 3:
        return _Entry(tag, int.from_bytes(src.read(4), "big", signed=True))
    if tag in (4, 5, 6):
        src.read(8 if tag in (5, 6) else 4)
        return _Entry(tag)
    if tag in (7, 8, 16, 19, 20):
        return _Entry(tag, src.number())
    if tag in (9, 10, 11, 12, 17, 18):
        return _Entry(tag, src.number(), src.number())
    if tag == 15:
        return _Entry(tag, src.number(1), src.number())
    raise ValueError("unknown constant")


class ConstantPool:
    def __init__(self, src: Cursor):
        self.check = src.check
        count = src.number()
        if count < 2:
            raise ValueError("invalid constant count")
        self.entries = [_Entry(0)]
        self.odd = False                   # it holds a text that is none
        self.used: Set[int] = set()
        self.powers: Set[str] = set()       # ways to run code (java_library.power)
        while len(self.entries) < count:
            if self.check and len(self.entries) % 256 == 0:
                self.check()
            entry = _constant(src)
            self.entries.append(entry)
            if entry.tag == 1 and entry.first:
                self.odd = True
            if entry.tag in (5, 6):  # Long and double reserve the next slot.
                self.entries.append(_Entry(0))
        if len(self.entries) != count:
            raise ValueError("missing reserved slot")

    def get(self, index: int, *tags: int) -> _Entry:
        if index >= len(self.entries) or self.entries[index].tag not in tags:
            raise ValueError("bad constant reference")
        self.used.add(index)
        return self.entries[index]

    def text(self, index: int) -> str:
        return self.get(index, 1).text

    def owner(self, index: int) -> str:
        return self.text(self.get(index, 7).first)

    def member(self, ref: _Entry) -> Tuple[str, str, str]:
        target = self.get(ref.second, 12)
        return self.owner(ref.first), self.text(target.first), self.text(target.second)

    def evidence(self) -> Set[str]:
        signs: Set[str] = set()
        for i, e in enumerate(self.entries):
            if self.check and i % 256 == 0:
                self.check()
            if e.tag in (7, 8, 16, 19, 20):
                self.text(e.first)
            elif e.tag == 12:
                self.text(e.first)
                self.text(e.second)
            elif e.tag in (9, 10, 11):
                owner, method, _ = self.member(e)
                self.powers.add(power(owner, method))
                if e.tag != 9:
                    signs.update(capabilities(owner, method))
            elif e.tag == 15:
                if not 1 <= e.first <= 9:
                    raise ValueError("unknown handle kind")
                self.get(e.second, 9, 10, 11)
                signs.add("method handle")
            elif e.tag in (17, 18):
                self.get(e.second, 12)
                signs.add("dynamic dispatch")
            elif e.tag == 1 and startup_path(e.text):
                signs.add("startup location")
        # Only accesses made by the subsequent body walk can account for
        # constants in a fully understood launcher.
        self.used.clear()
        self.powers.discard("")
        return signs


def startup_path(value: str) -> bool:
    value = value.lower().replace("\\", "/")
    return any(term in value for term in ("currentversion/run", "start menu/programs/startup",
                                          "/launchagents/", "/launchdaemons/", "/autostart/", "/cron."))


def capabilities(owner: str, method: str) -> Set[str]:
    signs = set()
    if ((owner == "java/lang/Runtime" and method == "exec")
            or (owner == "java/lang/ProcessBuilder" and method in ("start", "startPipeline"))
            or (owner == "java/awt/Desktop" and method in ("open", "browse"))):
        signs.add("process")
    if owner in ("java/net/DatagramSocket", "java/net/MulticastSocket") and method == "send":
        signs.add("network send")
    elif owner.startswith(("java/net/", "javax/net/")) and method in (
            "openStream", "openConnection", "getInputStream", "getContent", "send", "sendAsync"):
        signs.add("download")
    if method in ("defineClass", "defineHiddenClass", "loadClass", "findClass") or owner == "java/net/URLClassLoader":
        signs.add("code loading")
    if owner == "java/lang/reflect/Array":
        signs.add("array access")
    elif (owner == "java/lang/reflect/Modifier"
          or (owner == "java/lang/invoke/MethodHandles" and method in ("lookup", "publicLookup"))
          or (owner == "java/lang/invoke/MethodHandles$Lookup" and method in ("lookupClass", "lookupModes"))):
        signs.add("type inspection")
    elif owner.startswith("java/lang/reflect/") and method in (
            "getName", "getTargetException", "getCause", "getModifiers", "getDeclaringClass",
            "getParameterTypes", "getReturnType", "getType", "getGenericType", "getTypeName",
            "getGenericReturnType", "getGenericParameterTypes", "getExceptionTypes", "isSynthetic",
            "isBridge", "isVarArgs", "isDefault", "isAccessible", "getParameterCount",
            "isAnnotationPresent", "toString", "toGenericString"):
        signs.add("type inspection")
    elif owner.startswith(("java/lang/reflect/", "java/lang/invoke/MethodHandle")) or (
            owner == "java/lang/Class" and method.startswith(("forName", "getDeclared", "getMethod", "newInstance"))):
        signs.add("reflection")
    if owner.startswith("javax/script/") and method in ("eval", "invokeFunction", "invokeMethod", "compile"):
        signs.add("script")
    if owner in ("java/lang/System", "java/lang/Runtime") and method in ("load", "loadLibrary"):
        signs.add("native")
    if owner.startswith("javax/crypto/Cipher"):
        signs.add("cipher")
    if owner in ("java/util/Base64$Decoder", "java/util/zip/Inflater", "java/util/zip/GZIPInputStream"):
        signs.add("decode")
    if owner in ("java/io/File", "java/nio/file/Files") and method in (
            "list", "listFiles", "walk", "walkFileTree", "find", "newDirectoryStream"):
        signs.add("file enumeration")
    if owner == "java/nio/file/Files" and method in ("write", "writeString", "move", "copy", "newOutputStream"):
        signs.add("file output")
    if owner in ("java/io/FileOutputStream", "java/io/FileWriter", "java/io/RandomAccessFile"):
        writes = method.startswith("write") or method in ("append", "setLength")
        creates = method == "<init>" and owner != "java/io/RandomAccessFile"
        signs.add("file output" if writes or creates else "file access")
    if owner == "java/util/prefs/Preferences" and method.startswith("put"):
        signs.add("persistence")
    return signs


def related(signs: Set[str]) -> FrozenSet[str]:
    """Co-occurrence across classes does not establish order or data flow."""
    result = set(signs)
    if {"download", "process"} <= signs:
        result.add("download and launch")
    if "code loading" in signs and signs & {"cipher", "decode"}:
        result.add("decoded code loading")
    if {"file enumeration", "file output", "cipher"} <= signs:
        result.add("bulk encryption")
    if {"file output", "startup location"} <= signs:
        result.add("persistence")
    return frozenset(result)


def _attributes(src: Cursor, pool: ConstantPool) -> List[Tuple[str, bytes]]:
    """Only the content of those that are looked at. The others can be of any size."""
    found = []
    for _ in range(src.number()):
        name, size = pool.text(src.number()), src.number(4)
        if name in _READ:
            found.append((name, src.read(size)))
        else:
            src.skip(size)
            found.append((name, b""))
    return found


def _console(code: bytes, pool: ConstantPool) -> bool:
    # getstatic System.out, ldc string, invokevirtual println(String), return.
    if len(code) != 9 or (code[0], code[3], code[5], code[8]) != (178, 18, 182, 177):
        return False
    field = pool.member(pool.get(int.from_bytes(code[1:3], "big"), 9))
    literal = pool.text(pool.get(code[4], 8).first)
    call = pool.member(pool.get(int.from_bytes(code[6:8], "big"), 10))
    return (field == ("java/lang/System", "out", "Ljava/io/PrintStream;")
            and len(literal) <= 256 and literal.isascii() and literal.isprintable()
            and call == ("java/io/PrintStream", "println", "(Ljava/lang/String;)V"))


_READ = frozenset({"Code", "LineNumberTable", "SourceFile", "BootstrapMethods"})

# JVMS section 6.5. Operand lengths, excluding the opcode itself.
_ONE = frozenset((16, 18, *range(21, 26), *range(54, 59), 169, 188))
_TWO = frozenset((17, 19, 20, 132, *range(153, 169), *range(178, 185), 187, 189, 192, 193, 198, 199))
_FOUR = frozenset((185, 186, 200, 201))
_WIDE = frozenset((*range(21, 26), *range(54, 59), 132, 169))
_NOTED = frozenset((18, 19, 170, 171, 196, *range(182, 187)))     # calls, texts, and what has no fixed length


def _run(known: FrozenSet[int], operands: int) -> bytes:
    return b"[" + b"".join(b"\\x%02x" % op for op in sorted(known - _NOTED)) + b"]" + b"." * operands


# Everything up to the next instruction that is noted. A program of nothing else costs next to nothing so.
_PLAIN = re.compile(b"(?:" + b"|".join((
    _run(frozenset(range(202)) - _ONE - _TWO - _FOUR - {197}, 0) + b"+",
    _run(_ONE, 1), _run(_TWO, 2), _run(frozenset((197,)), 3), _run(_FOUR, 4))) + b")*", re.DOTALL)


def _switch(src: Cursor, op: int) -> None:
    src.read((-src.at) % 4 + 4)  # alignment and default branch
    first = int.from_bytes(src.read(4), "big", signed=True)
    if op == 170:
        high = int.from_bytes(src.read(4), "big", signed=True)
        if high < first:
            raise ValueError("invalid table switch")
        src.read(4 * (high - first + 1))
    else:
        if first < 0:
            raise ValueError("invalid lookup switch")
        src.read(8 * first)


@dataclass
class MethodCode:
    name: str
    descriptor: str
    flags: int
    reserve: Optional[Callable[[int], None]] = None
    code: bytes = b""
    handlers: bytes = b""
    sites: List[Tuple[int, int, int]] = field(default_factory=list)
    literals: Set[int] = field(default_factory=set)

    def site(self, offset: int, opcode: int, index: int) -> None:
        if self.reserve:
            self.reserve(192)
        self.sites.append((offset, opcode, index))


@dataclass
class ClassCode:
    """Temporary per-class index. A package never retains the entire constant pool."""
    reserve: Optional[Callable[[int], None]] = None
    pool: Optional[ConstantPool] = None
    parent: str = ""
    interfaces: List[str] = field(default_factory=list)
    methods: List[MethodCode] = field(default_factory=list)
    attributes: List[Tuple[str, bytes]] = field(default_factory=list)


def instruction(src: Cursor) -> int:
    """Advance over exactly one instruction, including switch padding."""
    op = src.number(1)
    if op > 201:
        raise ValueError("reserved opcode")
    if op in (170, 171):
        _switch(src, op)
    elif op == 196:
        modified = src.number(1)
        if modified not in _WIDE:
            raise ValueError("invalid wide opcode")
        src.read(4 if modified == 132 else 2)
    elif op in _ONE:
        src.read(1)
    elif op in _TWO:
        src.read(2)
    elif op in _FOUR:
        src.read(4)
    elif op == 197:
        src.read(3)
    return op


def _calls(code: bytes, pool: ConstantPool, calls: Set[str], detail: Optional[MethodCode]) -> None:
    """Walk instruction boundaries. A call site does not establish reachability."""
    src = Cursor(code)
    while True:
        src.at = offset = _PLAIN.match(code, src.at).end()      # type: ignore[union-attr]   # it matches nothing too
        if offset == len(code):
            break
        op = instruction(src)
        if 182 <= op <= 186:
            index = int.from_bytes(code[offset + 1:offset + 3], "big")
            if detail is not None:
                detail.site(offset, op, index)
            if op == 186:
                pool.get(index, 18)
                calls.add("dynamic dispatch")
            else:
                target = pool.get(index, 10, 11)
                owner, method, _ = pool.member(target)
                calls.update(capabilities(owner, method))
        elif detail is not None and op in (18, 19):
            operand = int.from_bytes(code[offset + 1:src.at], "big")
            if detail.reserve and operand not in detail.literals:
                detail.reserve(96)
            detail.literals.add(operand)


def _lines(attrs: List[Tuple[str, bytes]], size: int) -> bool:
    if not attrs:
        return True
    if len(attrs) != 1 or attrs[0][0] != "LineNumberTable":
        return False
    src = Cursor(attrs[0][1])
    count = src.number()
    if not 0 < count <= size:
        return False
    for _ in range(count):
        if src.number() >= size:
            return False
        src.read(2)
    src.finish()
    return True


def _body(data: bytes, pool: ConstantPool, calls: Set[str], initializer: bool,
          detail: Optional[MethodCode]) -> bool:
    src = Cursor(data)
    stack, slots = src.number(), src.number()
    length = src.number(4)
    if not 1 <= length <= 65535:
        raise ValueError("invalid code length")
    code = src.read(length)
    _calls(code, pool, calls, detail)
    handlers = src.number()
    exceptions = src.read(8 * handlers)
    if detail is not None:
        detail.code, detail.handlers = code, exceptions
    attrs = _attributes(src, pool)
    src.finish()
    if handlers or slots != 1 or not _lines(attrs, length):
        return False
    if initializer:
        # aload_0, invokespecial Object.<init>(), return.
        if len(code) != 5 or code[:2] != b"\x2a\xb7" or code[-1] != 177 or stack != 1:
            return False
        ref = pool.get(int.from_bytes(code[2:4], "big"), 10)
        return pool.member(ref) == ("java/lang/Object", "<init>", "()V")
    return (stack == 0 and code == b"\xb1") or (stack == 2 and _console(code, pool))


def _methods(src: Cursor, pool: ConstantPool, signs: Set[str], calls: Set[str],
             details: Optional[ClassCode]) -> Tuple[bool, bool]:
    main = initializer = False
    simple = True
    for _ in range(src.number()):
        if pool.check:
            pool.check()
        flags = src.number()
        identity = pool.text(src.number()), pool.text(src.number())
        attrs = _attributes(src, pool)
        detail = None
        if details is not None:
            if details.reserve:
                details.reserve(512)
            detail = MethodCode(identity[0], identity[1], flags, details.reserve)
            details.methods.append(detail)
        if flags & 0x0100:
            signs.add("native")
        init = identity == ("<init>", "()V")
        if identity == _MAIN and (flags & 9) == 9:
            simple &= not main and flags == 9
            main = True
        elif init:
            simple &= not initializer and flags == 1
            initializer = True
        else:
            simple = False
        simple &= len(attrs) == 1
        for name, data in attrs:
            if name == "Code":
                simple &= _body(data, pool, calls, init, detail)
            else:
                simple = False
    return main, main and simple


def _source(attrs: List[Tuple[str, bytes]], pool: ConstantPool) -> bool:
    if not attrs:
        return True
    if len(attrs) != 1 or attrs[0][0] != "SourceFile" or len(attrs[0][1]) != 2:
        return False
    source = pool.text(int.from_bytes(attrs[0][1], "big"))
    return len(source) <= 128 and source.isascii() and source.isprintable()


def inspect_class(raw: bytes, *, check: Optional[Callable[[], None]] = None,
                  details: Optional[ClassCode] = None) -> ClassInfo:
    """Reject structural errors. A successful reference walk alone never earns a lower score."""
    if len(raw) > MAX_CLASS_BYTES:
        raise ValueError("class inspection limit")
    src = Cursor(raw, check)
    if src.read(4) != b"\xca\xfe\xba\xbe":
        raise ValueError("missing class header")
    minor, major = src.number(), src.number()
    pool = ConstantPool(src)
    signs = pool.evidence()
    access = src.number()
    name = pool.owner(src.number())
    parent = src.number()
    base = pool.owner(parent) if parent else ""
    interfaces = src.number()
    for _ in range(interfaces):
        interface = pool.owner(src.number())
        if details is not None:
            details.interfaces.append(interface)
    fields = src.number()
    for _ in range(fields):
        src.number()
        pool.text(src.number())
        pool.text(src.number())
        _attributes(src, pool)
    calls: Set[str] = set()
    main, simple = _methods(src, pool, signs, calls, details)
    attrs = _attributes(src, pool)
    if details is not None:
        details.pool, details.parent, details.attributes = pool, base, attrs
    src.finish()
    passive = (simple and not signs and not pool.odd and access == 33 and minor == 0 and 49 <= major <= 65
               and not interfaces and not fields and _source(attrs, pool) and base == "java/lang/Object"
               and name.isascii() and all(len(part) >= 3 and part.isidentifier() for part in name.split("/"))
               and len(pool.used) == len(pool.entries) - 1)
    return ClassInfo(name, main, related(signs), frozenset(calls), passive, frozenset(pool.powers))
