"""Bounded data provenance for JVM call sites. No passwords, paths or payloads are reported.

Facts refer to a particular value, file identity, and operation in
program order. Co-occurring APIs do not establish a flow. Different
branches, unknown transformations and separate traces do not share
file writes. No code is loaded or executed and no point value is set.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional, Set, Tuple, Union
from urllib.parse import urlsplit

from . import java_class as jvm
from .java_graph import CallGraph, Edge, Key, label

_FILE = "java/io/File"
_FILES = "java/nio/file/Files"
_PATH = "java/nio/file/Path"
_OUTPUT = {"java/io/FileOutputStream", "java/io/FileWriter", "java/io/RandomAccessFile"}
_INPUT = {"java/io/InputStream", "java/io/FileInputStream", "java/io/BufferedInputStream"}
_READER = {"java/io/InputStreamReader", "java/io/BufferedReader", "java/io/BufferedInputStream", "java/util/Scanner"}
AWAY = {"network": "downloaded code loading", "decoded": "decoded code loading"}
_LOADER = "java/net/URLClassLoader"
_MEMBER = {"getMethod", "getDeclaredMethod", "getConstructor", "getDeclaredConstructor"}
_REFLECTION = {("java/lang/reflect/Method", "invoke"), ("java/lang/reflect/Constructor", "newInstance")}
REMOTE = re.compile(r"(?:https?|ftp)://", re.IGNORECASE)
OF_JAVA = re.compile(r"(?:java|javax|jdk|sun|com\.sun)\.[\w.$]+")
Identity = Union[str, int]


class Point(NamedTuple):
    caller: Key
    edge: Edge

    def description(self) -> Dict[str, Any]:
        owner, name, _ = self.edge.target
        return {"class": label(self.caller[0]), "method": label(self.caller[1]),
                "offset": self.edge.offset, "target": label(owner) + "." + label(name)}


class Source(NamedTuple):
    kind: str
    origin: Point
    item: Optional[Identity] = None
    via: Optional[Point] = None


class Destination(NamedTuple):
    host: str
    port: Optional[int] = None


@dataclass(eq=False)
class Value:
    text: Optional[str] = None
    number: Optional[int] = None
    hidden: bool = False                     # no file shows the text as such, see java_strings
    elements: Optional[List[Union[str, int, None]]] = None
    mutable: bool = False
    path: Optional[Identity] = None
    source: Optional[Source] = None
    mode: Optional[int] = None
    destination: Optional[Destination] = None

    def escape(self) -> None:
        if self.mutable:
            self.text = self.number = self.elements = None
            self.hidden = False
            self.path = self.source = self.mode = self.destination = None

    def words(self) -> Optional[List[str]]:
        if self.elements is not None and all(isinstance(v, str) for v in self.elements):
            return [v for v in self.elements if isinstance(v, str)]
        return [self.text] if self.text is not None else None

    def identity(self) -> Optional[Identity]:
        return self.path if self.path is not None else self.text or None

    def store(self, index: Optional[int], item: Value) -> None:
        """Put an item in an array. The array also keeps the origin of an item and the place that it leads to."""
        if self.elements and index is not None and 0 <= index < len(self.elements):
            self.elements[index] = item.text if item.number is None else item.number
        elif self.mutable:                               # nobody knows which one it was
            self.elements = self.text = None
        self.source = item.source or self.source
        self.hidden = self.hidden or item.hidden
        if item.path is not None or REMOTE.match(item.text or ""):
            self.path = item.identity()


def _command(value: Value) -> Tuple[Optional[Identity], bool]:
    words = value.words()
    if not words:
        return value.path, False
    if value.elements is None:
        line = words[0].strip()
        if line.startswith(("'", '"')):
            program, separator, tail = line[1:].partition(line[0])
            if not separator:
                return None, False
            words = [program, *tail.split()]
        else:
            words = line.split()
    if not words:
        return None, False
    base = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    flags = [item.strip("'\"").casefold() for item in words[1:]]
    hidden = any(flag in {"-encodedcommand", "-enc", "-encodedarguments"} or (
        flag in {"-windowstyle", "-w"} and flags[i + 1:i + 2] == ["hidden"])
        for i, flag in enumerate(flags))
    return value.path if value.path is not None else words[0], base in {"powershell", "pwsh"} and hidden


def _decoded(value: Value) -> Optional[List[Union[str, int, None]]]:
    """The bytes of a short text in Base64, given as a text or as an array of its characters."""
    given = value.text or "".join(chr(v % 256) for v in value.elements or () if isinstance(v, int))
    try:
        return [*base64.b64decode(given, validate=True)] if 0 < len(given) <= 1400 else None
    except ValueError:
        return None


# What it means that a file of this origin is started.
STARTED = {"network": "download and launch", "decoded": "decoded launch",
            "embedded": "embedded launch", "resource": "embedded launch"}


class Flow:
    """With `wanted`, only these findings are kept. They can then rest on a guess, and are called possible."""

    def __init__(self, graph: CallGraph, wanted: FrozenSet[str] = frozenset()):
        self.graph = graph
        self.wanted = wanted
        self.possible = bool(wanted)
        self.serial = 0
        self.files: Dict[Identity, Source] = {}
        self.changes: Dict[Identity, Tuple[Identity, Source]] = {}
        self.findings: Dict[str, Dict[str, Any]] = {}
        self.resources: Set[str] = set()

    def boundary(self) -> None:
        self.files.clear()
        self.changes.clear()

    def _origin(self, path: Optional[Identity]) -> Optional[Source]:
        return self.files.get(path) if path is not None else None

    def _forget(self, path: Identity) -> None:
        self.files.pop(path, None)

    def _fresh(self) -> int:
        self.serial += 1
        return self.serial

    def _record(self, kind: str, end: Point, source: Optional[Source] = None) -> None:
        if self.wanted and kind not in self.wanted:
            return
        points = [end]
        if source:
            points.append(source.origin)
            if source.via:
                points.append(source.via)
        reached = all(p.caller in self.graph.known for p in points)
        if kind in self.findings and (not reached or self.findings[kind]["level"] == "reachable"):
            return
        self.graph.budget.keep(4096)
        result = end.description()
        result["kind"] = kind
        result["level"] = ("reachable" if reached and not self.possible
                           else "possible" if self.possible or self.graph.problems else "instruction")
        if source:
            result["source"] = source.origin.description()
            if self.possible and STARTED.get(source.kind) == kind == "embedded launch":
                result["member_identified"] = source.kind == "embedded"
            if source.via:
                result["via"] = source.via.description()
        self.findings[kind] = result

    def _resource(self, point: Point, value: Value) -> Value:
        name = value.text
        if self.possible and not name:
            return Value(mutable=True, source=Source("resource", point))
        if name and not name.startswith("/") and point.edge.target[0] == "java/lang/Class":
            # The declaring class can differ from the receiver class.
            # Relative resource access needs a known receiver.
            return Value()
        if not name or name.removeprefix("/") not in self.resources:
            return Value()
        return Value(mutable=True, source=Source("embedded", point))

    def _write(self, point: Point, path: Optional[Identity], source: Optional[Source]) -> None:
        if path is None:
            self.boundary()
            return
        if isinstance(path, str) and jvm.startup_path(path):
            self._record("persistence", point)
        if not source:
            self._forget(path)
            return
        self.graph.budget.temporary(768)
        saved = source._replace(via=point)
        self.files[path] = saved
        if source.kind == "encrypted" and source.item is not None:
            self.changes[source.item] = (path, saved)

    def _change(self, point: Point, original: Optional[Identity]) -> None:
        if original is None:
            self.boundary()
            return
        change = self.changes.pop(original, None)
        if change:
            output, saved = change
            if self._origin(output) is saved:
                self._record("bulk encryption", point, saved)
        self._forget(original)

    def _launch(self, point: Point, command: Value, process: bool) -> None:
        path, hidden = _command(command) if process else (command.identity(), False)
        if hidden:
            self._record("hidden shell", point)
        if process and command.source and command.source.kind == "network":
            self._record("remote command", point, command.source)
        source = self._origin(path)
        if source and source.kind in STARTED:
            self._record(STARTED[source.kind], point, source)

    def _paths(self, point: Point, obj: Value, args: List[Value]) -> Optional[Value]:
        owner, name, _ = point.edge.target
        arg = args[0] if args else Value()
        if owner in (_FILES, _FILE) and name == "createTempFile":
            return Value(path=self._fresh())
        if owner == _FILE and name == "<init>":
            obj.path = arg.identity() if len(args) == 1 else None
            if self.possible and obj.path is None:
                obj.path = self._fresh()
            return obj
        if owner == _FILE and name in ("getAbsolutePath", "getCanonicalPath"):
            # An object alias is adequate on a possible path. Without
            # the host filesystem it cannot establish path equivalence.
            return Value(path=obj.identity()) if self.possible else Value()
        if owner == _FILE and name in ("exists", "deleteOnExit", "getParentFile"):
            return Value()
        if owner in (_PATH, "java/nio/file/Paths") and name in ("get", "of"):
            if len(args) == 1 or (len(args) == 2 and args[1].elements == []):
                return Value(path=arg.identity())
        if owner in (_PATH, _FILE) and name in ("toString", "getPath", "toFile", "toPath", "toUri", "toURI"):
            path = obj.identity()
            return Value(text=path if isinstance(path, str) else None, path=path, source=obj.source)
        if owner in (_FILE, _FILES) and name in ("walk", "find", "list", "listFiles", "newDirectoryStream"):
            return Value(mutable=True, source=Source("walk", point))
        if obj.source and obj.source.kind == "walk" and owner.startswith("java/util/"):
            if name == "iterator":
                return obj
            if name == "next":
                identity = self._fresh()
                return Value(path=identity, source=obj.source._replace(item=identity))
        if owner == _FILES and name in ("readAllBytes", "newInputStream"):
            path = arg.identity()
            return Value(mutable=True, source=arg.source or self._origin(path))
        if owner in (_FILE, _FILES) and name in ("move", "delete", "deleteIfExists", "renameTo"):
            original = (obj if owner == _FILE else arg).identity()
            saved = self._origin(original)
            self._change(point, original)
            if name in ("move", "renameTo") and args:
                destination = args[0] if owner == _FILE else args[1] if len(args) >= 2 else Value()
                self._write(point, destination.identity(), saved)
                return destination if owner == _FILES else Value()
            return Value()
        return None

    def _streams(self, point: Point, obj: Value, args: List[Value]) -> Optional[Value]:
        owner, name, _ = point.edge.target
        arg = args[0] if args else Value()
        if owner == _FILES and name == "copy" and len(args) >= 2:
            self._write(point, args[1].identity(), arg.source)
            return Value()
        if owner == _FILES and name in ("write", "writeString") and len(args) >= 2:
            self._write(point, arg.identity(), args[1].source)
            return arg
        if owner == _FILES and name == "newOutputStream":
            self._write(point, arg.identity(), None)
            return Value(path=arg.identity(), mutable=True)
        if owner in _OUTPUT and name == "<init>":
            obj.path = arg.identity()
            self._write(point, obj.path, None)
            return obj
        if owner in _OUTPUT | {"java/io/OutputStream", "java/io/Writer"} and name == "write":
            self._write(point, obj.path, arg.source)
            return Value()
        if name == "<init>" and owner in _READER:
            obj.source = arg.source
            return obj
        if owner in _READER and name in ("readLine", "next", "nextLine", "useDelimiter"):
            return Value(source=obj.source)
        if owner in _INPUT and name == "readAllBytes":
            return Value(mutable=True, source=obj.source)
        if owner in _INPUT and name == "read" and args:
            arg.source = obj.source
            return Value()
        if owner in _INPUT and name == "transferTo":
            self._write(point, arg.path, obj.source)
            return Value()
        return None

    def _transform(self, point: Point, obj: Value, args: List[Value]) -> Optional[Value]:
        owner, name, _ = point.edge.target
        arg = args[0] if args else Value()
        if owner == "javax/crypto/Cipher":
            if name == "getInstance":
                return Value(mutable=True)
            if name == "init":
                obj.mode = arg.number
                return Value()
            if name == "doFinal":
                if obj.mode == 2:
                    return Value(mutable=True, source=Source("decoded", point))
                if obj.mode == 1 and arg.source and arg.source.kind == "walk":
                    return Value(mutable=True, source=Source("encrypted", point, arg.source.item))
        if owner == "java/util/Base64$Decoder" and name == "decode":
            return Value(mutable=True, source=Source("decoded", point), elements=_decoded(arg))
        if name in ("defineClass", "defineHiddenClass") and owner.startswith("java/"):
            # The named overload takes the class name before the bytes.
            at = 1 if point.edge.target[2].startswith("(Ljava/lang/String;") else 0
            source = args[at].source if at < len(args) else None
            if source and source.kind in AWAY:
                self._record(AWAY[source.kind], point, source)
            return Value()
        return None

    def _by_name(self, point: Point, obj: Value, args: List[Value]) -> Optional[Value]:
        """Class loaders, and what is asked for by name. A call by reflection is the call itself."""
        owner, name, _ = point.edge.target
        arg = args[0] if args else Value()
        if (owner, name) in (("java/lang/Class", "forName"), ("java/lang/ClassLoader", "loadClass")):
            if arg.hidden and OF_JAVA.fullmatch(arg.text or ""):
                self._record("hidden Java name", point)       # nobody needs to hide what every Java has
            return Value(arg.text)
        if owner == "java/lang/Class" and name in _MEMBER:
            member = arg.text if name.endswith("Method") else "<init>"
            if arg.hidden and member and OF_JAVA.fullmatch((obj.text or "").replace("/", ".")):
                self._record("hidden Java name", point)
            return Value(f"{obj.text}#{member}" if obj.text and member else None)
        if (owner, name) in _REFLECTION:
            owner, _, member = (obj.text or "").replace(".", "/").partition("#")
            if not owner.startswith(("java/lang/", "java/net/", "java/security/")) or "/reflect/" in owner:
                return None                                   # a method that calls itself has no end
            edge = point.edge._replace(target=(owner, member, ""))
            return self.observe(point.caller, edge, arg if name == "invoke" else Value(mutable=True), args[-1:])
        if owner == _LOADER and name in ("<init>", "newInstance", "addURL"):
            if arg.source and arg.source.kind in AWAY or REMOTE.match(str(arg.path or arg.text or "")):
                self._record("downloaded code loading", point)
            else:
                self._launch(point, arg, False)
            return obj if name == "<init>" else Value(mutable=True)
        return None

    def observe(self, caller: Key, edge: Edge, obj: Value, args: List[Value]) -> Optional[Value]:
        point = Point(caller, edge)
        owner, name, desc = edge.target
        arg = args[0] if args else Value()
        if owner in ("java/lang/Class", "java/lang/ClassLoader") and name in ("getResourceAsStream", "getResource"):
            return self._resource(point, arg)
        if owner == "java/net/URL" and name == "toExternalForm" and desc == "()Ljava/lang/String;":
            # Observing the address neither consumes the URL nor transfers
            # the resource's bytes to the returned string.
            return Value()
        if owner.startswith(("java/net/", "javax/net/")) and name in (
                "openStream", "getInputStream", "getContent"):
            if obj.source and obj.source.kind in ("embedded", "resource"):
                return Value(mutable=True, source=obj.source)
            if obj.source and obj.source.kind in AWAY:      # the address itself was fetched or decoded
                return Value(mutable=True, source=Source("network", point))
            try:
                address = urlsplit(str(obj.text or obj.path or arg.text or "")[:1024])
                if address.scheme in {"http", "https", "ftp"} and address.hostname:
                    return Value(mutable=True, source=Source("network", point))
            except ValueError:
                pass
            return Value()
        if (owner, name) in (("java/lang/Runtime", "exec"), ("java/lang/ProcessBuilder", "start")):
            self._launch(point, obj if name == "start" else arg, True)
            return Value()
        if (owner in ("java/lang/System", "java/lang/Runtime") and name == "load"
                or (owner, name) == ("java/awt/Desktop", "open")):
            self._launch(point, arg, False)
            return Value()
        if owner.startswith("javax/script/") and name == "eval" and arg.source:
            if arg.source.kind in ("embedded", "resource"):
                self._record("embedded launch", point, arg.source)
            elif arg.source.kind in AWAY:
                self._record(AWAY[arg.source.kind], point, arg.source)
            return Value()
        found = self._by_name(point, obj, args)
        if found is not None:
            return found
        if owner.startswith(("java/io/", "java/nio/", "java/util/")):
            result = self._paths(point, obj, args) or self._streams(point, obj, args)
            if result is not None:
                return result
        return self._transform(point, obj, args)
