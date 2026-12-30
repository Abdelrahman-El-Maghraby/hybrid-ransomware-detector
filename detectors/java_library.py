"""A Java package that nobody can start by opening it, and whether anything in it can start its files.

Java starts the class that the manifest names. A package that names none is a library: a script or a
native file in it runs only if one of its classes starts it, or a person unpacks it and opens the file.
"""
from __future__ import annotations

from pathlib import PurePosixPath
from typing import AbstractSet, Any, Dict, Mapping, Tuple

# What a class can name in the JDK to start a program or to load, make or hide code. Naming one is
# ordinary; a library that names none of them has no direct way to run a file that it brings along.
_BY_NAME = dict.fromkeys(("defineClass", "defineHiddenClass", "defineHiddenClassWithClassData",
                          "defineAnonymousClass"), "define")
_BY_MEMBER = {
    ("java/lang/Runtime", "exec"): "start",
    ("java/lang/Runtime", "load"): "native", ("java/lang/Runtime", "loadLibrary"): "native",
    ("java/lang/System", "load"): "native", ("java/lang/System", "loadLibrary"): "native",
    ("java/lang/ClassLoader", "<init>"): "define",
    ("java/lang/reflect/Method", "invoke"): "invoke", ("java/lang/Class", "newInstance"): "invoke",
    ("java/lang/reflect/Constructor", "newInstance"): "invoke",
    ("java/io/ObjectInputStream", "<init>"): "object",
}
_BY_OWNER = {
    "java/lang/ProcessBuilder": "start", "java/awt/Desktop": "start", "java/awt/Robot": "robot",
    "java/net/URLClassLoader": "define", "java/security/SecureClassLoader": "define",
    "java/lang/ModuleLayer": "define",
    "java/lang/invoke/MethodHandle": "handle", "java/lang/invoke/MethodHandleProxies": "handle",
    "java/beans/XMLDecoder": "object", "java/beans/Statement": "object", "java/beans/Expression": "object",
    "java/beans/EventHandler": "object", "java/beans/Beans": "object", "java/rmi/MarshalledObject": "object",
    "java/security/SignedObject": "object", "javax/crypto/SealedObject": "object",
}
_BY_PACKAGE: Tuple[Tuple[str, str], ...] = (
    ("java/lang/foreign/", "native"), ("jdk/incubator/foreign/", "native"), ("java/lang/module/", "define"),
    ("java/lang/instrument/", "agent"), ("java/util/spi/", "script"), ("javax/script/", "script"),
    ("javax/tools/", "script"), ("netscape/javascript/", "script"), ("jdk/nashorn/", "script"),
    ("jdk/jshell/", "script"), ("com/sun/tools/", "script"), ("javax/naming/", "remote"), ("java/rmi/", "remote"),
    ("javax/management/loading/", "remote"), ("javax/management/remote/", "remote"),
    ("javax/security/auth/login/", "remote"),
)
# The same as names that a class file must hold for it: all of one group, or a beginning.
NAMED = ([(name,) for name in _BY_NAME] + [*_BY_MEMBER] + [(owner,) for owner in _BY_OWNER],
         [package for package, _ in _BY_PACKAGE])
_LOOKUP = "java/lang/invoke/MethodHandles$Lookup"
_BEANS = frozenset({"createMBean", "instantiate", "invoke"})
_INTERNAL = ("sun/", "com/sun/", "jdk/", "com/apple/")
_PUBLIC = ("com/sun/net/httpserver/", "com/sun/management/", "jdk/net/", "jdk/nio/", "jdk/jfr/")

# Together these are an attack without one dangerous call by itself.
_COMBINED = frozenset({"download and launch", "decoded code loading", "bulk encryption", "persistence"})
_SCRIPTS = frozenset({".js", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".command"})


def power(owner: str, name: str) -> str:
    """The way to run code that this member of a class is, or ""."""
    if name in _BY_NAME:                                   # a class loader calls it on itself
        return _BY_NAME[name]
    if not owner.startswith(("java/", "javax/", "netscape/", *_INTERNAL)):
        return ""
    known = _BY_MEMBER.get((owner, name)) or _BY_OWNER.get(owner)
    if known:
        return "" if name == "isDesktopSupported" else known
    if owner == _LOOKUP:
        return "handle" if name.startswith(("find", "unreflect", "bind")) else ""
    if owner.startswith("javax/management/MBeanServer"):
        return "remote" if name in _BEANS else ""
    if owner.endswith("Exception") or (owner, name) == ("java/rmi/server/UnicastRemoteObject", "exportObject"):
        return ""
    for package, kind in _BY_PACKAGE:
        if owner.startswith(package):
            return kind
    return "internal" if owner.startswith(_INTERNAL) and not owner.startswith(_PUBLIC) else ""


def quiet(java: Mapping[str, Any], archive: Mapping[str, Any], lures: AbstractSet[str] = frozenset()) -> bool:
    """A library that was read to its end and names no way to run code, with only scripts in its
    folders that were scanned without a finding. `archive`: the finished scan of all members."""
    if not java.get("library") or lures or "deep_scanned" not in archive:
        return False
    if java["stop"] or not (java["class_complete"] and java["graph_complete"] and java["values_complete"]):
        return False
    if java["powers"] or java["flows"] or java["resource_paths"] or _COMBINED.intersection(java["references"]):
        return False
    if any(archive.get(k) for k in ("unreadable_members", "encrypted_unreadable", "zip_bomb", "zip_slip")):
        return False
    if not 0 < len(archive["executable_members"]) < 50:    # the report lists no more names than that
        return False
    counted = {_inside(name) for name in archive["executable_members"]}
    if not java["class_count"] and not all(name.lower().endswith(".js") for name in counted):
        return False                                       # the files of a web page need no class, others do
    scanned = [m for m in archive["member_results"] if _inside(m["name"]) in counted]
    return len(scanned) == len(archive["executable_members"]) and all(map(_ordinary, scanned))


def _inside(shown: str) -> str:
    return str(shown).split("!/", 1)[-1]


def _ordinary(member: Dict[str, Any]) -> bool:
    """A script in a folder, read to its end; only the search for hidden orders to an AI may have a limit."""
    path = PurePosixPath(_inside(member["name"]))
    return (path.suffix.lower() in _SCRIPTS and len(path.parts) > 1 and not member["risk_score"]
            and not set(member["incomplete_layers"]) - {"prompt-guard"})
