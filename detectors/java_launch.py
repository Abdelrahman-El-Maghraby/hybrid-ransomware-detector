"""Which class Java starts when a JAR is opened, by what its manifest says (CR-99).

Read the way the launcher of the JDK reads it, not the way a tidy JAR is built: a class can be
stored as "a/B.class/" or for one version of Java only, an agent, a preloader or a window class
starts before the main class, and all of them may lie in another file. Where the versions of Java
differ, every reading counts. Nothing is loaded or started here.
"""
from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Set

MANIFEST = "META-INF/MANIFEST.MF"
INDEX = "META-INF/INDEX.LIST"            # up to Java 21 it names the other files that hold classes
MAIN_SECTION = 1024 * 1024               # Java knows no limit; the list of a large bundle has 20 KB
MANIFESTS = 8                            # Java takes one of them, and which one depends on its version

_NAMED = re.compile(rb"^(main-class|launcher-agent-class|javafx-application-class|javafx-preloader-class"
                    rb"|class-path|boot-class-path|javafx-class-path):(.*)$", re.IGNORECASE | re.MULTILINE)
_BLANK = bytes(range(33))                # what Java's trim() takes away


class Start(NamedTuple):
    classes: Set[str]                    # "a/B.class"
    elsewhere: bool                      # Java also looks for them in other files


def class_path(name: str) -> str:
    """The class that Java finds in a member with this name, or "": "a/B.class/" and
    "META-INF/versions/9/a/B.class" are found as a/B.class too."""
    name = name.rstrip("/")
    if name.startswith("META-INF/versions/"):
        version, _, path = name[len("META-INF/versions/"):].partition("/")
        name = path if version.isdecimal() else name
    return name if name.endswith(".class") else ""


def started(manifest: bytes) -> Start:
    """The main attributes only: the sections behind them cannot name a class to start."""
    header, end, _ = manifest.replace(b"\r\n", b"\n").replace(b"\r", b"\n").partition(b"\n\n")
    if not end and len(manifest) > MAIN_SECTION:
        raise ValueError("JAR main section exceeds the inspection limit")
    values: Dict[bytes, List[str]] = {}
    for found in _NAMED.finditer(header.replace(b"\n ", b"")):
        values.setdefault(found[1].lower(), []).append(found[2].strip(_BLANK).decode("utf-8", "replace"))
    if b"main-class" not in values:      # then Java starts nothing, whatever else is named
        return Start(set(), False)
    return Start({value.replace(".", "/") + ".class" for name, named in values.items() if name.endswith(b"-class")
                  for value in named if value},
                 any(value for name, named in values.items() if name.endswith(b"-path") for value in named))
