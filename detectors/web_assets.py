"""Recognise gzip copies of already scanned web assets inside an archive.

These copies occur together when a site is prepared for web servers. Require
a page linking a script and a stylesheet, with all three delivered in both
forms in the same folder. The evidence never applies to another program.
"""

from __future__ import annotations

import json
import posixpath
from collections import Counter
from typing import Dict, List, NamedTuple, Optional, Set

from .container_extractor import ArchiveMember, ContainerResult, _plain_path
from .prompt_guard import Attrs, HtmlReader

_CHUNK = 64 * 1024
_MAP_LIMIT = 4 * 1024 * 1024


class _Links(HtmlReader):
    def __init__(self) -> None:
        self.scripts: Set[str] = set()
        self.styles: Set[str] = set()

    def handle_starttag(self, tag: str, attrs: Attrs) -> None:
        fields = dict(attrs)
        if len(fields) != len(attrs):
            return
        if tag == "script":
            self.scripts.add((fields.get("src") or "").lower().removeprefix("./"))
        elif tag == "link" and (fields.get("rel") or "").lower() == "stylesheet":
            self.styles.add((fields.get("href") or "").lower().removeprefix("./"))

    def handle_emptytag(self, tag: str, attrs: Attrs) -> None:
        if tag == "link":
            self.handle_starttag(tag, attrs)


class _Pair(NamedTuple):
    copy: ArchiveMember
    mapped: bool


def _pair(original: ArchiveMember, copy: ArchiveMember, name: str,
          mapping: Optional[ArchiveMember]) -> Optional[_Pair]:
    """Compare to EOF. A browser marker in arbitrary text is insufficient."""
    if not original.path or not copy.path or not original.size or copy.size != original.size:
        return None
    first = tail = b""
    browser = False
    with open(original.path, "rb") as left, open(copy.path, "rb") as right:
        while True:
            chunk = left.read(_CHUNK)
            if chunk != right.read(_CHUNK):
                return None
            if not chunk:
                if left.tell() != original.size:
                    return None
                break
            if name.endswith(".js"):
                if len(first) < 9:
                    first = (first + chunk).lstrip()[:9]
                block = tail + chunk
                browser = browser or b"document." in block or b"window." in block
                tail = block[-1024:]
    mapped = browser and _mapped(name, tail, mapping)
    if name.endswith(".js") and not (mapped or first.startswith((b"window.", b"document."))):
        return None
    return _Pair(copy, mapped)


def _mapped(name: str, tail: bytes, mapping: Optional[ArchiveMember]) -> bool:
    """A lazy chunk can be absent from the HTML. Bind its own map in both directions."""
    if not mapping or not mapping.path or mapping.size > _MAP_LIMIT:
        return False
    if not tail.rstrip().endswith(b"//# sourceMappingURL=" + name.encode() + b".map"):
        return False
    try:
        with open(mapping.path, "rb") as src:
            raw = src.read(_MAP_LIMIT + 1)
        if len(raw) > _MAP_LIMIT:
            return False
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return False
    return (isinstance(data, dict) and data.get("version") == 3 and data.get("file") == name
            and isinstance(data.get("sources"), list) and bool(data["sources"])
            and isinstance(data.get("mappings"), str) and bool(data["mappings"]))


def _linked(pairs: Dict[str, _Pair], files: Dict[str, ArchiveMember]) -> List[str]:
    """Only plain, sibling URLs count. A comment or a reference to another folder does not."""
    linked: Dict[str, Set[str]] = {}
    for path in pairs:
        page = files[path]
        if not path.endswith((".html", ".htm")) or not page.path or page.size > _CHUNK:
            continue
        with open(page.path, "rb") as src:
            links = _Links()
            links.feed(src.read(_CHUNK).decode("utf-8", "replace"))
        folder = posixpath.dirname(path)
        if not any(s.endswith(".css") and "/" not in s and folder + "/" + s in pairs for s in links.styles):
            continue
        for script in links.scripts:
            target = folder + "/" + script
            if "/" not in script and script.endswith(".js") and target in pairs:
                linked.setdefault(folder, set()).add(script)
    found = []
    for path, pair in pairs.items():
        folder, name = posixpath.split(path)
        if folder in linked and name.endswith(".js") and (name in linked[folder] or pair.mapped):
            found.append(pair.copy.name)
    return found


def web_copies(view: ContainerResult, unflagged: Set[str]) -> List[str]:
    """Use actual stream origins and extracted bytes, never an apparent nesting delimiter."""
    if (view.skipped_members or view.unreadable_members or view.zip_bomb or view.zip_slip
            or not view.packaged_programs or not any(m.gzip_parent for m in view.members)):
        return []
    counts = Counter(_plain_path(m.name) for m in view.members)
    if any(m.encrypted or m.hidden for m in view.members):
        return []
    files = {_plain_path(m.name): m for m in view.members
             if m.extracted and m.path and counts[_plain_path(m.name)] == 1}
    packaged = set(view.packaged_programs)
    visible = set(view.executable_members) - set(view.double_extension_members) - set(view.rtlo_members)
    pairs = {}
    try:
        for copy in files.values():
            parent = _plain_path(copy.gzip_parent)
            if parent.count("!/") != 1 or parent not in files or not parent.endswith(".gz"):
                continue
            path = parent[:-3]
            if path not in files or not path.endswith((".js", ".css", ".htm", ".html")):
                continue
            original = files[path]
            if path.endswith(".js") and (original.name not in packaged or copy.name not in visible
                                         or original.name not in unflagged or copy.name not in unflagged):
                continue
            pair = _pair(original, copy, posixpath.basename(path), files.get(path + ".map"))
            if pair:
                pairs[path] = pair
        return _linked(pairs, files)
    except OSError:
        return []
