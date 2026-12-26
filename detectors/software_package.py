"""
Which programs of an archive came the way software comes.

That there is a program in an archive says little: a program that needs no installation is
packed like that, and so is every project with a script in it. An attack is most often the
program alone, or a program among somebody's documents. Software brings files that belong to
it (CR-56):

    a licence, with the words of one
    a shortcut or a help file with the name of the program
    three kinds of files that only software needs: settings, code, fonts, what a compiler makes
    for a script of the web its page, its styles, or the list of a Node project

None of this is a proof, and whoever knows it can add a licence. So only the finding "there is a
program in the archive" is left out for them: they are listed, and scanned like every other
member, and what one of them does counts. What no software needs counts in any company: a screen
saver, a disk image, an .hta page, a program with the name of a document.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Dict, Iterable, List, Set, Tuple

from .container_extractor import LURE_EXTENSIONS, ArchiveMember, ContainerResult, _plain_path, windows_name

MAX_READ = 64 * 1024                     # bytes of a licence or of a page
MAX_PAGES = 50                           # pages that are read for the names of their scripts
MAX_FOLDERS = 200                        # at the top of an archive; a program in another one counts
MAX_NAMES = 200                          # of programs, and of shortcuts, that are compared
ENOUGH_KINDS = 3
ENOUGH_NEIGHBOURS = 3                    # compressed files of a web application beside this one
MAX_NEIGHBOURS = 5000                    # files of a folder that are looked at

# Settings, code, what a compiler makes or needs, and what a program shows or speaks. Not here:
# documents and media, which people keep, and .dat or .bin, which can be anything.
_SOFTWARE = frozenset("." + kind for kind in (
    "ini cfg conf config json jsonc xml yml yaml toml properties plist manifest inf cat gpd ppd "
    "c h cc cpp cxx hh hpp hxx cs vb fs java kt kts scala groovy gradle go rs py pyi pyx rb pl pm php swift m mm lua r jl "
    "dart ex exs erl hs ml clj sql ts tsx mts cts jsx mjs cjs vue svelte css scss sass less map wasm asm s inc tcl awk "
    "bash zsh fish psd1 ps1xml cmake mk m4 am in bazel sln csproj vcxproj vbproj fsproj props targets filters ipynb proto "
    "ejs hbs tpl tmpl lock lib a la o so dylib pdb pc pyd pyc class node def nupkg whl typelib gir "
    "ttf otf woff woff2 eot ico icns cur pak asar lng lang mo po pot qm strings nib resx resources res mui tlb xsd xsl xslt "
    "dtd glsl vert frag hlsl fx shader assets unity3d uasset skin desktop service md rst adoc man 1 3 5 7 8").split())
_PROJECT = frozenset({"makefile", "dockerfile", "cmakelists.txt", "requirements.txt", "gemfile", "rakefile", "gradlew"})
_WEB = frozenset(".css .scss .sass .less .map .ts .tsx .jsx .mjs .cjs .vue .svelte .wasm".split())
_WEB_PROJECT = frozenset({"package.json", "manifest.json", "bower.json", "composer.json", "tsconfig.json"})
_PAGES = frozenset({".html", ".htm", ".xhtml"})
_ASSETS = (".js.gz", ".css.gz", ".mjs.gz", ".js.br", ".css.br", ".mjs.br")

# Runnable, and nothing that a package needs: a double click starts it, whatever its icon shows.
_ODD = frozenset(".scr .pif .cpl .xll .hta .wsf .wsh .jse .vbe .scf .vhd .vhdx .iso .img .one".split())
_HELP = frozenset({".lnk", ".chm", ".hlp"})

_LICENCE = re.compile(r"(?<![a-z])(?:un)?(?:licen[cs]es?|copying|copyrights?|notices?|eula|[al]?gpl|ofl|legal|terms)(?![a-z])")
_MANUAL = re.compile(r"(?<![a-z])(?:read[ ._-]?me|change[ ._-]?(?:s|log)|history|manual|help|release[ ._-]?notes"
                     r"|what'?s[ ._-]?new|install|guide|authors|contributing)(?![a-z])")
_NO_PAPER = LURE_EXTENSIONS - {".txt", ".rtf", ".html"}
_LICENCE_WORDS = re.compile(r"\b(?:warrant|copyright|licen[cs]|permission|redistribut|liab|terms|agree|rights reserved)")
_BETWEEN = re.compile(r"[\s\"'`/\\<>=?#&(),;]+")
_LETTERS = re.compile(r"[\W_]+")
_REQUIRE = re.compile(r"""\b(?:const|var|let)\s+[\w{} ,$]{1,100}=\s*require\(\s*['"][\w./@-]+['"]\s*\)""")
_EXPORT = re.compile(r"\b(?:module\.exports|exports\.\w+)\s*=(?!=)")


@dataclass
class _Files:
    """What lies in an archive, or in one of the folders at its top."""
    licence: bool = False
    kinds: Set[str] = field(default_factory=set)
    programs: Set[str] = field(default_factory=set)          # names without their ending, only letters
    helpers: Set[str] = field(default_factory=set)           # the same of shortcuts and help files

    def __or__(self, other: _Files) -> _Files:
        return _Files(self.licence or other.licence, self.kinds | other.kinds,
                      self.programs | other.programs, self.helpers | other.helpers)

    @property
    def software(self) -> bool:
        return self.licence or len(self.kinds) >= ENOUGH_KINDS or any(
            helper.startswith(program) or program.startswith(helper)
            for helper in self.helpers for program in self.programs)


def _split(path: str) -> Tuple[str, str]:
    """A name without its folder, and its ending."""
    name = windows_name(path.rpartition("/")[2])
    return name, posixpath.splitext(name)[1]


def _place(name: str) -> Tuple[str, str]:
    """The archive that a member is in, and its path there. A Mac puts a second file (._a.js) for
    each one into a folder of its own: it belongs where the first one is."""
    level, _, path = _plain_path(name).rpartition("!/")
    path = path[2:] if path.startswith("./") else path
    if path.startswith("__macosx/"):
        folder, slash, last = path[len("__macosx/"):].rpartition("/")
        path = folder + slash + (last[2:] if last.startswith("._") else last)
    return level, path


def _top(path: str) -> str:
    folder, slash, _ = path.partition("/")
    return folder if slash else ""


def _text(member: ArchiveMember) -> str:
    if not member.path:
        return ""
    try:
        with open(member.path, "rb") as fh:
            return fh.read(MAX_READ).replace(b"\0", b"").decode("latin-1").lower()      # UTF-16 as well
    except OSError:
        return ""


class _Archive:
    """One archive, looked at once: it can have a million names."""

    def __init__(self, tops: Iterable[str]) -> None:
        self.locked = self.web = False
        self.all = _Files()
        self.beside = _Files()                               # in no folder
        self.folders = {top: _Files() for top in tops if top}
        self.pages: List[ArchiveMember] = []
        self.companions: Set[str] = set()
        self.modules: Set[str] = set()
        self.empty: Set[str] = set()
        self.scripts_read = 0

    def add(self, path: str, member: ArchiveMember) -> None:
        self.locked = self.locked or member.encrypted
        name, ending = _split(path)
        top = _top(path)
        places = [self.all, self.folders.get(top) if top else self.beside]
        if member.executable:
            if member.extracted and member.path and member.size == 0 and ending in {".pkg", ".ps1", ".tool"}:
                try:
                    if os.path.getsize(member.path) == 0:
                        self.empty.add(path)
                except OSError:
                    pass
            if ending == ".js" and member.extracted and member.size <= MAX_READ and self.scripts_read < MAX_PAGES:
                self.scripts_read += 1
                source = _text(member)
                if _REQUIRE.search(source) and _EXPORT.search(source):
                    self.modules.add(path)
            stem = _LETTERS.sub("", name[:-len(ending)] if ending else name)
            for files in filter(None, places):
                names = files.helpers if ending in _HELP else files.programs
                if len(stem) >= 3 and ending != ".com" and len(names) < MAX_NAMES:
                    names.add(stem)
            return
        if member.extracted and (path.endswith((".app/contents/info.plist", ".app/contents/_codesignature/coderesources"))
                                 or ending in {".bash-completion", ".fish-completion", ".zsh-completion"}):
            self.companions.add(path)
        paper = ending not in _NO_PAPER
        licence = paper and bool(_LICENCE.search(name)) and _is_licence(member)
        kinds = {name} if name in _PROJECT or name in _WEB_PROJECT else set()
        if paper and _MANUAL.search(name):
            kinds.add("manual")                              # readme.md is one kind of file, not two
        elif ending in _SOFTWARE:
            kinds.add(ending)
        for files in filter(None, places):
            files.licence = files.licence or licence
            files.kinds |= kinds
        self.web = self.web or ending in _WEB or name in _WEB_PROJECT
        if ending in _PAGES and len(self.pages) < MAX_PAGES:
            self.pages.append(member)

    def around(self, top: str) -> _Files:
        """The files that a program in this folder can belong to."""
        return self.beside | self.folders[top] if top else self.all

    def belongs(self, path: str) -> bool:
        """These clues apply to one member only. Never excuse another program beside it."""
        if path in self.empty or path in self.modules:
            return True
        folder, slash, name = path.rpartition("/")
        if folder.endswith(".app/contents/macos") and name == folder.split("/")[-3][:-4]:
            contents = folder[:-5]
            return {contents + "info.plist", contents + "_codesignature/coderesources"} <= self.companions
        if name.endswith(".ps1"):
            stem = folder + slash + name[:-4].lstrip("_")
            return all(stem + "." + shell + "-completion" in self.companions for shell in ("bash", "fish", "zsh"))
        return False


def _is_licence(member: ArchiveMember) -> bool:
    """"License.txt" can hold a key, or the password of the next archive."""
    return len({word[:5] for word in _LICENCE_WORDS.findall(_text(member))}) >= 3


def packaged(res: ContainerResult, path: Path) -> List[str]:
    """The programs and scripts of an opened archive that came with the files that belong to them."""
    if res.container_type == "gz":
        return list(res.executable_members) if _is_asset(path) else []
    lures = {*res.double_extension_members, *res.rtlo_members, *res.hidden_programs}
    programs = [(shown, *_place(shown)) for shown in res.executable_members if shown not in lures]
    folders: Dict[str, Set[str]] = {}
    for _, level, name in programs:
        tops = folders.setdefault(level, set())
        if len(tops) < MAX_FOLDERS:
            tops.add(_top(name))
    archives = {level: _Archive(tops) for level, tops in folders.items()}
    for member in (*res.members, *res.names_only):
        level, name = _place(member.name)
        if level in archives:
            archives[level].add(name, member)
    around = {(level, top): archives[level].around(top) for level, tops in folders.items() for top in tops}
    software = {place for place, files in around.items() if files.software}
    scripts = {level: _scripts(archive) for level, archive in archives.items()}
    # Count the actual paths, before _place folds distinct AppleDouble sidecars onto their files.
    occurrences = Counter(_plain_path(shown) for shown, _, _ in programs)
    found = []
    for shown, level, name in programs:
        place, (base, ending) = (level, _top(name)), _split(name)
        if archives[level].locked or ending in _ODD or occurrences[_plain_path(shown)] != 1:
            continue
        if ending == ".com" and _LETTERS.sub("", base[:-4]) not in around.get(place, _Files()).programs:
            continue                                         # WinSCP.com beside WinSCP.exe is its console
        if place in software or archives[level].belongs(name) or ending == ".js" and (
                archives[level].web or base in scripts[level]):
            found.append(shown)
    return found


def _scripts(archive: _Archive) -> Set[str]:
    """The scripts that the pages of an archive name."""
    return {word for page in archive.pages for word in _BETWEEN.split(_text(page)) if word.endswith(".js")}


def _is_asset(archive: Path) -> bool:
    """main-1a2b.js.gz, as web servers keep it: the plain file or others of its kind are beside it."""
    name = archive.name.lower()
    if not name.endswith(".js.gz"):
        return False
    others = 0
    try:
        with os.scandir(archive.parent) as entries:
            for entry in islice(entries, MAX_NEIGHBOURS):
                other = entry.name.lower()
                others += other.endswith(_ASSETS) and other != name
                if other == name[:-3] or others >= ENOUGH_NEIGHBOURS:
                    return True
    except OSError:
        pass
    return False
