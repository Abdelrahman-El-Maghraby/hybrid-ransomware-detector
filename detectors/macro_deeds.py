"""What an Office macro does to the files of the person who opens the document, without asking.

Deleting a file, copying one or sending a mail is no sign of an attack: the macros of every office
do it for the person who presses their button. It is another matter when a macro does it by
itself, as soon as the document is opened or closed. That is told as a *doubt* (CR-59).
`deeds(source)` has the doubts of each procedure, together with those of all it starts; the macro
check counts them for the procedures that Office starts.

No doubt are: a file the macro writes itself (yesterday's export), a file for temporary data, a
mail that is shown before it goes, and whatever the macro asks about first.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

if TYPE_CHECKING:
    from detectors.macro_code import Source

ITSELF, THEIRS, AWAY, MAILED = (
    "deletes itself", "deletes a file of the user", "copies files of the user to another computer",
    "mails a file without asking")
OF_WINDOWS = "deletes a file of Windows"            # counts wherever it stands
_ATTACHES, _SENDS, _SHOWS, _KEEPS = "attaches", "sends", "shows", "keeps"

# All patterns read code in small letters, one statement at a time (`Source.statements`).
_PLACES = re.compile(
    r'(?P<temp>\A"%?te?mp\b|\\te?mp(?=[\\"]))'
    r'|(?P<settings>\A"%?(?:local)?appdata\b|\\appdata(?=[\\"]))'
    r'|(?P<windows>\A"%?(?:windir|systemroot)\b|\A"[a-z]:\\windows(?=\\)|\\system32(?=\\))'
    r'|(?P<user>\A"%?(?:userprofile|homepath|onedrive)\b|\A"(?:mydocuments|desktop)"?\Z'
    r'|\\(?:(?:my )?documents|desktop|downloads|pictures|onedrive)\b)'
    r'|(?P<server>\A"\\\\(?=[^\\.?"]))')
_DELETES = re.compile(r"\bkill\b|\.\[?deletefile\b|\.\[?getfile\b")
_COPIES = re.compile(r"\bfilecopy\b|\.\[?(?:copy(?:file|folder)?|move(?:file|folder))\b|\Aname[ \t]+(?!=)")
_SAVES = re.compile(
    r"\b(?:compactdatabase|createtextfile|export\w*|opentextfile|outputto|save\w*|transfer\w+)\b")
_OPENS_TO_WRITE = re.compile(r"\Aopen\b(?=[^\n]*\bfor[ \t]+(?:append|binary|output|random)\b)")
_ASKS = re.compile(r"\bvb(?:yes|no|ok|cancel|yesno(?:cancel)?|okcancel)\b"
                   r"|\b(?:browseforfolder|filedialog|getopenfilename|getsaveasfilename|inputbox)\b")
_MAIL = ((_ATTACHES, re.compile(r"\.attachments\.\[?add\b|\bmailenvelope\b")),
         (_SENDS, re.compile(r"\.\[?send\b")), (_SHOWS, re.compile(r"\.\[?display\b")),
         (MAILED, re.compile(r"(?<!document)\.\[?sendmail\b")))      # Word's opens a window

_OWN = r"(?:application\.)?(?:me|macrocontainer|(?:this|active)(?:workbook|document|presentation))"
_OWN_FILE = re.compile(rf"{_OWN}\.(?:fullname|path[ \t]*&[^&\n]*&[ \t]*{_OWN}\.name)")
_OWN_DOCUMENT = re.compile(_OWN)
_WITH_ITSELF = re.compile(rf"\Awith[ \t]+{_OWN}\Z")
_SAVED_AS = re.compile(r"\.\[?saveas2?\b")

_DIVIDER = re.compile(r"[(),]|\b(?:as|for)\b")
_NAMED = re.compile(r"\A\w+:=")
_WORD = re.compile(r"\w+")
_BY_NAME = re.compile(r"\b(?:callbyname|ontime|run)\b")
_SHOWS_WINDOW = re.compile(r"\.\[?show\b|\Aload\b")
_WINDOW_STARTS = {"userform_activate", "userform_initialize"}


class Deeds(NamedTuple):
    signs: List[str]                                # that count wherever they stand
    doubts: Dict[str, Tuple[str, ...]]              # {procedure: ...}, with all that it starts


def places(text: str) -> Set[str]:
    """The kinds of places that a path names."""
    return {str(m.lastgroup) for m in _PLACES.finditer(text)}


def arguments(call: str) -> List[str]:
    """a and b of `FileCopy a, b`, `.CopyFile(a, b)`, `Name a As b` and `Open a For b`."""
    found: List[str] = []
    for _ in range(2):                              # the second time without the brackets
        found, depth, start = [], 0, 0
        for mark in _DIVIDER.finditer(call):
            if mark[0] == "(":
                depth += 1
            elif mark[0] == ")":
                depth -= 1
            elif depth == 0:
                found.append(call[start:mark.start()])
                start = mark.end()
        found.append(call[start:])
        call = call.strip()
        if len(found) > 1 or not (call.startswith("(") and call.endswith(")")):
            break
        call = call[1:-1]
    return [_NAMED.sub("", argument.strip()).strip() for argument in found]


def _copied(statement: str) -> Optional[Tuple[str, str]]:
    """(what is copied or moved, where to)."""
    copies = _COPIES.search(statement)
    if copies is None:
        return None
    given = arguments(statement[copies.end():])
    if copies[0].endswith("copy") and copies[0] != "filecopy":      # file.Copy "a place"
        given.insert(0, statement[:copies.start()])
    return (given[0], given[1]) if len(given) > 1 else None


def _deleted(statement: str) -> str:
    """What is deleted: p of `Kill p`, `x.DeleteFile(p, True)` and `x.GetFile(p).Delete`."""
    deletes = _DELETES.search(statement)
    if deletes is None:
        return ""
    call = statement[deletes.end():]
    if deletes[0].endswith("getfile"):
        call = call.rpartition(".delete")[0]
    return arguments(call)[0]


def deeds(source: Source) -> Deeds:
    return _Reader(source).deeds()


class _Reader:
    def __init__(self, source: Source) -> None:
        self.source = source
        self.written = set(self._written())
        self.in_block = any(_WITH_ITSELF.match(statement) for _, statement in source.statements)
        self.own_names = self._names_of_itself()

    def deeds(self) -> Deeds:
        does: Dict[str, Set[str]] = {}
        for procedure, statement in self.source.statements:
            does.setdefault(procedure, set()).update(self._acts(statement))
        signs = [OF_WINDOWS] if any(OF_WINDOWS in acts for acts in does.values()) else []
        for procedure in {name for name, statement in self.source.statements if _ASKS.search(statement)}:
            does[procedure].clear()
        for acts in does.values():
            if _KEEPS in acts:                      # saved under another name: nothing is lost
                acts.discard(ITSELF)
        self._spread(does)
        return Deeds(signs, {name: told for name, acts in does.items() for told in [_told(acts)] if told})

    def _acts(self, statement: str) -> Iterator[str]:
        for act, pattern in _MAIL:
            if pattern.search(statement):
                yield act
        if _SAVED_AS.search(statement):
            yield _KEEPS
        target = _deleted(statement)
        if target:
            yield from self._deletes(target)
        copied = _copied(statement)
        if copied and "server" in self.source.finds(copied[1], places) and not self._is_own_make(copied[0]) \
                and {"user", "settings"} & self.source.finds(copied[0], places):
            yield AWAY

    def _deletes(self, target: str) -> Iterator[str]:
        where = self.source.finds(target, places)
        if self._is_itself(target):
            yield ITSELF
        elif "temp" in where or "settings" in where or self._is_own_make(target):
            return
        elif "windows" in where:
            yield OF_WINDOWS
        elif "user" in where:
            yield THEIRS

    # ------------------------------------------------- the files of the macro
    def _written(self) -> Iterator[str]:
        """The files the macro makes, spelled as it names them."""
        for _, statement in self.source.statements:
            saves = _SAVES.search(statement) or _OPENS_TO_WRITE.match(statement)
            made = arguments(statement[saves.end():]) if saves else []
            copied = _copied(statement)
            for argument in [*made, *(copied[1:] if copied else ())]:
                yield self.source.spelled(argument)

    def _is_own_make(self, argument: str) -> bool:
        return "temp" in self.source.finds(argument, places) or self.source.spelled(argument) in self.written

    def _names_of_itself(self) -> Set[str]:
        """The names that stand for the file of the macro, or for its document, and nothing else."""
        values: Dict[str, List[str]] = {}
        for name, value in self.source.origins:
            values.setdefault(name, []).append(value.strip(" \t()"))
        own: Set[str] = set()
        for _ in range(self.source.STEPS):
            own |= {name for name, given in values.items() if all(
                value in own or _OWN_DOCUMENT.fullmatch(value) or self._names_itself(value, own)
                for value in given)}
        return own

    def _names_itself(self, code: str, own: Set[str]) -> bool:
        document, _, rest = code.rpartition(".")
        return _OWN_FILE.fullmatch(code) is not None or (
            rest == "fullname" and (document in own or (not document and self.in_block)))

    def _is_itself(self, target: str) -> bool:
        target = target.strip(" \t()")
        return target in self.own_names or self._names_itself(target, self.own_names)

    # ------------------------------------------------- who starts what
    def _spread(self, does: Dict[str, Set[str]]) -> None:
        """A procedure does what those do that it starts."""
        starters: Dict[str, Set[str]] = {}
        for procedure, statement in self.source.statements:
            for name in self.source.procedures.keys() & self._started(statement):
                starters.setdefault(name, set()).add(procedure)
        todo = [(procedure, act) for procedure, acts in does.items() for act in acts]
        while todo:
            procedure, act = todo.pop()
            for starter in starters.get(procedure, ()):
                if act not in does[starter]:
                    does[starter].add(act)
                    todo.append((starter, act))

    def _started(self, statement: str) -> Set[str]:
        started = set(_WORD.findall(statement))
        if _BY_NAME.search(statement):              # "Module1.Later", "'a.xlsm'!Later"
            started.update(word for text in self.source.texts_in(statement) for word in _WORD.findall(text.lower()))
        return started | _WINDOW_STARTS if _SHOWS_WINDOW.search(statement) else started


def _told(acts: Iterable[str]) -> Tuple[str, ...]:
    acts = set(acts)
    if {_ATTACHES, _SENDS} <= acts and _SHOWS not in acts:
        acts.add(MAILED)
    return tuple(doubt for doubt in (ITSELF, THEIRS, AWAY, MAILED) if doubt in acts)
