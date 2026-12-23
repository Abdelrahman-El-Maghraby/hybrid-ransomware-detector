"""The words by which a script shows what it does, and how it hides (script_analysis.py).

Each marker is one or more patterns; one marker is enough for its category. These are the names
of objects and functions; the programs that a script calls are in script_commands.py. Nothing is
executed. Every pattern has to run in linear time on hostile text: tests/test_regex_guard.py
tries each of them.
"""

from __future__ import annotations

import re
from functools import cache
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

_I = re.I

# (category, patterns as (label, regex)); one distinct marker is enough per category.
_TABLE = [
    ("download", [
        ("XMLHTTP / WinHttp request object", r"msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest"),
        ("ADODB.Stream saved to disk", r"adodb\.stream[\s\S]{0,400}savetofile|savetofile[\s\S]{0,400}adodb\.stream"),
        ("WebClient download", r"net\.webclient[\s\S]{0,200}(?:download(?:file|string|data)|\.openread\s*\()"
                               r"|\$\w+\.download(?:file|string|data)\s*\("),
        ("HttpClient / WebRequest download", r"net\.http\.httpclient[\s\S]{0,400}\.get(?:bytearray|string|stream)?async\s*\("
                                             r"|net\.(?:http|ftp)?webrequest\]?::create(?:http)?\s*\("
                                             r"|xml\.xmldocument[\s\S]{0,200}\.load\s*\(\s*['\"]https?://"),
    ]),
    ("execute", [
        ("WScript.Shell Run/Exec", r"wscript\.shell[\s\S]{0,300}\.(?:run|exec)\b|\.(?:run|exec)\b[\s\S]{0,300}wscript\.shell"),
        ("Shell.Application ShellExecute", r"shell\.application[\s\S]{0,300}shellexecute"),
        ("Start-Process", r"\bstart-process\b"),
        ("Invoke-Expression (IEX)", r"\binvoke-expression\b|\biex\s*[\(\$'\"]|\|\s*iex\b"),
        ("PowerShell with an encoded command",
         r"(?:powershell|pwsh)[^\n]{0,200}[\s\"',][-/\u2013-\u2015](?:enc[odecman]{0,11}[\s\"',]{1,9}[a-z0-9+/=]{8}"
         r"|(?:e|ec|en)[\s\"',]{1,9}[a-z0-9+/=]{20})"),
        ("WMI process creation", r"win32_process[\s\S]{0,200}\.?create\b"),
        ("program loaded into memory", r"\b(?:assembly\]::|currentdomain\.)load\s*\(\s*[$(\[]"),
        ("runs what it fetches", r"\bscriptblock\]::create\s*\([\s($]{0,9}(?:irm|iwr|invoke-(?:webrequest|restmethod)|new-object)\b"),
    ]),
    ("recovery", [
        ("shadow copies deleted", r"shadowcopy\s+delete"),            # typed into wmic, or in a file for it
    ]),
    ("ransom_note", [
        ("ransom-note wording", r"your (?:important )?(?:files|data|documents)[^\n]{0,60}(?:been )?(?:encrypted|locked)"
                                r"|(?:pay|send)[^\n]{0,40}(?:bitcoin|btc|monero|xmr)[^\n]{0,40}(?:decrypt|key|files)"),
    ]),
    ("defence_evasion", [
        ("AMSI bypass", r"amsiutils|amsiinitfailed|amsiscanbuffer"),
        ("script logging bypass", r"cachedgrouppolicysettings|etweventwrite|psetwlogprovider"),
    ]),
    ("persistence", [
        ("Run key", r"currentversion\\run(?:once(?:ex)?)?\b"),
        ("scheduled task", r"\b(?:register|new)-scheduledtask|\bregistertaskdefinition\b"),
        ("Startup folder", r"\\start menu\\programs\\startup|specialfolders\s*\(\s*['\"]startup"),
    ]),
]
MARKERS = [(cat, [(label, re.compile(rx, _I)) for label, rx in pats]) for cat, pats in _TABLE]

# Reading these places, or cleaning them up, starts nothing: something has to be written, too.
WRITES = {
    "Run key": re.compile(
        r"\breg(?:\.exe)?[\"']?\s{1,9}(?:add|import|copy|restore)\b|\breg(?:edit|ini)\b|regwrite"
        r"|(?:set|new|copy|move|rename)-itemproperty|\bsp\s|set\w{0,20}value", _I),
    "Startup folder": re.compile(
        r"\b(?:x|robo)?copy(?!right)|\bmove|\b(?:cp|mv|mi|ni|sc|ac|ren|curl|wget|iwr)\s|(?:copy|move|rename)(?:file|here|to)\b"
        r"|\.(?:copy|move|save)\b|mklink|(?:new|rename)-item\b|createshortcut|(?:create|open|append)textfile"
        r"|(?:set|add)-content|out-?file|savetofile|writeall|streamwriter|filestream|expand-|extract"
        r"|download(?:file|to)|bitstransfer|bitsadmin|certutil|symboliclink"
        r"|(?<![-=])(?<!<\w{4})(?<!<\w{8})>\s{0,9}[\"']?(?:%|!|\$(?!null\b)|[^\n]{0,150}\\startup\b)", _I),
}

# A marker that shows only once the script is read as Windows reads it. Ordinary scripts do not
# hide their commands, so this one counts without a second sign of obfuscation.
HIDDEN = "commands hidden in the text"
# Found in the data of a script, not by a word (script_data.py).
CARRIES, SHELLCODE = "carries_program", "shellcode"
UNPACKS = "unpack"                       # a file or a command that it writes from its own data
BRINGS = ("download", CARRIES, UNPACKS)  # with "execute", any of these makes a dropper

OBFUSCATION = [
    # not `redis.eval(...)`, `connection.Execute(...)` or "to execute the command" (CR-61)
    ("eval / Execute of built strings", re.compile(
        r"(?:(?<![\w$.])|\b(?:window|parentwindow|self|this|top|parent|globalthis)\.)eval\s*\("
        r"|(?:\A|[:\n>])[ \t]*execute(?:global)?(?:[ \t]*[(\"]|[ \t]+\w)"
        r"|\b(?:then|else)[ \t]+execute(?:global)?[ \t]*[(\"]", _I)),
    ("long Chr() chain", re.compile(r"(?:chrw?\s*\(\s*\d+\s*\)\s*[&+]\s*){20,}", _I)),
    ("long String.fromCharCode", re.compile(r"fromcharcode\s*\((?:\s*\d+\s*,){20,}", _I)),
    ("string reversal", re.compile(r"strreverse\s*\(|\.split\(\s*['\"]['\"]\s*\)\.reverse\(\)", _I)),
    ("PowerShell backtick obfuscation", re.compile(r"(?:\w`\w[\w`]*){3,}")),
    ("-join of [char] codes", re.compile(r"\[char\[\]\]\s*\(|-join\s*\(\s*\[char\]|\[char\]\s*\d+\s*\+\s*\[char\]", _I)),
    ("hidden / bypassed PowerShell", re.compile(r"-w(?:indowstyle)?\s+hidden[\s\S]{0,120}-(?:ep|exec|executionpolicy)\s+bypass"
                                              r"|-(?:ep|exec|executionpolicy)\s+bypass[\s\S]{0,120}-w(?:indowstyle)?\s+hidden", _I)),
    ("long base64 literal", re.compile(r"['\"][a-z0-9+/]{400,}={0,2}['\"]", _I)),
]


# ------------------------------------------------------------ literal pre-check
# D1 (part 5.9): each marker pattern above scans the whole text, so a large
# script costs one full pass per pattern (about 50-115 ms each on 3 MiB, case-
# insensitive). Most patterns need a fixed word ("vssadmin", "invoke-expression"):
# when none of a pattern's required words is in the lower-case text, the pattern
# cannot match and its search is skipped. IGNORECASE also matches four letters
# outside ASCII with an ASCII one (the dotted and the dotless i, the long s, the
# Kelvin sign); `lowered` writes them as that letter, so a skipped search is
# always one that could not have matched. The required words are read from the
# pattern's own parse tree, so they follow any change to the patterns; a pattern
# with a shape the reader does not handle is always searched.
try:                                                    # Python 3.11+
    from re import _parser as _sre_parse  # type: ignore[attr-defined]
except ImportError:                                     # pragma: no cover - 3.9, 3.10
    import sre_parse as _sre_parse  # type: ignore[no-redef]

_Need = Optional[Tuple[str, ...]]
_Items = Iterable[Tuple[Any, Any]]            # (operation, its arguments), as the parser gives them


def _start_of(items: _Items) -> str:
    """The letters that every match of `items` begins with."""
    start = ""
    for op, av in items:
        if op != _sre_parse.LITERAL or av >= 128:
            break
        start += chr(av).lower()
    return start


def _need_of_items(items: _Items) -> _Need:
    """Lower-case ASCII words, one of which every match of `items` contains."""
    best: _Need = None
    run: List[str] = []

    def better(a: _Need, b: _Need) -> _Need:
        if a is None or b is None:
            return a or b
        return a if min(map(len, a)) >= min(map(len, b)) else b

    def end_run() -> None:
        nonlocal best
        if run:
            best = better(best, ("".join(run),))
            run.clear()

    for op, av in items:
        if op == _sre_parse.LITERAL and av < 128:
            run.append(chr(av).lower())
            continue
        before = "".join(run)
        end_run()
        if op == _sre_parse.SUBPATTERN:
            best = better(best, _need_of_items(av[-1]))
        elif op == _sre_parse.BRANCH:
            words: Set[str] = set()
            for branch in av[1]:            # amsiutils|amsiscan is kept as amsi(?:utils|scan)
                need = better(_need_of_items(branch), (before + _start_of(branch),))
                if not need or not need[0]:                # an alternative that needs no word
                    break
                words.update(need)
            else:
                if words:
                    best = better(best, tuple(sorted(words)))
        elif op in (_sre_parse.MAX_REPEAT, _sre_parse.MIN_REPEAT) and av[0] >= 1:
            best = better(best, _need_of_items(av[2]))
    end_run()
    return best


def need_of(rx: re.Pattern[str]) -> _Need:
    try:
        return _need_of_items(_sre_parse.parse(rx.pattern, rx.flags))
    except Exception:                       # an unexpected shape: always search
        return None


def _searchable(patterns: Iterable[re.Pattern[str]]) -> Dict[re.Pattern[str], Tuple[str, ...]]:
    return {rx: need for rx in patterns if (need := need_of(rx))}


NEEDS = _searchable([rx for _cat, pats in MARKERS for _label, rx in pats]
                     + [rx for _label, rx in OBFUSCATION])


_SAME_AS_ASCII = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}


def lowered(text: str) -> str:
    """The text in lower case, for `found`."""
    return text.lower() if text.isascii() else text.translate(_SAME_AS_ASCII).lower()


@cache
def words_of(rx: re.Pattern[str]) -> Tuple[str, ...]:
    """Words, one of which every match of the pattern holds; none when it needs no word."""
    return need_of(rx) or ()


_PART = re.compile(r"[a-z0-9]+")


def put_together(words: Tuple[str, ...], low: str) -> bool:
    """Are the names that a marker needs missing from the lower-case text as it was written?
    "CurrentVersion\\" & "Run" is how ordinary scripts write a key: only a name that is cut
    between two letters counts."""
    return bool(words) and not any(all(part in low for part in _PART.findall(word)) for word in words)


def drops(categories: Iterable[str]) -> bool:
    """Does a script of these categories bring a program along and start something?"""
    has = set(categories)
    return "execute" in has and not has.isdisjoint(BRINGS)


def found(rx: re.Pattern[str], text: str, low: str) -> bool:
    """`rx.search(text)` as a truth value, skipped when it cannot match."""
    need = NEEDS.get(rx)
    if need is not None and not any(word in low for word in need):
        return False
    return rx.search(text) is not None
