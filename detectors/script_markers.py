"""The words by which a script shows what it does, and how it hides (script_analysis.py).

Each marker is one or more patterns; one marker is enough for its category. Nothing is
executed. Every pattern has to run in linear time on hostile text: tests/test_regex_guard.py
tries each of them.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

_I = re.I

# (category, patterns as (label, regex)); one distinct marker is enough per category.
_TABLE = [
    ("download", [
        ("XMLHTTP / WinHttp request object", r"msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest"),
        ("ADODB.Stream saved to disk", r"adodb\.stream[\s\S]{0,400}savetofile|savetofile[\s\S]{0,400}adodb\.stream"),
        ("WebClient download", r"net\.webclient[\s\S]{0,200}download(?:file|string|data)|\$\w+\.download(?:file|string|data)\s*\("),
        ("Invoke-WebRequest / Invoke-RestMethod", r"\binvoke-(?:webrequest|restmethod)\b|\biwr\s+(?:-uri\s+)?['\"]?https?://"),
        ("BITS transfer", r"bitsadmin\s+/transfer|start-bitstransfer"),
        ("certutil download", r"certutil(?:\.exe)?\s+[^\n]{0,40}-urlcache"),
        ("curl / wget to a URL", r"\b(?:curl|wget)(?:\.exe)?\s+[^\n]{0,60}https?://"),
    ]),
    ("execute", [
        ("WScript.Shell Run/Exec", r"wscript\.shell[\s\S]{0,300}\.(?:run|exec)\b|\.(?:run|exec)\b[\s\S]{0,300}wscript\.shell"),
        ("Shell.Application ShellExecute", r"shell\.application[\s\S]{0,300}shellexecute"),
        ("Start-Process", r"\bstart-process\b"),
        ("Invoke-Expression (IEX)", r"\binvoke-expression\b|\biex\s*[\(\$'\"]|\|\s*iex\b"),
        ("PowerShell with an encoded command", r"powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|en|enc|encodedcommand)\s+[a-z0-9+/=]{20,}"),
        ("LOLBin launcher (mshta / rundll32 / regsvr32)", r"\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\s+[^\n]{0,80}(?:https?://|\.dll|javascript:|/i:|scrobj)"),
        ("WMI process creation", r"win32_process[\s\S]{0,200}\.?create\b|wmic\s+process\s+call\s+create"),
    ]),
    ("recovery", [
        ("shadow copies deleted", r"vssadmin(?:\.exe)?\s+delete\s+shadows|shadowcopy\s+delete|win32_shadowcopy[\s\S]{0,200}delete"),
        ("boot recovery disabled", r"bcdedit[^\n]{0,60}recoveryenabled\s+no|bcdedit[^\n]{0,60}bootstatuspolicy\s+ignoreallfailures"),
        ("backup catalogue deleted", r"wbadmin\s+delete\s+(?:catalog|systemstatebackup)"),
    ]),
    ("ransom_note", [
        ("ransom-note wording", r"your (?:important )?(?:files|data|documents)[^\n]{0,60}(?:been )?(?:encrypted|locked)"
                                r"|(?:pay|send)[^\n]{0,40}(?:bitcoin|btc|monero|xmr)[^\n]{0,40}(?:decrypt|key|files)"),
    ]),
    ("defence_evasion", [
        ("Defender real-time protection disabled", r"set-mppreference[^\n]{0,80}-disable(?:realtimemonitoring|ioavprotection|behaviormonitoring)"),
        ("Defender exclusion added", r"add-mppreference[^\n]{0,40}-exclusion(?:path|process|extension)"),
        ("AMSI bypass", r"amsiutils|amsiinitfailed|amsiscanbuffer"),
    ]),
    ("persistence", [
        ("Run key", r"currentversion\\run(?:once)?\b"),
        ("scheduled task", r"schtasks(?:\.exe)?\s+/create|register-scheduledtask|new-scheduledtask"),
        ("Startup folder", r"\\start menu\\programs\\startup|specialfolders\s*\(\s*['\"]startup"),
    ]),
]
MARKERS = [(cat, [(label, re.compile(rx, _I)) for label, rx in pats]) for cat, pats in _TABLE]

OBFUSCATION = [
    ("eval / Execute of built strings", re.compile(r"\beval\s*\(|\bexecute(?:global)?\s*[\(\s]", _I)),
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
# when the text is ASCII and none of a pattern's required words is in its lower-
# case form, the pattern cannot match and its search is skipped. ASCII only:
# there, IGNORECASE matching of a letter is exactly lower-case equality (Unicode
# folds such as the Kelvin sign or the long s cannot occur). The required words
# are read from the pattern's own parse tree, so they follow any change to the
# patterns; a pattern with a shape the reader does not handle is always searched.
# The result is identical: a skipped search is one that could not have matched.
try:                                                    # Python 3.11+
    from re import _parser as _sre_parse  # type: ignore[attr-defined]
except ImportError:                                     # pragma: no cover - 3.9, 3.10
    import sre_parse as _sre_parse  # type: ignore[no-redef]

_Need = Optional[Tuple[str, ...]]


def _need_of_items(items) -> _Need:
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
        end_run()
        if op == _sre_parse.SUBPATTERN:
            best = better(best, _need_of_items(av[-1]))
        elif op == _sre_parse.BRANCH:
            words: set = set()
            for branch in av[1]:
                need = _need_of_items(branch)
                if not need:                # an alternative that needs no word
                    break
                words.update(need)
            else:
                if words:
                    best = better(best, tuple(sorted(words)))
        elif op in (_sre_parse.MAX_REPEAT, _sre_parse.MIN_REPEAT) and av[0] >= 1:
            best = better(best, _need_of_items(av[2]))
    end_run()
    return best


def need_of(rx: re.Pattern) -> _Need:
    try:
        return _need_of_items(_sre_parse.parse(rx.pattern, rx.flags))
    except Exception:                       # an unexpected shape: always search
        return None


def _searchable(patterns) -> Dict[re.Pattern, Tuple[str, ...]]:
    return {rx: need for rx in patterns if (need := need_of(rx))}


NEEDS = _searchable([rx for _cat, pats in MARKERS for _label, rx in pats]
                     + [rx for _label, rx in OBFUSCATION])


def lower_ascii(text: str) -> Optional[str]:
    return text.lower() if text.isascii() else None


def found(rx: re.Pattern, text: str, lowered: Optional[str]) -> bool:
    """`rx.search(text)` as a truth value, skipped when it cannot match."""
    if lowered is not None:
        need = NEEDS.get(rx)
        if need is not None and not any(word in lowered for word in need):
            return False
    return rx.search(text) is not None
