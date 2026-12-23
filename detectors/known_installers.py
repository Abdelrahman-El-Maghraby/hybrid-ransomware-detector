"""The installers that their makers hand out at one fixed address (CR-61).

`irm https://bun.sh/install.ps1 | iex` is how much ordinary software is installed. Programs run
this line, or only tell the user about it, and for the script check it looks like any other
download that is run at once. What tells them apart is the address: nobody but the maker can put
anything there. Such a command is taken out of the text before the script is judged; everything
around it counts as before.

Only the whole command goes, with switches that are known. Another path or port, a name in front
of the server (`https://bun.sh@example.test/`), a proxy, or checks of the certificate that are
switched off leave it where it is. Some makers show the address without `https://`; `http://` is
never theirs.
"""
from __future__ import annotations

import re
from typing import Iterator, Tuple

_MOST = 200                              # commands in one script; the others count
_NEAR = 200                              # characters before the address that are looked at

# From the makers' own pages (read on 2026-12-23). A repository is named with a branch or a
# version: under a commit, GitHub also shows what somebody else keeps in a copy of the repository.
_ADDRESS = re.compile(r"(?i)(?:https://|(?<![\w./:@?=&%~+#-]))(?:" + "|".join((
    r"aka\.ms/install-powershell\.ps1",
    r"astral\.sh/uv/(?:\d[\d.]{0,12}/)?install\.(?:ps1|sh)",
    r"bun\.(?:sh|com)/install(?:\.ps1)?",
    r"chatgpt\.com/codex/install\.(?:ps1|sh)",
    r"(?:community\.)?chocolatey\.org/install\.ps1",
    r"claude\.ai/install\.(?:ps1|sh)",
    r"deno\.land/install\.(?:ps1|sh)",
    r"dot\.net/v1/dotnet-install\.(?:ps1|sh)",
    r"get\.docker\.com/?",
    r"get\.pnpm\.io/install\.(?:ps1|sh)",
    r"get\.scoop\.sh/?",
    r"install\.python-poetry\.org/?",
    r"ollama\.com/install\.(?:ps1|sh)",
    r"raw\.githubusercontent\.com/homebrew/install/(?:head|main|master)/install\.sh",
    r"raw\.githubusercontent\.com/nvm-sh/nvm/(?:head|master|v\d[\d.]{0,12})/install\.sh",
    r"sh\.rustup\.rs/?",
    r"www\.npmjs\.com/install\.sh",
)) + r")(?![\w./?#&%@:=~+$-])")

_SWITCH = (r"(?:\s{1,3}(?:-[fslqo]{1,6}-?|-useb(?:asicparsing)?|-uri|-erroraction stop"
           r"|--(?:fail|silent|show-error|location|quiet|tlsv1\.[23]|retry \d|proto [\\'\"]{0,2}=https[\\'\"]{0,2})))")
_FETCH = (rf"(?:(?:irm|iwr|curl(?:\.exe)?|wget|invoke-(?:restmethod|webrequest)){_SWITCH}{{0,8}}\s{{1,3}}"
          r"|\(?new-object\s{1,3}(?:system\.)?net\.webclient\)?\.downloadstring\(\s?)[\\'\"]{0,2}")
_RUN = r"(?:\b(?:iex|invoke-expression|(?:/bin/)?(?:ba|z)?sh -c)|\[scriptblock\]::create)"
_FETCHED = re.compile(rf"(?i)(?P<called>{_RUN}[\s(&{{$\\'\"]{{1,12}})?(?<![\w$.-]){_FETCH}\Z")
_CLOSED = re.compile(rf"(?i)\A[\\'\"]{{0,2}}{_SWITCH}{{0,4}}[)\s}}]{{0,6}}")
_PIPED = re.compile(r"(?i)\A[\\'\"]{0,2}" + _SWITCH + r"{0,4}\)?(?:\.content)?\s{0,3}\|\s{0,3}"
                    r"(?:iex|invoke-expression|(?:/bin/)?(?:ba|z)?sh|python3?|py)\b(?: -(?=\s|\Z))?")


def _commands(text: str) -> Iterator[Tuple[int, int]]:
    """Where a command stands that fetches one of these installers and runs it."""
    for count, address in enumerate(_ADDRESS.finditer(text)):
        if count == _MOST:
            return
        start, end = address.span()
        first = max(start - _NEAR, 0)
        fetched = _FETCHED.search(text[first:start])
        if fetched:
            rest = text[end:end + _NEAR]
            piped = _PIPED.match(rest)
            closed = _CLOSED.match(rest)
            if piped:
                yield first + fetched.start(), end + piped.end()
            elif closed and fetched["called"]:
                yield first + fetched.start(), end + closed.end()


def without_installers(text: str) -> str:
    """The text without the commands that fetch and run a known installer."""
    parts, last = [], 0
    for start, end in _commands(text):
        parts += [text[last:max(start, last)], "installer "]
        last = end
    return "".join([*parts, text[last:]]) if parts else text
