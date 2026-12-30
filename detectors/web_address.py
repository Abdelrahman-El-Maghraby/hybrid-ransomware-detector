"""What an address in a file names, in the spellings that programs accept. Nothing is contacted or looked up.

A browser turns `http://3221225985/`, `http://0300.0.2.1/`, `http:\\\\192.0.2.1\\` and `http:192.0.2.1/` into the
same http://192.0.2.1/ (Chrome 159 was asked). Who looks for the usual spelling only can be passed by.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import NamedTuple, Optional, Union
from urllib.parse import unquote

_BREAKS = re.compile(r"[\t\r\n]")
_BLANK = "".join(map(chr, range(33))) + "\xa0"
_WEB = re.compile(r"(https?|ftp):[\\/]*", re.I)
_USER_AND_PORT = re.compile(r"(?:.*@)?(\[[^\]]*\]|[^:]*)(?::(\d{0,5}))?", re.S)
_SHARE = re.compile(r"(file:)?([\\/]*)(?:(?<=[\\/])[?.][\\/]UNC[\\/])?([^\\/]*)(.*)", re.I | re.S)
_NUMBER = re.compile(r"(?:0x[\da-f]*|\d+)(?:\.(?:0x[\da-f]*|\d+)){0,3}\.?", re.I | re.A)
_IPV6_NAME = re.compile(r"[\da-f-]{2,39}\.ipv6-literal\.net\.?", re.I)
# Endings that the public directory of names does not hold: a machine of the own network.
_OWN = frozenset({"local", "localdomain", "lan", "internal", "intranet", "corp", "home"})
_NEAR = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")))


class Address(NamedTuple):
    kind: str                       # "http", "https", "ftp" or "share"
    host: str                       # without the user and the port; a share keeps its @SSL@443
    path: str
    usual: bool = False             # a share as Office itself writes it: file:///\\host\share


def plain(text: str) -> str:
    """The address as a browser writes it: no line breaks in it, two slashes, none of them turned."""
    text = _BREAKS.sub("", text).strip(_BLANK)
    text = text[4:] if text[:4].lower() == "url:" else text
    web = _WEB.match(text)
    if not web:
        return text
    end = min((i for i in (text.find("?"), text.find("#")) if i >= 0), default=len(text))
    return f"{web[1].lower()}://" + text[web.end():end].replace("\\", "/") + text[end:]


def address(text: str) -> Optional[Address]:
    """The web address or the share that the text names. None for a path on the same disk and for anything else."""
    text = plain(text)
    if _WEB.match(text):
        kind, rest = text.split("://", 1)
        host, _, path = re.split(r"[?#]", rest, maxsplit=1)[0].partition("/")
        parts = _USER_AND_PORT.fullmatch(host)
        if parts and (not parts[2] or 0 < int(parts[2]) < 65536):
            host = parts[1]
        return Address(kind, host, "/" + path)
    file, row, host, path = _SHARE.match(text).groups()  # type: ignore[union-attr]
    if len(row) < 2 or re.fullmatch(r"[?.]?|[a-z][:|]|localhost", host, re.I):
        return None
    if file and len(row) == 3 and not by_number(host) and "@" not in host:
        return None                 # file:///folder/name, a path without a drive
    return Address("share", host, path, bool(file) and len(row) > 2)


def _name(host: str) -> str:
    return unicodedata.normalize("NFKC", unquote(host[:1000])).replace("\u3002", ".")


def _number(host: str) -> Union[ipaddress.IPv4Address, ipaddress.IPv6Address, None]:
    host = _name(host).strip("[]")
    if _IPV6_NAME.fullmatch(host):
        host = host.split(".")[0].replace("-", ":")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        if not _NUMBER.fullmatch(host):
            return None
    try:
        *first, last = [int(part[2:] or "0", 16) if part[:2].lower() == "0x" else int(part, 8 if part[0] == "0" else 10)
                        for part in host.rstrip(".").split(".")]
    except ValueError:
        return None
    value = sum(part << 8 * (3 - i) for i, part in enumerate(first)) + last
    fits = all(part < 256 for part in first) and last < 256 ** (4 - len(first)) and value >= 1 << 24
    return ipaddress.IPv4Address(value) if fits else None


def by_number(host: str) -> bool:
    """Is the machine named by its number? In one to four parts, each decimal, octal or hexadecimal."""
    return _number(host) is not None


def far_away(host: str) -> bool:
    """A number outside the own network, or a web server that Windows uses as a file server (host@80)."""
    number = _number(host)
    return "@" in host or number is not None and not any(
        number in net for net in _NEAR if net.version == number.version)


def own_network(host: str) -> bool:
    """One word, or a name that leads nowhere on the internet."""
    name, dot, ending = _name(host).rpartition(".")
    known = ending.lower() in _OWN if dot else True
    return known and re.fullmatch(r"[\w.\-]+", name + ending) is not None and not by_number(host)
