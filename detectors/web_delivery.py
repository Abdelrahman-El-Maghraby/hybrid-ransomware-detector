"""Literal browser delivery evidence. Never interpret or run JavaScript."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Iterator, Set, Tuple
from urllib.parse import urlsplit

_ARRAY = re.compile(rb"\bUint8Array\s*\(\s*\[([0-9a-fx,\s]*)\]\s*\)", re.I)
_BYTE = re.compile(rb"\A(?:[0-9]{1,3}|0x[0-9a-f]{1,2})\Z", re.I)
_ENCODED_LOCATION = re.compile(
    r"""\blocation\s*\.\s*(?:assign|replace)\s*\(\s*atob\s*\(\s*(['"])([a-z0-9+/=]{4,4096})\1\s*\)\s*\)""",
    re.I)
_RISKY_NAME = re.compile(
    r"""\.download\s*=\s*["'][^"'\r\n]{1,240}\.(?:zip|rar|7z|iso|img|exe|msi|lnk|hta|js|vbs|ps1|cmd|bat|dmg|pkg)["']""",
    re.I)
_FORM_TOKENS = re.compile(r"<(/?form|input)\b([^<>]*)>", re.I)
_ID = re.compile(r"""\bid\s*=\s*['"]?([\w$-]{1,128})""", re.I)
_PASSWORD = re.compile(r"""\btype\s*=\s*['"]?password\b""", re.I)
_FETCH = re.compile(r"""\bfetch\s*\(\s*(['"])([^'"\r\n]{1,2048})\1\s*,\s*\{([^{};]{0,2048})\}""", re.I)
_POST = re.compile(r"""\bmethod['"]?\s*:\s*['"]post['"]""", re.I)
_FORM_BODY = re.compile(r"""\bbody['"]?\s*:\s*new\s+FormData\s*\(\s*([\w$-]{1,128})\s*\)""", re.I)
_OTHER_SEND = re.compile(r"xmlhttprequest|\$\.(?:ajax|post)\s*\(|sendbeacon", re.I)
_EXTERNAL_FETCH = re.compile(r"""\bfetch\s*\(\s*["'](?:https?:)?//""", re.I)
_UNKNOWN_FETCH = re.compile(r"""\bfetch\s*\((?!\s*["'])""", re.I)


def byte_arrays(raw: bytes) -> Iterator[bytes]:
    """Yield literal octets only. No split into millions of strings or integers."""
    for match in _ARRAY.finditer(raw):
        start, end = match.span(1)
        data = bytearray()
        while start < end:
            stop = raw.find(b",", start, end)
            if stop < 0:
                stop = end
            token = raw[start:stop].strip()
            if not token and stop == end:
                start = end
                break
            if not _BYTE.fullmatch(token):
                break
            value = int(token, 16 if token[:2].lower() == b"0x" else 10)
            if value > 255:
                break
            data.append(value)
            start = stop + 1
        if data and start >= end:
            yield bytes(data)


def decoded_redirects(text: str) -> Iterator[str]:
    """Keep external destinations only. Drop user information, path and query."""
    for match in _ENCODED_LOCATION.finditer(text):
        try:
            data = base64.b64decode(match[2] + "=" * (-len(match[2]) % 4), validate=True)
            url = urlsplit(data.decode("utf-8"))
            if url.scheme in ("https", "http") and url.hostname and not any(c.isspace() for c in url.hostname):
                host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
                yield f"{url.scheme}://{host}"
        except (ValueError, binascii.Error):
            continue


def risky_name(text: str) -> bool:
    return bool(_RISKY_NAME.search(text))


def _password_forms(text: str) -> Set[str]:
    found: Set[str] = set()
    form = ""
    for tag in _FORM_TOKENS.finditer(text):
        if tag[1].lower() == "input":
            if form and _PASSWORD.search(tag[2]):
                found.add(form)
        else:
            name = _ID.search(tag[2]) if tag[1].lower() == "form" else None
            form = name[1] if name else ""
    return found


def submission(text: str) -> Tuple[bool, bool]:
    """A potential send and, separately, a POST of this password form."""
    possible = bool(_OTHER_SEND.search(text) or _UNKNOWN_FETCH.search(text) or _EXTERNAL_FETCH.search(text))
    forms = _password_forms(text)
    for fetch in _FETCH.finditer(text):
        if not fetch[2].lower().startswith(("http://", "https://", "//")) or not _POST.search(fetch[3]):
            continue
        body = _FORM_BODY.search(fetch[3])
        if body and body[1] in forms:
            return True, True
    return possible, False
