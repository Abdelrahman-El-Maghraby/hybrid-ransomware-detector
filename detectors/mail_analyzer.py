"""
MailGuard - static analysis of saved e-mails (.eml and Outlook .msg).

WHY THIS EXISTS
---------------
Most ransomware still arrives by e-mail: a lure message with a macro document,
a script, or a password-protected ZIP attached. Before v4.1 the scanner only saw
the attachment *after* someone saved it to disk; a saved .eml/.msg (exported
from a mail client, pulled from a phishing mailbox, or attached to a ticket)
was opaque. MailGuard opens the message, judges the envelope, and hands every
attachment to the normal scan pipeline.

WHAT IT CHECKS
--------------
* Sender authentication - SPF, DKIM and DMARC results as recorded by the
  *receiving* mail server in ``Authentication-Results`` / ``Received-SPF``.
  Only the **topmost** instance of each header is trusted: those are prepended
  by the last hop (your server). Copies further down the header block were
  written by whoever sent the message and can be forged at will, so they are
  ignored (and their presence is reported). MailGuard does not re-run DNS
  checks itself - a saved message can be years old and DNS has moved on.
* Sender spoofing - a display name that carries a *different* address or
  domain ("PayPal Service <x@evil.tld>" is fine, "billing@paypal.com
  <x@evil.tld>" is not), and a Reply-To that sends answers to another domain
  (classic business-e-mail-compromise set-up).
* Deceptive links - HTML anchors whose visible text shows one domain while
  the href goes to another.
* Attachments - executable/script types, double extensions
  (``invoice.pdf.exe``), right-to-left-override names, and attached e-mails
  (``message/rfc822``) which are saved as .eml so they are scanned too.
* Lure subjects - payment/urgency/credential phrasing. This is a *weak*,
  semantic signal and is scored as such.

FORMATS
-------
* ``.eml`` (RFC 5322 / MIME) - standard library ``email`` package.
* ``.msg`` (Outlook, MS-OXMSG compound file) - read stream-by-stream with
  ``olefile`` (already installed with oletools). The transport-header stream
  is parsed exactly like an .eml header block, so the authentication checks
  work for .msg too when Outlook kept the headers (received mail does; drafts
  and sent items have none).

Attachments are written to a private temporary directory that exists only
inside the ``with MailAnalyzer().open(path)`` block, one sub-directory per
attachment, with sanitised names. Nothing is ever executed.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import contextlib
import email
import email.policy
import hashlib
import html
import logging
import quopri
import re
import shutil
import struct
from dataclasses import dataclass, field
from email.message import Message
from email.utils import getaddresses, parseaddr
from itertools import islice
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Iterator, List, Optional, Tuple, Union

from engine import own_temp

from .cfb_writer import MAX_TREE_BYTES, write_cfb
from .container_extractor import (
    EXECUTABLE_EXTENSIONS,
    LURE_EXTENSIONS,
    RTLO,
    not_a_device,
    visible_name,
    windows_name,
)
from .prompt_guard import HiddenTextResult, html_hidden_injection

logger = logging.getLogger("RansomwareScanner.mail")

try:  # olefile ships with oletools (already a scanner dependency)
    import olefile as _olefile  # type: ignore
    MSG_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the environment
    _olefile = None
    MSG_AVAILABLE = False

PathLike = Union[str, Path]

# Macro-enabled Office formats are delivery vehicles in their own right.
_RISKY_ATTACHMENT_EXTENSIONS = EXECUTABLE_EXTENSIONS | frozenset({
    ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".sldm",
})
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_BODY_CHARS = 200_000            # body text for prompt-guard, LLM and passwords
_AUTH_PASS = frozenset({"pass"})
_AUTH_FAIL = frozenset({"fail", "softfail", "permerror"})

_LURE_SUBJECT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(rx, re.I)) for label, rx in (
        ("invoice/payment", r"\b(invoice|payment|remittance|wire transfer|overdue|past due)\b"),
        ("urgency", r"\b(urgent|immediate(ly)?|final (notice|warning)|action required)\b"),
        ("account threat", r"\baccount\b.{0,30}\b(suspend|lock|terminat|disabl|clos)\w*"),
        ("credential lure", r"\b(verify|confirm|update|reset)\b.{0,30}\b(account|password|"
                            r"credentials?|payment details|login)\b"),
        ("password expiry", r"\bpassword\b.{0,20}\bexpir\w*"),
        ("delivery lure", r"\b(parcel|package|shipment|delivery)\b.{0,30}\b(failed|held|pending)\b"),
        ("document share", r"\b(shared|sent) (a|the) (document|file)s? with you\b"),
    ))
# HTML bodies come from untrusted mail and can be tens of megabytes, so the
# helpers below give the same results as these single regular expressions on
# real HTML, in linear time. The plain patterns backtrack polynomially on
# crafted input (unclosed <a href=...> runs, long "a.a.a." runs, many '<'
# without '>'): about 20 KB of HTML used to reach the worker timeout.
#   links:   <a\b[^>]*\bhref\s*=\s*(["'])(.*?)\1[^>]*>(.*?)</a\s*>   (re.I | re.S)
#   domain:  \b((?:[a-z0-9-]+\.)+[a-z]{2,24})\b                        (re.I)
#   scripts: <(script|style)\b.*?</\1\s*>                              (re.I | re.S)
_DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,24})\b", re.I)
_DOMAIN_START = re.compile(r"\b[a-z0-9-]", re.I)
_DOMAIN_CHAIN = re.compile(r"(?:[a-z0-9-]+\.)+", re.I)
_DOMAIN_SEGMENT = re.compile(r"[a-z0-9-]*", re.I)
_A_OPEN = re.compile(r"<a\b", re.I)
_A_HREF = re.compile(r"\bhref\s*=\s*([\"'])", re.I)
_A_CLOSE = re.compile(r"</a\s*>", re.I)
_SCRIPT_OPEN = re.compile(r"<(script|style)\b", re.I)
_SCRIPT_CLOSE = re.compile(r"</(\w{5,6})\s*>")
_TAG = re.compile(r"<[^>]+>")


class _Next:
    """Next occurrence of a substring or pattern at or after a position.

    Callers ask with non-decreasing positions (or repeat one), so the earlier
    answer is reused while it still lies ahead and every search covers new
    text: linear time over the whole document."""

    def __init__(self, text: str, needle: Union[str, re.Pattern[str]],
                 accept: Optional[Callable[[re.Match[str]], bool]] = None):
        self.text, self.needle, self.accept = text, needle, accept
        self.asked: Optional[int] = None
        self.hit: Optional[Tuple[int, int]] = None      # (start, end); None = no more

    def __call__(self, pos: int) -> Optional[Tuple[int, int]]:
        if self.asked is not None and self.asked <= pos and (
                self.hit is None or self.hit[0] >= pos):
            return self.hit
        self.asked = pos
        if isinstance(self.needle, str):
            i = self.text.find(self.needle, pos)
            self.hit = (i, i + len(self.needle)) if i >= 0 else None
        else:
            m = self.needle.search(self.text, pos)
            while m is not None and self.accept is not None and not self.accept(m):
                m = self.needle.search(self.text, m.start() + 1)
            self.hit = m.span() if m else None
        return self.hit


def _fold(text: str) -> str:
    """Per-character simple lower case, as a case-insensitive backreference
    compares characters (str.lower() maps U+0130 to two characters)."""
    return "".join("i" if c == "\u0130" else c.lower() for c in text)


_MAX_HREF_RETRIES = 16


def _anchors(body: str) -> Iterator[Tuple[str, str]]:
    """(href, inner HTML) of each link, as findall() with the "links" pattern
    above returns them.

    M19: a tag with several href attributes uses the first one that leads to a
    complete link, as HTML parsing keeps the first of duplicate attributes (the
    pattern with a lazy `[^>]*?` before `href`). The greedy pattern used the
    last, so a second, harmless href hid a deceptive first one. Which href that
    is depends only on the tag, so it is worked out once per tag (from at most
    the first _MAX_HREF_RETRIES href attributes) and reused for a later "<a"
    that starts inside the same tag."""
    next_gt = _Next(body, ">")
    # One finder chain per quote character: for each, the href attributes are
    # visited left to right, so every finder is asked non-decreasing positions.
    finders = {q: (_Next(body, q), _Next(body, ">"), _Next(body, _A_CLOSE)) for q in "\"'"}

    def link_for(href: re.Match[str]) -> Optional[Tuple[int, int, int, int]]:
        next_quote, next_tag_end, next_close = finders[href.group(1)]
        quote = next_quote(href.end())
        tag_end = next_tag_end(quote[1]) if quote else None
        close = next_close(tag_end[1]) if tag_end else None
        if quote is None or tag_end is None or close is None:
            return None
        return quote[0], tag_end[1], close[0], close[1]

    tag_gt = -1
    winner: Optional[Tuple[re.Match[str], Tuple[int, int, int, int]]] = None
    pos = 0
    while True:
        m = _A_OPEN.search(body, pos)
        if m is None:
            return
        start = m.start()
        gt = next_gt(start)
        if gt is None:
            return                               # no '>' left: no later link can match
        if gt[0] != tag_gt:                      # a new tag: find its working href once
            tag_gt, winner = gt[0], None
            for href in islice(_A_HREF.finditer(body, m.end(), gt[0]), _MAX_HREF_RETRIES):
                found = link_for(href)           # the first one that works (M19)
                if found:
                    winner = (href, found)
                    break
        if winner is None or winner[0].start() < m.end():
            pos = start + 1
            continue
        href, (value_end, inner_start, inner_end, link_end) = winner
        yield body[href.end():value_end], body[inner_start:inner_end]
        pos = link_end


def _first_domain(text: str) -> str:
    """The first match of the "domain" pattern above, or "".

    When a match attempt fails at a position, it also fails at every later
    position of the same dotted run, since those offer a subset of the same
    candidate endings. The run is skipped instead of being retried there."""
    pos = 0
    while True:
        s = _DOMAIN_START.search(text, pos)
        if s is None:
            return ""
        start = s.start()
        m = _DOMAIN_IN_TEXT.match(text, start)
        if m:
            return m.group(1)
        chain = _DOMAIN_CHAIN.match(text, start)
        if chain:
            pos = chain.end()                     # the last, undotted segment can still start one
        else:
            seg = _DOMAIN_SEGMENT.match(text, start)
            pos = max(seg.end() if seg else start, start) + 1


def _same_folded_name(key: str) -> Callable[[re.Match[str]], bool]:
    def accept(close: re.Match[str]) -> bool:
        return _fold(close.group(1)) == key
    return accept


def _strip_script_style(body: str) -> str:
    """The "scripts" pattern above, each match replaced by one space."""
    closers: Dict[str, _Next] = {}           # by folded name: a handful at most
    out: List[str] = []
    done = pos = 0
    while True:
        m = _SCRIPT_OPEN.search(body, pos)
        if m is None:
            break
        key = _fold(m.group(1))
        if key not in closers:
            closers[key] = _Next(body, _SCRIPT_CLOSE, _same_folded_name(key))
        close = closers[key](m.end())
        if close is None:
            pos = m.start() + 1
            continue
        out += [body[done:m.start()], " "]
        done = pos = close[1]
    out.append(body[done:])
    return "".join(out)


def _strip_tags(text: str, repl: str) -> str:
    """_TAG.sub(repl, text) without the quadratic scan when a '<' is never
    closed: no tag can start after the last '>'."""
    last = text.rfind(">")
    if last < 0:
        return text
    return _TAG.sub(repl, text[:last + 1]) + text[last + 1:]

# MS-OXPROPS property tags used from .msg files (stream names are
# __substg1.0_<TAG><TYPE>, TYPE 001F = UTF-16 string, 001E = 8-bit string,
# 0102 = binary).
_P_SUBJECT = "0037"
_P_SENDER_NAME = "0C1A"
_P_SENDER_EMAIL = "0C1F"
_P_SENDER_SMTP = "5D01"
_P_TRANSPORT_HEADERS = "007D"
_P_BODY = "1000"
_P_BODY_HTML = "1013"
_P_ATTACH_DATA = "3701"
_P_ATTACH_LONG_NAME = "3707"
_P_ATTACH_NAME = "3704"
_P_ATTACH_MIME = "370E"
_P_DISPLAY_NAME = "3001"
_EMBEDDED_MSG = "__substg1.0_3701000D"   # PR_ATTACH_DATA_OBJ: an Outlook item inside
_PR_ATTACH_METHOD = 0x37050003           # PT_LONG in the attachment's property stream
_ATTACH_OLE = 6                          # (5 = ATTACH_EMBEDDED_MSG)
# An OLE object's storage, by the stream that identifies what it holds.
_OLE_DOCUMENT_STREAMS = (("WordDocument", ".doc"), ("Workbook", ".xls"), ("Book", ".xls"),
                         ("PowerPoint Document", ".ppt"))
_PROGID_EXTENSIONS = {
    "word.document.12": ".docx", "word.documentmacroenabled.12": ".docm",
    "excel.sheet.12": ".xlsx", "excel.sheetmacroenabled.12": ".xlsm",
    "excel.sheetbinarymacroenabled.12": ".xlsb",
    "powerpoint.show.12": ".pptx", "powerpoint.showmacroenabled.12": ".pptm",
}
_MAX_EMBEDDED_DEPTH = 3


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

@dataclass
class AttachmentInfo:
    filename: str                   # sanitised display name
    content_type: str = ""
    size: int = 0
    sha256: str = ""
    executable: bool = False
    double_extension: bool = False
    rtlo: bool = False
    path: Optional[str] = None      # sandbox path while the context is open

    def as_dict(self) -> Dict:
        return {"filename": self.filename, "content_type": self.content_type,
                "size": self.size, "sha256": self.sha256, "executable": self.executable,
                "double_extension": self.double_extension, "rtlo": self.rtlo}


@dataclass
class AuthResult:
    spf: Optional[str] = None       # pass | fail | softfail | neutral | none | ... | None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None
    authserv_id: str = ""           # who wrote the trusted Authentication-Results
    ignored_headers: int = 0        # lower (sender-controlled) copies that were ignored

    @property
    def present(self) -> bool:
        return any(v is not None for v in (self.spf, self.dkim, self.dmarc))

    @property
    def failures(self) -> List[str]:
        return [n for n, v in (("SPF", self.spf), ("DKIM", self.dkim), ("DMARC", self.dmarc))
                if v in _AUTH_FAIL]

    @property
    def all_pass(self) -> bool:
        vals = [v for v in (self.spf, self.dkim, self.dmarc) if v is not None]
        return bool(vals) and all(v in _AUTH_PASS for v in vals)

    def as_dict(self) -> Dict:
        return {"spf": self.spf, "dkim": self.dkim, "dmarc": self.dmarc,
                "authserv_id": self.authserv_id, "ignored_headers": self.ignored_headers,
                "failures": self.failures}


# "Password: 1234" next to an encrypted attachment: the gateway cannot open the
# archive, the victim can. Labels in the languages delivery campaigns use most.
_PASSWORD_LABELS = (  # label words, not a password
    r"password|passwort|kennwort|passcode|pass|pwd|pw|code|mot de passe|"  # noqa: S105
    r"contrase(?:n|ñ)a|senha|parola|wachtwoord|has(?:l|ł)o|şifre|sifre|"
    # Arabic labels as escapes (no Arabic script in the source): kalimat al-murur / kalimat al-sirr
    # (password), al-raqm al-sirri (secret number) and kud (code).
    r"\u0643\u0644\u0645\u0629 (?:\u0627\u0644\u0645\u0631\u0648\u0631|\u0627\u0644\u0633\u0631)|"
    r"\u0627\u0644\u0631\u0642\u0645 \u0627\u0644\u0633\u0631\u064a|\u0643\u0648\u062f|пароль")
_PASSWORD_RX = re.compile(
    r"(?:^|[\s(\[])(?:" + _PASSWORD_LABELS + r")(?:\s+(?:is|ist|est|es|é))?(?:\s*[:=：\-–])?\s*"
    r"[\"'“«‘]?([^\s\"'”»’<>]{3,40})", re.I | re.M)
_NOT_PASSWORDS = frozenset({"the", "for", "and", "attached", "below", "above", "file", "files",
                            "zip", "archive", "document", "is", "please", "to", "you", "your"})


def archive_passwords(*texts: str, limit: int = 5) -> List[str]:
    """Password candidates written in a message ("Password: 4471", "PW = Inv2024")."""
    found: List[str] = []
    for text in texts:
        for m in _PASSWORD_RX.finditer(text or ""):
            token = m.group(1)
            # "Password: Inv2024!" keeps the "!", "Password: 4471." loses the full stop:
            # both spellings are tried, the exact one first.
            for cand in (token, token.rstrip(".,;:!?)]")):
                if (3 <= len(cand) <= 32 and cand.lower() not in _NOT_PASSWORDS
                        and cand not in found):
                    found.append(cand)
            if len(found) >= limit:
                return found[:limit]
    return found


@dataclass
class MailResult:
    available: bool = True
    is_mail: bool = False
    format: str = ""                # eml | msg
    subject: str = ""
    from_header: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    auth: AuthResult = field(default_factory=AuthResult)
    display_name_spoof: bool = False
    display_name_spoof_reason: str = ""
    reply_to_mismatch: bool = False
    lure_subject: List[str] = field(default_factory=list)
    deceptive_links: List[str] = field(default_factory=list)
    link_count: int = 0
    attachments: List[AttachmentInfo] = field(default_factory=list)
    attachments_skipped: int = 0
    body_text: str = ""             # plain text (HTML stripped) for prompt-guard / LLM
    body_not_checked: str = ""      # TX-1: body text over the limit, not read (partial)
    structure_not_kept: str = ""    # CR-35: nesting too deep to parse; parts read flat (partial)
    html_hidden: Optional[HiddenTextResult] = None   # CR-9: injection hidden in the HTML body
    archive_passwords: List[str] = field(default_factory=list)   # "Password: ..." in the mail
    error: str = ""
    detail: str = ""

    @property
    def executable_attachments(self) -> List[str]:
        return [a.filename for a in self.attachments if a.executable]

    @property
    def double_extension_attachments(self) -> List[str]:
        return [a.filename for a in self.attachments if a.double_extension]

    @property
    def rtlo_attachments(self) -> List[str]:
        return [a.filename for a in self.attachments if a.rtlo]

    def as_dict(self) -> Dict:
        return {
            "available": self.available, "is_mail": self.is_mail, "format": self.format,
            "subject": self.subject, "from": self.from_header,
            "from_address": self.from_address, "from_domain": self.from_domain,
            "reply_to_domain": self.reply_to_domain,
            "return_path_domain": self.return_path_domain,
            "auth": self.auth.as_dict(),
            "display_name_spoof": self.display_name_spoof,
            "display_name_spoof_reason": self.display_name_spoof_reason,
            "reply_to_mismatch": self.reply_to_mismatch,
            "lure_subject": self.lure_subject,
            "archive_passwords": self.archive_passwords,
            "deceptive_links": self.deceptive_links[:10],
            "link_count": self.link_count,
            "attachment_count": len(self.attachments),
            "attachments": [a.as_dict() for a in self.attachments[:100]],
            "attachments_skipped": self.attachments_skipped,
            "executable_attachments": self.executable_attachments,
            "double_extension_attachments": self.double_extension_attachments,
            "rtlo_attachments": self.rtlo_attachments,
            "error": self.error, "detail": self.detail,
            **({"body_not_checked": self.body_not_checked} if self.body_not_checked else {}),
            **({"structure_not_kept": self.structure_not_kept}
               if self.structure_not_kept else {}),
        }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class MailAnalyzer:
    """Parse a saved e-mail and extract attachments into a temporary sandbox."""

    SUPPORTED_EXTENSIONS = frozenset({".eml", ".msg"})

    def __init__(self, max_attachments: int = 50,
                 max_total_bytes: int = 100 * 1024 * 1024,
                 max_message_bytes: int = 60 * 1024 * 1024):
        self.max_attachments = int(max_attachments)
        self.max_total_bytes = int(max_total_bytes)
        self.max_message_bytes = int(max_message_bytes)

    def is_mail(self, file_path: PathLike) -> bool:
        return Path(file_path).suffix.lower() in self.SUPPORTED_EXTENSIONS

    @contextlib.contextmanager
    def open(self, file_path: PathLike) -> Iterator[MailResult]:
        """Analyse the message; attachments exist on disk only inside the block."""
        path = Path(file_path)
        res = MailResult(is_mail=True)
        sandbox = own_temp.make("hrd_mail_")
        try:
            try:
                self._analyze(path, sandbox, res)
            except Exception as exc:
                logger.debug("MailGuard failed on %s", path, exc_info=True)
                res.error = res.error or f"{type(exc).__name__}: {exc}"
            res.detail = _summary(res)
            yield res
        finally:
            shutil.rmtree(sandbox, ignore_errors=True)

    def analyze(self, file_path: PathLike) -> MailResult:
        """Header/body analysis only (attachments are inspected, then discarded)."""
        with self.open(file_path) as res:
            for a in res.attachments:
                a.path = None
            return res

    # ------------------------------------------------------------ dispatch
    def _analyze(self, path: Path, sandbox: Path, res: MailResult) -> None:
        size = path.stat().st_size
        if size > self.max_message_bytes:
            res.error = (f"Message is {size:,} bytes, above the "
                         f"{self.max_message_bytes:,}-byte analysis limit.")
            return
        with open(path, "rb") as fh:
            head = fh.read(8)
        if head.startswith(_OLE_MAGIC) or path.suffix.lower() == ".msg":
            res.format = "msg"
            if not head.startswith(_OLE_MAGIC):
                # Outlook can "save as .msg" in plain-text RFC 822 form too.
                res.format = "eml"
                self._parse_eml(path.read_bytes(), sandbox, res)
                return
            if not MSG_AVAILABLE:
                res.available = False
                res.error = "olefile is not installed (pip install oletools)."
                return
            self._parse_msg(path, sandbox, res)
        else:
            res.format = "eml"
            self._parse_eml(path.read_bytes(), sandbox, res)

    # ----------------------------------------------------------------- EML
    def _parse_eml(self, raw: bytes, sandbox: Path, res: MailResult) -> None:
        try:
            msg = email.message_from_bytes(raw, policy=email.policy.compat32)
        except RecursionError:
            # The standard parser recurses once per nested multipart and stops near
            # 1,000 levels; read every part flat so attachments are still scanned (CR-35).
            msg = _flat_message(raw)
            res.structure_not_kept = ("MIME nesting too deep to parse; every part was read "
                                      "without its nesting")
        self._judge_headers(msg, res)
        plain, html_parts = [], []
        for part in _leaf_parts(msg):
            ctype = part.get_content_type()
            disposition = (part.get_content_disposition() or "").lower()
            filename = _decode_words(part.get_filename() or "")
            if ctype == "message/rfc822":
                # Attached e-mail: saved as .eml so the scan pipeline recurses
                # into it (and its own attachments) with its own verdict.
                data = _rfc822_bytes(part)
                if data:
                    name = filename or "attached-message.eml"
                    if not name.lower().endswith(".eml"):
                        name += ".eml"
                    self._add_attachment(data, name, ctype, sandbox, res)
            elif disposition == "attachment" or filename or not ctype.startswith("text/"):
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    self._add_attachment(payload, filename, ctype, sandbox, res)
            elif ctype == "text/html":
                html_parts.append(_decode_text(part))
            else:
                plain.append(_decode_text(part))
        self._judge_body("\n".join(plain), "\n".join(html_parts), res)

    # ----------------------------------------------------------------- MSG
    def _parse_msg(self, path: Path, sandbox: Path, res: MailResult) -> None:
        with _olefile.OleFileIO(str(path)) as ole:
            def prop(tag: str, storage: str = "") -> Optional[str]:
                return _msg_string(ole, tag, storage)

            headers_text = prop(_P_TRANSPORT_HEADERS) or ""
            if headers_text.strip():
                hdr_msg = email.message_from_string(headers_text.strip() + "\n\n",
                                                    policy=email.policy.compat32)
            else:
                hdr_msg = Message()
            # Fill gaps from MAPI properties (drafts / sent items have no headers).
            subject = prop(_P_SUBJECT)
            if not hdr_msg.get("Subject") and subject:
                hdr_msg["Subject"] = subject
            if not hdr_msg.get("From"):
                addr = prop(_P_SENDER_SMTP) or prop(_P_SENDER_EMAIL) or ""
                if addr and "@" not in addr:
                    addr = ""                   # Exchange DN, not an SMTP address
                name = prop(_P_SENDER_NAME) or ""
                if addr or name:
                    hdr_msg["From"] = f'"{name}" <{addr}>' if addr else name
            self._judge_headers(hdr_msg, res)

            html_body = ""
            raw_html = _msg_binary(ole, _P_BODY_HTML)
            if raw_html:
                html_body = raw_html.decode("utf-8", errors="replace")
            self._judge_body(prop(_P_BODY) or "", html_body, res)

            storages = _attachment_storages(ole, "")
            for i, storage in enumerate(storages):
                if len(res.attachments) >= self.max_attachments:
                    # each remaining storage would be skipped one by one, with ~7
                    # linear olefile lookups each (O(n^2) on 40k storages)
                    res.attachments_skipped += len(storages) - i
                    break
                data = _msg_binary(ole, _P_ATTACH_DATA, storage)
                name = (prop(_P_ATTACH_LONG_NAME, storage) or prop(_P_ATTACH_NAME, storage)
                        or "attachment.bin")
                mime = prop(_P_ATTACH_MIME, storage) or ""
                if data is None:
                    embedded = f"{storage}/{_EMBEDDED_MSG}"
                    if not ole.exists(embedded):
                        res.attachments_skipped += 1      # by reference / unknown method
                    elif _is_ole_object(ole, storage, embedded):
                        # A file or document embedded as an OLE object (Packager
                        # "invoice.pdf" icons hiding an .exe are the classic case).
                        title = (prop(_P_ATTACH_LONG_NAME, storage)
                                 or prop(_P_ATTACH_NAME, storage)
                                 or prop(_P_DISPLAY_NAME, storage) or "embedded-object")
                        payload = _ole_object_payload(ole, embedded, title)
                        if payload is None:
                            res.attachments_skipped += 1
                        else:
                            self._add_attachment(payload[1], payload[0], "", sandbox, res)
                    else:
                        # An Outlook item attached to an Outlook item: rebuilt as
                        # .eml so it is scanned like any attached e-mail.
                        budget = {"left": self.max_attachments, "bytes": self.max_total_bytes,
                                  "skipped": 0}
                        eml = _embedded_msg_to_eml(ole, embedded, 1, budget)
                        res.attachments_skipped += budget["skipped"]
                        title = (prop(_P_DISPLAY_NAME, storage)
                                 or _msg_string(ole, _P_SUBJECT, embedded) or "attached-message")
                        self._add_attachment(eml, _eml_name(title), "message/rfc822", sandbox, res)
                    continue
                self._add_attachment(data, name, mime, sandbox, res)

    # -------------------------------------------------------------- checks
    def _judge_headers(self, msg: Message, res: MailResult) -> None:
        res.subject = _decode_words(msg.get("Subject", "") or "")
        res.from_header = _decode_words(msg.get("From", "") or "")
        name, addr = parseaddr(res.from_header)
        res.from_address = addr.lower() if "@" in addr else ""
        res.from_domain = _domain_of(addr)

        reply = getaddresses([_decode_words(v) for v in (msg.get_all("Reply-To") or [])])
        reply_domains = {_domain_of(a) for _, a in reply if _domain_of(a)}
        if reply_domains:
            res.reply_to_domain = sorted(reply_domains)[0]
            if res.from_domain and not any(_same_org(d, res.from_domain) for d in reply_domains):
                res.reply_to_mismatch = True
        res.return_path_domain = _domain_of(parseaddr(msg.get("Return-Path", "") or "")[1])

        reason = _display_name_spoof(name, res.from_domain)
        if reason:
            res.display_name_spoof, res.display_name_spoof_reason = True, reason

        res.lure_subject = [label for label, rx in _LURE_SUBJECT_PATTERNS
                            if rx.search(res.subject)]
        _parse_auth(msg, res.auth)

    def _judge_body(self, plain: str, html_body: str, res: MailResult) -> None:
        text_from_html = ""
        if html_body:
            # CR-9: the plain part may hide nothing while the HTML part hides an
            # instruction to an AI that reads the raw HTML
            res.html_hidden = html_hidden_injection(html_body)
            for href, inner in _anchors(html_body):
                res.link_count += 1
                shown = html.unescape(_strip_tags(inner, "")).strip()
                target = _domain_of_url(html.unescape(href))
                domain = _first_domain(shown).lower()
                if target and domain and not _same_org(domain, target):
                    if len(res.deceptive_links) < 20:
                        res.deceptive_links.append(f"text shows {domain} "
                                                   f"-> link goes to {target}")
            text_from_html = html.unescape(_strip_tags(_strip_script_style(html_body), " "))
        body = plain.strip() or text_from_html
        body = re.sub(r"[ \t\r\f\v]+", " ", body).strip()
        res.body_text = body[:MAX_BODY_CHARS]
        if body[MAX_BODY_CHARS:].strip():
            res.body_not_checked = (f"message text after the first {MAX_BODY_CHARS:,} "
                                    "characters not read")
        res.archive_passwords = archive_passwords(res.subject, res.body_text)

    def _add_attachment(self, data: bytes, name: str, ctype: str, sandbox: Path,
                        res: MailResult) -> None:
        used = sum(a.size for a in res.attachments)
        if len(res.attachments) >= self.max_attachments or used + len(data) > self.max_total_bytes:
            res.attachments_skipped += 1
            return
        base = PurePosixPath(name.replace("\\", "/")).name or "attachment.bin"
        clean = windows_name(base.replace(RTLO, ""))           # M24: as Windows saves it
        suffixes = [s.strip().lower() for s in PurePosixPath(clean).suffixes]
        info = AttachmentInfo(
            filename=visible_name(base), content_type=ctype, size=len(data),
            sha256=hashlib.sha256(data).hexdigest(), rtlo=RTLO in base)
        if suffixes and suffixes[-1] in _RISKY_ATTACHMENT_EXTENSIONS:
            info.executable = True
            info.double_extension = len(suffixes) >= 2 and suffixes[-2] in LURE_EXTENSIONS
        target_dir = sandbox / f"a{len(res.attachments):04d}"
        target_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^\w.\- ]", "_", clean)[-120:].lstrip(".") or "attachment.bin"
        target = target_dir / not_a_device(safe)
        target.write_bytes(data)
        info.path = str(target)
        res.attachments.append(info)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _leaf_parts(msg: Message) -> Iterator[Message]:
    """Like Message.walk() but treats an attached message/rfc822 as one leaf.
    An explicit stack, not recursion: deep nesting must not stop the walk (CR-35);
    the message size limit bounds the number of parts."""
    stack = [msg]
    while stack:
        part = stack.pop()
        if part.get_content_type() != "message/rfc822" and part.is_multipart():
            subs = [p for p in (part.get_payload() or []) if isinstance(p, Message)]
            stack.extend(reversed(subs))          # keep document order
        else:
            yield part


_BOUNDARY = re.compile(rb'boundary\s*=\s*(?:"([^"\r\n]{1,200})"|([^\s;"]{1,200}))', re.I)


def _flat_message(raw: bytes) -> Message:
    """A multipart Message holding the top-level headers and every leaf part of `raw`
    as direct children, found by splitting on every declared boundary line. No
    recursion, so any nesting depth is read; the nesting itself is lost."""
    boundaries = {m.group(1) or m.group(2) for m in _BOUNDARY.finditer(raw)}
    segments: List[List[bytes]] = [[]]
    for line in raw.splitlines(keepends=True):
        bare = line.rstrip(b"\r\n").rstrip(b" \t")
        if bare.startswith(b"--"):
            mark = bare[2:-2] if bare.endswith(b"--") and bare[2:-2] in boundaries else bare[2:]
            if mark in boundaries:
                segments.append([])
                continue
        segments[-1].append(line)
    top = email.message_from_bytes(b"".join(segments[0]).split(b"\r\n\r\n", 1)[0]
                                   .split(b"\n\n", 1)[0] + b"\r\n\r\n",
                                   policy=email.policy.compat32)
    leaves: List[Union[Message, str]] = []
    for seg in segments[1:]:
        if not b"".join(seg).strip():
            continue
        part = email.message_from_bytes(b"".join(seg), policy=email.policy.compat32)
        if not part.get_content_type().startswith("multipart/"):
            leaves.append(part)
    flat = Message()
    for key, value in top.items():
        if key.lower() not in ("content-type", "content-transfer-encoding"):
            flat[key] = value
    flat["Content-Type"] = "multipart/mixed"
    flat.set_payload(leaves)
    return flat


def _rfc822_bytes(part: Message) -> bytes:
    """Raw bytes of an attached message, undoing a (non-standard but common)
    base64 / quoted-printable transfer encoding on the message/rfc822 part."""
    inner = part.get_payload()
    if isinstance(inner, list) and inner and isinstance(inner[0], Message):
        raw = inner[0].as_bytes()
    elif isinstance(inner, (str, bytes)):
        raw = inner.encode("latin-1", "replace") if isinstance(inner, str) else inner
    else:
        return b""
    cte = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
    try:
        if cte == "base64":
            return base64.b64decode(b"".join(raw.split()), validate=False)
        if cte == "quoted-printable":
            return quopri.decodestring(raw)
    except (binascii.Error, ValueError):
        pass
    return raw


def _decode_words(value: str) -> str:
    """Decode RFC 2047 encoded-words ("=?utf-8?b?...?=") into text."""
    if not value:
        return ""
    try:
        from email.header import decode_header, make_header
        return str(make_header(decode_header(value))).strip()
    except Exception:
        return str(value).strip()


def _decode_text(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        payload = b""
    charset = part.get_content_charset() or "utf-8"
    try:
        # M22: punycode is not a MIME charset and decodes in quadratic time.
        if codecs.lookup(charset).name == "punycode":
            charset = "utf-8"
        return payload.decode(charset, errors="replace")
    # M33: idna and undefined raise UnicodeError even with errors="replace".
    except (LookupError, UnicodeError):
        return payload.decode("utf-8", errors="replace")


def _domain_of(address: str) -> str:
    address = (address or "").strip().strip("<>").lower()
    return address.rsplit("@", 1)[1].strip(".") if "@" in address else ""


def _domain_of_url(url: str) -> str:
    m = re.match(r"\s*[a-z][a-z0-9+.-]*://(?:[^@/\s]*@)?([^/:?#\s]+)", url, re.I)
    return m.group(1).lower().strip(".") if m else ""


def _registrable(domain: str) -> str:
    """Rough organisational domain: last two labels (three for co.uk-style)."""
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {
            "co", "com", "net", "org", "gov", "edu", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _same_org(a: str, b: str) -> bool:
    return bool(a and b) and _registrable(a) == _registrable(b)


def _display_name_spoof(display: str, from_domain: str) -> str:
    """Return a reason when the display name names another address or domain."""
    display = (display or "").strip().strip('"')
    if not display or not from_domain:
        return ""
    if "@" in display:
        shown = _domain_of(display.split()[-1] if " " in display else display)
        if shown and not _same_org(shown, from_domain):
            return f"display name shows an address at {shown} but the mail is from {from_domain}"
        return ""
    shown = _first_domain(display)        # M22: linear; the plain search was quadratic
    if "." in shown and not _same_org(shown.lower(), from_domain):
        return f"display name shows {shown.lower()} but the mail is from {from_domain}"
    return ""


def _parse_auth(msg: Message, auth: AuthResult) -> None:
    """Trust only the topmost Authentication-Results / Received-SPF headers."""
    results = msg.get_all("Authentication-Results") or []
    if results:
        top = " ".join(str(results[0]).split()).lower()
        auth.ignored_headers += len(results) - 1
        auth.authserv_id = top.split(";", 1)[0].strip()[:120]
        for method in ("spf", "dkim", "dmarc"):
            found = re.findall(rf"(?:^|[;\s]){method}\s*=\s*([a-z]+)", top)
            if not found:
                continue
            # Several DKIM signatures are normal; one valid signature is enough.
            value = "pass" if method == "dkim" and "pass" in found else found[0]
            setattr(auth, method, value)
    received_spf = msg.get_all("Received-SPF") or []
    if received_spf:
        auth.ignored_headers += len(received_spf) - 1
        if auth.spf is None:
            m = re.match(r"\s*([a-z]+)", str(received_spf[0]), re.I)
            if m:
                auth.spf = m.group(1).lower()


def _msg_stream(ole, tag: str, types: Tuple[str, ...], storage: str) -> Optional[bytes]:
    """`storage` is a '/'-separated storage path ('' = the message root)."""
    for t in types:
        parts = (storage.split("/") if storage else []) + [f"__substg1.0_{tag}{t}"]
        if ole.exists("/".join(parts)):
            return ole.openstream(parts).read()
    return None


def _msg_string(ole, tag: str, storage: str = "") -> Optional[str]:
    raw = _msg_stream(ole, tag, ("001F",), storage)
    if raw is not None:
        return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    raw = _msg_stream(ole, tag, ("001E",), storage)
    if raw is not None:
        return raw.decode("cp1252", errors="replace").rstrip("\x00")
    return None


def _msg_binary(ole, tag: str, storage: str = "") -> Optional[bytes]:
    return _msg_stream(ole, tag, ("0102",), storage)


def _attachment_storages(ole, base: str) -> List[str]:
    """Attachment storages directly under `base`, as '/'-joined paths."""
    prefix = base.split("/") if base else []
    found = set()
    for entry in ole.listdir(streams=True, storages=False):
        if (len(entry) > len(prefix) + 1 and entry[:len(prefix)] == prefix
                and entry[len(prefix)].lower().startswith("__attach_version1.0_")):
            found.add("/".join(entry[:len(prefix) + 1]))
    return sorted(found)


def _stream_names(ole, storage: str) -> List[List[str]]:
    """Every stream path below `storage`, relative to it."""
    prefix = storage.split("/")
    return [entry[len(prefix):] for entry in ole.listdir(streams=True, storages=False)
            if len(entry) > len(prefix) and entry[:len(prefix)] == prefix]


def _attach_method(ole, storage: str) -> Optional[int]:
    """PR_ATTACH_METHOD from the attachment's fixed-size property stream."""
    path = storage.split("/") + ["__properties_version1.0"]
    if not ole.exists("/".join(path)):
        return None
    raw = ole.openstream(path).read()
    for off in range(8, len(raw) - 15, 16):          # 8-byte header, 16-byte entries
        if struct.unpack_from("<I", raw, off)[0] == _PR_ATTACH_METHOD:
            return struct.unpack_from("<I", raw, off + 8)[0]
    return None


def _is_ole_object(ole, storage: str, obj: str) -> bool:
    """True for an embedded OLE object, False for an embedded Outlook item (both
    live in the same PR_ATTACH_DATA_OBJ storage)."""
    method = _attach_method(ole, storage)
    if method is not None:
        return method == _ATTACH_OLE
    # No method recorded: a message has MAPI property streams, an object doesn't.
    return not any(len(n) == 1 and (n[0].startswith("__substg1.0_")
                                    or n[0] == "__properties_version1.0")
                   for n in _stream_names(ole, obj))


def parse_ole10native(raw: bytes) -> Optional[Tuple[str, str, bytes]]:
    """Decode a Packager "\\x01Ole10Native" stream: (label, real file name, data).

    The label is what the document shows under the icon; the file name (from
    the temp / source path) is what actually runs when it is double-clicked.
    """
    def cstr(pos: int) -> Tuple[str, int]:
        end = raw.index(b"\x00", pos)
        return raw[pos:end].decode("latin-1"), end + 1
    try:
        pos = 4 + 2                                    # total size, type (2)
        label, pos = cstr(pos)
        src_path, pos = cstr(pos)
        pos += 4                                       # flags (0x0000, 0x0003)
        temp_len = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        temp_path = raw[pos:pos + temp_len].split(b"\x00")[0].decode("latin-1")
        pos += temp_len
        size = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
    except (ValueError, struct.error):
        return None
    data = raw[pos:pos + size]
    if len(data) != size:
        return None
    real = next((p.replace("\\", "/").rsplit("/", 1)[-1] for p in (temp_path, src_path, label)
                 if p.replace("\\", "/").rsplit("/", 1)[-1]), "")
    return label, real or "packaged-object.bin", data


def _compobj_progid(raw: Optional[bytes]) -> str:
    """The ProgID recorded in a "\\x01CompObj" stream ('' if unreadable)."""
    if not raw:
        return ""
    try:
        pos = 28                                       # CompObjHeader
        n = struct.unpack_from("<I", raw, pos)[0]      # AnsiUserType
        pos += 4 + n
        marker = struct.unpack_from("<I", raw, pos)[0] # AnsiClipboardFormat
        pos += 4
        if marker in (0xFFFFFFFF, 0xFFFFFFFE):
            pos += 4
        elif marker:
            pos += marker
        n = struct.unpack_from("<I", raw, pos)[0]      # ProgID
        if not 0 < n < 256:
            return ""
        return raw[pos + 4:pos + 4 + n].split(b"\x00")[0].decode("latin-1")
    except struct.error:
        return ""


def _ole_object_payload(ole, obj: str, title: str) -> Optional[Tuple[str, bytes]]:
    """The file inside an OLE object attachment as (file name, bytes), or None."""
    parts = obj.split("/")

    def stream(name: str) -> Optional[bytes]:
        path = parts + [name]
        return ole.openstream(path).read() if ole.exists("/".join(path)) else None

    stem = PurePosixPath(title.replace("\\", "/")).stem or "embedded-object"
    native = stream("\x01Ole10Native")
    if native is not None:
        decoded = parse_ole10native(native)
        if decoded is not None:
            _label, real, data = decoded
            return real, data
    progid = _compobj_progid(stream("\x01CompObj")).lower()
    package = stream("Package")                        # an embedded OOXML file
    if package is not None:
        ext = _PROGID_EXTENSIONS.get(progid) or (".zip" if package[:2] == b"PK" else ".bin")
        return stem + ext, package
    contents = stream("CONTENTS")                      # e.g. an embedded PDF
    if contents is not None:
        return stem + (".pdf" if contents.lstrip()[:5] == b"%PDF-" else ".bin"), contents
    names = _stream_names(ole, obj)
    top = {n[0] for n in names if len(n) == 1}
    for marker, ext in _OLE_DOCUMENT_STREAMS:
        if marker in top:
            # A legacy Office document is itself a storage: repack it as a
            # standalone compound file so the macro and YARA layers can read it.
            tree: Dict = {}
            total = 0
            for rel in names:
                data = ole.openstream(parts + rel).read()
                total += len(data)
                if total > MAX_TREE_BYTES:
                    return None
                node = tree
                for d in rel[:-1]:
                    node = node.setdefault(d, {})
                node[rel[-1]] = data
            try:
                return stem + ext, write_cfb(tree)
            except ValueError:
                return None
    return None


def _eml_name(title: str) -> str:
    title = re.sub(r"[\\/:*?\"<>|\x00-\x1f]", "_", title).strip() or "attached-message"
    return title[:100] + ("" if title.lower().endswith(".eml") else ".eml")


def _embedded_msg_to_eml(ole, base: str, depth: int, budget: Dict[str, int]) -> bytes:
    """Rebuild an embedded Outlook item as RFC 822 bytes (headers, bodies,
    attachments; deeper embedded items recursively, up to a fixed depth).

    `budget` ("left" attachments, "bytes", "skipped"), shared by the nested
    items, bounds what is held: streams may overlap inside one FAT chain, so
    K attachments of a 2.5 MB file could read about K^2/2 sectors (audit
    2026-11-30). Past the budget an attachment is counted in "skipped"."""
    from email.mime.application import MIMEApplication
    from email.mime.message import MIMEMessage
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText

    def prop(tag: str, storage: str = base) -> Optional[str]:
        return _msg_string(ole, tag, storage)

    out = MIMEMultipart("mixed")
    headers_text = prop(_P_TRANSPORT_HEADERS) or ""
    if headers_text.strip():
        parsed = email.message_from_string(headers_text.strip() + "\n\n",
                                           policy=email.policy.compat32)
        for key, value in parsed.items():
            if key.lower() not in ("content-type", "mime-version", "content-transfer-encoding"):
                out[key] = value
    subject = prop(_P_SUBJECT)
    if not out.get("Subject") and subject:
        out["Subject"] = subject
    if not out.get("From"):
        addr = prop(_P_SENDER_SMTP) or prop(_P_SENDER_EMAIL) or ""
        name = prop(_P_SENDER_NAME) or ""
        if addr and "@" in addr:
            out["From"] = f'"{name}" <{addr}>' if name else addr
        elif name:
            out["From"] = name
    body = MIMEMultipart("alternative")
    body.attach(MIMEText(prop(_P_BODY) or "", "plain", "utf-8"))
    raw_html = _msg_binary(ole, _P_BODY_HTML, base)
    if raw_html:
        body.attach(MIMEText(raw_html.decode("utf-8", errors="replace"), "html", "utf-8"))
    out.attach(body)
    for storage in _attachment_storages(ole, base):
        if budget["left"] <= 0:
            budget["skipped"] += 1
            continue
        budget["left"] -= 1
        data = _msg_binary(ole, _P_ATTACH_DATA, storage)
        nested = f"{storage}/{_EMBEDDED_MSG}"
        name = (prop(_P_ATTACH_LONG_NAME, storage) or prop(_P_ATTACH_NAME, storage)
                or prop(_P_DISPLAY_NAME, storage) or "attachment.bin")
        if data is None and ole.exists(nested) and _is_ole_object(ole, storage, nested):
            payload = _ole_object_payload(ole, nested, name)
            if payload is not None:
                name, data = payload
        elif data is None and depth < _MAX_EMBEDDED_DEPTH and ole.exists(nested):
            inner = email.message_from_bytes(_embedded_msg_to_eml(ole, nested, depth + 1, budget),
                                             policy=email.policy.compat32)
            part = MIMEMessage(inner)
            title = prop(_P_DISPLAY_NAME, storage) or inner.get("Subject") or "attached-message"
            part.add_header("Content-Disposition", "attachment", filename=_eml_name(title))
            out.attach(part)
            continue
        if data is None:
            continue
        if len(data) > budget["bytes"]:
            budget["skipped"] += 1
            continue
        budget["bytes"] -= len(data)
        att = MIMEApplication(data, Name=name)
        att.add_header("Content-Disposition", "attachment", filename=name)
        out.attach(att)
    return out.as_bytes()


def _summary(res: MailResult) -> str:
    if res.error and not res.from_header and not res.attachments:
        return f"Could not analyse message: {res.error}"
    bits = [f"{res.format.upper() or 'mail'} from {res.from_address or 'unknown sender'}"]
    if res.auth.present:
        bits.append("auth " + ", ".join(f"{n}={v}" for n, v in
                                        (("SPF", res.auth.spf), ("DKIM", res.auth.dkim),
                                         ("DMARC", res.auth.dmarc)) if v))
    else:
        bits.append("no authentication results recorded")
    if res.display_name_spoof:
        bits.append("DISPLAY-NAME SPOOF: " + res.display_name_spoof_reason)
    if res.reply_to_mismatch:
        bits.append(f"replies go to {res.reply_to_domain}")
    if res.deceptive_links:
        bits.append(f"{len(res.deceptive_links)} deceptive link(s)")
    bits.append(f"{len(res.attachments)} attachment(s)")
    if res.executable_attachments:
        bits.append("risky attachment(s): " + ", ".join(res.executable_attachments[:3]))
    if res.attachments_skipped:
        bits.append(f"{res.attachments_skipped} attachment(s) not unpacked")
    return "; ".join(bits) + "."
