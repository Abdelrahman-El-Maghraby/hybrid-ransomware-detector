"""
Scan e-mail straight from a mailbox over IMAP.

A message saved to disk often lost its transport headers (drafts, sent items,
some exports), so SPF / DKIM / DMARC and the relay chain cannot be judged. Read
from the server, every message arrives exactly as delivered.

Safety and privacy:
  * TLS only: implicit TLS (port 993) or STARTTLS, certificate and host name
    verified with the system trust store. Plain-text IMAP is refused.
  * Read-only: the folder is opened with EXAMINE and bodies are fetched with
    BODY.PEEK[], so nothing is marked as read, moved or deleted.
  * Each message is written to a private temporary folder, scanned in an
    isolated worker process like any folder scan, and deleted afterwards.
  * Only messages not seen before are scanned: the last UID per mailbox folder
    is kept in a small state file (reset when the server's UIDVALIDITY changes).
  * Bounded: at most `max_messages` per run and `max_bytes` per message.
  * Use an app password (IMAP_PASSWORD); it is never logged or written to reports.
"""

from __future__ import annotations

import imaplib
import json
import logging
import os
import re
import shutil
import ssl
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from engine import own_temp

if TYPE_CHECKING:
    from engine.scanner import RansomwareScanner

logger = logging.getLogger("RansomwareScanner.mailbox")

_SIZE = re.compile(rb"RFC822\.SIZE (\d+)")


class MailboxError(Exception):
    pass


@dataclass
class ImapSettings:
    host: str
    user: str
    password: str = field(repr=False)
    port: int = 993
    starttls: bool = False            # port 143 with STARTTLS instead of implicit TLS
    folder: str = "INBOX"
    since_days: int = 7               # first run: look this far back
    max_messages: int = 200           # per run
    max_bytes: int = 25 * 1024 * 1024  # per message
    state_path: str = ""
    timeout: int = 60

    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> ImapSettings:
        if not config.get("imap_host") or not config.get("imap_user"):
            raise MailboxError("set IMAP_HOST and IMAP_USER (and IMAP_PASSWORD, an app password)")
        return cls(host=config["imap_host"], user=config["imap_user"],
                   password=config.get("imap_password", ""),
                   port=int(config.get("imap_port", 993) or 993),
                   starttls=bool(config.get("imap_starttls", False)),
                   folder=config.get("imap_folder") or "INBOX",
                   since_days=int(config.get("imap_since_days", 7) or 7),
                   max_messages=int(config.get("imap_max_messages", 200) or 200),
                   max_bytes=int(float(config.get("imap_max_mb", 25) or 25) * 1024 * 1024),
                   state_path=config.get("imap_state_path", ""),
                   timeout=int(config.get("http_timeout", 60) or 60))

    @property
    def key(self) -> str:
        return f"{self.user}@{self.host}:{self.port}/{self.folder}"


_FETCH_FAILED = object()               # _fetch: the server did not return the message


class _CutMessage(bytes):
    """L-C7: a message cut at max_bytes because the server did not report its size
    beforehand. It is scanned, and its result is marked partial."""


@dataclass
class MailboxRun:
    results: List[Dict[str, Any]] = field(default_factory=list)
    skipped_too_large: List[int] = field(default_factory=list)
    fetch_failed: List[int] = field(default_factory=list)   # the server did not return the body
    new_messages: int = 0
    more_waiting: bool = False         # more new messages than max_messages
    not_scanned: int = 0               # no isolated worker could start; retried next run


def _default_connect(s: ImapSettings) -> imaplib.IMAP4:
    context = ssl.create_default_context()        # verifies certificate + host name
    if s.starttls:
        conn = imaplib.IMAP4(s.host, s.port, timeout=s.timeout)
        conn.starttls(ssl_context=context)
        return conn
    return imaplib.IMAP4_SSL(s.host, s.port, ssl_context=context, timeout=s.timeout)


def _relabel(value: Any, temp_paths: Tuple[str, ...], label: str) -> Any:
    """Replace the temporary file path with the imap:// label in every text of a
    result, in place (CR-18). Longest spelling first (/private/var before /var)."""
    olds = sorted({p for p in temp_paths if p}, key=len, reverse=True)

    def fix(v: Any) -> Any:
        if isinstance(v, str):
            for old in olds:
                if old in v:
                    v = v.replace(old, label)
            return v
        if isinstance(v, dict):
            for k in v:
                v[k] = fix(v[k])
        elif isinstance(v, list):
            v[:] = [fix(x) for x in v]
        return v

    return fix(value)


class MailboxScanner:
    """Fetch new messages from one IMAP folder and scan them with the engine."""

    def __init__(self, scanner: RansomwareScanner, settings: ImapSettings,
                 connect: Callable[[ImapSettings], Any] = _default_connect):
        self.scanner = scanner
        self.settings = settings
        self.connect = connect

    # ------------------------------------------------------------------ state
    def _load_state(self) -> Dict[str, Any]:
        try:
            state: Dict[str, Any] = json.loads(
                Path(self.settings.state_path).read_text(encoding="utf-8"))
            return state
        except (OSError, ValueError, TypeError):
            return {}

    def _save_state(self, state: Dict[str, Any]) -> None:
        if not self.settings.state_path:
            return
        path = Path(self.settings.state_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
        os.replace(tmp, path)

    # ------------------------------------------------------------------ run
    def run(self) -> MailboxRun:
        s = self.settings
        out = MailboxRun()
        try:
            conn = self.connect(s)
        except (OSError, imaplib.IMAP4.error, ssl.SSLError) as e:
            raise MailboxError(f"cannot connect to {s.host}:{s.port}: {e}") from e
        workdir = own_temp.make("hrd_imap_")      # mode 700
        try:
            try:
                conn.login(s.user, s.password)
            except imaplib.IMAP4.error as e:
                raise MailboxError(f"login failed for {s.user}@{s.host}") from e
            typ, _ = conn.select(_quote(s.folder), readonly=True)   # EXAMINE: read-only
            if typ != "OK":
                raise MailboxError(f"cannot open folder {s.folder!r}")
            validity = _first_int(conn.response("UIDVALIDITY")[1])
            state = self._load_state()
            entry = state.get(s.key) or {}
            last_uid = int(entry.get("last_uid", 0)) if entry.get("uidvalidity") == validity else 0

            uids = self._new_uids(conn, last_uid)
            out.new_messages = len(uids)
            out.more_waiting = len(uids) > s.max_messages
            uids = uids[:s.max_messages]

            paths: List[str] = []
            labels: Dict[str, Tuple[int, str]] = {}
            cut: Set[int] = set()
            for uid in uids:
                raw = self._fetch(conn, uid)
                if raw is None:
                    out.skipped_too_large.append(uid)
                    continue
                if raw is _FETCH_FAILED:              # I-x: not a size problem
                    out.fetch_failed.append(uid)
                    continue
                if isinstance(raw, _CutMessage):
                    cut.add(uid)
                path = workdir / f"{uid}.eml"
                path.write_bytes(raw)
                paths.append(str(path))
                labels[str(path)] = (uid, f"imap://{s.user}@{s.host}/{s.folder};UID={uid}")

            from engine.workers import isolation_unavailable
            unscanned: Set[int] = set()
            if paths:
                for result in self.scanner._scan_targets(paths):
                    fetched = str(result.get("file_path", ""))
                    uid, label = labels.get(fetched, (0, ""))
                    if label:
                        # CR-18: no nested name (attachments, gaps) keeps the work folder
                        _relabel(result, (fetched, os.path.realpath(fetched)), label)
                        result["file_path"] = label
                        result["file_name"] = f"{s.folder} UID {uid}"
                        result["mailbox"] = {"host": s.host, "user": s.user,
                                             "folder": s.folder, "uid": uid}
                        if uid in cut:
                            _mark_cut(result, label, s.max_bytes)
                        if isolation_unavailable(result):
                            unscanned.add(uid)
                    out.results.append(result)
            out.not_scanned = len(unscanned)
            # Mark as seen only the messages up to the first one that was not
            # scanned (fail closed): the rest are fetched again on the next run.
            seen = last_uid
            for uid in uids:
                if uid in unscanned:
                    break
                seen = uid
            if unscanned:
                logger.error("Mailbox: %d message(s) were not scanned because no isolated "
                             "worker could start; they will be fetched again.", len(unscanned),
                             extra={"event": "mailbox_not_scanned", "files": len(unscanned)})
            if seen > last_uid:
                state[s.key] = {"uidvalidity": validity, "last_uid": seen}
                self._save_state(state)
            return out
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            try:
                conn.logout()
            except Exception:                    # already closed / broken connection
                pass

    def _new_uids(self, conn, last_uid: int) -> List[int]:
        if last_uid:
            typ, data = conn.uid("SEARCH", None, f"UID {last_uid + 1}:*")
        else:
            since = (date.today() - timedelta(days=self.settings.since_days)).strftime("%d-%b-%Y")
            typ, data = conn.uid("SEARCH", None, "SINCE", since)
        if typ != "OK":
            raise MailboxError("IMAP search failed")
        uids = sorted({int(x) for x in b" ".join(d for d in data if d).split() if x.isdigit()})
        return [u for u in uids if u > last_uid]   # "N:*" also returns the last one

    def _fetch(self, conn: imaplib.IMAP4, uid: int) -> Any:
        """The message, None when it is over the size limit, or _FETCH_FAILED."""
        typ, data = conn.uid("FETCH", str(uid), "(RFC822.SIZE)")
        size_match = _SIZE.search(b" ".join(_flatten(data))) if typ == "OK" else None
        if size_match and int(size_match.group(1)) > self.settings.max_bytes:
            logger.warning("Skipping UID %d: %s bytes is over the %d-byte limit.",
                           uid, size_match.group(1).decode(), self.settings.max_bytes)
            return None
        typ, data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")   # PEEK: stays unread
        if typ != "OK":
            logger.warning("Mailbox: the server did not return UID %d (%s).", uid, typ)
            return _FETCH_FAILED
        for item in data or []:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                if len(item[1]) > self.settings.max_bytes:       # L-C7: no size answer
                    logger.warning("Mailbox: UID %d was cut at the %d-byte limit (the server "
                                   "did not report its size); its scan is partial.",
                                   uid, self.settings.max_bytes)
                    return _CutMessage(item[1][:self.settings.max_bytes])
                return item[1]
        logger.warning("Mailbox: the answer for UID %d held no message.", uid)
        return _FETCH_FAILED


def _mark_cut(result: Dict[str, Any], label: str, max_bytes: int) -> None:
    """L-C7: the scan of a cut message is partial; its findings are kept."""
    from engine.completeness import PARTIAL, reason, verdict_label, worst
    result["mailbox"]["truncated"] = True
    result["incomplete_reasons"] = list(result.get("incomplete_reasons") or []) + [reason(
        PARTIAL, label, "mailbox",
        f"message cut at the {max_bytes}-byte limit (the server did not report its size): "
        "the rest was not scanned")]
    result["scan_status"] = worst([str(result.get("scan_status") or "complete"), PARTIAL])
    result["verdict_label"] = verdict_label(result)


def _quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _first_int(values: Optional[Iterable[object]]) -> int:
    for v in values or []:
        if v is None:
            continue
        text = v.decode() if isinstance(v, bytes) else str(v)
        if text.strip().isdigit():
            return int(text.strip())
    return 0


def _flatten(data: Optional[Iterable[object]]) -> List[bytes]:
    out: List[bytes] = []
    for item in data or []:
        if isinstance(item, tuple):
            out.extend(x for x in item if isinstance(x, bytes))
        elif isinstance(item, bytes):
            out.append(item)
    return out
