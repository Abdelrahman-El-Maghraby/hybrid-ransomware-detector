"""
The alert outbox (PR-08): alerts survive a receiver outage.

Each alert is saved as one JSON file of metadata in OUTBOX_DIR (the app-data
folder on the desktop, the analysis-state volume in Docker) before anything is
sent, then delivered on every configured channel - the webhook, e-mail, a SIEM
over syslog (core/siem.py) - and
retried with exponential backoff until it is delivered or older than
OUTBOX_MAX_AGE_HOURS. A refusal that a retry cannot change (a webhook 4xx other than
401, 403, 408, 409, 425 and 429; intel 403, e-mail not configured, or 422) removes
that channel's part with an error instead. At most OUTBOX_MAX_PENDING alerts wait;
a new alert beyond that is refused and reported. An alert's id is derived from what it reports, so the same
alert queued twice is delivered once (a `sent/` marker remembers it for the
maximum age). Files are written atomically and readable by the owner only.

Only metadata is stored: the webhook payload (core/outputs.alert_payload) and
the e-mail fields (core/mailer.EMAIL_FIELDS). Never file content, never a
secret: senders get their URL, key or password from the configuration.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import IO, Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .mailer import RateLimited, clean_text

logger = logging.getLogger("RansomwareScanner")

CHANNELS = ("webhook", "email", "console", "siem")
RANK = {"Clean": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
FIRST_RETRY_SECONDS = 30.0
MAX_RETRY_SECONDS = 3_600.0
FLUSH_WAIT_SECONDS = 30.0          # how long a flush waits for another one to finish
MAX_PENDING = 10_000               # OUTBOX_MAX_PENDING default
TMP_MAX_AGE_SECONDS = 3_600.0      # a `.alert.*.tmp` older than this was left by a crash
# Webhook 4xx answers a retry may change: auth (a secret or token being fixed),
# a time-out, a conflict, "too early" and rate limiting. Any other 4xx is final.
WEBHOOK_TEMPORARY_4XX = frozenset({401, 403, 408, 409, 425, 429})
# Intel /v1/alert/email: 403 = e-mail not configured there, 422 = fields refused.
INTEL_FINAL = frozenset({403, 422})
# the central console (api/console.py) refusing an alert it will never take
CONSOLE_FINAL = frozenset({400, 413, 422})
Sender = Callable[[Dict[str, Any]], None]


# ------------------------------------------------------------------ alerts
def _alert_id(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:32]


def risk_band(score: Any) -> str:
    try:
        value = max(0, min(100, int(float(score))))
    except (TypeError, ValueError):
        value = 0
    low = min(80, (value // 20) * 20)
    return f"{low}-{low + 20 if low < 80 else 100}"


def verdict_alert(result: Mapping[str, Any]) -> Dict[str, Any]:
    """The outbox entry for one scan result: the webhook payload as before (plus
    alert_id and kind) and the e-mail fields."""
    from .outputs import alert_payload
    sha = str(result.get("sha256_hash") or "")
    scan_time = str(result.get("scan_time") or "")
    path = str(result.get("file_path") or "")
    alert_id = _alert_id("verdict", sha, scan_time, path)
    contribs = sorted((result.get("score_breakdown") or {}).get("contributions") or [],
                      key=lambda c: -float(c.get("points", 0) or 0))
    # I-B5: a container indicator ("archive_member:external_relationship") is sent
    # by its base name; the character filter below would drop the whole code.
    bases = [str(c.get("indicator")).rsplit(":", 1)[-1] for c in contribs if c.get("indicator")]
    codes = list(dict.fromkeys(bases))[:8]
    if (result.get("quarantine") or {}).get("id"):         # F3: the alert says it was vaulted
        codes = codes[:7] + ["quarantined"]
    name = clean_text(result.get("file_name") or os.path.basename(path), 120)
    email = {"alert_id": alert_id, "kind": "verdict",
             "verdict": str(result.get("verdict") or "Clean"),
             "risk_band": risk_band(result.get("risk_score")),
             "sha256": sha if len(sha) == 64 else "",
             "file_name": name, "time": clean_text(scan_time, 40) or "-",
             "scan_id": _alert_id("scan", scan_time, sha)[:16],
             "reason_codes": [c for c in codes if c.replace("_", "").isalnum()
                              and c == c.lower()]}
    webhook = dict(alert_payload(dict(result)), alert_id=alert_id, kind="verdict")
    return {"id": alert_id, "kind": "verdict", "verdict": email["verdict"],
            "webhook": webhook, "email": email}


def _notice(result: Mapping[str, Any], kind: str, codes: List[str],
            gaps: List[Mapping[str, Any]]) -> Dict[str, Any]:
    """The outbox entry for a notice that is not a detection (L-D7 ii, H6 a): the
    result is not changed, the id differs from the verdict alert's, and the same
    result gives the same id, so the outbox never sends it twice."""
    sha = str(result.get("sha256_hash") or "")
    scan_time = str(result.get("scan_time") or "")
    path = str(result.get("file_path") or "")
    alert_id = _alert_id(kind, sha, scan_time, path)
    verdict = str(result.get("verdict") or "Clean")
    email = {"alert_id": alert_id, "kind": kind, "verdict": verdict,
             "risk_band": risk_band(result.get("risk_score")),
             "sha256": sha if len(sha) == 64 else "",
             "file_name": clean_text(result.get("file_name") or os.path.basename(path), 120),
             "time": clean_text(scan_time, 40) or "-",
             "scan_id": _alert_id("scan", scan_time, sha)[:16],
             "reason_codes": codes}
    webhook = {"source": "aegis-sentinel", "alert_id": alert_id, "kind": kind,
               "detection": False, "schema_version": result.get("schema_version"),
               "engine_version": result.get("engine_version"), "scan_time": scan_time,
               "file_path": path, "sha256": sha, "verdict": verdict,
               "risk_score": result.get("risk_score"),
               "scan_status": result.get("scan_status", "complete"),
               "gaps": [{"member_path": str(g.get("member_path", "")),
                         "reason": clean_text(g.get("reason", ""), 300)} for g in gaps[:10]]}
    return {"id": alert_id, "kind": kind, "verdict": verdict,
            "webhook": webhook, "email": email}


_INSTALL_WIDE_GAP = "layer unavailable ("     # engine/completeness: a layer down for every file
_MORE_NOT_LISTED = re.compile(r"\.\.\. \d+ more not listed")


def incomplete_alert(result: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """A notice, not a detection, when part of a file was not inspected. L-D7 (ii)
    sent it only for CHM content left unread; CR-16: every partial or locked scan
    notifies, with its reasons. Not for a layer that is down on this install (it
    applies to every file and is in the report header) and not for a failed scan,
    which has its own scan_failed notice. None otherwise."""
    from detectors.embedded_content import CHM_MEMBER_LIMIT_MARK, CHM_READ_LIMIT_MARK
    if result.get("scan_status") not in ("partial", "locked"):
        return None
    gaps = [g for g in result.get("incomplete_reasons") or [] if isinstance(g, Mapping)
            and not str(g.get("reason", "")).startswith(_INSTALL_WIDE_GAP)]
    if not gaps:
        return None
    texts = [str(g.get("reason", "")) for g in gaps]
    codes = [code for code, mark in (("chm_pages_not_read", CHM_READ_LIMIT_MARK),
                                     ("chm_members_not_scanned", CHM_MEMBER_LIMIT_MARK))
             if any(mark in x for x in texts)]
    if any(g.get("status") == "locked" for g in gaps):
        codes.append("locked_content")
    other = [x for g, x in zip(gaps, texts) if g.get("status") != "locked"
             and CHM_READ_LIMIT_MARK not in x and CHM_MEMBER_LIMIT_MARK not in x
             and not _MORE_NOT_LISTED.search(x)]      # the tail line of a list above
    if other:
        codes.append("partial_scan")
    return _notice(result, "incomplete_scan", codes, gaps)


# H6 (a): the failure texts of engine/workers.py, as engine/metrics.py reads them.
_FAILURE_CODES = (("MemoryError", "worker_memory_limit"), ("timed out", "scan_timed_out"),
                  ("died", "worker_died"))


def failed_alert(result: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """H6 (a): a notice, not a detection, when a file's scan failed (time-out, a dead
    worker, the memory limit or a scan error), so its findings were not assessed.
    None otherwise, and for a file that was never scanned because no isolated worker
    could start (isolation_unavailable: the CLI exits 3 and the GUI and API report it)."""
    failed = (result.get("scan_results") or {}).get("scan_failed")
    if not isinstance(failed, Mapping) or failed.get("code") == "isolation_unavailable":
        return None
    why = str(failed.get("reason", ""))
    code = next((c for mark, c in _FAILURE_CODES if mark in why), "scan_error")
    gaps: List[Mapping[str, Any]] = [g for g in result.get("incomplete_reasons") or []
                                     if isinstance(g, Mapping)]
    return _notice(result, "scan_failed", [code],
                   gaps or [{"member_path": result.get("file_path", ""), "reason": why}])


def results_alerts(results: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The outbox entries for scan results: a verdict alert each (queued only at or
    above a channel's floor) and the notices that are not detections: a CHM gap
    (incomplete_scan) or a failed scan (scan_failed)."""
    out: List[Dict[str, Any]] = []
    for r in results:
        out.append(verdict_alert(r))
        for notice in (incomplete_alert(r), failed_alert(r)):
            if notice is not None:
                out.append(notice)
    return out


def canary_alert(report: Any) -> Dict[str, Any]:
    """The outbox entry for a canary trip: what tripped, never file content."""
    findings = list(getattr(report, "findings", []) or [])
    statuses = sorted({str(f.status) for f in findings})
    checked = str(getattr(report, "checked_at", "") or time.strftime("%Y-%m-%d %H:%M:%S"))
    signature = tuple(sorted((str(f.path), str(f.status)) for f in findings))
    alert_id = _alert_id("canary", checked, signature)
    first = os.path.basename(str(findings[0].path)) if findings else ""
    codes = [f"canary_{s}" for s in statuses if s.replace("_", "").isalnum()][:8]
    email = {"alert_id": alert_id, "kind": "canary", "verdict": "Critical",
             "risk_band": "80-100", "sha256": "", "file_name": clean_text(first, 120),
             "time": clean_text(checked, 40) or "-", "scan_id": "",
             "reason_codes": [c.lower() for c in codes]}
    webhook = {"source": "aegis-sentinel", "alert_id": alert_id, "kind": "canary",
               "verdict": "Critical", "checked_at": checked,
               "summary": clean_text(report.summary(), 500) if hasattr(report, "summary") else "",
               "findings": [{"path": str(f.path), "status": str(f.status)} for f in findings[:50]]}
    return {"id": alert_id, "kind": "canary", "verdict": "Critical",
            "webhook": webhook, "email": email}


def runtime_alert(verdict: Any, outcome: Mapping[str, Any]) -> Dict[str, Any]:
    """The outbox entry for a runtime-protection trip (core/runtime_guard.py): which
    process, what it wrote and what was done to it; never file content. Goes to
    every configured channel, like a canary trip."""
    files = [str(p) for p in list(getattr(verdict, "encrypted_files", []) or [])]
    notes = [str(p) for p in list(getattr(verdict, "notes", []) or [])]
    when = time.strftime("%Y-%m-%d %H:%M:%S")
    pid = int(getattr(verdict, "pid", 0) or 0)
    alert_id = _alert_id("runtime", when, pid, tuple(files[:20]))
    process = clean_text(str(getattr(verdict, "process", "") or ""), 80)
    summary = clean_text(verdict.summary(), 500) if hasattr(verdict, "summary") else ""
    first = os.path.basename(files[0]) if files else ""
    email: Dict[str, Any] = {"alert_id": alert_id, "kind": "runtime", "verdict": "Critical",
                             "risk_band": "80-100", "sha256": "", "file_name": clean_text(first, 120),
             "time": when, "scan_id": "", "reason_codes": ["runtime_encryption"]
             + (["runtime_ransom_note"] if notes else [])}
    webhook: Dict[str, Any] = {"source": "aegis-sentinel", "alert_id": alert_id, "kind": "runtime",
               "verdict": "Critical", "checked_at": when, "summary": summary,
               "process": {"pid": pid, "name": process},
               "action": {k: [clean_text(str(x), 200) for x in (outcome.get(k) or [])][:10]
                          for k in ("stopped", "skipped", "failed")},
               "mode": str(outcome.get("mode") or ""),
               "files": files[:200], "notes": notes[:20]}
    if pid <= 0:
        email["reason_codes"].append("runtime_writer_unknown")
    remote = [{k: clean_text(str(r.get(k) or ""), 120) for k in
               ("protocol", "client", "user", "session_id", "machine")}
              for r in list(outcome.get("remote") or [])[:10] if isinstance(r, Mapping)]
    if remote:                    # new, optional key: older receivers ignore it
        webhook["remote"] = remote
        email["reason_codes"].append("runtime_remote_session")
    return {"id": alert_id, "kind": "runtime", "verdict": "Critical",
            "webhook": webhook, "email": email}


# ------------------------------------------------------------------ flush lock
# Every queue_and_send() builds its own Outbox, and the GUI, the background
# service, the CLI and the API's alert threads can flush the same folder at the
# same time. Two flushes reading one pending alert both sent it, and the slower
# one could write it back as pending after the other had delivered it. A flush
# therefore holds a lock shared by every thread (per folder) and every process
# (a lock file in the folder).
_FOLDER_LOCKS: Dict[Tuple[str, str], threading.Lock] = {}
_FOLDER_LOCKS_GUARD = threading.Lock()


def _folder_lock(folder: Path, purpose: str) -> threading.Lock:
    """One lock per folder and purpose for the whole process: "enqueue" (short)
    or "flush" (held while alerts are sent)."""
    key = (os.path.normcase(os.path.abspath(str(folder))), purpose)
    with _FOLDER_LOCKS_GUARD:
        return _FOLDER_LOCKS.setdefault(key, threading.Lock())


def _try_lock_file(fh: IO[bytes]) -> bool:
    try:
        if sys.platform == "win32":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock_file(fh: IO[bytes]) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


class _FlushLock:
    """Held for one flush: `acquired` is False when another flush kept the lock
    for longer than `wait` seconds (its alerts are being delivered anyway)."""

    def __init__(self, folder: Path, wait: float, name: str = "flush"):
        self.folder, self.wait, self.name = folder, wait, name
        self.acquired = False
        self._thread_lock = _folder_lock(folder, name)
        self._fh: Optional[IO[bytes]] = None

    def __enter__(self) -> _FlushLock:
        deadline = time.monotonic() + self.wait
        if not self._thread_lock.acquire(timeout=max(0.0, self.wait)):
            return self
        try:
            fd = os.open(str(self.folder / f".{self.name}.lock"),
                         os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
            self._fh = os.fdopen(fd, "r+b")
            while not _try_lock_file(self._fh):
                if time.monotonic() >= deadline:
                    self._fh.close()
                    self._fh = None
                    self._thread_lock.release()
                    return self
                time.sleep(0.05)
        except BaseException:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
            self._thread_lock.release()
            raise
        self.acquired = True
        return self

    def __exit__(self, *exc: Any) -> None:
        if not self.acquired:
            return
        assert self._fh is not None
        _unlock_file(self._fh)
        self._fh.close()
        self._fh = None
        self.acquired = False
        self._thread_lock.release()


# ------------------------------------------------------------------ the outbox
class Outbox:
    """Pending alerts on disk; `flush` delivers what is due."""

    def __init__(self, folder: str, max_age_hours: float = 24,
                 clock: Callable[[], float] = time.time,
                 flush_wait: float = FLUSH_WAIT_SECONDS,
                 max_pending: int = MAX_PENDING):
        self.root = Path(folder)
        self.pending = self.root / "pending"
        self.sent = self.root / "sent"
        self.max_age = float(max_age_hours) * 3600
        self.flush_wait = float(flush_wait)
        self.max_pending = int(max_pending)
        self._clock = clock
        self._lock = _folder_lock(self.root, "enqueue")

    def _ensure(self) -> None:
        # A folder the user chose that already exists keeps its permissions (it may
        # be shared on purpose); the alerts live in pending/ and sent/, always 0700.
        made_root = not self.root.is_dir()
        for d in (self.root, self.pending, self.sent):
            if d is self.root and not made_root:
                continue
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass

    @staticmethod
    def _sync_folder(folder: Path) -> None:
        """Persist the rename where the filesystem supports directory sync."""
        if os.name != "posix":
            return
        try:
            fd = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            logger.warning("Alert outbox directory sync failed (%s). Durability is uncertain.",
                           type(exc).__name__)

    def _write(self, path: Path, entry: Dict[str, Any]) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".alert.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(entry, fh, ensure_ascii=False, indent=1)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            self._sync_folder(path.parent)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def enqueue(self, alert: Dict[str, Any], channels: Iterable[str]) -> bool:
        """Save the alert for `channels`; False when it is already queued or was
        delivered within the maximum age (duplicate), or there is no channel."""
        wanted = [c for c in channels if c in CHANNELS and alert.get(c)]
        if not wanted:
            return False
        with self._lock:
            self._ensure()
            target = self.pending / f"{alert['id']}.json"
            if target.exists() or (self.sent / alert["id"]).exists():
                return False
            waiting = sum(1 for _ in self.pending.glob("*.json"))
            if waiting >= self.max_pending:
                raise OutboxFull(f"the alert outbox is full ({waiting} alerts waiting, "
                                 f"OUTBOX_MAX_PENDING {self.max_pending})")
            entry = {"id": alert["id"], "kind": alert["kind"], "created": self._clock(),
                     "channels": {c: {"attempts": 0, "next": 0.0, "error": ""} for c in wanted},
                     **{c: alert[c] for c in wanted}}
            self._write(target, entry)
        logger.info("Alert %s (%s) queued for %s.", alert["id"], alert["kind"], ", ".join(wanted),
                    extra={"event": "alert_queued", "alert_id": alert["id"]})
        return True

    def flush(self, senders: Mapping[str, Optional[Sender]]) -> Dict[str, int]:
        """Try every due channel of every pending alert once. Returns counts:
        sent, retry (failed, will be retried), expired, waiting, rejected (refused
        for good by the receiver; that part was removed)."""
        counts = _counts()
        if not self.pending.is_dir():
            return counts
        with _FlushLock(self.root, self.flush_wait) as lock:
            if not lock.acquired:
                logger.info("Alert outbox: another delivery run is still busy; pending "
                            "alerts are left to it.", extra={"event": "alert_flush_busy"})
                counts["waiting"] = sum(1 for _ in self.pending.glob("*.json"))
                return counts
            self._ensure()                 # RV-O2: a deleted sent/ stopped every run
            self._prune_sent()
            self._prune_tmp()
            for path in sorted(self.pending.glob("*.json")):
                try:
                    self._flush_one(path, senders, counts)
                except Exception as e:      # one entry must not stop the ones behind it
                    logger.error("Alert file %s could not be processed (%s: %s); it is "
                                 "retried on the next run.", path.name, type(e).__name__, e,
                                 extra={"event": "alert_flush_error"})
                    counts["waiting"] += 1
        return counts

    def _flush_one(self, path: Path, senders: Mapping[str, Optional[Sender]],
                   counts: Dict[str, int]) -> None:
        now = self._clock()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = ""                      # RV-O1: not UTF-8 = corrupt, removed below
        except OSError as e:
            # often temporary (a scanner or indexer holding the file, too many open
            # files): keep the alert, unless it is older than the maximum age
            try:
                stale = time.time() - path.stat().st_mtime > self.max_age
            except OSError:
                stale = False
            if stale:
                logger.error("Alert file %s could not be read for %.0f h (%s): dropped.",
                             path.name, self.max_age / 3600, type(e).__name__,
                             extra={"event": "alert_expired", "alert_id": path.stem})
                path.unlink(missing_ok=True)
                counts["expired"] += 1
            else:
                logger.warning("Alert file %s cannot be read now (%s); retried later.",
                               path.name, type(e).__name__)
                counts["waiting"] += 1
            return
        try:
            entry = json.loads(text)
            if not _well_formed(entry):
                raise ValueError("not an outbox entry")
        except ValueError as e:
            logger.error("Unreadable alert file %s (%s): removed.", path.name, type(e).__name__)
            path.unlink(missing_ok=True)
            return
        # abs(): a clock set back leaves "created" in the future; an alert dated more
        # than the maximum age ahead is dropped rather than kept until then
        if abs(now - float(entry.get("created", now))) > self.max_age:
            logger.error("Alert %s was not delivered within %.0f h (%s): dropped.",
                         entry.get("id"), self.max_age / 3600,
                         "; ".join(f"{c}: {s.get('error') or 'not tried'}"
                                   for c, s in entry["channels"].items()),
                         extra={"event": "alert_expired", "alert_id": entry.get("id")})
            from engine.metrics import METRICS
            for channel in entry["channels"]:
                METRICS.alert(channel, "expired")
            path.unlink(missing_ok=True)
            counts["expired"] += 1
            return
        for channel, state in list(entry["channels"].items()):
            if self._delivered(entry["id"], channel):
                del entry["channels"][channel]    # sent before; only its record failed
                continue
            send = senders.get(channel)
            if state["next"] > now + MAX_RETRY_SECONDS:
                state["next"] = now        # set in the future of a clock set back since
            if send is None or state["next"] > now:
                counts["waiting"] += 1
                continue
            try:
                send(entry[channel])
            except DeliveryDisabled as e:
                # switched off, not failing: the rest of the alert stays, this part
                # is reported (never dropped silently) and not retried
                logger.warning("Alert %s (%s): %s; its %s part was removed from the outbox.",
                               entry["id"], entry.get("kind"), e, channel,
                               extra={"event": "alert_channel_disabled", "alert_id": entry["id"],
                                      "channel": channel})
                from engine.metrics import METRICS
                METRICS.alert(channel, "disabled")
                del entry["channels"][channel]
                continue
            except Exception as e:
                status = _final_status(channel, e)
                if status:
                    logger.error("Alert %s (%s): the %s receiver refused it (HTTP %d: %s); "
                                 "a retry cannot change that, so its %s part was removed "
                                 "from the outbox.", entry["id"], entry.get("kind"), channel,
                                 status, clean_text(str(e), 200), channel,
                                 extra={"event": "alert_rejected", "alert_id": entry["id"],
                                        "channel": channel})
                    from engine.metrics import METRICS
                    METRICS.alert(channel, "rejected")
                    del entry["channels"][channel]
                    counts["rejected"] += 1
                    continue
                state["attempts"] += 1
                pause = (FIRST_RETRY_SECONDS if _rate_limited(e) else
                         min(MAX_RETRY_SECONDS, FIRST_RETRY_SECONDS * 2 ** (state["attempts"] - 1)))
                state["next"] = now + pause
                state["error"] = clean_text(f"{type(e).__name__}: {e}", 200)
                logger.warning("Alert %s: %s delivery failed (%s); retry in %.0fs.",
                               entry["id"], channel, state["error"], pause,
                               extra={"event": "alert_retry", "alert_id": entry["id"],
                                      "channel": channel})
                from engine.metrics import METRICS
                METRICS.alert(channel, "failed")
                counts["retry"] += 1
                continue
            self._mark_delivered(entry["id"], channel)
            del entry["channels"][channel]
            from engine.metrics import METRICS
            METRICS.alert(channel, "sent")
            counts["sent"] += 1
            logger.info("Alert %s delivered by %s.", entry["id"], channel,
                        extra={"event": "alert_sent", "alert_id": entry["id"], "channel": channel})
        if entry["channels"]:
            self._write(path, entry)
        else:
            # A disabled or rejected channel is removed from the retry queue
            # without earning a receipt. Keep per-channel deduplication if an
            # operator later submits the alert with that channel enabled.
            addressed = [c for c in CHANNELS if c in entry]
            if addressed and all(self._delivered(entry["id"], c) for c in addressed):
                (self.sent / entry["id"]).touch()
                self._sync_folder(self.sent)
            path.unlink(missing_ok=True)

    def _delivered(self, alert_id: str, channel: str) -> bool:
        return ((alert_id, channel) in _DELIVERED.setdefault(str(self.root), {})
                or (self.sent / f"{alert_id}.{channel}").exists())

    def _mark_delivered(self, alert_id: str, channel: str) -> None:
        """Recorded at once, apart from the entry rewrite: a failed rewrite (disk
        full) must not make the next run send this channel again. In memory first
        (this process), then a marker file (later processes)."""
        _DELIVERED.setdefault(str(self.root), {})[(alert_id, channel)] = self._clock()
        try:
            (self.sent / f"{alert_id}.{channel}").touch()
            self._sync_folder(self.sent)
        except OSError as e:
            logger.warning("Alert %s: %s delivery could not be recorded (%s); another "
                           "process may send it again.", alert_id, channel, type(e).__name__,
                           extra={"event": "alert_record_failed", "alert_id": alert_id})

    def _prune_tmp(self) -> None:
        """Remove `.alert.*.tmp` files a crash left in the middle of a write. A
        young one may be a write in progress (another process), so it stays."""
        limit = time.time() - TMP_MAX_AGE_SECONDS
        for tmp in self.pending.glob(".alert.*.tmp"):
            try:
                if tmp.stat().st_mtime < limit:
                    tmp.unlink()
            except OSError:
                continue

    def _prune_sent(self) -> None:
        now = self._clock()
        # AL-2: the in-process record goes with the markers, after the maximum age
        # (by then a left-over entry of that alert is dropped as expired)
        remembered = _DELIVERED.get(str(self.root), {})
        for key in [k for k, at in remembered.items() if now - at > self.max_age]:
            del remembered[key]
        for marker in self.sent.iterdir():
            try:
                if now - marker.stat().st_mtime > self.max_age:
                    marker.unlink()
            except OSError:
                continue

    def status(self) -> Dict[str, Any]:
        """Pending alerts per channel and the last error (for the GUI and logs)."""
        out: Dict[str, Any] = {"pending": 0, "channels": {}}
        if not self.pending.is_dir():
            return out
        for path in self.pending.glob("*.json"):
            try:
                entry = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            out["pending"] += 1
            for channel, state in entry.get("channels", {}).items():
                c = out["channels"].setdefault(channel, {"pending": 0, "last_error": ""})
                c["pending"] += 1
                c["last_error"] = state.get("error") or c["last_error"]
        return out


# ------------------------------------------------------------------ wiring
def channels_for(alert: Mapping[str, Any], config: Mapping[str, Any],
                 email_available: bool) -> List[str]:
    """Which channels this alert goes to under `config`: a canary trip on every
    configured channel; a verdict at or above each channel's minimum. An
    incomplete-scan (L-D7 ii) or failed-scan (H6 a) notice is not a verdict: every
    configured channel. The central console (CONSOLE_URL) gets every notice and
    the verdicts at or above CONSOLE_MIN_VERDICT."""
    rank = RANK.get(str(alert.get("verdict")), 0)
    canary = alert.get("kind") in ("canary", "runtime", "tamper", "incomplete_scan",
                                   "scan_failed")
    out = []
    if config.get("webhook_url") and (
            canary or rank >= RANK.get(str(config.get("webhook_min_verdict") or "High"), 3)):
        out.append("webhook")
    if email_available and (
            canary or rank >= RANK.get(str(config.get("alert_email_min_verdict") or "High"), 3)):
        out.append("email")
    from .console_client import console_configured
    if console_configured(config) and alert.get("webhook") and (
            alert.get("kind") != "verdict"
            or rank >= RANK.get(str(config.get("console_min_verdict") or "Medium"), 2)):
        out.append("console")
    if str(config.get("siem_url") or "").strip() and (
            canary or rank >= RANK.get(str(config.get("siem_min_verdict") or "Medium"), 2)):
        out.append("siem")
    return out


def with_siem_payload(alert: Dict[str, Any]) -> Dict[str, Any]:
    """The SIEM channel sends the webhook's metadata, formatted by core/siem.py."""
    if "siem" in alert or not isinstance(alert.get("webhook"), dict):
        return alert
    return dict(alert, siem=alert["webhook"])


# (alert id, channel) delivered by this process, per outbox folder: a delivery is
# never repeated in this process even when neither its marker nor the entry could
# be written. outbox_for() builds a new Outbox per call, hence module level.
_DELIVERED: Dict[str, Dict[Tuple[str, str], float]] = {}     # -> when it was delivered


class OutboxFull(OSError):
    """OUTBOX_MAX_PENDING alerts are already waiting."""


def _counts() -> Dict[str, int]:
    return {"sent": 0, "retry": 0, "expired": 0, "waiting": 0, "rejected": 0}


def _final_status(channel: str, e: BaseException) -> int:
    """The HTTP status of a refusal a retry cannot change, else 0."""
    status = getattr(e, "status", None)
    if not isinstance(status, int):
        return 0
    from .intel_client import IntelError
    if isinstance(e, IntelError):
        return status if status in INTEL_FINAL else 0
    from .console_client import ConsoleError
    if channel == "console" and isinstance(e, ConsoleError):
        return status if status in CONSOLE_FINAL else 0
    from .outputs import WebhookError
    if channel == "webhook" and isinstance(e, WebhookError):
        return status if 400 <= status < 500 and status not in WEBHOOK_TEMPORARY_4XX else 0
    return 0


def _rate_limited(e: BaseException) -> bool:
    """The receiver asked to slow down: the short fixed pause, not a growing one."""
    if isinstance(e, RateLimited):
        return True
    from .intel_client import IntelError
    return isinstance(e, IntelError) and e.status == 429


def _well_formed(entry: Any) -> bool:
    """The shape enqueue() writes; anything else is treated like corrupt JSON."""
    if not (isinstance(entry, dict) and isinstance(entry.get("id"), str)
            and isinstance(entry.get("channels"), dict)
            and isinstance(entry.get("created", 0), (int, float))):
        return False
    return all(c in entry and isinstance(st, dict)
               and isinstance(st.get("attempts"), int)
               and isinstance(st.get("next"), (int, float))
               for c, st in entry["channels"].items())


def outbox_for(config: Mapping[str, Any]) -> Outbox:
    from engine.config import APP_DIR
    return Outbox(str(config.get("outbox_dir") or APP_DIR / "outbox"),
                  float(config.get("outbox_max_age_hours") or 24),
                  max_pending=int(config.get("outbox_max_pending") or MAX_PENDING))


_MAILERS: Dict[Tuple[str, ...], Any] = {}


class DeliveryDisabled(Exception):
    """The receiver says this channel is switched off (not a temporary failure)."""


def email_disabled(fields: Dict[str, Any]) -> None:
    raise DeliveryDisabled("e-mail delivery is not configured on the intel service")


def usable(sender: Optional[Sender]) -> bool:
    """True when new alerts may be queued for this sender's channel."""
    return sender is not None and sender is not email_disabled


def _intel_unreachable(fields: Dict[str, Any]) -> None:
    from .intel_client import IntelError
    raise IntelError("the intel service is unreachable; the e-mail alert stays queued")


def senders_for(config: Mapping[str, Any]) -> Dict[str, Optional[Sender]]:
    """The delivery functions under `config`: the signed webhook, and e-mail
    either directly (desktop) or through the intel service (Docker)."""
    from .outputs import post_alert
    out: Dict[str, Optional[Sender]] = {"webhook": None, "email": None, "console": None,
                                        "siem": None}
    from .console_client import console_configured
    if console_configured(config):
        from .console_client import sender
        out["console"] = sender(config)
    from .siem import siem_configured
    if siem_configured(config):
        from .siem import sender as siem_sender
        out["siem"] = siem_sender(config)
    if config.get("webhook_url"):
        url, secret = str(config["webhook_url"]), str(config.get("webhook_secret") or "")
        out["webhook"] = lambda payload: post_alert(payload, url, secret)
    from .intel_client import intel_configured
    if intel_configured(config):
        from .intel_client import client_from_config
        client = client_from_config(dict(config))
        email = client.service("email") if client is not None else {}
        enabled = email.get("enabled")
        if client is not None and enabled is True and not email.get("unreachable"):
            out["email"] = client.alert_email
        elif client is not None and enabled is False and not email.get("unreachable") \
                and not email.get("unknown"):
            # RV-15: intel answered (authenticated) that it has no e-mail settings:
            # nothing new is queued, and e-mail parts already queued are reported
            # and removed instead of waiting for the 24 h expiry
            out["email"] = email_disabled
        elif client is not None:
            # Unknown (intel down, an error, or an answer without the setting):
            # queue the e-mail alert anyway, so it is retried with backoff
            out["email"] = _intel_unreachable
    else:
        from .mailer import SmtpMailer, email_configured
        if email_configured(config):
            key = tuple(str(config.get(k) or "") for k in (
                "smtp_host", "smtp_port", "smtp_security", "smtp_user", "alert_email_from",
                "alert_email_to", "alert_email_per_hour", "alert_email_per_day"))
            mailer = _MAILERS.get(key)
            if mailer is None:              # one per destination, so the caps hold across calls
                mailer = _MAILERS[key] = SmtpMailer(config)
            out["email"] = mailer.send
    return out


def queue_and_send(alerts: Iterable[Dict[str, Any]], config: Mapping[str, Any]) -> Dict[str, int]:
    """Queue each alert for its channels, then deliver what is due. Never raises:
    a delivery problem leaves the alert queued for the next flush."""
    try:
        senders = senders_for(config)
        box = outbox_for(config)
        for alert in alerts:
            wanted = channels_for(alert, config, usable(senders["email"]))
            if "console" in wanted and "console" not in alert:   # the webhook payload
                alert = dict(alert, console=alert["webhook"])
            if "siem" in wanted:
                alert = with_siem_payload(alert)
            try:
                box.enqueue(alert, wanted)
            except Exception as e:  # the others are still queued, and what is due is sent
                logger.error("Alert %s (%s) could not be queued for %s (%s: %s): not "
                             "delivered.", alert.get("id"), alert.get("kind"),
                             ", ".join(wanted) or "no channel", type(e).__name__, e,
                             extra={"event": "alert_not_queued", "alert_id": alert.get("id")})
                from engine.metrics import METRICS
                for channel in wanted:
                    METRICS.alert(channel, "not_queued")
        return box.flush(senders)
    except Exception as e:
        logger.error("Alert outbox: %s: %s", type(e).__name__, e,
                     extra={"event": "alert_outbox_error"})
        return _counts()


def flush_pending(config: Mapping[str, Any]) -> Dict[str, int]:
    """Retry what is due (the background service calls this every minute)."""
    return queue_and_send((), config)
