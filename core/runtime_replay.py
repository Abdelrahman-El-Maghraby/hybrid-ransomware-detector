"""
Replay recorded event traces through the runtime guard, with no kernel, no
root and no real files.

WHY THIS EXISTS
---------------
The runtime guard (core/runtime_guard.py) is tested on Linux with real
fanotify events and on Windows with a real ETW session, but each of those runs
needs privileges and covers a few scenarios. A trace is a list of the events a
source would deliver (who wrote which file, when, and what the file starts
with). Replaying it runs the same tracker, the same content check
(`encrypted_looking`) and, for ETW traces, the same `FileWrites` bookkeeping
that turns raw Create / Write / Cleanup records into finished writes. So one
CI job on any platform checks that encryptor traces trip and that busy benign
traces (backups, media copies, password-manager saves) do not.

TRACE FORMAT (JSON Lines, docs/RUNTIME_PROTECTION.md "Replaying traces")
------------------------------------------------------------------------
Line 1 is the header:

    {"trace": "fast-encryptor", "source": "file" | "etw",
     "expect": "trip" | "no_trip", "expect_pids": [4242],
     "expect_reason": "ransomware speed", "max_lost": 10,
     "known_gap": "why the expected result is wrong today", "about": "..."}

Every other line is one event, with `t` in seconds from the start:

    file source: {"t": 0.05, "pid": 4242, "process": "enc.exe",
                  "path": "Documents/a.docx.locked", "content": "random"}
                 {"t": 0.0, "pid": 4242, "kind": "inhibit",
                  "command": "vssadmin delete shadows /all /quiet"}
    etw source:  {"t": 0.05, "event": "create" | "write" | "cleanup" |
                  "set_info" | "rename", "pid": 4242, "object": 160,
                  "path": "Documents/a.docx", "content": "random"}
                 {"t": 0.0, "event": "process_start", "pid": 4242,
                  "command": "vssadmin delete shadows /all /quiet"}

`content` names what the written file starts with (see CONTENT_KINDS): the
replay builds a 64 KiB head from it, so the real content check decides
whether the write counts. Paths are relative to the watched folder and use
"/" on every platform.

Nothing here reads a protected file, starts a process or stops one: the
stopper only records what the guard would have done.
"""

from __future__ import annotations

import json
import os
import random
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from core.runtime_guard import (
    BehaviourTracker,
    EventSource,
    FileEvent,
    RuntimeGuard,
    Verdict,
    encrypted_looking,
    tracker_from_config,
)
from detectors.file_integrity import AGE_MAGIC, KDBX_MAGIC, LUKS_MAGIC

HEAD_SIZE = 64 * 1024
BATCH_SECONDS = 0.1          # how often a live source hands the guard a batch
MAX_EVENTS = 200_000         # a trace larger than this is refused
SOURCES = ("file", "etw")
EXPECTS = ("trip", "no_trip")

_TEXT = b"".join(b"Meeting notes, line %d: budget, plan and next steps.\n" % i
                 for i in range(1300))
_KDBX = KDBX_MAGIC[0] if isinstance(KDBX_MAGIC, tuple) else KDBX_MAGIC

# What a written file starts with. The value is the format's real leading
# bytes; the rest of the 64 KiB head is random (compressed or encrypted data),
# or text for "text". `random` has no header at all: ransomware output.
CONTENT_KINDS: Dict[str, bytes] = {
    "random": b"",
    "text": b"",
    "png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00",
    "zip": b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
    "pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n",
    "gzip": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03",
    "7z": b"7z\xbc\xaf\x27\x1c\x00\x04",
    # an MP4 written as a camera or encoder writes it: the ftyp box, then the
    # media data box (compressed video) before the index
    "mp4": b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41"
           b"\x00\x00\x00\x08free\x7f\xff\xff\xffmdat",
    # WebM / Matroska: the EBML header, then the segment's compressed clusters
    "webm": b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\xf2\x81\x04"
            b"\x42\xf3\x81\x08\x42\x82\x84webm\x42\x87\x81\x04\x42\x85\x81\x02",
    "kdbx": _KDBX + b"\x01\x00\x04\x00",
    "age": AGE_MAGIC,
    "luks": LUKS_MAGIC + b"\x00\x02",
    "openssl": b"Salted__",
    # gpg -c: symmetric-key session key packet (version 4, AES-256, iterated and
    # salted S2K with SHA-256, 8-byte salt, count byte), then the start of the
    # encrypted data packet (tag 18), as the strict OpenPGP check expects
    "openpgp": b"\x8c\x0d\x04\x09\x03\x08" + b"\x5a\x31\xc4\x0e\x97\x2b\x68\xd1"
               + b"\xff" + b"\xd2",
}

EVENT_IDS: Dict[str, int] = {}          # filled from core.runtime_etw on first use


class TraceError(ValueError):
    """A trace that cannot be replayed; the message says which line and why."""


@dataclass
class Trace:
    name: str
    source: str
    expect: str
    events: List[Dict[str, Any]]
    expect_pids: List[int] = field(default_factory=list)
    expect_reason: str = ""
    max_lost: Optional[int] = None
    known_gap: str = ""
    about: str = ""
    config: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Trip:
    pid: int
    process: str
    reason: str
    t: float                   # trace time of the trip
    lost: int                  # encrypted-looking files that pid wrote up to the trip


@dataclass
class ReplayResult:
    trace: Trace
    trips: List[Trip]
    events: int
    problems: List[str]

    @property
    def ok(self) -> bool:
        return not self.problems


# ------------------------------------------------------------------ loading
def _number(rec: Mapping[str, Any], key: str, where: str, default: Any = None) -> Any:
    value = rec.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TraceError(f"{where}: '{key}' must be a number")
    return value


def parse(lines: Iterable[str], name: str = "trace") -> Trace:
    """Read a trace from JSON lines. Raises TraceError on anything malformed."""
    header: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = []
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        where = f"{name} line {n}"
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            raise TraceError(f"{where}: not JSON ({e.msg})") from None
        if not isinstance(rec, dict):
            raise TraceError(f"{where}: each line must be a JSON object")
        if header is None:
            header = rec
            continue
        if len(events) >= MAX_EVENTS:
            raise TraceError(f"{name}: more than {MAX_EVENTS} events")
        _number(rec, "t", where)
        pid = _number(rec, "pid", where)
        if int(pid) != pid:
            raise TraceError(f"{where}: 'pid' must be a whole number")
        content = rec.get("content", "random")
        if content not in CONTENT_KINDS:
            raise TraceError(f"{where}: unknown content '{content}' "
                             f"(one of {', '.join(sorted(CONTENT_KINDS))})")
        events.append(rec)
    if header is None:
        raise TraceError(f"{name}: empty trace")
    source = header.get("source", "file")
    if source not in SOURCES:
        raise TraceError(f"{name}: source must be one of {SOURCES}")
    expect = header.get("expect")
    if expect not in EXPECTS:
        raise TraceError(f"{name}: expect must be one of {EXPECTS}")
    for rec in events:
        _check_event(rec, source, name)
    times = [float(r["t"]) for r in events]
    if times != sorted(times):
        raise TraceError(f"{name}: events must be in time order")
    max_lost = header.get("max_lost")
    if max_lost is not None and (isinstance(max_lost, bool) or not isinstance(max_lost, int)):
        raise TraceError(f"{name}: max_lost must be a whole number")
    config = header.get("config") or {}
    if not isinstance(config, dict):
        raise TraceError(f"{name}: config must be an object")
    return Trace(name=str(header.get("trace") or name), source=source, expect=expect,
                 events=events, expect_pids=[int(p) for p in header.get("expect_pids") or []],
                 expect_reason=str(header.get("expect_reason") or ""), max_lost=max_lost,
                 known_gap=str(header.get("known_gap") or ""),
                 about=str(header.get("about") or ""), config=config)


def _check_event(rec: Mapping[str, Any], source: str, name: str) -> None:
    if source == "file":
        kind = rec.get("kind", "write")
        if kind == "inhibit":
            if not isinstance(rec.get("command"), str):
                raise TraceError(f"{name}: an inhibit event needs a 'command'")
        elif kind != "write":
            raise TraceError(f"{name}: file events are 'write' or 'inhibit', not {kind!r}")
        elif not isinstance(rec.get("path"), str) or not rec["path"]:
            raise TraceError(f"{name}: a write needs a 'path'")
        return
    event = rec.get("event")
    ids = _etw_ids()
    if event not in ids:
        raise TraceError(f"{name}: unknown ETW event {event!r} (one of {', '.join(ids)})")
    if event == "process_start":
        if not isinstance(rec.get("command"), str):
            raise TraceError(f"{name}: process_start needs a 'command'")
    elif not isinstance(rec.get("object"), int):
        raise TraceError(f"{name}: an ETW file event needs an integer 'object'")
    elif event == "create" and not rec.get("path"):
        raise TraceError(f"{name}: a create event needs a 'path'")


def load(path: str) -> Trace:
    with open(path, encoding="utf-8") as fh:
        return parse(fh, os.path.basename(path))


def trace_files(paths: Sequence[str]) -> List[str]:
    """Every .jsonl file named, or found directly inside a named folder."""
    out: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            out.extend(os.path.join(p, f) for f in sorted(os.listdir(p)) if f.endswith(".jsonl"))
        else:
            out.append(p)
    return out


# ------------------------------------------------------------------ replay
def _etw_ids() -> Dict[str, int]:
    if not EVENT_IDS:
        from core import runtime_etw as E
        EVENT_IDS.update({"create": E.EV_CREATE, "write": E.EV_WRITE,
                          "cleanup": E.EV_CLEANUP, "set_info": E.EV_SET_INFORMATION,
                          "rename": E.EV_RENAME, "process_start": E.EV_PROCESS_START})
    return EVENT_IDS


class _Heads:
    """The first 64 KiB of each written file, built from its content kind."""

    def __init__(self, seed: str):
        body = random.Random(seed).getrandbits(HEAD_SIZE * 8).to_bytes(HEAD_SIZE, "little")
        self.body = body
        self.by_path: Dict[str, bytes] = {}

    def make(self, kind: str) -> bytes:
        if kind == "text":
            return _TEXT[:HEAD_SIZE]
        prefix = CONTENT_KINDS[kind]
        return (prefix + self.body)[:HEAD_SIZE]

    def read(self, path: str) -> Optional[bytes]:
        return self.by_path.get(path)


def _root() -> str:
    return os.path.abspath(os.sep + "aegis-replay")


def _full(root: str, rel: str) -> str:
    return os.path.join(root, *[p for p in rel.replace("\\", "/").split("/") if p])


def _batches(trace: Trace, root: str, heads: _Heads) -> Iterable[Tuple[float, List[FileEvent]]]:
    """(trace time, events) as a live source would hand them to the guard."""
    names = {int(r["pid"]): str(r.get("process") or "") for r in trace.events}
    writes = None
    if trace.source == "etw":
        from core.runtime_etw import FileWrites, inhibits_recovery
        ids = _etw_ids()
        writes = FileWrites([root], {}, own_pid=1, mtime=lambda _p: None)
    pending: List[FileEvent] = []
    deadline = BATCH_SECONDS
    for rec in trace.events:
        t = float(rec["t"])
        while t >= deadline:
            yield from _flush(deadline, pending, writes, heads, names)
            pending = []
            deadline += BATCH_SECONDS
        pid = int(rec["pid"])
        if trace.source == "file":
            if rec.get("kind") == "inhibit":
                pending.append(FileEvent(pid, rec["command"], t, "inhibit", None, names[pid]))
                continue
            path = _full(root, rec["path"])
            heads.by_path[path] = heads.make(rec.get("content", "random"))
            pending.append(FileEvent(pid, path, t, "write", None, names[pid]))
            continue
        assert writes is not None
        event = rec["event"]
        if event == "process_start":
            if inhibits_recovery(rec["command"]):          # as EtwSource does
                pending.append(FileEvent(pid, rec["command"], t, "inhibit", None, names[pid]))
            continue
        name = ""
        if rec.get("path"):
            path = _full(root, rec["path"])
            heads.by_path[path] = heads.make(rec.get("content", "random"))
            name = "\\??\\" + path
        writes.feed(ids[event], pid, int(rec["object"]), name, t, 0.0)
    end = (float(trace.events[-1]["t"]) if trace.events else 0.0) + 2.0   # let writes settle
    while deadline <= end + BATCH_SECONDS:
        yield from _flush(deadline, pending, writes, heads, names)
        pending = []
        deadline += BATCH_SECONDS


def _flush(now: float, pending: List[FileEvent], writes: Any, heads: _Heads,
           names: Mapping[int, str]) -> Iterable[Tuple[float, List[FileEvent]]]:
    batch = list(pending)
    if writes is not None:
        seen = set()
        for pid, path in writes.ready(now):
            if (pid, path) in seen:
                continue
            seen.add((pid, path))
            head = heads.read(path)
            batch.append(FileEvent(pid, path, now, "write",
                                   bool(head) and encrypted_looking(head or b""),
                                   names.get(pid, "")))
    if batch:
        yield now, batch


def replay(trace: Trace, config: Optional[Mapping[str, Any]] = None) -> ReplayResult:
    """Run `trace` through a RuntimeGuard whose stopper only records."""
    settings = dict(trace.config)
    settings.update(config or {})
    tracker: BehaviourTracker = tracker_from_config(settings)
    heads = _Heads(trace.name)
    tracker.reader = heads.read
    stopped: List[Verdict] = []

    def stopper(verdict: Verdict) -> Dict[str, Any]:
        stopped.append(verdict)
        return {"stopped": [verdict.pid], "skipped": [], "failed": [], "pids": []}      # nothing is suspended

    guard = RuntimeGuard(EventSource(), tracker, stopper)
    guard._own = -1                                        # trace pids are never ours
    root = _root()
    trips: List[Trip] = []
    lost: Dict[int, int] = {}
    events = 0
    for _now, batch in _batches(trace, root, heads):
        for event in batch:
            events += 1
            if event.kind == "write" and event.pid not in tracker.tripped:
                head = heads.read(event.path)
                counted = event.encrypted if event.encrypted is not None else (
                    bool(head) and encrypted_looking(head or b""))
                if counted:
                    lost[event.pid] = lost.get(event.pid, 0) + 1
            for verdict in guard.handle([event]):
                trips.append(Trip(verdict.pid, verdict.process, verdict.reason,
                                  round(event.ts, 3),
                                  lost.get(verdict.pid, 0) if verdict.pid else sum(lost.values())))
    return ReplayResult(trace, trips, events, check(trace, trips))


def check(trace: Trace, trips: Sequence[Trip]) -> List[str]:
    """What differs from the trace's expectation (empty when it matches)."""
    problems = []
    pids = sorted({t.pid for t in trips})
    if trace.expect == "no_trip" and trips:
        problems.append(f"expected no trip, but pid(s) {pids} tripped")
    if trace.expect == "trip":
        if not trips:
            problems.append("expected a trip, none happened")
        wanted = set(trace.expect_pids)
        if wanted and set(pids) != wanted:
            problems.append(f"expected pid(s) {sorted(wanted)} to trip, got {pids}")
        if trace.expect_reason and not all(trace.expect_reason in t.reason for t in trips):
            problems.append(f"expected reason containing {trace.expect_reason!r}, got "
                            f"{[t.reason for t in trips]}")
        if trace.max_lost is not None:
            worst = max((t.lost for t in trips), default=0)
            if worst > trace.max_lost:
                problems.append(f"{worst} file(s) encrypted before the trip, "
                                f"more than {trace.max_lost}")
    return problems


def summary_table(results: Sequence[ReplayResult]) -> str:
    """A Markdown table of the results, for the docs and the CI log."""
    rows = ["| Trace | Source | Expected | Result | Tripped (pid: time, files lost) | Known gap |",
            "|---|---|---|---|---|---|"]
    for r in results:
        tripped = "; ".join(f"{t.pid}: {t.t:g} s, {t.lost}" for t in r.trips) or "none"
        rows.append(f"| {r.trace.name} | {r.trace.source} | {r.trace.expect} | "
                    f"{'ok' if r.ok else 'MISMATCH: ' + '; '.join(r.problems)} | {tripped} | "
                    f"{r.trace.known_gap or ''} |")
    return "\n".join(rows)
