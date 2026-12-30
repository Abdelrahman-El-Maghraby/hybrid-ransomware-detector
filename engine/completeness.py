"""
How much of a file was actually inspected: `scan_status` and `incomplete_reasons`.

    complete     every applicable, enabled layer ran
    unsupported  the format has no type-specific analysis here: only the generic
                 layers (hashes, YARA, integrity, ML, strings) looked at it
    partial      an applicable, enabled layer errored or was unavailable, or part of
                 the content was not unpacked (limits, a missing decompressor)
    locked       encrypted or password-protected content was not opened
    failed       the scan worker timed out, crashed or ran out of memory, or no
                 isolated worker could start, so the file was not scanned at all

A container takes the most severe status among itself and its members, in this
order (docs/RELEASE_SCOPE.md, criterion C1):

    failed > locked > partial > unsupported > complete

- failed first: nothing is known about the file, and a scanner that dies on a
  file may be under attack itself.
- locked next: the content is there but unread, and a password-protected
  payload is a deliberate delivery technique.
- partial: the content was read, but some evidence is missing.
- unsupported: everything this build can do ran; the format has no deeper analysis.

Intended skips do NOT make a scan partial: a slow layer skipped because the score
is already 100, or because the file is allowlisted; a layer that does not apply
to the file's type; an optional layer switched off by configuration (recorded in
provenance instead). The status never changes the score, the verdict or the
response action; it says how far the evidence goes.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

from .capabilities import DOWN, layer_states
from .document_type import document_ending
from .office_types import COMPOUND, ZIPPED
from .zip_reader import is_package

if TYPE_CHECKING:  # pragma: no cover
    from .layers import ScanContext
    from .scanner import RansomwareScanner

COMPLETE, UNSUPPORTED, PARTIAL, LOCKED, FAILED = (
    "complete", "unsupported", "partial", "locked", "failed")
PRECEDENCE = (COMPLETE, UNSUPPORTED, PARTIAL, LOCKED, FAILED)       # least -> most severe
RANK = {status: i for i, status in enumerate(PRECEDENCE)}
MAX_REASONS = 100

# Real formats (file_integrity.detect_format) with no type-specific analysis here.
# content the integrity layer recognises as an archive: it must have been opened
ARCHIVE_FORMATS = frozenset({"zip", "7z", "rar"})
UNSUPPORTED_FORMATS = frozenset({"unknown", "macho", "gzip", "bzip2", "xz", "zstd", "zlib",
                                 "cab", "lnk", "appledouble"})
# content that cannot hold a macro: no Office parser can read it, or (an RTF text, often
# named .doc) the format has none. The macro parser's failure on it is not a gap
_NO_MACROS = frozenset({"unknown", "pe", "elf", "macho", "rtf"})
# result key of each external / opt-in layer, for failures reported as data
_EXTERNAL_RESULTS = (("llm", "chatgpt_analysis"), ("virustotal", "virustotal"),
                     ("sandbox", "sandbox"), ("emulation", "emulation"))
_CONTAINER_RESULTS = ("archive", "mail", "web", "embedded")
# core layers that report "could not analyse" as data (an `error` field)
_ANALYSIS_RESULTS = (("yara", "yara"), ("macro", "macro_analysis"),
                     ("relationships", "relationships"), ("qr", "qr_codes"),
                     ("script", "script_analysis"), ("shortcut", "shortcut"))

Reason = Dict[str, str]


def reason(status: str, member: str, layer: str, text: str) -> Reason:
    return {"member_path": member, "layer": layer, "reason": text, "status": status}


def worst(statuses) -> str:
    return max(statuses, key=RANK.__getitem__, default=COMPLETE)


# ------------------------------------------------- does a down layer apply here?
def _ext(ctx: ScanContext) -> str:
    return document_ending(ctx.path)


def _office_xml(scanner: RansomwareScanner, ctx: ScanContext) -> bool:
    return _ext(ctx) in ZIPPED


APPLIES: Dict[str, Callable[[Any, Any], bool]] = {
    "fuzzy": lambda s, c: True,
    "yara": lambda s, c: True,
    "macro": lambda s, c: s.macro_analyzer.applies(c.path),
    "prompt-guard": _office_xml,
    "relationships": _office_xml,
    "mail": lambda s, c: c.is_mail and _ext(c) == ".msg",
    "qr": lambda s, c: (s.qr_scanner is not None and not (c.is_archive or c.is_mail)
                        and s.qr_scanner.applies(c.path)),
    "embedded": lambda s, c: bool(c.embedded_kind) or _ext(c) in COMPOUND,
    "emulation": lambda s, c: s.emulator is not None and s.emulator.applies(c.path),
    # "archive" is judged from its own result (it knows which format needed what)
}


def _states(scanner: RansomwareScanner) -> Dict[str, Dict[str, Any]]:
    """Layer states, computed once when the scanner was built (they change only
    with a restart)."""
    states = getattr(scanner, "capability_states", None)
    return states if states is not None else layer_states(scanner)


# ------------------------------------------------------------- the sources
def _layer_gaps(scanner: RansomwareScanner, ctx: ScanContext, out: List[Reason]) -> None:
    sr = ctx.scan_results
    for layer, error in (sr.get("layer_errors") or {}).items():
        out.append(reason(PARTIAL, ctx.display, layer, f"layer error: {error}"))
    for layer, why in (sr.get("layer_skips") or {}).items():
        out.append(reason(PARTIAL, ctx.display, layer, f"layer skipped: {why}"))
    for name, st in _states(scanner).items():
        test = APPLIES.get(name)
        if st["state"] == DOWN and test is not None and test(scanner, ctx):
            out.append(reason(PARTIAL, ctx.display, name, f"layer unavailable ({st['detail']})"))
    integrity = sr.get("file_integrity") or {}
    no_macros = (bool(integrity.get("encrypted_likely"))
                 or str(integrity.get("detected_format") or "") in _NO_MACROS)
    for layer, key in _ANALYSIS_RESULTS:
        entry = sr.get(key)
        if layer == "macro" and no_macros:
            # CR-7: ciphertext or a program behind an Office name: no Office parser
            # can open it (nor Office), and it is analysed as what it is
            entry = None
        if isinstance(entry, dict) and entry.get("error"):
            out.append(reason(PARTIAL, ctx.display, layer, f"{layer} could not analyse the file: "
                                                          f"{entry['error']}"))
        if isinstance(entry, dict) and entry.get("not_checked"):
            out.append(reason(PARTIAL, ctx.display, layer, str(entry["not_checked"])))
    for layer, key in _EXTERNAL_RESULTS:
        entry = sr.get(key)
        if not isinstance(entry, dict):
            continue
        if entry.get("error"):
            out.append(reason(PARTIAL, ctx.display, layer, f"{layer} failed: {entry['error']}"))
        elif entry.get("status") in ("error", "timeout"):
            out.append(reason(PARTIAL, ctx.display, layer,
                              f"{layer} {entry['status']}: {entry.get('detail', '')}".rstrip(": ")))


def _archive_gaps(sr: Dict, ctx: ScanContext, out: List[Reason]) -> None:
    arc = sr.get("archive")
    if not isinstance(arc, dict):
        return
    for lib in arc.get("missing_support") or []:
        out.append(reason(PARTIAL, ctx.display, "archive", f"needs {lib}"))
    for m in arc.get("members") or []:
        name = str(m.get("name") or ctx.display)
        if m.get("damaged"):
            out.append(reason(PARTIAL, name, "archive", "damaged: its content does not fit its size or its "
                                                        "checksum, only what could be unpacked was checked"))
        if m.get("extracted"):
            if m.get("skipped_reason"):
                out.append(reason(PARTIAL, name, "archive", f"only the part that is here was checked: "
                                                            f"{m['skipped_reason']}"))
            continue
        if m.get("encrypted"):
            out.append(reason(LOCKED, name, "archive", "encrypted member not opened "
                              "(password unknown)"))
        elif m.get("skipped_reason"):
            out.append(reason(PARTIAL, name, "archive", f"not unpacked: {m['skipped_reason']}"))
    listed_locked = any(m.get("encrypted") and not m.get("extracted")
                        for m in arc.get("members") or [])
    if arc.get("encrypted_unreadable") and not listed_locked:
        # audit D10: the member list stops at 200; a locked member after it still locks
        out.append(reason(LOCKED, ctx.display, "archive", "encrypted member not opened "
                          "(password unknown; past the listed members)"))
    if arc.get("skipped_members"):
        out.append(reason(PARTIAL, ctx.display, "archive",
                          f"{arc['skipped_members']} member(s) over the limits: names "
                          "checked, content not unpacked"))
    if arc.get("zip_bomb"):
        # CR-13: the limit that stopped it (depth, size, entries), not always "size"
        why = str(arc.get("zip_bomb_reason") or "").strip().rstrip(".")
        out.append(reason(PARTIAL, ctx.display, "archive",
                          f"unpacking stopped: {why[:1].lower() + why[1:]}" if why else
                          "unpacking stopped at the size limits (zip bomb)"))
    java = arc.get("java") or {}
    if java.get("partial"):
        why = f": {java['stop']}" if java.get("stop") else ""
        out.append(reason(PARTIAL, ctx.display, "archive", f"Java code could not be read to its end{why}"))
    # Members that were not extracted are listed above; anything else counted as
    # unreadable is an archive (or nested archive) that could not be opened at all.
    listed = sum(1 for m in arc.get("members") or [] if not m.get("extracted"))
    unopened = int(arc.get("unreadable_members") or 0) - listed
    if unopened > 0:
        out.append(reason(PARTIAL, ctx.display, "archive",
                          f"{unopened} archive(s) could not be opened (damaged, truncated, "
                          "or a later volume of a set): content not inspected"))


def _embedded_gaps(sr: Dict, ctx: ScanContext, out: List[Reason]) -> None:
    emb = sr.get("embedded")
    if not isinstance(emb, dict):
        return
    locked = bool(emb.get("encrypted") and not emb.get("decrypted"))
    if locked:
        out.append(reason(LOCKED, ctx.display, "embedded",
                          "password-protected document not decrypted"))
    for text in emb.get("skipped") or []:
        if locked and str(text).startswith("password-protected"):
            continue
        out.append(reason(PARTIAL, ctx.display, "embedded", f"not unpacked: {text}"))


def _web_gaps(sr: Dict, ctx: ScanContext, out: List[Reason]) -> None:
    web = sr.get("web")
    if not isinstance(web, dict):
        return
    if web.get("truncated"):
        # RV-S1: only the first MAX_READ bytes were analysed (embedded payloads too);
        # a fuzzy limit at the same size used to hide this
        out.append(reason(PARTIAL, ctx.display, "web",
                          "page longer than the analysis limit: only its beginning was read"))
    for text in web.get("skipped") or []:
        out.append(reason(PARTIAL, ctx.display, "web", f"not scanned: {text}"))


def _budget_gaps(scanner: RansomwareScanner, sr: Dict, ctx: ScanContext,
                 out: List[Reason]) -> None:
    for key in _CONTAINER_RESULTS:
        box = sr.get(key)
        if not isinstance(box, dict):
            continue
        if box.get("not_scanned_budget"):
            out.append(reason(PARTIAL, ctx.display, key,
                              f"{box['not_scanned_budget']} member(s) over the scan budget: "
                              "listed, not scanned"))
        if (ctx.depth >= scanner.max_nesting and not box.get("deep_scanned")
                and (box.get("member_count") or box.get("attachment_count") or box.get("members")
                     or box.get("payloads"))):              # web pages name theirs payloads
            out.append(reason(PARTIAL, ctx.display, key,
                              f"nesting limit ({scanner.max_nesting}) reached: members listed, "
                              "not scanned"))
    fmt = str((sr.get("file_integrity") or {}).get("detected_format") or "")
    if (sr.get("text_extraction") or {}).get("error") and fmt in ("pdf", "zip"):
        # only when the content really is a PDF / OOXML: a program named .pdf fails
        # the PDF parser, but it is analysed as what it is
        out.append(reason(PARTIAL, ctx.display, "prompt-guard",
                          f"document text not read: {sr['text_extraction']['error']}"))
    if (sr.get("text_extraction") or {}).get("not_checked"):
        # TX-1: a text limit left visible text unread; the injection checks saw
        # only the text before it (an omission, not a parser failure: no format test)
        out.append(reason(PARTIAL, ctx.display, "prompt-guard",
                          str(sr["text_extraction"]["not_checked"])))
    if (sr.get("text_extraction") or {}).get("strings_not_checked"):
        # TX-2: the printable-strings pass (phrasing check and LLM) stopped at its
        # input or output limit with strings left after it
        out.append(reason(PARTIAL, ctx.display, "prompt-guard",
                          str(sr["text_extraction"]["strings_not_checked"])))
    guard_error = (sr.get("prompt_guard") or {}).get("error")
    if guard_error and fmt in ("pdf", "zip", "ole"):
        # the hidden-content check stopped part-way (its findings so far are kept);
        # as above, only for content that really is a PDF / Office file
        out.append(reason(PARTIAL, ctx.display, "prompt-guard",
                          f"hidden-content check incomplete: {guard_error}"))
    guard_skipped = (sr.get("prompt_guard") or {}).get("not_checked")
    if guard_skipped:
        # parts the hidden-content check could not read (over its size limit)
        out.append(reason(PARTIAL, ctx.display, "prompt-guard", str(guard_skipped)))
    if (sr.get("mail") or {}).get("error"):
        out.append(reason(PARTIAL, ctx.display, "mail",
                          f"message not analysed: {sr['mail']['error']}"))
    if (sr.get("mail") or {}).get("body_not_checked"):
        out.append(reason(PARTIAL, ctx.display, "mail", str(sr["mail"]["body_not_checked"])))
    if (sr.get("mail") or {}).get("structure_not_kept"):
        out.append(reason(PARTIAL, ctx.display, "mail", str(sr["mail"]["structure_not_kept"])))
    if (sr.get("mail") or {}).get("attachments_skipped"):
        out.append(reason(PARTIAL, ctx.display, "mail",
                          f"{sr['mail']['attachments_skipped']} attachment(s) not unpacked"))


def pdf_locked(path: str, data: Optional[bytes]) -> bool:
    """True for a PDF that needs a user password to read (an owner-only password,
    which every reader opens, does not count)."""
    head = data if data is not None else _head(path)
    if b"/Encrypt" not in head:
        return False
    # Not at the top: workers.py reads this module, and a worker starts without the detectors.
    from detectors.pdf_reader import needs_password, pdf_documents

    opened = False
    try:
        with open(path, "rb") as fh:
            for reader in pdf_documents(fh):
                if needs_password(reader):
                    return True
                opened = True
    except Exception:          # unreadable or unsupported encryption: not opened either way
        pass
    return not opened


def _head(path: str, limit: int = 64 * 1024 * 1024) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def _format_gaps(ctx: ScanContext, out: List[Reason]) -> None:
    sr = ctx.scan_results
    fmt = str((sr.get("file_integrity") or {}).get("detected_format") or "")
    from detectors.pdf_reader import begins_later
    if (fmt == "pdf" or begins_later(Path(ctx.path))) and pdf_locked(ctx.path, ctx.data()):
        out.append(reason(LOCKED, ctx.display, "prompt-guard",
                          "password-protected PDF: its text was not read"))
    opened = any(isinstance(sr.get(k), dict) for k in _CONTAINER_RESULTS)
    # An OOXML document is a ZIP the document layers read, not an archive to open.
    if fmt in ARCHIVE_FORMATS and not opened and not (fmt == "zip" and is_package(ctx.path)):
        out.append(reason(PARTIAL, ctx.display, "archive",
                          f"{fmt} content was not opened (damaged, truncated, or not a "
                          "supported container): members not inspected"))
    encrypted = bool((sr.get("file_integrity") or {}).get("encrypted_likely"))
    # a `._name` AppleDouble file of Finder metadata: the integrity layer read it whole
    metadata = bool((sr.get("file_integrity") or {}).get("apple_metadata"))
    # CR-54: a shortcut has its own check; without a whole header it could not run
    shortcut = fmt == "lnk" and isinstance(sr.get("shortcut"), dict)
    if fmt in UNSUPPORTED_FORMATS and not opened and not encrypted and not metadata and not shortcut:
        # CR-7: content judged encrypted is ciphertext; no format analysis applies
        out.append(reason(UNSUPPORTED, ctx.display, "integrity",
                          f"no type-specific analysis for {fmt} content; only the generic "
                          "layers ran"))


# ------------------------------------------------------------------ public
def assess(scanner: RansomwareScanner, ctx: ScanContext) -> Tuple[str, List[Reason]]:
    """(scan_status, incomplete_reasons) for one scanned file, members included."""
    out: List[Reason] = []
    _layer_gaps(scanner, ctx, out)
    _archive_gaps(ctx.scan_results, ctx, out)
    _embedded_gaps(ctx.scan_results, ctx, out)
    _web_gaps(ctx.scan_results, ctx, out)
    _budget_gaps(scanner, ctx.scan_results, ctx, out)
    _format_gaps(ctx, out)
    out.extend(ctx.member_reasons)
    status = worst(r["status"] for r in out)
    if len(out) > MAX_REASONS:
        extra = len(out) - MAX_REASONS + 1
        out = out[:MAX_REASONS - 1] + [reason(PARTIAL if status == COMPLETE else status,
                                              ctx.display, "report",
                                              f"{extra} more reason(s) not listed")]
    return status, out


def failed(path: str, why: str, layer: str = "worker") -> Tuple[str, List[Reason]]:
    """Status for a file whose worker timed out, crashed or hit the memory limit
    (layer "worker"), or that no isolated worker could take (layer "isolation")."""
    return FAILED, [reason(FAILED, path, layer, why)]


def verdict_label(result: Dict) -> str:
    """The verdict as people should read it: a scan that is not complete never
    reads as plain "Clean" (or plain anything)."""
    verdict = str(result.get("verdict") or "Clean")
    status = str(result.get("scan_status") or COMPLETE)
    return verdict if status == COMPLETE else f"{verdict} ({status} scan)"


def scan_outcome(results: List[Dict[str, Any]], impact: Optional[Dict[str, Any]],
                 delivered: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """CR-1 and CR-17: what a scan did not cover or deliver. Folders that could not
    be read, files whose scan failed, a JSON Lines file not written and alerts
    still in the outbox. All empty or zero for a full, delivered scan."""
    delivered = delivered or {}
    return {
        "folders_not_read": [str(f.get("path", "")) for f in
                             (impact or {}).get("folders_not_read") or []],
        "failed_scans": sum(1 for r in results if r.get("scan_status") == FAILED),
        "jsonl_error": str(delivered.get("jsonl_error") or ""),
        "alerts_undelivered": int(delivered.get("alerts_undelivered") or 0),
    }
