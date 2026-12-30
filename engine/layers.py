"""
The scan pipeline: an ordered list of layers that each add one kind of
evidence to a ScanContext.

Every layer does two things:
  * records its full result under `ctx.result["scan_results"][<key>]` (what the
    report and the GUI show), and
  * adds its scoring signals to `ctx.signals` (what the weighted matrix reads).

`RansomwareScanner.scan_file` creates the context, runs `scanner.pipeline` in
order, then scores `ctx.signals`. The order matters for two reasons: later
layers use earlier results (the hash feeds the database, VirusTotal and the
LLM cache; the e-mail body feeds the prompt guard and the LLM), and the order
of keys in the JSON report follows it.

Adding a layer = writing a small class here and placing it in
`default_pipeline()`. Fast layers run one after another; slow ones (`heavy =
True`: ML, LLM, VirusTotal) run as a group at the end, concurrently, and are
skipped when the fast layers already put the file at the maximum score. A layer
never raises for a hostile file (each detector degrades to "not checked").
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from api import SCHEMA_VERSION
from core.sandbox import SandboxResult
from detectors import FUZZY_AVAILABLE, web_page
from detectors.container_extractor import RTLO, double_extension, visible_name
from detectors.elf_analysis import is_elf
from detectors.embedded_content import sniff as embedded_sniff
from detectors.file_integrity import IMAGE_EXTENSIONS
from detectors.pe_analysis import is_pe
from detectors.ransom_notes import contains_demand
from detectors.relationship_scanner import defang
from detectors.script_analysis import SHELL, ScriptResult, is_action, is_script
from detectors.shortcut_file import MAGIC as SHORTCUT_MAGIC
from detectors.shortcuts import INTERNET, PACKED, STARTUP
from detectors.signals import (
    ElfSignal,
    EmulationSignal,
    FuzzySignal,
    IntegritySignal,
    LlmSignal,
    MacroSignal,
    MlSignal,
    PeSignal,
    PromptGuardSignal,
    QrSignal,
    RelationshipSignal,
    SandboxSignal,
    ScriptSignal,
    ShortcutSignal,
    Signals,
    VirusTotalSignal,
    YaraSignal,
)
from detectors.web_content import MAX_READ
from detectors.yara_engine import SEVERITY_ORDER

from .containers import ArchiveHandler, EmbeddedHandler, MailHandler, WebHandler, scan_container
from .document_type import document_ending
from .file_types import content_extension
from .fsutil import from_internet
from .office_types import OFFICE, ZIPPED
from .text import extract_suspicious_strings

if TYPE_CHECKING:  # pragma: no cover
    from .containers import ContainerHandler
    from .scanner import RansomwareScanner


@dataclass
class ScanContext:
    """Everything one file's scan accumulates as it moves through the pipeline."""

    path: str                     # where the bytes are (a sandbox path for members)
    display: str                  # what the report calls it ("mail.eml!/invoice.pdf")
    depth: int                    # 0 for a top-level file, +1 per container level
    result: Dict[str, Any]
    is_archive: bool = False
    is_mail: bool = False
    is_web: bool = False
    embedded_kind: str = ""      # onenote | chm | msi | shortcut | office-encrypted | xll
    _data: Optional[bytes] = None
    _data_loaded: bool = False

    SHARED_READ_MAX = 64 * 1024 * 1024

    def data(self) -> Optional[bytes]:
        """The whole file, read once and shared by the layers that need every byte
        (hashes, fuzzy hashes, YARA, ELF, scripts). None above SHARED_READ_MAX:
        those layers then stream from disk as before."""
        if not self._data_loaded:
            self._data_loaded = True
            try:
                if os.path.getsize(self.path) <= self.SHARED_READ_MAX:
                    with open(self.path, "rb") as fh:
                        self._data = fh.read(self.SHARED_READ_MAX + 1)
            except OSError:
                self._data = None
        return self._data
    hashes: Dict[str, Any] = field(default_factory=dict)
    text: str = ""                # visible text (or the e-mail body)
    mail_hidden: Any = None       # CR-9: HiddenTextResult of an e-mail's HTML body
    strings: str = ""             # printable strings from the raw bytes
    text_complete: bool = True    # RV-L2: False when text or strings were partly read
    signals: Signals = field(default_factory=Signals)
    # incomplete_reasons of the members scanned through this file (engine/completeness.py)
    member_reasons: List[Dict[str, Any]] = field(default_factory=list)
    # (layer, outcome) for provenance: ran | not applicable | error | skipped
    layer_log: List[Tuple[str, str]] = field(default_factory=list)
    # what the members scanned through this file sent to external services
    member_shared: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def start(cls, scanner: RansomwareScanner, path: str, depth: int, display: str,
              engine_version: str) -> ScanContext:
        result = {
            "schema_version": SCHEMA_VERSION,
            "file_path": display,
            "file_name": os.path.basename(display.replace("!/", "/")),
            "file_size": os.path.getsize(path),
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "engine_version": engine_version,
            "is_malicious": False,
            "scan_results": {},
        }
        kind = embedded_sniff(path)
        return cls(path=path, display=display, depth=depth, result=result,
                   is_archive=scanner.container_extractor.is_container(path),
                   is_mail=scanner.mail_analyzer.is_mail(path),
                   is_web=scanner.web_analyzer.is_web(path) and not (kind and web_page.ending(path) in web_page.SAVED),
                   embedded_kind=kind)

    @property
    def scan_results(self) -> Dict[str, Any]:
        return self.result["scan_results"]


class Layer:
    """One detection step. Subclasses set `name` and implement `run`.

    `heavy` layers are slow (a model, a network call). The scanner runs them after
    the fast ones, skips them when the fast layers already reached the maximum
    score, and runs a group of them concurrently (each on its own copy of the
    context, merged back in pipeline order).
    """

    name = ""
    heavy = False

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        raise NotImplementedError

    def stopped_entry(self, scanner: RansomwareScanner,
                      ctx: ScanContext) -> Optional[Tuple[str, Dict[str, Any]]]:
        """I-6: for a slow layer that may wait on an outside service, its result if
        the worker is stopped during that wait: (result key, result). None for a
        layer that does not wait on one here."""
        return None


# I-6, M26: the result of a slow layer whose wait the worker's limit cut short
STOPPED_EXTERNAL = ("did not finish before the scan time limit; the worker was stopped "
                    "and the other layers' findings are kept")


# --------------------------------------------------------------------- layers
class HashLayer(Layer):
    """MD5 + SHA-256 (chunked). Everything that is cached or looked up keys on these."""
    name = "hashes"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        data = ctx.data()
        if data is not None:
            import hashlib
            ctx.hashes = {"md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
                          "sha256": hashlib.sha256(data).hexdigest()}
        else:
            ctx.hashes = scanner.calculate_hashes(ctx.path)
        ctx.result["md5_hash"] = ctx.hashes["md5"]
        ctx.result["sha256_hash"] = ctx.hashes["sha256"]


class AllowlistLayer(Layer):
    """Known-good SHA-256 hashes the user listed (e.g. a vendor installer script
    that looks like a dropper). Every other layer still runs and is reported."""
    name = "allowlist"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        note = scanner.allowlist.get(ctx.hashes.get("sha256", ""))
        if note is not None:
            ctx.scan_results["allowlist"] = {"allowlisted": True, "note": note}
            ctx.signals.allowlisted = note or "no note"


class FuzzyHashLayer(Layer):
    """TLSH + ssdeep similarity to known families (skipped above fuzzy_max_bytes)."""
    name = "fuzzy"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if ctx.result["file_size"] <= scanner.fuzzy_max_bytes:
            data = ctx.data()
            hasher = scanner.fuzzy_hasher
            pre = (hasher.hash_bytes(data, with_ssdeep=hasher.needs_ssdeep)
                   if data is not None else None)
            fuzzy = scanner.fuzzy_hasher.analyze_file(ctx.path, precomputed=pre)
        else:
            from detectors.fuzzy_hash import FuzzyResult
            fuzzy = FuzzyResult(available=FUZZY_AVAILABLE,
                                detail=f"Skipped: file exceeds fuzzy_max_bytes "
                                       f"({scanner.fuzzy_max_bytes} bytes).")
            ctx.scan_results.setdefault("layer_skips", {})["fuzzy"] = (
                f"file larger than fuzzy_max_bytes ({scanner.fuzzy_max_bytes} bytes)")
        ctx.scan_results["fuzzy_hash"] = fuzzy.as_dict()
        ctx.signals.fuzzy = FuzzySignal(
            matched=fuzzy.matched, best_confidence=fuzzy.best_confidence,
            families=sorted({m.family for m in fuzzy.matches}))


class LocalDatabaseLayer(Layer):
    """Exact known-bad MD5 from the local dataset."""
    name = "local-db"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        hit, info = scanner.check_hash_in_database(ctx.hashes.get("md5", ""))
        ctx.scan_results["local_database"] = {
            "is_malicious": hit,
            "details": info if hit else "Not found in local database",
        }
        ctx.signals.local_db_hit = bool(hit)


class MacroLayer(Layer):
    """olevba triage of VBA/XLM macros, VBA stomping."""
    name = "macro"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        macro = scanner.macro_analyzer.analyze_file(ctx.path)
        ctx.scan_results["macro_analysis"] = macro.as_dict()
        ctx.signals.macro = MacroSignal(
            has_macros=macro.has_macros, autoexec=macro.autoexec, critical=macro.critical,
            suspicious=macro.suspicious, vba_stomping=macro.vba_stomping,
            xlm_macros=macro.xlm_macros)


class YaraLayer(Layer):
    name = "yara"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        res = scanner.yara_engine.scan_file(ctx.path, data=ctx.data())
        ctx.scan_results["yara"] = res.as_dict()
        ctx.signals.yara = YaraSignal(matched=res.matched,
                                      top_severity=res.top_severity or "medium",
                                      rules=sorted({m.rule for m in res.matches}))


# CR-6: content read as a document (its TLSH digest measures text shape)
DOCUMENT_FORMATS = frozenset({"text", "html", "xml", "rtf", "mht", "pdf"})
OFFICE_EXTENSIONS = (*OFFICE, ".odt", ".ods", ".odp")


class IntegrityLayer(Layer):
    """Format vs extension, disguised executables, encrypted content."""
    name = "integrity"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        name = str(ctx.result.get("file_name") or "")
        res = scanner.integrity.analyze_file(ctx.path, name=name)
        ctx.scan_results["file_integrity"] = res.as_dict()
        # M30 (owner-approved 2026-11-12): a right-to-left override in the
        # scanned file's own name ("invoice<RTLO>fdp.exe" shows as
        # "invoiceexe.pdf"). Members are flagged by their container's layer.
        rtlo_name = visible_name(name) if ctx.depth == 0 and RTLO in name else ""
        if rtlo_name:
            ctx.scan_results["file_integrity"]["rtlo_name"] = rtlo_name
        two_types = (visible_name(name) if ctx.depth == 0 and double_extension(name, loose=True)
                     else "")                                                       # CR-41
        if two_types:
            ctx.scan_results["file_integrity"]["double_extension"] = two_types
        fmt = res.detected_format
        document = (fmt in DOCUMENT_FORMATS
                    or (fmt in ("zip", "ole") and document_ending(ctx.path) in OFFICE_EXTENSIONS))
        ctx.scan_results["file_integrity"]["document"] = document
        ctx.signals.integrity = IntegritySignal(
            disguised_executable=res.disguised_executable, encrypted_likely=res.encrypted_likely,
            format_mismatch=res.format_mismatch, appended_payload=res.appended_payload,
            detail=res.detail, rtlo_name=rtlo_name, double_extension=two_types, document=document)


class ElfLayer(Layer):
    """Linux ELF triage: header, packing, removed section table, hostile strings.
    Only ELF files get an `elf_analysis` entry."""
    name = "elf"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if ctx.is_archive or ctx.is_mail or not is_elf(ctx.path):
            return
        res = scanner.elf_analyzer.analyze_file(ctx.path, data=ctx.data())
        ctx.scan_results["elf_analysis"] = res.as_dict()
        ctx.signals.elf = ElfSignal(categories=res.categories, packed=res.packed,
                                    packer=res.packer, no_section_table=res.no_section_table)


class PeLayer(Layer):
    """Windows PE triage: sections, imports, recovery-inhibition commands,
    overlay and signature directory. Only PE files get a `pe_analysis` entry."""
    name = "pe"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if ctx.is_mail or not is_pe(ctx.path):
            return
        res = scanner.pe_analyzer.analyze_file(ctx.path, data=ctx.data())
        ctx.scan_results["pe_analysis"] = res.as_dict()
        ctx.signals.pe = PeSignal(
            packed=res.packed, packer=res.packer, wx_sections=res.wx_sections,
            injection=res.injection, ransomware_apis=res.ransomware_apis,
            runtime_imports_only=res.runtime_imports_only,
            recovery_inhibition=res.recovery_inhibition,
            overlay_executable=res.overlay_executable, overlay_encrypted=res.overlay_encrypted,
            overlay_size=res.overlay_size, malformed=res.malformed,
            signature_present=res.signature_present, signature_vouches=res.signature_vouches,
            signature_problem=res.signature_problem, unpacking_signs=res.unpacking)


def _script_signal(res: ScriptResult) -> ScriptSignal:
    return ScriptSignal(language=res.language, categories=res.categories, encoded=res.encoded,
                        obfuscation=res.obfuscation)


class ScriptLayer(Layer):
    """Script files (JS / VBS / HTA / WSF / PS1 / BAT, and shell scripts under any name):
    download, execute, recovery tampering, defence evasion, persistence and obfuscation markers."""
    name = "script"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if ctx.is_archive or ctx.is_mail:
            return
        language = ""
        if not is_script(ctx.path):
            if content_extension(ctx.path) == ".sh":
                language = SHELL
            elif not is_action(ctx.path):
                return
        res = scanner.script_analyzer.analyze_file(ctx.path, data=ctx.data(), language=language)
        ctx.scan_results["script_analysis"] = res.as_dict()
        ctx.signals.script = _script_signal(res)


_STARTS_WITH_WINDOWS = re.compile(r"[\\/]start menu[\\/]programs[\\/]startup[\\/]", re.I)
_DOWNLOADS = re.compile(r"[\\/]downloads[\\/]", re.I)


def _origin(scanner: RansomwareScanner, ctx: ScanContext) -> str:
    """CR-55: where a shortcut came from, as far as its place and Windows' own note say it."""
    if ctx.depth:
        return PACKED
    path = os.path.abspath(ctx.path)
    if _STARTS_WITH_WINDOWS.search(path):
        return STARTUP
    # several unpacking programs lose the note, so the folder of the browser counts as well
    if scanner.config.get("_uploads") or _DOWNLOADS.search(path) or from_internet(path):
        return INTERNET
    return ""


class ShortcutLayer(Layer):
    """CR-54: Windows shortcuts under any name: what they start, and what they hide. Their
    command line is judged like a script. Not only for files that are no archive: a shortcut
    with an archive behind it is both."""
    name = "shortcut"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        data = ctx.data()
        if data is not None and not data.startswith(SHORTCUT_MAGIC):
            return
        res = scanner.shortcut_analyzer.analyze_file(
            ctx.path, data=data, name="" if ctx.depth else ctx.result["file_name"], origin=_origin(scanner, ctx))
        if res is None:
            return
        ctx.scan_results["shortcut"] = res.as_dict()
        ctx.signals.shortcut = ShortcutSignal(signs=res.signs)
        if res.script is not None:
            ctx.scan_results["script_analysis"] = res.script.as_dict()
            ctx.signals.script = _script_signal(res.script)


class ContainerLayer(Layer):
    """Unpack a container and send every member through the whole pipeline."""

    def __init__(self, handler: ContainerHandler):
        self.handler = handler
        self.name = handler.result_key

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if self.handler.applies(ctx):
            scan_container(scanner, self.handler, ctx)


class PromptGuardLayer(Layer):
    """Extracts visible text + strings once (shared with the LLM), then looks for
    hidden content and prompt-injection attempts."""
    name = "prompt-guard"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        extraction: Dict[str, str] = {}
        failures: List[str] = []
        omitted: List[str] = []
        if ctx.is_archive:
            ctx.text = ""
        elif not ctx.is_mail:      # an e-mail's body was captured by its container
            # CR-12: OCR whenever it is installed, not only with an LLM
            ctx.text = scanner._extract_text_from_file(ctx.path, allow_ocr=True, errors=failures,
                                                       omitted=omitted)
            _yara_on_text(scanner, ctx)
        if not ctx.is_archive and contains_demand(ctx.path, ctx.text, ctx.data(), omitted):
            ctx.scan_results["ransom_note_text"] = {"encryption_and_demand": True}
            ctx.signals.ransom_note_text = True
        if failures:                  # a parser failed: no text, not "no text in it"
            extraction["error"] = failures[0]
        if omitted:                   # TX-1: a limit left text unread (scan_status partial)
            extraction["not_checked"] = "; ".join(omitted)[:500]
        strings_cut: List[str] = []
        ctx.strings = "" if ctx.is_archive else extract_suspicious_strings(ctx.path,
                                                                           omitted=strings_cut)
        if strings_cut:               # TX-2: the strings pass stopped at a limit (partial)
            extraction["strings_not_checked"] = "; ".join(strings_cut)[:500]
        if extraction:
            ctx.scan_results["text_extraction"] = extraction
            ctx.text_complete = False
        hidden = (ctx.mail_hidden if ctx.is_mail and ctx.mail_hidden is not None
                  else scanner.prompt_guard.inspect_hidden_content(ctx.path))
        guard = scanner.prompt_guard.analyze(ctx.text, ctx.strings, hidden)
        ctx.scan_results["prompt_guard"] = guard.as_dict()
        ctx.signals.prompt_guard = PromptGuardSignal(
            injection_status=guard.injection_status, indicators=guard.injection_indicators,
            hidden_text_found=guard.hidden_text_found, hidden_reasons=guard.hidden_reasons)


# Documents whose text YARA cannot see in the file's own bytes (compressed PDF
# streams, zipped Office XML, OCR of page images).
TEXT_YARA_EXTENSIONS = (".pdf", *ZIPPED)
TEXT_YARA_MAX_BYTES = 4 * 1024 * 1024


def _yara_on_text(scanner: RansomwareScanner, ctx: ScanContext) -> None:
    """CR-12: run the YARA rules over a document's extracted text as well, and add
    the rules that only the text matched to the yara result (`text_matches`). The
    text is prose, so the rules see it as a .txt file: their prose guards (a quoted
    command counts only next to an API that runs it) apply as to an advisory.
    A web page is read with the texts that stand in its scripts in another form (CR-118)."""
    text, ext = b"", None if ctx.is_web else "txt"
    if ctx.is_web:
        page = (ctx.data() or b"")[:MAX_READ]
        text = web_page.read(page)[0]
        if text == page:
            return
    elif document_ending(ctx.path) in TEXT_YARA_EXTENSIONS:
        text = ctx.text.strip().encode("utf-8", "replace")[:TEXT_YARA_MAX_BYTES]
    found = scanner.yara_engine.scan_file(ctx.path, data=text, ext=ext) if text else None
    if found is None or not found.matched:
        return
    current = ctx.scan_results.get("yara") or {}
    known = {m.get("rule") for m in current.get("matches") or []}
    new = [m for m in found.matches if m.rule not in known]
    if not new:
        return
    matches = list(current.get("matches") or []) + [m.as_dict() for m in new]
    severities = [str(m.get("severity") or "medium") for m in matches]
    top = max(severities, key=lambda sev: SEVERITY_ORDER.get(sev, 2))
    current.update(available=True, matched=True, matches=matches, top_severity=top,
                   text_matches=sorted(m.rule for m in new))
    ctx.scan_results["yara"] = current
    ctx.signals.yara = YaraSignal(matched=True, top_severity=top,
                                  rules=sorted({str(m.get("rule")) for m in matches}))


class RelationshipLayer(Layer):
    """Office external links: remote templates, Follina-style OLE, UNC paths."""
    name = "relationships"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        rels = scanner.relationship_scanner.scan_file(ctx.path)
        ctx.scan_results["relationships"] = rels.as_dict()
        ctx.signals.relationships = RelationshipSignal(
            kinds=rels.kinds, targets=[defang(f.target) for f in rels.findings[:3]])


class QRLayer(Layer):
    """QR codes in images, PDFs and Office documents; the links they carry are judged.
    Only files that can hold images get a `qr_codes` entry."""
    name = "qr"

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if (scanner.qr_scanner is None or ctx.is_archive or ctx.is_mail
                or not scanner.qr_scanner.applies(ctx.path)):
            return
        res = scanner.qr_scanner.analyze_file(ctx.path)
        if res.available and not (res.images_checked or res.not_checked or res.error):
            return                      # nothing that could hold a QR code
        ctx.scan_results["qr_codes"] = res.as_dict()
        ctx.signals.qr = QrSignal(
            urls=[defang(u) for u in res.urls],
            suspicious=[{"url": defang(c.payload), "reasons": c.suspicious_reasons}
                        for c in res.suspicious])


class MLLayer(Layer):
    """Byte/PE-structure classifier; containers are judged through their members."""
    name = "ml"
    heavy = True

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        if scanner.ml is None or ctx.is_archive or ctx.is_mail:
            return
        res = scanner.ml.classify(ctx.path)
        ctx.scan_results["ml_classifier"] = res.as_dict()
        ctx.signals.ml = MlSignal(suspicious=res.suspicious, probability=res.probability,
                                  model=res.model, indicators=res.indicators)


class LLMLayer(Layer):
    """Semantic opinion on the text (local-first; cached by SHA-256)."""
    name = "llm"
    heavy = True

    def stopped_entry(self, scanner: RansomwareScanner, ctx: ScanContext):
        backend = getattr(scanner, "llm_backend", None)
        if (ctx.is_archive or not getattr(backend, "available", False)
                or os.path.splitext(ctx.path)[1].lower() in IMAGE_EXTENSIONS):
            return None
        return "chatgpt_analysis", {"is_malicious": False, "confidence": 0,
                                    "suspicious_elements": [], "status": "timeout",
                                    "details": STOPPED_EXTERNAL, "detail": STOPPED_EXTERNAL}

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        llm: Dict[str, Any]
        if ctx.is_archive:
            llm = {"is_malicious": False, "confidence": 0, "suspicious_elements": [],
                   "details": "Archive: members are analysed individually; "
                              "LLM layer skipped for the container."}
        elif os.path.splitext(ctx.path)[1].lower() in IMAGE_EXTENSIONS:
            llm = {"is_malicious": False, "confidence": 0, "suspicious_elements": [],
                   "details": "Image: no text to analyse; LLM layer skipped."}
        else:
            llm = scanner.analyze_with_llm(ctx.path, ctx.text, ctx.strings,
                                           sha256=ctx.hashes.get("sha256"),
                                           complete=ctx.text_complete)
        ctx.scan_results["chatgpt_analysis"] = llm      # legacy key name kept
        ctx.signals.llm = LlmSignal(is_suspicious=bool(llm.get("is_malicious", False)),
                                    confidence=float(llm.get("confidence", 0) or 0),
                                    elements=list(llm.get("suspicious_elements", []) or []))


class VirusTotalLayer(Layer):
    """Multi-engine reputation by hash (uploads are opt-in; cached)."""
    name = "virustotal"
    heavy = True

    def stopped_entry(self, scanner: RansomwareScanner, ctx: ScanContext):
        if not scanner.vt_may_contact():
            return None
        return "virustotal", scanner._vt_empty(status="timeout", detail=STOPPED_EXTERNAL,
                                               details=STOPPED_EXTERNAL)

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        vt = scanner.scan_file_with_virustotal(ctx.path, ctx.hashes)
        ctx.scan_results["virustotal"] = vt
        ctx.signals.virustotal = VirusTotalSignal(
            malicious=int(vt.get("malicious_detections", 0) or 0),
            suspicious=int(vt.get("suspicious_detections", 0) or 0),
            total=int(vt.get("total_engines", 0) or 0),
            ratio=float(vt.get("detection_ratio", 0) or 0))


# M26: the sandbox entry of a provisional result: what the file gets if the parent
# has to stop the worker during the sandbox's network wait
STOPPED_DETAIL = ("the sandbox did not answer before the scan time limit; the worker was "
                  "stopped during the sandbox wait and the other layers' findings are kept")


def _sandbox_deadline(scanner: RansomwareScanner, client: Any) -> Tuple[Optional[float], str]:
    """M26 (owner-approved 2026-11-12): in a worker, the sandbox wait ends 10 % of
    the scan limit (at least 1 s) before the worker would be stopped, so a slow
    report costs the sandbox layer (status timeout, scan partial), not the static
    findings. With less than one poll interval left, the file is not submitted.
    Returns (deadline on time.monotonic, or None; the reason it was not sent)."""
    left = scanner.time_left()
    if left is None:
        return None, ""
    limit = float(scanner.config.get("scan_timeout_seconds", 300))
    usable = left - max(1.0, 0.1 * limit)
    if usable < float(getattr(client, "poll_seconds", 15)):
        return None, (f"not submitted: no time left in the scan limit "
                      f"({max(0.0, left):.0f}s of {limit:.0f}s left)")
    return time.monotonic() + usable, ""


class SandboxLayer(Layer):
    """Optional dynamic analysis in a self-hosted CAPEv2 sandbox (off by default).
    Only top-level files are submitted, and with SANDBOX_SUBMIT=suspicious only those
    the static layers already rate Medium or worse."""
    name = "sandbox"
    heavy = True

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        client = getattr(scanner, "sandbox", None)
        if client is None or ctx.depth > 0:
            return
        if scanner.config.get("sandbox_submit", "suspicious") != "all" and \
                scanner.scoring.score(ctx.signals).risk_score < 25:
            return
        sha = ctx.hashes.get("sha256", "")
        # a report belongs to the CAPE server and options that produced it
        import hashlib
        key = "sandbox:" + hashlib.sha256(f"{client.url}|{client.options}".encode()).hexdigest()[:12]
        cached = scanner.cache.get(sha, key) if (scanner.cache and sha) else None
        deadline, no_time = _sandbox_deadline(scanner, client)
        data: Dict[str, Any]
        if cached:
            # a report this cache already had: nothing was sent for this scan
            data = dict(cached, status="cached", submission="not_attempted", transmission="none")
        elif no_time:
            data = SandboxResult(enabled=True, status="timeout", detail=no_time).as_dict()
        else:
            data = self._analyze(scanner, ctx, client, deadline)
            if scanner.cache and sha and data.get("status") == "reported":
                scanner.cache.put(sha, key, data)
            # what left the machine: a possible transmission is listed too (the
            # sandbox entry says whether it was confirmed); see core/sandbox.py
            if data.get("transmission", "sent" if data.get("submitted") else "none") \
                    in ("sent", "possible"):
                data["sent"] = ["file"]
        ctx.scan_results["sandbox"] = data
        if data.get("status") in ("reported", "cached"):
            ctx.signals.sandbox = SandboxSignal(signatures=data.get("signatures", []),
                                                ransomware=data.get("ransomware", []),
                                                malscore=data.get("malscore", 0))
        settle = getattr(scanner, "provisional_listener", None)
        if deadline is not None and settle is not None and not cached and not no_time:
            # M26: the sandbox's outcome is known; if the worker is stopped before
            # its final reply, the parent keeps this result, not "did not answer"
            settle(scanner.assembled_copy(ctx, {"sandbox": ("sandbox", data)}), True)

    @staticmethod
    def _analyze(scanner: RansomwareScanner, ctx: ScanContext, client: Any,
                 deadline: Optional[float]) -> Dict[str, Any]:
        """M26: inside an isolated worker (a deadline), first send the parent a
        provisional result (the static findings, the sandbox at `timeout`), then
        report the submission state as it changes; the parent uses them only if
        it must stop the worker during this wait. Elsewhere: analyze() as before."""
        send = getattr(scanner, "provisional_listener", None)
        listen = getattr(scanner, "sandbox_listener", None)
        if deadline is None or send is None or listen is None:
            return client.analyze(ctx.path, deadline=deadline).as_dict()
        stopped = SandboxResult(enabled=True, status="timeout", detail=STOPPED_DETAIL).as_dict()
        send(scanner.provisional_result(ctx, {"sandbox": ("sandbox", stopped)}), False)
        return client.analyze(ctx.path, deadline=deadline, progress=listen).as_dict()


class EmulationLayer(Layer):
    """Optional: run JavaScript in box-js and record what it tried to do (off by
    default; see detectors/emulation.py for why)."""
    name = "emulation"
    heavy = True

    def run(self, scanner: RansomwareScanner, ctx: ScanContext) -> None:
        emulator = getattr(scanner, "emulator", None)
        if emulator is None or not emulator.applies(ctx.path):
            return
        res = emulator.emulate(ctx.path, ctx.data())
        ctx.scan_results["emulation"] = res.as_dict()
        if res.ran:
            ctx.signals.emulation = EmulationSignal(urls=[defang(u) for u in res.urls[:3]],
                                                    url_count=len(res.urls),
                                                    commands=len(res.commands),
                                                    downloads_and_runs=res.downloads_and_runs)


def default_pipeline() -> List[Layer]:
    """The layers in the order they run."""
    return [
        HashLayer(),
        AllowlistLayer(),
        FuzzyHashLayer(),
        LocalDatabaseLayer(),
        MacroLayer(),
        YaraLayer(),
        IntegrityLayer(),
        ElfLayer(),
        PeLayer(),
        ScriptLayer(),
        ShortcutLayer(),
        ContainerLayer(MailHandler()),       # before the prompt guard: it reads the body
        PromptGuardLayer(),
        RelationshipLayer(),
        QRLayer(),
        ContainerLayer(ArchiveHandler()),
        ContainerLayer(WebHandler()),        # HTML smuggling: payloads hidden in a page
        ContainerLayer(EmbeddedHandler()),   # OneNote / CHM / MSI / encrypted Office / XLL
        EmulationLayer(),
        MLLayer(),
        LLMLayer(),
        VirusTotalLayer(),
        SandboxLayer(),
    ]


# Item 8: what a layer reads from earlier ones, as data. (before, after, why):
# `before` must run earlier than `after` in the pipeline. The staged runner also
# needs the layers in FAST_BEFORE_HEAVY to be fast: the slow-layer skip
# (StagedPipelineMixin._run_heavy) reads the flags they set.
ORDER_RULES: Tuple[Tuple[str, str, str], ...] = (
    ("hashes", "allowlist", "the allowlist is keyed by SHA-256"),
    ("hashes", "local-db", "the hash database is keyed by MD5"),
    ("hashes", "llm", "LLM answers are cached by SHA-256"),
    ("hashes", "virustotal", "VirusTotal is queried by hash"),
    ("hashes", "sandbox", "sandbox reports are cached by SHA-256"),
    ("mail", "prompt-guard", "the guard reads the e-mail body the mail container sets"),
    ("prompt-guard", "llm", "the LLM reads the text and strings the guard extracts"),
    ("yara", "prompt-guard", "the guard adds text-only YARA matches to the yara result"),
)
FAST_BEFORE_HEAVY = ("hashes", "allowlist", "local-db")
SANDBOX_LAST = "sandbox"     # its "suspicious" gate scores every earlier layer's signals


def pipeline_order_problems(layers: List[Layer]) -> List[str]:
    """The ordering requirements a pipeline breaks (empty when none). A layer
    missing from the pipeline is not a problem; only a wrong order is."""
    names = [layer.name for layer in layers]
    first = {name: names.index(name) for name in names}
    problems = [f"{before} must run before {after}: {why}"
                for before, after, why in ORDER_RULES
                if before in first and after in first and first[before] > first[after]]
    heavy = [i for i, layer in enumerate(layers) if getattr(layer, "heavy", False)]
    for name in FAST_BEFORE_HEAVY:
        if name not in first:
            continue
        layer = layers[first[name]]
        if getattr(layer, "heavy", False) or (heavy and first[name] > heavy[0]):
            problems.append(f"{name} must be a fast layer before every slow layer: the "
                            "slow-layer skip reads what it sets")
    if SANDBOX_LAST in first and first[SANDBOX_LAST] != len(names) - 1:
        problems.append(f"{SANDBOX_LAST} must be the last layer: its gate scores the "
                        "signals of every earlier layer")
    return problems
