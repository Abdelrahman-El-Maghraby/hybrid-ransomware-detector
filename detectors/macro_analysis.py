"""
VBA / XLM macro analysis for the Hybrid Ransomware Detection System.

WHY THIS EXISTS
---------------
The original scanner only looked at *visible* document text. But weaponised
Office documents rarely show their teeth in the body text - the malicious
behaviour lives in embedded VBA (or legacy Excel 4.0 / XLM) macros that run
automatically when the victim clicks "Enable Content". This module targets the
actual dropper mechanism instead of the lure.

It uses `oletools.olevba` (the industry-standard, pure-Python triage tool) to:
  1. detect whether a file even contains macros,
  2. extract the macro source (olevba also de-obfuscates common tricks such as
     Chr()/StrReverse() string building and Hex/Base64 blobs), and
  3. statically classify the findings into high-signal buckets:
       - AUTOEXEC triggers  (AutoOpen, Document_Open, Workbook_Open, AutoExec ...)
         => the macro runs without further user action,
       - SUSPICIOUS calls   (Shell, ShellExecute, CreateObject, powershell,
         WScript, URLDownloadToFile ...)
         => process execution / payload download primitives,
       - IOCs               (URLs, IPv4s, executable names) pulled from the code.
     olevba finds words, not calls: what is no code, and the objects every office uses, are
     left out first, and signs it has no word for are added (`macro_code.read`).

`olevba` is optional. If it is not installed, the module degrades gracefully and
reports that the layer was skipped, so the rest of the scanner still runs.

v4 additions
------------
* **VBA stomping** (`macro_code.stomped`, on the disassembly of pcodedmp): the
  readable VBA *source* is replaced with something harmless while the compiled
  *P-code* that Office actually runs keeps the malicious logic. Source-only
  scanners see a clean macro; texts or calls that only the P-code has are a
  strong indicator of deliberate evasion. olevba's own test takes one odd name
  as proof, which Microsoft's Solver add-in has.
* **Excel 4.0 (XLM) macros**: legacy macro sheets (`EXEC`, `CALL`, `REGISTER`)
  that never touch VBA and were a favourite of Emotet/Qakbot loaders. Detected
  in BIFF .xls files via olevba and in OOXML workbooks by the presence of
  `xl/macrosheets/` parts.

NOTE: this is purely *static* analysis. No macro is ever executed.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import shutil
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from detectors import macro_code, single_file
from engine import own_temp
from engine.document_type import document_ending
from engine.office_types import ADD_INS, ANY_KIND, OFFICE
from engine.zip_reader import ZipReader, is_zip, part_name

logger = logging.getLogger("RansomwareScanner.macro")


def _import_vba_parser():
    """olevba's VBA_Parser, or None when oletools cannot be imported.

    On Windows olevba enables colorclass at import, which flushes sys.stdout and
    sys.stderr. A windowed program (the packaged hrd-scanner-gui.exe) has neither, so
    the import used to fail there and the macro layer was silently off in the GUI.
    Missing streams are stood in by os.devnull for the import and put back after.
    """
    missing = [name for name in ("stdout", "stderr") if getattr(sys, name) is None]
    sinks = []
    try:
        for name in missing:
            sink = open(os.devnull, "w", encoding="utf-8")
            sinks.append(sink)
            setattr(sys, name, sink)
        from oletools.olevba import VBA_Parser as parser
        return parser
    except Exception:  # absence is a valid runtime state
        return None
    finally:
        for name in missing:
            setattr(sys, name, None)
        for sink in sinks:
            sink.close()


VBA_Parser = _import_vba_parser()
OLEVBA_AVAILABLE = VBA_Parser is not None

# olevba's analyze_macros() tags each finding with one of these type strings.
TYPE_AUTOEXEC = "AutoExec"
TYPE_SUSPICIOUS = "Suspicious"
TYPE_IOC = "IOC"
TYPE_SLK = "SLK"
TYPE_TEXT = "Text"             # olevba: neither a compound file, a zip nor XML

# A subset of SUSPICIOUS keywords we consider *critical* execution/download
# primitives. A hit on any of these is the single strongest macro signal: it
# means the document can spawn a process or pull a remote payload. The scoring
# matrix weights these far above any text-based phishing cue.
CRITICAL_KEYWORDS = {
    "shell", "shellexecute", "shellexecutea", "wscript.shell", "wscript shell",
    "powershell", "cmd", "createobject", "urldownloadtofile", "urldownloadtofilea",
    "winhttp", "msxml2.xmlhttp", "msxml2.serverxmlhttp", "microsoft.xmlhttp", "xmlhttp",
    "createprocess", "vba shell", "run", "exec",
    "controlpanelitem", "doit", "invokeverb", "invokeverbex",      # the double click of Explorer
    "macscript", "libc.dylib",                                      # commands on a Mac
    "createthread", "createuserthread", "queueapcthread", "setcontextthread",
    "virtualalloc", "virtualallocex", "virtualprotect",             # code put into memory
    "writeprocessmemory", "writevirtualmemory",
}


@dataclass
class MacroResult:
    """Outcome of macro-analysing a single file."""
    available: bool
    has_macros: bool = False
    autoexec: List[str] = field(default_factory=list)      # auto-run triggers
    suspicious: List[str] = field(default_factory=list)    # all suspicious keywords
    critical: List[str] = field(default_factory=list)      # exec/download primitives
    iocs: List[str] = field(default_factory=list)          # urls / ips / exe names
    vba_code_size: int = 0
    vba_stomping: bool = False                             # P-code != source
    xlm_macros: bool = False                               # Excel 4.0 macro sheets
    xlm_evidence: List[str] = field(default_factory=list)
    detail: str = ""
    error: str = ""             # the file could not be analysed: not "no macros"

    def as_dict(self) -> Dict:
        return {
            "available": self.available,
            "has_macros": self.has_macros,
            "autoexec": self.autoexec,
            "suspicious": self.suspicious,
            "critical": self.critical,
            "iocs": self.iocs,
            "vba_code_size": self.vba_code_size,
            "vba_stomping": self.vba_stomping,
            "xlm_macros": self.xlm_macros,
            "xlm_evidence": self.xlm_evidence,
            "detail": self.detail,
            **({"error": self.error} if self.error else {}),
        }


class MacroAnalyzer:
    """Static VBA/XLM macro triage via olevba."""

    # File types worth even attempting. olevba happily rejects others, but
    # short-circuiting avoids spurious warnings on PDFs etc.
    SUPPORTED_EXTS = OFFICE | ANY_KIND        # a .docx can still hold a vbaProject.bin

    def applies(self, file_path: str) -> bool:
        return document_ending(file_path) in self.SUPPORTED_EXTS

    def analyze_file(self, file_path: str) -> MacroResult:
        if not OLEVBA_AVAILABLE:
            return MacroResult(
                available=False,
                detail="Macro analysis skipped: install 'oletools' (olevba).",
            )

        # Only attempt macro analysis on Office document types. Without this
        # gate, olevba's VBA_Parser treats an arbitrary file (e.g. a .txt or a
        # plain .pdf) as candidate VBA *source* and detect_vba_macros() reports
        # a false positive. Restricting to real Office containers keeps the
        # layer accurate for the formats macros can actually live in.
        if not self.applies(file_path):
            return MacroResult(
                available=True, has_macros=False,
                detail="Not an Office document; macro analysis skipped.",
            )

        try:
            with _readable(file_path) as (path, left_out):
                result = self._analyze(path, file_path)
            result.error = result.error or left_out
            return result
        except Exception as e:
            logger.warning("Macro analysis failed for %s: %s", file_path, e)
            return MacroResult(available=True, has_macros=False,
                               detail=f"Macro analysis error: {e}",
                               error=f"{type(e).__name__}: {e}"[:200])

    def _analyze(self, path: str, file_path: str) -> MacroResult:
        """What olevba finds in `path`: the document itself, or a copy that it can read."""
        if not path:
            return MacroResult(available=True, has_macros=False,
                               detail="A text without a macro; Office runs nothing in it.")
        parser = VBA_Parser(path)
        try:
            if getattr(parser, "type", None) == TYPE_TEXT:
                # olevba takes every text for the source of a macro; Office only shows it.
                return MacroResult(available=True, has_macros=False,
                                   detail="A plain text file; Office runs nothing in it.")
            has_vba = bool(parser.detect_vba_macros())
            xlm_evidence = self._detect_xlm(parser, file_path)
            if not has_vba and not xlm_evidence:
                return MacroResult(available=True, has_macros=False,
                                   detail="No VBA/XLM macros found.")
            if not has_vba:
                return MacroResult(
                    available=True, has_macros=True, xlm_macros=True,
                    xlm_evidence=xlm_evidence,
                    detail="Excel 4.0 (XLM) macro sheet(s) present: "
                           + ", ".join(xlm_evidence[:4]) + ".")

            return self._vba_result(parser, file_path, xlm_evidence)
        finally:
            with contextlib.suppress(Exception):
                parser.close()

    def _vba_result(self, parser, file_path: str, xlm_evidence: List[str]) -> MacroResult:
        """Classify the VBA keywords olevba reports and check for VBA stomping."""
        source, excel4, forms = self._extract(parser, file_path)
        code = macro_code.read(source, forms)
        # This is what analyze_macros() searches. The lines of Excel 4 macros all look like
        # remarks (olevba writes them so) and are left as they are.
        parser.vba_code_all_modules = f"{code.text}\n{excel4}"
        autoexec, suspicious, critical, iocs = self._classify(parser, code)
        stomping = False
        try:
            stomping = macro_code.stomped(parser.extract_pcode(), source)
        except Exception as e:  # pcodedmp can choke on damaged projects
            logger.debug("VBA stomping check failed for %s: %s", file_path, e)
        if not (suspicious or critical or stomping or xlm_evidence) \
                and Path(file_path).suffix.lower() in ADD_INS:
            autoexec = []        # an add-in is there to start by itself: no finding (CR-60)
        detail = _summarise(autoexec, suspicious, critical)
        if stomping:
            detail += "; VBA STOMPING (P-code differs from the visible source)"
        if xlm_evidence:
            detail += "; Excel 4.0 (XLM) macro sheet(s) also present"
        return MacroResult(
            available=True, has_macros=True,
            autoexec=autoexec, suspicious=suspicious, critical=critical,
            iocs=iocs, vba_code_size=len(source) + len(excel4), vba_stomping=stomping,
            xlm_macros=bool(xlm_evidence), xlm_evidence=xlm_evidence,
            detail=detail,
        )

    @staticmethod
    def _extract(parser, file_path: str) -> Tuple[str, str, List[str]]:
        """(source of the VBA modules, lines of the Excel 4 macros, texts of the forms)."""
        source: List[str] = []
        excel4: List[str] = []
        forms: List[str] = []
        try:
            for (_fname, stream, _vba_name, vba_code) in parser.extract_all_macros():
                if vba_code:
                    (excel4 if stream == "xlm_macro" else source).append(vba_code)
            forms.extend(text for (_fname, _stream, text) in parser.extract_form_strings())
        except Exception as e:  # extraction can fail on damaged streams
            logger.debug("Macro extraction issue for %s: %s", file_path, e)
        return "\n".join(source), "\n".join(excel4), forms

    @staticmethod
    def _classify(parser, code: macro_code.MacroCode
                  ) -> Tuple[List[str], List[str], List[str], List[str]]:
        """(autoexec, suspicious, critical, iocs) from analyze_macros()'s
        (type, keyword, description) tuples and the signs of the code, de-duplicated in order."""
        found: Dict[str, List[str]] = {"autoexec": [], "suspicious": [], "critical": [],
                                       "iocs": []}
        kinds = {TYPE_AUTOEXEC: "autoexec", TYPE_SUSPICIOUS: "suspicious", TYPE_IOC: "iocs"}
        for kind, keyword, description in parser.analyze_macros():
            kw = (keyword or "").strip()
            if not kw or kind not in kinds:
                continue
            # A word of every day tells something only where it was hidden in hex or base64.
            if kind == TYPE_SUSPICIOUS and kw.lower() in code.everyday and "(obfuscation:" not in description:
                continue
            found[kinds[kind]].append(kw)
            if kind == TYPE_SUSPICIOUS and kw.lower() in CRITICAL_KEYWORDS:
                found["critical"].append(kw)
        found["suspicious"].extend(code.signs)
        found["critical"].extend(code.signs)
        by_itself = [trigger for trigger in found["autoexec"] if not macro_code.by_event(trigger)]
        for trigger in by_itself:
            found["suspicious"].extend(code.doubts.get(trigger.lower(), ()))
        starts = found["autoexec"] if found["critical"] else by_itself
        return (_dedup(starts), _dedup(found["suspicious"]),
                _dedup(found["critical"]), _dedup(found["iocs"]))

    @staticmethod
    def _detect_xlm(parser, file_path: str) -> List[str]:
        """Evidence of Excel 4.0 macro sheets (empty list if none)."""
        evidence: List[str] = []
        try:
            # BIFF (.xls) via plugin_biff. A list that begins with "ID;P" looks like SYLK: only one with a
            # record for a macro sheet has macros.
            if parser.detect_xlm_macros() and (parser.type != TYPE_SLK or _macro_sheet(file_path)):
                evidence.append("Excel 4.0 macro sheet (BIFF)")
        except Exception as e:
            logger.debug("XLM detection failed for %s: %s", file_path, e)
        try:
            if is_zip(file_path):                    # OOXML workbooks
                with ZipReader(file_path) as zf:
                    evidence.extend(dict.fromkeys(
                        info.filename for info in zf.infolist()
                        if part_name(info).startswith("xl/macrosheets/")))
        except Exception as e:  # pragma: no cover
            logger.debug("OOXML macrosheet check failed for %s: %s", file_path, e)
        return evidence


_MACRO_SHEET = re.compile(rb"(?:^|[\r\n])O;(?:[^\r\n;]*;)*E[ \t]*[;\r\n]")


def _macro_sheet(file_path: str) -> bool:
    with open(file_path, "rb") as fh:
        return bool(_MACRO_SHEET.search(fh.read(_MAX_COPIED)))


_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MAX_COPIED = 64 * 1024 * 1024        # OLE files of one document, together


@contextlib.contextmanager
def _readable(file_path: str) -> Iterator[Tuple[str, str]]:
    """(what olevba gets to read, why that is not everything). It opens the parts of a document with
    zipfile and by name, so a part that zipfile refuses, or a second one of the same name, hid the macros
    from it (CR-98). Such a document is given to it as an archive that holds only its OLE files."""
    parts, left_out = _ole_parts(file_path)
    if not parts:
        yield file_path if parts is None else "", left_out
        return
    folder = own_temp.make("hrd_vba_")
    try:
        copy = folder / f"document{Path(file_path).suffix}"
        with zipfile.ZipFile(copy, "w") as zf:
            for name, data in parts:
                zf.writestr(name, data)
        yield str(copy), left_out
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _ole_parts(file_path: str) -> Tuple[Optional[List[Tuple[str, bytes]]], str]:
    """(the parts that olevba needs of this document, what was left out); None: it finds them itself."""
    with open(file_path, "rb") as fh:
        head = fh.read(8)
        if head == _OLE_MAGIC:
            return None, ""
        if not is_zip(file_path):             # one text
            parts, whole = single_file.ole_files(head + fh.read(single_file.MAX_READ))
            left_out = "" if whole else f"macros after the first {single_file.MAX_READ >> 20} MiB not checked"
            if not parts and (_macro_sheet(file_path) or single_file.is_xml(Path(file_path))):
                return None, left_out         # olevba reads these two itself
            return [(f"{n}.bin", part) for n, part in enumerate(parts)], left_out
    try:
        archive = ZipReader(file_path)
    except zipfile.BadZipFile:            # not one part in it
        return None, ""
    found: List[Tuple[str, bytes]] = []
    left, unusual, names = _MAX_COPIED, False, set()
    with archive as zf:
        for info in zf.infolist():
            try:
                data = zf.read(info, 8)
                if data == _OLE_MAGIC:
                    data = zf.read(info, left + 1)
                    unusual |= info.filename in names
                    names.add(info.filename)
                    if len(data) <= left:
                        left -= len(data)
                        found.append((f"{len(found)}.bin", data))
                    else:
                        left = -1
            except Exception:             # encrypted, or packed in a way Office cannot read
                unusual = True
            unusual |= not zf.whole(info)
        if not (unusual or zf.odd):
            return None, ""
        for name in ("[Content_Types].xml", "_rels/.rels"):       # they say which program it is for
            found += [(name, data) for data in zf.contents(name)][:1]
        return found, "" if left >= 0 else f"macros after the first {_MAX_COPIED >> 20} MiB not checked"


def _dedup(items: List[str]) -> List[str]:
    seen = set()
    out = []
    for x in items:
        key = x.lower()
        if key not in seen:
            seen.add(key)
            out.append(x)
    return out


def _summarise(autoexec: List[str], suspicious: List[str], critical: List[str]) -> str:
    parts = []
    if autoexec:
        parts.append(f"auto-run trigger(s): {', '.join(autoexec)}")
    if critical:
        parts.append(f"execution/download primitive(s): {', '.join(critical)}")
    elif suspicious:
        parts.append(f"suspicious call(s): {', '.join(suspicious[:6])}")
    if autoexec and critical:
        parts.append("classic auto-executing dropper pattern")
    return "; ".join(parts) if parts else "Macros present but no high-risk keywords flagged."
