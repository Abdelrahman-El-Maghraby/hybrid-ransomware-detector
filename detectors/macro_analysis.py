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

import logging
import os
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple

from detectors import macro_code
from engine.office_types import ADD_INS, OFFICE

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
    SUPPORTED_EXTS = OFFICE        # a .docx can still hold a vbaProject.bin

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
        ext = Path(file_path).suffix.lower()
        if ext not in self.SUPPORTED_EXTS:
            return MacroResult(
                available=True, has_macros=False,
                detail="Not an Office document; macro analysis skipped.",
            )

        parser = None
        try:
            parser = VBA_Parser(file_path)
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
        except Exception as e:
            logger.warning("Macro analysis failed for %s: %s", file_path, e)
            return MacroResult(available=True, has_macros=False,
                               detail=f"Macro analysis error: {e}",
                               error=f"{type(e).__name__}: {e}"[:200])
        finally:
            if parser is not None:
                try:
                    parser.close()
                except Exception:  # pragma: no cover
                    pass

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
            if parser.detect_xlm_macros():           # BIFF (.xls) via plugin_biff
                evidence.append("Excel 4.0 macro sheet (BIFF)")
        except Exception as e:
            logger.debug("XLM detection failed for %s: %s", file_path, e)
        try:
            if zipfile.is_zipfile(file_path):        # OOXML workbooks
                with zipfile.ZipFile(file_path) as zf:
                    evidence.extend(n for n in zf.namelist()
                                    if n.lower().startswith("xl/macrosheets/"))
        except Exception as e:  # pragma: no cover
            logger.debug("OOXML macrosheet check failed for %s: %s", file_path, e)
        return evidence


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
