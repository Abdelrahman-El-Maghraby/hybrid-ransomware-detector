"""
Office external-relationship scanner: remote template injection, Follina-style
OLE links, exploit URI schemes and NTLM-leaking UNC paths.

WHY THIS EXISTS
---------------
Some of the most effective malicious documents contain **no macro at all**.
Their payload lives on a server and is pulled in by a *relationship* - a tiny
XML entry inside the .docx/.xlsx/.pptx ZIP container that tells Office to fetch
something when the file opens:

* **Remote template injection** (MITRE ATT&CK T1221) - `settings.xml.rels`
  points `attachedTemplate` at `http://attacker/t.dotm`; Office downloads the
  macro-enabled template and runs it. The .docx itself looks clean to olevba.
* **Follina / CVE-2022-30190** - an external `oleObject` relationship to
  `http://attacker/x.html!` loads HTML that invokes the `ms-msdt:` handler and
  runs PowerShell with macros disabled.
* **Exploit URI schemes** - `ms-msdt:`, `search-ms:`, `ms-officecmd:`, `mhtml:`
  targets abuse Windows protocol handlers.
* **UNC paths** (`\\\\attacker\\share\\x`) - opening the document makes Windows
  authenticate to the attacker's SMB server and leak the user's NTLM hash
  (T1187 Forced Authentication).
* **RTF** documents do the same with `{\\*\\template http://...}` and
  auto-updating OLE links (`\\objupdate` / `\\objautlink`).

This module reads only the relationship parts (never executes anything, never
contacts the URLs), parses XML with `defusedxml`, and caps how much of each
part it reads so a hostile archive cannot exhaust memory.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Union

from engine.office_types import ZIPPED
from engine.zip_reader import ZipReader, is_zip

from .launch_targets import download_link

logger = logging.getLogger("RansomwareScanner.relationships")

try:
    import defusedxml.ElementTree as _DET
    DEFUSEDXML_AVAILABLE = True
except Exception:  # pragma: no cover - absence is a valid runtime state
    _DET = None
    DEFUSEDXML_AVAILABLE = False

PathLike = Union[str, Path]

_MAX_RELS_BYTES = 2 * 1024 * 1024
_MAX_RTF_BYTES = 8 * 1024 * 1024

EXPLOIT_SCHEMES = ("ms-msdt:", "search-ms:", "search:", "ms-officecmd:", "mhtml:",
                   "ms-word:", "ms-excel:", "ms-powerpoint:", "ms-appinstaller:",
                   "ms-search:", "jar:")
REMOTE_SCHEMES = ("http://", "https://", "ftp://", "file://", "\\\\", "//")
RISKY_TYPES = {"attachedtemplate": "remote_template", "oleobject": "external_ole",
               "frame": "external_frame", "subdocument": "external_subdocument"}

_RTF_TEMPLATE = re.compile(rb"\{\\\*\\template\s+([^}]{1,2048})\}", re.I)
_RTF_OLE_AUTO = re.compile(rb"\\obj(?:update|autlink)\b", re.I)
_RTF_OBJDATA = re.compile(rb"\\objdata\b", re.I)


@dataclass
class RelationshipFinding:
    kind: str           # remote_template | external_ole | follina_style_ole |
                        # exploit_scheme | unc_ntlm_leak | external_frame |
                        # external_subdocument | rtf_remote_template | rtf_ole_autoupdate | download_link
    part: str
    target: str
    rel_type: str = ""

    def as_dict(self) -> Dict:
        return {"kind": self.kind, "part": self.part, "target": self.target,
                "rel_type": self.rel_type}


@dataclass
class RelationshipResult:
    available: bool = True
    checked: bool = False
    findings: List[RelationshipFinding] = field(default_factory=list)
    detail: str = ""
    error: str = ""             # the document could not be parsed: not "nothing found"
    not_checked: str = ""       # parts over the size limits were skipped: not "nothing found"

    @property
    def kinds(self) -> List[str]:
        return sorted({f.kind for f in self.findings})

    def as_dict(self) -> Dict:
        return {"available": self.available, "checked": self.checked,
                "suspicious": bool(self.findings), "kinds": self.kinds,
                "findings": [f.as_dict() for f in self.findings[:25]],
                "detail": self.detail, **({"error": self.error} if self.error else {}),
                **({"not_checked": self.not_checked} if self.not_checked else {})}


def defang(url: str) -> str:
    """Make a URL safe to paste into a report (hxxp://evil[.]com)."""
    out = re.sub(r"^http", "hxxp", url, flags=re.I)
    return re.sub(r"\.(?=[^./\\]+(?:[/\\:]|$))", "[.]", out, count=1)


class RelationshipScanner:
    def scan_file(self, file_path: PathLike) -> RelationshipResult:
        path = Path(file_path)
        ext = path.suffix.lower()
        try:
            if ext == ".rtf" or (ext in (".doc", ".dot") and self._is_rtf(path)):
                return self._scan_rtf(path)
            if ext in ZIPPED:
                if not DEFUSEDXML_AVAILABLE:
                    return RelationshipResult(available=False,
                                              detail="Skipped: install 'defusedxml'.")
                return self._scan_ooxml(path)
        except Exception as e:
            logger.debug("Relationship scan failed for %s: %s", path, e)
            return RelationshipResult(checked=False, detail=f"Relationship scan error: {e}",
                                      error=f"{type(e).__name__}: {e}"[:200])
        return RelationshipResult(checked=False,
                                  detail="Not an OOXML/RTF document; relationships not checked.")

    # ---------------------------------------------------------------- OOXML
    def _scan_ooxml(self, path: Path) -> RelationshipResult:
        if not is_zip(path):
            return RelationshipResult(checked=False, detail="Not a ZIP-based Office file.")
        findings: List[RelationshipFinding] = []
        skipped: List[str] = []
        broken: List[str] = []
        with ZipReader(path) as zf:
            for info in zf.infolist():
                if not info.filename.lower().endswith(".rels"):
                    continue
                try:                          # M31: one broken part loses only itself
                    data = zf.read(info, _MAX_RELS_BYTES + 1)
                    if len(data) > _MAX_RELS_BYTES:
                        logger.debug("Skipping oversized rels part %s", info.filename)
                        skipped.append(info.filename)
                        continue
                    findings.extend(self.in_part(info.filename, data))
                except Exception as e:
                    logger.debug("Relationship part %s not parsed: %s", info.filename, e)
                    broken.append(f"{info.filename} ({type(e).__name__})")
                    continue
        result = self._result(findings)
        if broken:
            # The links in a part that could not be parsed are unknown (partial);
            # what the other parts found is kept (M31, as M13 (b)).
            shown = ", ".join(broken[:3]) + (f" and {len(broken) - 3} more"
                                             if len(broken) > 3 else "")
            result.error = f"{len(broken)} relationship part(s) not parsed: {shown}"[:300]
            result.detail = f"{result.detail} Parse error in {shown}."
        if skipped:
            # The links in a skipped part are unknown: say so (scan_status partial)
            # instead of reporting "no external relationships".
            shown = ", ".join(skipped[:3]) + (f" and {len(skipped) - 3} more"
                                              if len(skipped) > 3 else "")
            result.not_checked = (f"{len(skipped)} relationship part(s) over "
                                  f"{_MAX_RELS_BYTES // (1024 * 1024)} MiB not checked: {shown}")
        if zf.more or zf.cut:                 # said here because this layer opens every such document
            result.not_checked = "; ".join(filter(None, (
                result.not_checked, "too many records that contradict each other: not every part was listed"
                if zf.more else "the directory of the file is missing or damaged, and parts can be missing")))
        return result

    @classmethod
    def in_part(cls, part: str, data: bytes) -> Iterator[RelationshipFinding]:
        """Read one bounded relationship part, including in a nested workbook."""
        if not DEFUSEDXML_AVAILABLE or len(data) > _MAX_RELS_BYTES:
            raise ValueError("relationship part cannot be inspected")
        for rel in _DET.fromstring(data).iter():
            if not str(rel.tag).endswith("Relationship"):
                continue
            finding = cls._classify(part, rel.get("Type") or "", (rel.get("Target") or "").strip(),
                                    (rel.get("TargetMode") or "").strip())
            if finding is not None:
                yield finding

    @staticmethod
    def _classify(part: str, rel_type: str, target: str,
                  target_mode: str) -> Optional[RelationshipFinding]:
        short_type = rel_type.rsplit("/", 1)[-1]
        t_low = target.lower()
        # Protocol-handler abuse is dangerous in ANY relationship (even a
        # hyperlink), whatever its TargetMode.
        if t_low.startswith(EXPLOIT_SCHEMES):
            return RelationshipFinding("exploit_scheme", part, target, short_type)
        if target_mode.lower() != "external":
            return None
        # \\host\share, //host/share or file://host/share make Windows open an
        # SMB connection - and send the user's NTLM hash - to that host.
        is_unc = (t_low.startswith(("\\\\", "//"))
                  or (t_low.startswith("file://") and not t_low.startswith("file:///")))
        if is_unc:
            return RelationshipFinding("unc_ntlm_leak", part, target, short_type)
        if short_type.lower() == "hyperlink" and download_link(target):
            # Avoid including user information, signed queries or file names in this finding.
            return RelationshipFinding("download_link", part, "program or archive at an IP address", short_type)
        kind = RISKY_TYPES.get(short_type.lower())
        if kind is None or not t_low.startswith(REMOTE_SCHEMES):
            return None   # ordinary hyperlinks / web images are not flagged
        if kind == "external_ole" and target.rstrip().endswith("!"):
            kind = "follina_style_ole"
        return RelationshipFinding(kind, part, target, short_type)

    # ------------------------------------------------------------------ RTF
    @staticmethod
    def _is_rtf(path: Path) -> bool:
        try:
            with path.open("rb") as fh:
                return fh.read(16).lstrip().startswith(b"{\\rt")
        except OSError:
            return False

    def _scan_rtf(self, path: Path) -> RelationshipResult:
        with path.open("rb") as fh:
            data = fh.read(_MAX_RTF_BYTES + 1)
        truncated = len(data) > _MAX_RTF_BYTES
        data = data[:_MAX_RTF_BYTES]
        findings: List[RelationshipFinding] = []
        for m in _RTF_TEMPLATE.finditer(data):
            target = m.group(1).decode("latin-1", errors="replace").strip()
            t_low = target.lower()
            remote = (t_low.startswith(("http://", "https://", "ftp://", "\\\\", "//"))
                      or (t_low.startswith("file://") and not t_low.startswith("file:///"))
                      or t_low.startswith(EXPLOIT_SCHEMES))
            if remote:   # a local template path (C:\...\Normal.dotm) is normal
                findings.append(RelationshipFinding("rtf_remote_template", "rtf", target,
                                                    "template"))
        if _RTF_OLE_AUTO.search(data) and _RTF_OBJDATA.search(data):
            findings.append(RelationshipFinding(
                "rtf_ole_autoupdate", "rtf", "(embedded OLE object set to auto-update)",
                "objupdate"))
        result = self._result(findings)
        if truncated:
            result.not_checked = (f"RTF content after the first "
                                  f"{_MAX_RTF_BYTES // (1024 * 1024)} MiB not checked")
        return result

    @staticmethod
    def _result(findings: List[RelationshipFinding]) -> RelationshipResult:
        if not findings:
            return RelationshipResult(checked=True,
                                      detail="No external template/OLE relationships found.")
        kinds = sorted({f.kind for f in findings})
        first = defang(findings[0].target)
        return RelationshipResult(
            checked=True, findings=findings,
            detail=f"{len(findings)} external relationship finding(s) [{', '.join(kinds)}], "
                   f"e.g. {first}")
