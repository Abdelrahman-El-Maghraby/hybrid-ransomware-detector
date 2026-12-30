"""
Ransomware canary tripwires (honeyfiles).

WHY THIS EXISTS
---------------
Every other layer in this project looks at a file *before* it runs. Canaries
catch the case where something already got through: ransomware has to read,
encrypt and usually rename or delete user documents, and it walks folders in a
fairly predictable order. A canary is a decoy document planted where that walk
will reach it early (the `!000_` prefix sorts before ordinary names). Nobody has
a reason to touch it, so if one is deleted, rewritten, renamed or replaced with
high-entropy data, that is a high-confidence signal that encryption is in
progress - MITRE ATT&CK T1486 (Data Encrypted for Impact).

The registry (a small JSON file in the app data directory) records each
canary's path, size and SHA-256. `verify()` re-checks them; the background
scanner does this every few minutes, which turns the tool from "scan every 6
hours" into a near-real-time tripwire.

Canaries are never scanned as regular files, and `remove()` cleans them up.
If you delete one yourself, the next verify reports it - re-run deploy.

M25 (owner-approved 2026-11-12): the registry is a user file that ransomware
can encrypt or delete, which used to read as "No canaries deployed". A second
copy is kept in another folder (the reports folder) and the last good list in
memory. A registry that is missing or unreadable while either of them still
lists canaries is a finding of its own ("registry", an alert only: it never
starts the containment response), and the remembered list is checked instead.
A first installation has neither, so it still reads as "No canaries deployed".
Removing canaries goes through `remove()`, which empties both copies.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import platform
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from core.tools import trusted_which
from detectors.file_integrity import (
    RANSOM_NOTE_RE,
    detect_format,
    looks_encrypted,
)
from engine.fsutil import open_regular

logger = logging.getLogger("RansomwareScanner.canary")

PathLike = Union[str, Path]

# (file name, generator kind). The "!000_" prefix makes them sort first in
# alphabetical directory walks, which is how most ransomware enumerates files.
CANARY_TEMPLATES = [
    ("!000_Finance_Records_Backup.docx", "docx"),
    ("!000_Signed_Contracts_Archive.pdf", "pdf"),
    ("!000_Asset_Inventory.csv", "csv"),
]

EXPECTED_FORMAT = {"docx": "zip", "pdf": "pdf", "csv": "text"}


def norm_path(path: PathLike) -> str:
    """The comparable form of a canary path: its folder resolved (canaries are
    stored by their real path, a scan or deploy may reach them through a link);
    the file name itself is not followed."""
    folder, name = os.path.split(os.path.abspath(str(path)))
    return os.path.normcase(os.path.join(os.path.realpath(folder), name))


def _inspect_canary(path: Path) -> Tuple[str, bytes, Tuple[int, int]]:
    """Read digest, header and identity from the same regular file."""
    h = hashlib.sha256()
    fh = open_regular(str(path))       # a canary swapped for a FIFO must not hang the check
    if fh is None:
        raise OSError("not a regular file")
    with fh:
        info = os.fstat(fh.fileno())
        head = fh.read(65536)
        h.update(head)
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest(), head, (info.st_dev, info.st_ino)


# --------------------------------------------------------------- generators
def _make_docx(token: str) -> bytes:
    import docx  # python-docx is a core dependency of the scanner
    d = docx.Document()
    d.add_heading("Finance Records - Backup Index", level=1)
    d.add_paragraph("Consolidated ledger exports, vendor payment batches and "
                    "reconciliation notes. Do not move this file; it is referenced "
                    "by the quarterly close checklist.")
    for i in range(1, 6):
        d.add_paragraph(f"Batch {i:02d}: archived {time.strftime('%Y-%m')} - ref {token[:8]}-{i}")
    d.add_paragraph(f"Index id: {token}")
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _make_pdf(token: str) -> bytes:
    """A tiny but valid single-page PDF with real text (built by hand)."""
    lines = ["Signed Contracts - Archive Index",
             f"Document set {token[:8]}",
             "Retention: 7 years. Contact legal before modifying."]
    text_ops = ["BT", "/F1 12 Tf", "72 760 Td", "14 TL"]
    for line in lines:
        safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        text_ops.append(f"({safe}) Tj T*")
    text_ops.append("ET")
    content = "\n".join(text_ops).encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
        b"<< /Producer (" + token.encode() + b") >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for num, body in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(f"{num} 0 obj\n".encode() + body + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objects) + 1}\n".encode())
    out.write(b"0000000000 65535 f \n")
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 6 0 R >>\n"
              f"startxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()


def _make_csv(token: str) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["asset_tag", "type", "owner", "location", "purchased"])
    for i in range(1, 25):
        w.writerow([f"AT-{token[:4].upper()}-{i:04d}", ["Laptop", "Monitor", "Phone"][i % 3],
                    f"dept-{i % 7}", f"Floor {1 + i % 4}", f"20{18 + i % 7}-0{1 + i % 9}-15"])
    return buf.getvalue().encode("utf-8")


_GENERATORS = {"docx": _make_docx, "pdf": _make_pdf, "csv": _make_csv}


# ------------------------------------------------------------------ results
@dataclass
class CanaryFinding:
    path: str
    status: str            # deleted | modified | encrypted | renamed | ransom_note | registry
    evidence: str

    def as_dict(self) -> Dict[str, str]:
        return {"path": self.path, "status": self.status, "evidence": self.evidence}


@dataclass
class CanaryReport:
    deployed: int = 0
    intact: int = 0
    findings: List[CanaryFinding] = field(default_factory=list)
    checked_at: str = ""
    # Local stop_writers evidence, excluded from reports and response scripts.
    verified_decoys: Dict[str, Tuple[int, int]] = field(default_factory=dict, repr=False)

    @property
    def triggered(self) -> bool:
        return bool(self.findings)

    def summary(self) -> str:
        if not self.deployed and not self.triggered:
            return "No canaries deployed."
        if not self.triggered:
            return f"{self.intact}/{self.deployed} canaries intact."
        kinds = ", ".join(sorted({f.status for f in self.findings}))
        return (f"TRIPWIRE TRIGGERED - {len(self.findings)} finding(s) ({kinds}); "
                f"{self.intact}/{self.deployed} canaries intact.")

    def as_dict(self) -> Dict[str, Any]:
        return {"deployed": self.deployed, "intact": self.intact,
                "triggered": self.triggered, "checked_at": self.checked_at,
                "summary": self.summary(),
                "findings": [f.as_dict() for f in self.findings]}


# ------------------------------------------------------------------ manager
class CanaryManager:
    """Deploys, verifies and removes canary files; state lives in a JSON registry."""

    def __init__(self, registry_path: PathLike, copy_path: Optional[PathLike] = None):
        self.registry_path = Path(registry_path)
        self.copy_path = Path(copy_path) if copy_path else None     # M25: in another folder
        self._last_good: List[Dict[str, Any]] = []

    # -- registry ------------------------------------------------------------
    @staticmethod
    def _read(path: Optional[Path]) -> Tuple[List[Dict[str, Any]], str]:
        """Keep usable rows even when part of the only remaining list is bad."""
        if path is None:
            return [], "is missing"
        try:
            opened = open_regular(str(path))
            if opened is None:
                return [], "is not a regular file"
            with opened:
                data = json.load(opened)
            if not isinstance(data, dict) or not isinstance(data.get("canaries"), list):
                return [], "has an invalid structure"
        except FileNotFoundError:
            return [], "is missing"
        except (OSError, ValueError, RecursionError) as exc:
            return [], f"is unreadable ({type(exc).__name__})"

        rows: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for entry in data["canaries"]:
            if not isinstance(entry, dict):
                continue
            name, digest = entry.get("path"), entry.get("sha256")
            # The registry also controls removal. A deployed file has a
            # specific name and format, an absolute path and a SHA-256.
            if (not isinstance(name, str) or "\0" in name or not Path(name).is_absolute()
                    or (Path(name).name, entry.get("kind")) not in CANARY_TEMPLATES
                    or not isinstance(digest, str) or len(digest) != 64
                    or any(c not in "0123456789abcdef" for c in digest)
                    or os.path.normcase(name) in seen):
                continue
            seen.add(os.path.normcase(name))
            rows.append(entry)
        return rows, "has invalid or repeated entries" if len(rows) != len(data["canaries"]) else ""

    def _load_checked(self) -> Tuple[List[Dict[str, Any]], str]:
        """Do not silently forget known decoys after a lost or shortened list."""
        entries, problem = self._read(self.registry_path)
        known = self._last_good
        if not known:
            known, copy_problem = self._read(self.copy_path)
            if problem == "is missing" and not known:
                # Nothing was deployed, unless the only record is damaged.
                problem = "" if copy_problem in ("", "is missing") else f"copy {copy_problem}"
        if known and not problem:
            present = {e["path"]: e["sha256"] for e in entries}
            unchanged = all(present.get(e["path"]) == e["sha256"] for e in known)
            # A second manager may deploy additional canaries. Require
            # confirmation before expanding this manager's list.
            if not unchanged or (len(entries) > len(known)
                                 and self._read(self.copy_path) != (entries, "")):
                problem = "disagrees with the last known list" if entries else "is empty"
        self._last_good = known if problem and known else entries
        return self._last_good, problem

    def _load(self) -> List[Dict[str, Any]]:
        return self._load_checked()[0]

    def _save(self, entries: List[Dict[str, Any]]) -> None:
        text = json.dumps({"version": 1, "canaries": entries}, indent=2)
        for path in (self.registry_path, self.copy_path):
            if path is None:
                continue
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, path)
            except OSError:
                if path == self.registry_path:
                    raise
                logger.error("Could not write the canary registry copy %s", path)
        self._last_good = list(entries)

    def entries(self) -> List[Dict[str, Any]]:
        return self._load()

    def paths(self) -> Set[str]:
        """Normalised paths of every registered canary (for scan exclusion)."""
        return {norm_path(e["path"]) for e in self._load()}

    # -- deploy ----------------------------------------------------------------
    def deploy(self, directories: Iterable[PathLike]) -> List[Dict[str, Any]]:
        """Plant the canary set in each existing directory. Never overwrites an
        existing file; already-registered canaries are left as they are."""
        entries = self._load()
        registered = {norm_path(e["path"]) for e in entries}
        created: List[Dict[str, Any]] = []
        for directory in directories:
            d = Path(directory).expanduser()
            if not d.is_dir():
                logger.warning("Canary deploy skipped - not a directory: %s", d)
                continue
            for name, kind in CANARY_TEMPLATES:
                target = d / name
                if norm_path(target) in registered:
                    continue
                if target.exists():
                    logger.warning("Canary deploy skipped - a non-canary file exists at %s", target)
                    continue
                try:
                    data = _GENERATORS[kind](secrets.token_hex(16))
                    with open(target, "xb") as fh:      # 'x' = never clobber
                        fh.write(data)
                except Exception as e:
                    logger.error("Could not create canary %s: %s", target, e)
                    continue
                entry = {"path": str(target.resolve()), "kind": kind,
                         "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                         "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}
                entries.append(entry)
                registered.add(norm_path(target))
                created.append(entry)
        self._save(entries)
        if created:
            logger.info("Deployed %d canary file(s).", len(created))
        return created

    # -- verify ----------------------------------------------------------------
    def verify(self) -> CanaryReport:
        entries, problem = self._load_checked()
        report = CanaryReport(deployed=len(entries),
                              checked_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        if problem:
            coverage = (f"Checked {len(entries)} known canaries." if entries
                        else "No canary list could be recovered.")
            report.findings.append(CanaryFinding(
                str(self.registry_path), "registry",
                f"The canary registry {problem}. {coverage} "
                f"Remove canaries with --remove-canaries, never by deleting the registry."))
        note_dirs: Set[str] = set()
        for e in entries:
            path = Path(e["path"])
            note_dirs.add(str(path.parent))
            if not path.exists():
                sibling = self._find_renamed(path)
                if sibling is not None:
                    report.findings.append(CanaryFinding(
                        str(path), "renamed",
                        f"Canary disappeared and '{sibling.name}' appeared beside it - "
                        f"typical of ransomware appending its extension."))
                else:
                    report.findings.append(CanaryFinding(
                        str(path), "deleted", "Canary file was deleted."))
                continue
            try:
                digest, head, identity = _inspect_canary(path)
            except OSError as ex:
                report.findings.append(CanaryFinding(str(path), "modified",
                                                     f"Canary unreadable: {ex}"))
                continue
            if digest == e.get("sha256"):
                report.intact += 1
                continue
            report.verified_decoys[str(path)] = identity
            expected = EXPECTED_FORMAT.get(e.get("kind", ""), "")
            fmt = detect_format(head)
            # Random-looking bytes, or a document that turned into an
            # unrecognisable binary blob, means it was most likely encrypted.
            if looks_encrypted(head) or (expected and fmt == "unknown"):
                report.findings.append(CanaryFinding(
                    str(path), "encrypted",
                    f"Canary content was rewritten with high-entropy data "
                    f"(format now '{fmt}', expected '{expected}')."))
            else:
                report.findings.append(CanaryFinding(
                    str(path), "modified", "Canary content changed (SHA-256 mismatch)."))
        # Ransom notes dropped next to canaries are a second, independent signal.
        for d in sorted(note_dirs):
            try:
                for child in Path(d).iterdir():
                    if child.is_file() and RANSOM_NOTE_RE.search(child.name):
                        report.findings.append(CanaryFinding(
                            str(child), "ransom_note",
                            "A file named like a ransom note appeared in a canary folder."))
            except OSError:
                continue
        if report.triggered:
            logger.critical("CANARY %s", report.summary())
            for f in report.findings:
                logger.critical("  [%s] %s - %s", f.status, f.path, f.evidence)
        return report

    @staticmethod
    def _find_renamed(path: Path) -> Optional[Path]:
        try:
            for child in path.parent.iterdir():
                if child.name == path.name:
                    continue
                appended = child.name.startswith(path.name + ".")          # x.docx.lockbit
                swapped = (child.name.startswith(path.stem + ".")           # x.locked
                           and child.suffix.lower() != path.suffix.lower())
                if appended or swapped:
                    return child
        except OSError:
            return None
        return None

    # -- remove ----------------------------------------------------------------
    def remove(self) -> int:
        """Delete the deployed canaries; the number removed (see remove_report)."""
        return self.remove_report().removed

    def remove_report(self) -> CanaryRemoval:
        """Delete every registered canary file that is still the canary that was
        deployed, and clear the registry. FI-3: a file whose content changed (or a
        link, or another file at that path) is kept. CR-15: kept files and canaries
        renamed away (x.docx.lockbit) are named in the summary, not only the log;
        neither is deleted, they may be evidence."""
        entries = self._load()
        out = CanaryRemoval()
        # A recovery list is useful for checking suspected changes. It
        # cannot override conflicting evidence when deleting files.
        confirmations = []
        for registry in (self.registry_path, self.copy_path):
            rows, problem = self._read(registry)
            if problem != "is missing":
                confirmations.append({row["path"]: row["sha256"] for row in rows})
        for e in entries:
            path = Path(e["path"])
            if not confirmations or any(record.get(e["path"]) != e["sha256"]
                                        for record in confirmations):
                logger.warning("Canary %s kept because its deployment could not be confirmed.", path)
                out.kept.append(str(path))
                continue
            try:
                if path.is_symlink() or _inspect_canary(path)[0] != e.get("sha256"):
                    logger.warning("Canary %s not removed: it is no longer the file that "
                                   "was deployed (changed or replaced); check it and delete "
                                   "it yourself if it is not yours.", path)
                    out.kept.append(str(path))
                    continue
                path.unlink()
                out.removed += 1
            except FileNotFoundError:
                sibling = self._find_renamed(path)
                if sibling is not None:
                    logger.warning("Canary %s was renamed to %s; left in place.", path, sibling)
                    out.renamed.append(str(sibling))
            except OSError as ex:
                logger.error("Could not remove canary %s: %s", e["path"], ex)
                out.kept.append(str(path))
        self._save([])
        return out


@dataclass
class CanaryRemoval:
    """What --remove-canaries did (CR-15)."""
    removed: int = 0
    kept: List[str] = field(default_factory=list)       # changed or not removable
    renamed: List[str] = field(default_factory=list)    # a canary renamed away: left

    def summary(self) -> str:
        lines = [f"Removed {self.removed} canary file(s)."]
        if self.kept:
            lines.append(f"Kept {len(self.kept)} canary file(s) that changed or could not "
                         "be removed; check each and delete it yourself if it is not yours:")
            lines += [f"  - {p}" for p in self.kept]
        if self.renamed:
            lines.append(f"{len(self.renamed)} canary file(s) were renamed (as ransomware "
                         "does) and left in place; check them:")
            lines += [f"  - {p}" for p in self.renamed]
        return "\n".join(lines)


# Windows: a toast through the built-in WinRT API, from Windows PowerShell. The title
# and message travel in environment variables and are inserted as XML text nodes,
# never pasted into the script, so a file name cannot inject commands.
WINDOWS_TOAST = (
    "$ErrorActionPreference='Stop';"
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
    "ContentType = WindowsRuntime] | Out-Null;"
    "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
    "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
    "$x = $t.GetElementsByTagName('text');"
    "$x.Item(0).AppendChild($t.CreateTextNode($env:AEGIS_TOAST_TITLE)) | Out-Null;"
    "$x.Item(1).AppendChild($t.CreateTextNode($env:AEGIS_TOAST_TEXT)) | Out-Null;"
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
    "'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe')"
    ".Show([Windows.UI.Notifications.ToastNotification]::new($t))")


def desktop_notify(title: str, message: str) -> bool:
    """Best-effort desktop notification (Windows / macOS / Linux). Never raises."""
    system = platform.system()
    try:
        if system == "Windows":
            powershell = trusted_which("powershell")
            if not powershell:
                return False
            env = dict(os.environ, AEGIS_TOAST_TITLE=title[:200], AEGIS_TOAST_TEXT=message[:500])
            done = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command",
                                   WINDOWS_TOAST], env=env, capture_output=True, timeout=15)
            return done.returncode == 0
        osascript = trusted_which("osascript") if system == "Darwin" else None
        notify_send = trusted_which("notify-send") if system == "Linux" else None
        if osascript:
            def esc(s: str) -> str:
                return s.replace("\\", "\\\\").replace('"', '\\"')
            script = f'display notification "{esc(message)}" with title "{esc(title)}"'
            subprocess.run([osascript, "-e", script], capture_output=True, timeout=10)
            return True
        if notify_send:
            subprocess.run([notify_send, "--urgency=critical", title, message],
                           capture_output=True, timeout=10)
            return True
    except Exception as e:  # pragma: no cover
        logger.debug("Desktop notification failed: %s", e)
    return False
