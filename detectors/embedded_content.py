"""
File types that carry other files: OneNote notebooks, compiled HTML help (CHM),
Windows Installer packages (MSI), password-protected Office documents, Excel
add-ins (XLL), and Office, RTF and PDF documents with files packed inside.

WHY THIS EXISTS
---------------
When Office macros were blocked by default, delivery moved to formats that still
run something on a double-click: a OneNote page with an embedded .hta / .bat
behind a "Double-click to view" button; a .chm whose help page starts a command;
an .msi with a script custom action; an .xll that Excel loads as code; and a
password-protected .docx whose content no gateway can read.

WHAT IS DONE (nothing is executed)
----------------------------------
* OneNote (.one): embedded files (FileDataStoreObject blocks) are carved out and
  scanned through the whole pipeline. Script-like text gets a script extension
  so the script layer reads it.
* CHM: unpacked with 7-Zip; the pages and scripts inside are scanned. The HTML
  Help "ShortCut" ActiveX command object is flagged.
* MSI: streams holding programs, cabinets or scripts are carved out and scanned;
  a VBScript / JScript custom action is flagged (rare in legitimate packages).
* Encrypted Office (OOXML in an EncryptedPackage, or legacy RC4 / XOR): opened
  with msoffcrypto-tool when a candidate password works - the password written
  in the e-mail it came with, Excel's default "VelvetSweatshop", the delivery
  list and the file name - and the decrypted document is scanned.
* XLL: a Windows DLL that exports Excel's xlAutoOpen entry point.
* Office, RTF and PDF: see document_objects.py.
* Shortcut (.lnk): what somebody put behind its end; see shortcuts.py for the rest.

Every step is bounded (bytes read, members, member size) and every member lives
in a sandbox folder that is deleted when the scan of the container ends.
"""

from __future__ import annotations

import contextlib
import logging
import re
import shutil
import struct
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from engine import own_temp
from engine.document_type import document_ending
from engine.office_types import COMPOUND

from .container_extractor import not_a_device, visible_name
from .document_objects import PackedFile, also_pdf, document_kind, document_objects
from .file_integrity import detect_format
from .relationship_scanner import defang
from .shortcut_file import MAGIC as SHORTCUT_MAGIC
from .shortcut_file import read_shortcut

logger = logging.getLogger("RansomwareScanner.embedded")

PathLike = Union[str, Path]

try:
    import olefile  # type: ignore
except ImportError:  # pragma: no cover
    olefile = None
try:
    import msoffcrypto  # type: ignore
    MSOFFCRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    msoffcrypto = None
    MSOFFCRYPTO_AVAILABLE = False

MAX_READ = 64 * 1024 * 1024
MAX_MEMBERS = 25
MAX_SKIPPED = 50          # L-D4: entries listed in `skipped`; the rest are counted
# L-D7 (option b, owner-approved): pages and files of a CHM read with `7z e -so`, one
# process each. Phishing CHMs have a handful of pages and product help a few hundred;
# the rest are named in `skipped`, so the scan reads partial.
MAX_CHM_READS = 1000
# Markers core/outbox.incomplete_alert looks for in a result's gaps (L-D7 ii): CHM
# content left unread by the read limit, or not scanned because of the member limit.
CHM_READ_LIMIT_MARK = "help pages not read (read limit"
CHM_MEMBER_LIMIT_MARK = "member limit reached (help file)"
MAX_MEMBER_BYTES = 30 * 1024 * 1024
MAX_SPIN_COUNT = 10_000_000                # the ECMA-376 maximum for spinCount

ONENOTE_MAGIC = bytes.fromhex("E4525C7B8CD8A74DAEB15378D02996D3")
_ONENOTE_FILEDATA = bytes.fromhex("E716E3BD65261145A4C48D4D0B7A9EAC")
CHM_MAGIC = b"ITSF"
OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
_MSI_CLSID = "000C1084-0000-0000-C000-000000000046"
_HHCTRL_CLSID = "adb880a6-d8ff-11cf-9377-00aa003b7a11"
# Documents, and what each is called in a sentence.
DOCUMENTS = {"office-document": "Office document", "rtf-document": "RTF document",
             "pdf-document": "PDF document"}
DEFAULT_OFFICE_PASSWORDS = ("VelvetSweatshop", "infected", "password", "1234", "123456")

_EXT_BY_FORMAT = {"pe": ".exe", "elf": ".elf", "macho": ".macho", "lnk": ".lnk", "zip": ".zip",
                  "7z": ".7z", "rar": ".rar", "cab": ".cab", "ole": ".doc", "pdf": ".pdf",
                  "rtf": ".rtf", "gzip": ".gz", "script": ".sh"}
RISKY_EXTENSIONS = frozenset({".exe", ".dll", ".scr", ".lnk", ".hta", ".vbs", ".vbe", ".js",
                              ".jse", ".wsf", ".ps1", ".bat", ".cmd", ".elf", ".macho", ".sh"})

# M22: these run on every OneNote and MSI block, so each one is linear. The
# old `.bat` pattern let `^\s*` cross lines (quadratic on blank lines) and the
# old `.wsf` and `.js` patterns rescanned the rest of a run from every `<job` or
# `function`; the helpers below give the same yes/no answer in one pass.
_WSF_JOB = re.compile(rb"<job\b", re.I)
_WSF_SCRIPT = re.compile(rb"<script\s+language\s*=\s*[\"']?(?:vbscript|jscript)", re.I)
_JS_WORDS = re.compile(rb"activexobject|\bvar\s+\w+\s*=", re.I)
_JS_FUNCTION = re.compile(rb"function", re.I)
_JS_FUNCTION_TAIL = re.compile(rb"\s*(?:\w+\s*)?\(")   # = \s*\w*\s*\( with one owner per run
_WORD_RUN = re.compile(rb"\w*")


def _looks_wsf(head: bytes) -> bool:
    r"""`<job\b[^>]*>|<script language=...`: a `<job` with any later `>` is a match."""
    job = _WSF_JOB.search(head)
    return bool(job and head.find(b">", job.end()) >= 0) or bool(_WSF_SCRIPT.search(head))


def _looks_js(head: bytes) -> bool:
    r"""`activexobject|\bvar\s+\w+\s*=|function\s*\w*\s*\(` without the rescans.

    Every `function` that a word character follows inside one word run reaches
    the same end of that run, so it gives the same answer as the first one;
    only the first and the one that ends the run are tried."""
    if _JS_WORDS.search(head):
        return True
    pos = 0
    while True:
        m = _JS_FUNCTION.search(head, pos)
        if m is None:
            return False
        if _JS_FUNCTION_TAIL.match(head, m.end()):
            return True
        run = _WORD_RUN.match(head, m.end())       # `\w*` always matches
        run_end = run.end() if run else m.end()
        pos = max(m.start() + 1, run_end - len(b"function"))


_SCRIPT_GUESS: Tuple[Tuple[str, Callable[[bytes], object]], ...] = (
    (".hta", re.compile(rb"<hta:application", re.I).search),
    (".wsf", _looks_wsf),
    (".ps1", re.compile(rb"\$[a-z_]\w*\s*=|invoke-|new-object\s|-encodedcommand|\[convert\]::", re.I).search),
    (".vbs", re.compile(rb"createobject\s*\(|wscript\.|\bdim\s+\w+|\bsub\s+\w+\s*\(", re.I).search),
    (".bat", re.compile(rb"^[^\S\n]*@?echo\s+off|^[^\S\n]*(?:set|start|call|goto)\s", re.I | re.M).search),
    (".js", _looks_js),
)


@dataclass
class EmbeddedMember:
    name: str
    size: int
    kind: str                         # format / script type
    path: Optional[str] = None        # sandbox copy while the context is open

    def as_dict(self) -> Dict:
        return {"name": self.name, "size": self.size, "kind": self.kind}


@dataclass
class EmbeddedResult:
    # onenote | chm | msi | office-encrypted | xll | shortcut | office-document | rtf-document | pdf-document
    kind: str = ""
    members: List[EmbeddedMember] = field(default_factory=list)
    risky_members: List[str] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    chm_shortcut: bool = False
    msi_script_actions: List[str] = field(default_factory=list)
    xll_addin: bool = False
    programs: List[str] = field(default_factory=list)          # packed inside a document
    scripts: List[str] = field(default_factory=list)
    exploit_objects: List[str] = field(default_factory=list)
    remote_objects: List[str] = field(default_factory=list)
    commands: List[str] = field(default_factory=list)
    opens_file: bool = False
    encrypted: bool = False
    decrypted_with: Optional[str] = None
    password_from_message: bool = False
    skipped: List[str] = field(default_factory=list)
    detail: str = ""
    skipped_more: int = 0             # L-D4: entries over MAX_SKIPPED
    download_link: bool = False
    document: bool = False            # read as a document, perhaps besides another kind

    def skip(self, text: str) -> None:
        if len(self.skipped) < MAX_SKIPPED:
            self.skipped.append(text)
        else:
            self.skipped_more += 1

    def as_dict(self) -> Dict:
        return {"kind": self.kind, "members": [m.as_dict() for m in self.members],
                "risky_members": self.risky_members, "findings": self.findings,
                "chm_shortcut": self.chm_shortcut,
                "msi_script_actions": self.msi_script_actions, "xll_addin": self.xll_addin,
                **({"download_link": True} if self.download_link else {}),
                **({"programs": self.programs, "scripts": self.scripts,
                    "exploit_objects": self.exploit_objects,
                    "remote_objects": self.remote_objects, "commands": self.commands,
                    "opens_file": self.opens_file} if self.document or self.kind in DOCUMENTS else {}),
                "encrypted": self.encrypted, "decrypted": self.decrypted_with is not None,
                "password_from_message": self.password_from_message,
                "skipped": self.skipped + ([f"... {self.skipped_more:,} more not listed"]
                                           if self.skipped_more else []),
                "detail": self.detail}


_ADDRESS = re.compile(r"\bhttps?://[^\s\"'|)]+", re.I)


def _short(command: str) -> str:
    """A command as a report shows it: one line, and no address that can be clicked."""
    return _ADDRESS.sub(lambda m: defang(m.group()), " ".join(command.split()))[:300]


def _guess_text_extension(data: bytes) -> str:
    head = data[:65536]
    if head.count(b"\x00") > len(head) // 20:
        return ".bin"
    for ext, looks in _SCRIPT_GUESS:
        if looks(head):
            return ext
    return ".txt"


def member_extension(data: bytes) -> str:
    fmt = detect_format(data[:65536])
    if fmt in _EXT_BY_FORMAT:
        return _EXT_BY_FORMAT[fmt]
    if data[:4] == b"MSCF":
        return ".cab"
    return _guess_text_extension(data)


def sniff(path: PathLike) -> str:
    """The embedded-content kind of a file ('' if it is none of them)."""
    return next(iter(_kinds(path)), "")


def _kinds(path: PathLike) -> List[str]:
    """One named .pdf can have the first bytes of another kind in front of its document."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
        return list(dict.fromkeys(filter(None, (_by_start(path, head), also_pdf(Path(path))))))
    except OSError:
        return []


def _by_start(path: PathLike, head: bytes) -> str:
    if head.startswith(ONENOTE_MAGIC):
        return "onenote"
    if head.startswith(CHM_MAGIC):
        return "chm"
    if head.startswith(SHORTCUT_MAGIC):
        return "shortcut"
    if head.startswith(OLE_MAGIC) and olefile is not None:
        try:
            with olefile.OleFileIO(str(path)) as ole:
                if (ole.root.clsid or "").upper() == _MSI_CLSID:
                    return "msi"
                if ole.exists("EncryptedPackage") and ole.exists("EncryptionInfo"):
                    return "office-encrypted"
        except Exception:
            return ""
        if MSOFFCRYPTO_AVAILABLE and document_ending(path) in COMPOUND:
            try:
                with open(path, "rb") as fh:
                    if msoffcrypto.OfficeFile(fh).is_encrypted():
                        return "office-encrypted"
            except Exception as e:         # it cannot say: read as an ordinary document
                logger.debug("Encryption check failed for %s: %s", path, e)
    if head[:2] == b"MZ":
        try:
            with open(path, "rb") as fh:
                data = fh.read(8 * 1024 * 1024)
        except OSError:
            return ""
        return "xll" if b"xlAutoOpen" in data and detect_format(data[:4096]) == "pe" else ""
    try:
        return document_kind(Path(path), head)
    except Exception:                      # a damaged document: the other layers say so
        return ""


class EmbeddedContentAnalyzer:
    def __init__(self, password_source: Optional[Callable[[], Sequence[str]]] = None,
                 sevenzip: Optional[Callable[[], Optional[str]]] = None):
        # password_source: extra candidates, e.g. the ones written in the e-mail being scanned
        self.password_source = password_source or (lambda: ())
        if sevenzip is None:
            from .macos_packages import sevenzip_tool
            sevenzip = sevenzip_tool
        self.sevenzip = sevenzip

    def applies(self, path: PathLike) -> bool:
        return bool(sniff(path))

    def analyze(self, path: PathLike) -> EmbeddedResult:
        with self.open(path, extract=False) as res:
            return res

    @contextlib.contextmanager
    def open(self, path: PathLike, extract: bool = True) -> Iterator[EmbeddedResult]:
        p = Path(path)
        kinds = _kinds(p)
        res = EmbeddedResult(kind=kinds[0] if kinds else "")
        sandbox = own_temp.make("hrd_emb_")
        try:
            for kind in kinds:
                try:
                    if kind in DOCUMENTS:
                        self._document(p, res, sandbox, extract, kind)
                    else:
                        {"onenote": self._onenote, "chm": self._chm, "msi": self._msi, "xll": self._xll,
                         "office-encrypted": self._office, "shortcut": self._shortcut}[kind](p, res, sandbox, extract)
                except Exception as e:                    # hostile file: a finding, not a crash
                    logger.debug("Embedded-content parsing failed for %s: %s", p, e)
                    res.skip(f"could not be parsed completely ({type(e).__name__})")
            res.detail = self._summary(res)
            yield res
        finally:
            shutil.rmtree(sandbox, ignore_errors=True)

    # ------------------------------------------------------------- helpers
    def _add(self, res: EmbeddedResult, sandbox: Path, extract: bool, name: str,
             data: bytes, kind: Optional[str] = None,
             limit_note: str = "member limit reached", risky: bool = False) -> None:
        if len(res.members) >= MAX_MEMBERS:
            res.skip(f"{name}: {limit_note}")
            return
        if len(data) > MAX_MEMBER_BYTES:
            res.skip(f"{name}: larger than {MAX_MEMBER_BYTES // (1024 * 1024)} MB")
            return
        safe = re.sub(r"[^\w.\-]", "_", Path(name).name)[:80]
        if not safe.strip("."):                  # "", "." or ".." would name a folder
            safe = "member"
        member = EmbeddedMember(safe, len(data), kind or Path(safe).suffix.lstrip(".") or "data")
        if extract:
            target = sandbox / f"m{len(res.members)}" / not_a_device(safe)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            member.path = str(target)
        res.members.append(member)
        if risky or Path(safe).suffix.lower() in RISKY_EXTENSIONS:
            res.risky_members.append(safe)

    # ------------------------------------------------------------- OneNote
    def _onenote(self, path: Path, res: EmbeddedResult, sandbox: Path, extract: bool) -> None:
        with open(path, "rb") as fh:
            data = fh.read(MAX_READ)
        if path.stat().st_size > MAX_READ:
            res.skip(f"notebook content after the first {MAX_READ // (1024 * 1024)} MiB not read")
        pos = 0
        while True:
            pos = data.find(_ONENOTE_FILEDATA, pos)
            if pos < 0:
                break
            header = data[pos + 16: pos + 36]
            if len(header) < 20:
                break
            length = struct.unpack_from("<Q", header, 0)[0]
            start, end = pos + 36, pos + 36 + length
            if length == 0 or end > len(data):
                res.skip("embedded file with an impossible length")
                pos += 16
                continue
            blob = data[start:end]
            ext = member_extension(blob)
            self._add(res, sandbox, extract, f"embedded{len(res.members) + 1}{ext}", blob,
                      ext.lstrip("."))
            pos = end

    # ------------------------------------------------------------- CHM
    def _chm(self, path: Path, res: EmbeddedResult, sandbox: Path, extract: bool) -> None:
        """Pages and files of a compiled help file, read one at a time with
        `7z e -so` (7-Zip never writes a file; see container_extractor)."""
        from .macos_packages import FaultyListing, sevenzip_list, sevenzip_read
        tool = self.sevenzip()
        if not tool:
            res.skip("7-Zip is needed to unpack CHM files")
            return
        work = sandbox / "chm"
        work.mkdir()
        pages, faulty = [], False
        try:
            listed = sevenzip_list(tool, path)
        except FaultyListing as e:                       # what it lists all the same is read (CR-101)
            listed, faulty = e.items, True
            res.skip("7-Zip reports faults in it, so its list of pages may not be complete")
        for item in sorted(listed, key=lambda i: i.path):
            name = PurePosixPath(item.path.replace("\\", "/")).name
            if item.is_dir or item.is_link or not name or name.startswith(("#", "$")):
                continue                                 # internal index streams
            pages.append((item, name))
        if len(pages) > MAX_CHM_READS:                   # L-D7: say what was not read
            res.skip(f"{len(pages) - MAX_CHM_READS} of {len(pages)} "
                     f"{CHM_READ_LIMIT_MARK} {MAX_CHM_READS})")
        for item, name in pages[:MAX_CHM_READS]:
            if item.size > MAX_MEMBER_BYTES:
                res.skip(f"{name}: too large")
                continue
            data = sevenzip_read(tool, path, item.path, work, MAX_MEMBER_BYTES, listed=item.size if faulty else None)
            if data is None:
                res.skip(f"{name}: could not be read")
                continue
            low = data.lower()
            if _HHCTRL_CLSID.encode() in low and (b'"shortcut"' in low or b"'shortcut'" in low
                                                  or b"value=shortcut" in low):
                res.chm_shortcut = True
            if PurePosixPath(name).suffix.lower() in (
                    ".htm", ".html", ".js", ".vbs", ".hta", ".exe", ".dll", ".bat", ".cmd",
                    ".ps1", ".lnk") or detect_format(data[:4096]):
                self._add(res, sandbox, extract, name, data,
                          limit_note=CHM_MEMBER_LIMIT_MARK)
        if res.chm_shortcut:
            res.findings.append("help page runs a command through the HTML Help ShortCut object")

    # ------------------------------------------------------------- MSI
    def _msi(self, path: Path, res: EmbeddedResult, sandbox: Path, extract: bool) -> None:
        with olefile.OleFileIO(str(path)) as ole:
            for entry in ole.listdir(streams=True, storages=False):
                if len(res.members) >= MAX_MEMBERS:
                    res.skip(f"installer streams after the first {MAX_MEMBERS} members not inspected")
                    break
                try:
                    size = ole.get_size(entry)
                    if size < 16:
                        continue                    # too small to hold a program
                    if size > MAX_MEMBER_BYTES:
                        res.skip(f"installer stream {'/'.join(entry)} over "
                                 f"{MAX_MEMBER_BYTES // (1024 * 1024)} MiB not inspected")
                        continue
                    data = ole.openstream(entry).read()
                except Exception:
                    res.skip(f"installer stream {'/'.join(entry)} could not be read")
                    continue
                fmt = detect_format(data[:4096])
                if fmt in ("pe", "lnk") or data[:4] == b"MSCF":
                    self._add(res, sandbox, extract, f"stream{len(res.members) + 1}"
                              f"{member_extension(data)}", data)
                    continue
                ext = _guess_text_extension(data)
                if ext in (".vbs", ".js", ".ps1", ".bat", ".wsf", ".hta"):
                    res.msi_script_actions.append(ext.lstrip("."))
                    self._add(res, sandbox, extract, f"customaction{len(res.members) + 1}{ext}", data)
        if res.msi_script_actions:
            res.findings.append("script custom action(s): " + ", ".join(sorted(set(res.msi_script_actions))))

    # ------------------------------------------------------------- encrypted Office
    def _office(self, path: Path, res: EmbeddedResult, sandbox: Path, extract: bool) -> None:
        res.encrypted = True
        if not MSOFFCRYPTO_AVAILABLE:
            res.skip("password-protected document; install msoffcrypto-tool to try "
                               "known passwords")
            return
        from_message = [p for p in self.password_source() if p]
        candidates = list(dict.fromkeys([*from_message, *DEFAULT_OFFICE_PASSWORDS,
                                         path.stem, path.stem.lower()]))
        try:
            with open(path, "rb") as fh:
                office = msoffcrypto.OfficeFile(fh)
                spin = int(getattr(office, "info", {}).get("spinValue", 0) or 0)
        except Exception:
            spin = 0
        if spin > MAX_SPIN_COUNT:
            # the key derivation loops spinCount times in Python per password: a
            # file-chosen 2^31 would hold the worker to its time limit (audit)
            res.skip("password-protected document; key derivation cost out of range")
            return
        for pwd in candidates:
            try:
                with open(path, "rb") as fh:
                    office = msoffcrypto.OfficeFile(fh)
                    office.load_key(password=pwd)
                    out = sandbox / "decrypted.bin"
                    with open(out, "wb") as dst:
                        office.decrypt(dst)
            except Exception:
                continue
            data = out.read_bytes()
            out.unlink(missing_ok=True)
            if not data:
                continue
            res.decrypted_with = pwd
            res.password_from_message = pwd in from_message
            self._add(res, sandbox, extract, path.name, data)
            res.findings.append("password-protected document opened"
                                + (" with the password from the message" if res.password_from_message
                                   else ""))
            return
        res.skip("password-protected document; password unknown")

    # ------------------------------------------------------------- documents
    def _document(self, path: Path, res: EmbeddedResult, sandbox: Path, extract: bool, kind: str) -> None:
        res.document = True
        found = document_objects(path, kind)
        # What runs is scanned first: the member limit must not leave it out.
        for packed in sorted(found.files, key=lambda f: not f.kind):
            self._add_packed(res, sandbox, extract, packed)
        res.exploit_objects += found.exploits
        res.opens_file = res.opens_file or found.opens_file
        if found.download_link:
            res.download_link = True
            res.findings.append("links to a program or archive at an IP address")
        remote = [defang(url) for url in found.remote]
        commands = [_short(text) for text in found.commands]
        res.remote_objects += remote
        res.commands += commands
        res.findings += [*found.exploits, *(f"starts {text}" for text in commands[:3]),
                         *(f"loads {url}" for url in remote[:3]),
                         *(["a script opens the attached file"] if found.opens_file else [])]
        for text in found.skipped:
            res.skip(text)

    def _add_packed(self, res: EmbeddedResult, sandbox: Path, extract: bool,
                    packed: PackedFile) -> None:
        name = visible_name(packed.name)
        if packed.kind:
            (res.programs if packed.kind == "program" else res.scripts).append(name)
            if packed.shown_as:
                res.findings.append(f"{name} is shown as {packed.shown_as}")
        self._add(res, sandbox, extract, packed.name, packed.data, risky=bool(packed.kind))

    # ------------------------------------------------------------- shortcuts
    def _shortcut(self, path: Path, res: EmbeddedResult, sandbox: Path, extract: bool) -> None:
        """CR-54: what somebody put behind the end of a shortcut, for its command to take out."""
        with open(path, "rb") as fh:
            parts = read_shortcut(fh)
            if parts is None or not parts.behind_start:
                return
            fh.seek(parts.behind_at)
            data = fh.read(MAX_MEMBER_BYTES + 1)
        # a page behind a shortcut is there for mshta.exe
        ending = ".hta" if detect_format(data[:65536]) == "html" else member_extension(data)
        self._add(res, sandbox, extract, "behind_the_shortcut" + ending, data)

    # ------------------------------------------------------------- XLL
    @staticmethod
    def _xll(path: Path, res: EmbeddedResult, sandbox: Path, extract: bool) -> None:
        res.xll_addin = True
        res.findings.append("Excel add-in DLL (exports xlAutoOpen): Excel runs it when it is opened")

    @staticmethod
    def _summary(res: EmbeddedResult) -> str:
        names = {"onenote": "OneNote notebook", "chm": "compiled HTML help", "msi": "Windows Installer package",
                 "office-encrypted": "password-protected Office document",
                 "xll": "Excel add-in (XLL)", "shortcut": "Windows shortcut", **DOCUMENTS}
        bits = [names.get(res.kind, "file")]
        if res.members:
            bits.append(f"{len(res.members)} embedded file(s)")
        if res.risky_members:
            bits.append("runnable: " + ", ".join(res.risky_members[:5]))
        bits.extend(res.findings)
        bits.extend(res.skipped[:3])
        return "; ".join(bits) + "."
