"""
Static triage of Windows PE files (.exe, .dll, .sys, .scr, .cpl ...).

Until 4.6 a Windows program was only looked at by YARA, the ML layer and
VirusTotal. This module reads the PE structure itself, without running it and
without third-party libraries (pefile is not needed):

* **Sections** - Shannon entropy per section, packer section names (UPX,
  VMProtect, Themida, ASPack ...), and sections that are both writable and
  executable (an unpacking stub or self-modifying code).
* **Imports** - the import table is parsed (names, not just DLL counts) and
  checked for three combinations:
    - process injection: memory allocated in another process, written, and
      a thread started there. One of the three alone is common in normal
      programs (debuggers, games, browsers); all three together is the
      classic injection chain (T1055).
    - a ransomware profile: an encryption API together with directory walking
      and file writing, in an unsigned program.
    - imports resolved at run time only (LoadLibrary + GetProcAddress and next
      to nothing else), which hides what the program really calls.
* **Recovery inhibition (T1490)** - command lines that delete shadow copies or
  backups and turn off Windows recovery (`vssadmin delete shadows /all`,
  `wbadmin delete catalog -quiet`, `bcdedit ... recoveryenabled no` ...), in
  ASCII or UTF-16 strings. The patterns need the arguments an attacker types,
  so the help text inside vssadmin.exe / wbadmin.exe themselves does not match.
* **Overlay** - data appended after the last section, not counting an
  Authenticode certificate. An overlay that is itself a program (a binder or
  dropper) is flagged; so is a large, near-random overlay in an unsigned file
  that is not a known installer or archive format.
* **Authenticode** - whether a signature directory is present: a plausible
  WIN_CERTIFICATE header at the end of the file (M23). The signature itself
  is checked by detectors/authenticode.py (file digest and signer signature
  everywhere, trust chain on Windows only) and reported in `authenticode`.
  Only a signature that holds (`signature_vouches`) switches off the
  encrypted-overlay check and the unsigned ransomware-imports check; one that
  is tampered, broken, unreadable, self-signed or distrusted is reported in
  `signature_problem` and the checks stay on. A program hidden inside the
  certificate bytes is still flagged.
* **Unpacking signs** (scored only with other evidence) - static traits of a program
  that unpacks itself in memory, beyond the packer name and entropy: the entry
  point outside every section, in the last section, in a writable or non-code
  section; a section that takes memory but has no bytes on disk; code at the
  entry point that matches a known unpacking stub (UPX, ASPack, MPRESS,
  PECompact); TLS callbacks (code that runs before the entry point); and a
  header checksum that does not match the file. Nothing is executed or
  emulated.

Everything is bounded (bytes read, sections, DLLs, imported names, string
text) and a malformed header is a finding, never an exception.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from .entropy import shannon_entropy

PathLike = Union[str, Path]

_MAX_READ = 64 * 1024 * 1024            # bytes examined at most
_MAX_STRING_BYTES = 16 * 1024 * 1024    # bytes searched for command lines
_MAX_SECTIONS = 96                      # the Windows loader's own limit
_MAX_DLLS = 256
_MAX_IMPORTS = 4096
_ENTROPY_SAMPLE = 4 * 1024 * 1024       # per-section bytes used for entropy

PACKED_ENTROPY = 7.2                    # bits per byte, executable section
_MIN_PACKED_SECTION = 4 * 1024
OVERLAY_MIN_SIZE = 64 * 1024
OVERLAY_ENTROPY = 7.9

SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_WRITE = 0x80000000

DIR_IMPORT = 1
DIR_SECURITY = 4
DIR_TLS = 9
DIR_DELAY_IMPORT = 13

# Section name -> packer / protector.
PACKER_SECTIONS: Dict[str, str] = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".themida": "Themida", ".winlice": "WinLicense",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".petite": "Petite", ".packed": "generic packer",
    ".enigma1": "Enigma", ".enigma2": "Enigma",
    "pec2": "PECompact", ".pelock": "PELock", ".yp": "Y0da", ".perplex": "Perplex",
}

# Import groups (lower-case function names).
# Entry-point code of well-known unpacking stubs (None = any byte). Matched only
# at the entry point, so a pattern in ordinary code elsewhere never counts.
STUB_PATTERNS: Tuple[Tuple[str, Tuple[Optional[int], ...]], ...] = (
    ("UPX", (0x60, 0xBE, None, None, None, None, 0x8D, 0xBE)),            # pushad; mov esi
    ("UPX", (0x53, 0x56, 0x57, 0x55, 0x48, 0x8D, 0x35)),                    # x64 stub
    ("ASPack", (0x60, 0xE8, 0x03, 0x00, 0x00, 0x00, 0xE9, 0xEB)),
    ("MPRESS", (0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x05)),
    ("PECompact", (0xB8, None, None, None, None, 0x50, 0x64, 0xFF, 0x35, 0x00, 0x00,
                   0x00, 0x00)),
)
VIRTUAL_ONLY_MIN = 64 * 1024            # memory reserved with no bytes on disk

_INJECT_ALLOC = frozenset({"virtualallocex", "virtualalloc2", "ntallocatevirtualmemory",
                           "zwallocatevirtualmemory", "ntmapviewofsection",
                           "zwmapviewofsection"})
_INJECT_WRITE = frozenset({"writeprocessmemory", "ntwritevirtualmemory",
                           "zwwritevirtualmemory"})
_INJECT_EXEC = frozenset({"createremotethread", "createremotethreadex", "ntcreatethreadex",
                          "zwcreatethreadex", "rtlcreateuserthread", "queueuserapc",
                          "ntqueueapcthread", "setthreadcontext", "ntsetcontextthread",
                          "wow64setthreadcontext"})
_CRYPT_ENCRYPT = frozenset({"cryptencrypt", "bcryptencrypt", "ncryptencrypt"})
_FILE_WALK = frozenset({"findfirstfilew", "findfirstfilea", "findfirstfileexw",
                        "findfirstfileexa", "findnextfilew", "findnextfilea"})
_FILE_WRITE = frozenset({"writefile", "movefilew", "movefilea", "movefileexw", "movefileexa",
                         "replacefilew", "setfileinformationbyhandle"})
_RUNTIME_RESOLVE = frozenset({"getprocaddress", "loadlibrarya", "loadlibraryw",
                              "loadlibraryexa", "loadlibraryexw", "ldrloaddll",
                              "ldrgetprocedureaddress"})

# Recovery inhibition (T1490), matched on lower-cased strings.
_RECOVERY = [re.compile(p) for p in (
    r"vssadmin(?:\.exe)?\"?\s+delete\s+shadows",
    r"delete\s+shadows\s+/all",
    r"shadowcopy\s+delete",
    r"win32_shadowcopy[^\n]{0,80}\.delete\(",
    r"wbadmin(?:\.exe)?\"?\s+delete\s+(?:catalog|systemstatebackup|backup)\s+-quiet",
    r"bcdedit(?:\.exe)?\"?[^\n]{0,60}recoveryenabled\s+(?:no|false|off)",
    r"bcdedit(?:\.exe)?\"?[^\n]{0,60}bootstatuspolicy\s+ignoreallfailures",
    r"resize\s+shadowstorage\s+/for=[a-z]:\S*\s+/on=[a-z]:\S*\s+/maxsize=",
)]
# Cheap pre-check (substring search on the lower-cased bytes, ASCII and UTF-16):
# most programs contain none of these words, and then no strings are extracted.
_ANCHOR_WORDS = (b"vssadmin", b"shadow", b"wbadmin", b"bcdedit")
_ANCHORS = _ANCHOR_WORDS + tuple(w.decode().encode("utf-16-le") for w in _ANCHOR_WORDS)
_PRINTABLE = re.compile(rb"[\x20-\x7e]*")
_ASCII = re.compile(rb"[\x20-\x7e\t]{8,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e\t]\x00){8,}")

# Overlays that are compressed by design.
_INSTALLER_MARKERS = (b"NullsoftInst", b"Inno Setup", b"zlb\x1a", b"7z\xbc\xaf\x27\x1c",
                      b"Rar!\x1a\x07", b"PK\x03\x04", b"MSCF", b"\x1f\x8b", b"WiseMain",
                      b"InstallShield", b"\xfd7zXZ")
# Installer engines whose stub names itself somewhere in the program.
_INSTALLER_NAMES = (b"NullsoftInst", b"Nullsoft Install System", b"Inno Setup",
                    b"InstallShield", b"WiseMain", b"7-Zip SFX", b"WinRAR SFX",
                    b"Setup Factory", b"Advanced Installer")


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int
    entropy: float = 0.0

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE))

    @property
    def writable_executable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_EXECUTE
                    and self.characteristics & SCN_MEM_WRITE)

    def as_dict(self) -> Dict:
        flags = ("R" + ("W" if self.characteristics & SCN_MEM_WRITE else "")
                 + ("X" if self.characteristics & SCN_MEM_EXECUTE else ""))
        return {"name": self.name, "raw_size": self.raw_size, "entropy": round(self.entropy, 2),
                "flags": flags}


@dataclass
class PeResult:
    is_pe: bool = False
    bits: int = 0
    kind: str = ""                      # "executable" | "DLL" | "driver"
    machine: str = ""
    malformed: List[str] = field(default_factory=list)
    sections: List[Section] = field(default_factory=list)
    packer: str = ""
    packed: bool = False
    wx_sections: List[str] = field(default_factory=list)
    high_entropy_sections: List[str] = field(default_factory=list)
    imports: Dict[str, List[str]] = field(default_factory=dict)   # dll -> names
    injection: List[str] = field(default_factory=list)
    ransomware_apis: List[str] = field(default_factory=list)
    runtime_imports_only: bool = False
    recovery_inhibition: List[str] = field(default_factory=list)
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    overlay_executable: bool = False
    overlay_encrypted: bool = False
    signature_present: bool = False
    authenticode: Optional[Dict] = None     # detectors/authenticode.py, when signed
    entry_point: int = 0                    # RVA
    entry_section: str = ""
    header_checksum: int = 0
    unpacking: List[str] = field(default_factory=list)       # scored only with other evidence
    # Found before the signature is judged; kept so a signature that turns out
    # not to vouch for the file can be withdrawn (see _apply_signature).
    ransom_chain: List[str] = field(default_factory=list)
    overlay_encrypted_raw: bool = False
    delay_loaded: List[str] = field(default_factory=list)   # DLLs from the delay-load table
    truncated: bool = False             # only the first max_read bytes were examined
    detail: str = ""

    @property
    def import_count(self) -> int:
        return sum(len(v) for v in self.imports.values())

    @property
    def signature_vouches(self) -> bool:
        """Whether the signature may switch off the encrypted-overlay and
        unsigned-imports checks. A signature that was checked and found
        tampered, broken, self-signed or distrusted does not. One that could not
        be checked here (too large, unknown digest) keeps the old behaviour."""
        if not self.signature_present:
            return False
        check = self.authenticode
        if check is None:
            return True
        status = check.get("status")
        if status == "trusted" or status == "not_checked":
            return True
        if status == "signed":                  # digest and signer OK; chain not checked here
            return not check.get("self_signed")
        return False                            # digest_mismatch, bad_signature, malformed,
        #                                         untrusted

    @property
    def signature_problem(self) -> str:
        """The finding when a signature is present but does not hold."""
        check = self.authenticode or {}
        return {"digest_mismatch": "signed, but the file was changed after signing",
                "bad_signature": "the signer's signature does not verify",
                "malformed": "the signature block cannot be read",
                "untrusted": "Windows does not trust the signature"}.get(
                    str(check.get("status", "")), "")

    def as_dict(self) -> Dict:
        return {
            "is_pe": self.is_pe, "bits": self.bits, "kind": self.kind, "machine": self.machine,
            "malformed": self.malformed,
            "sections": [s.as_dict() for s in self.sections],
            "packed": self.packed, "packer": self.packer,
            "wx_sections": self.wx_sections, "high_entropy_sections": self.high_entropy_sections,
            "import_dlls": len(self.imports), "import_count": self.import_count,
            "delay_loaded_dlls": self.delay_loaded,
            "injection_apis": self.injection, "ransomware_apis": self.ransomware_apis,
            "runtime_imports_only": self.runtime_imports_only,
            "recovery_inhibition": self.recovery_inhibition,
            "overlay_size": self.overlay_size, "overlay_entropy": round(self.overlay_entropy, 2),
            "overlay_executable": self.overlay_executable,
            "overlay_encrypted": self.overlay_encrypted,
            "signature_present": self.signature_present,
            "signature_verified": bool(self.authenticode
                                       and self.authenticode.get("status") == "trusted"),
            "authenticode": self.authenticode,
            "signature_vouches": self.signature_vouches,
            "signature_problem": self.signature_problem,
            "entry_section": self.entry_section, "unpacking_signs": self.unpacking,
            "truncated": self.truncated,
            "detail": self.detail,
        }


_MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0x1C4: "ARMv7",
             0xAA64: "ARM64", 0x200: "IA-64"}
_IMAGE_FILE_DLL = 0x2000
_SUBSYSTEM_NATIVE = 1


def pe_header_offset(data: bytes) -> Optional[int]:
    """Offset of the 'PE\\0\\0' signature, or None when this is not a PE file."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    off = struct.unpack_from("<I", data, 0x3C)[0]
    if off < 0x40 or off + 24 > len(data) or data[off:off + 4] != b"PE\x00\x00":
        return None
    return off


def is_pe(path: PathLike) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    if pe_header_offset(head) is not None:
        return True
    if head[:2] != b"MZ" or len(head) < 0x40:
        return False
    # e_lfanew past the first page (rare but legal): read the signature itself.
    off = struct.unpack_from("<I", head, 0x3C)[0]
    if off > 16 * 1024 * 1024:
        return False
    try:
        with open(path, "rb") as fh:
            fh.seek(off)
            return fh.read(4) == b"PE\x00\x00"
    except OSError:
        return False


class PeAnalyzer:
    def __init__(self, max_read: int = _MAX_READ):
        self.max_read = max_read

    def analyze_file(self, path: PathLike, data: Optional[bytes] = None) -> PeResult:
        try:
            size = Path(path).stat().st_size
            if data is None:
                with open(path, "rb") as fh:
                    data = fh.read(self.max_read)
        except OSError as e:
            return PeResult(detail=f"Could not read file: {e}")
        res = self.analyze_bytes(data[: self.max_read], size,
                                 cert_reader=lambda off: _read_at(path, off, 9), check_signature=False)
        if res.signature_present:
            from .authenticode import check_file
            self._signed(res, check_file(str(path)))
        return res

    @staticmethod
    def _signed(res: PeResult, check) -> None:
        res.authenticode = check.as_dict()
        _apply_signature(res)
        res.detail = _summary(res)

    def analyze_bytes(self, data: bytes, file_size: Optional[int] = None,
                      cert_reader: Optional[Callable[[int], bytes]] = None,
                      check_signature: bool = True) -> PeResult:
        """`file_size` is the real size when `data` is only the first part of
        the file: sections beyond what was read are then not "malformed", and
        the overlay is not judged. `cert_reader(offset)` returns the 9 bytes of
        the file at `offset`, so the signature of a file larger than the read
        can still be seen (audit D8)."""
        res = PeResult(truncated=bool(file_size and file_size > len(data)))
        pe = pe_header_offset(data)
        if pe is None:
            res.detail = "Not a PE file."
            return res
        res.is_pe = True
        try:
            table, count, dirs = self._headers(data, pe, res)
            if table is not None:
                self._sections(data, table, count, res)
                self._imports(data, dirs, res)
                self._overlay(data, dirs, res, file_size, cert_reader)
                self._unpacking(data, pe, dirs, res)
        except struct.error:
            res.malformed.append("truncated header")
        self._strings(data, res)
        self._verdicts(res)
        res.detail = _summary(res)
        if check_signature and res.signature_present and not res.truncated:
            from .authenticode import check_bytes
            self._signed(res, check_bytes(data))
        return res

    # ------------------------------------------------------------------ headers
    @staticmethod
    def _headers(data: bytes, pe: int,
                 res: PeResult) -> Tuple[Optional[int], int, List[Tuple[int, int]]]:
        machine, n_sections = struct.unpack_from("<HH", data, pe + 4)
        opt_size, characteristics = struct.unpack_from("<HH", data, pe + 20)
        res.machine = _MACHINES.get(machine, f"machine 0x{machine:x}")
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic not in (0x10B, 0x20B):
            res.malformed.append(f"unknown optional-header magic 0x{magic:x}")
            return None, 0, []
        plus = magic == 0x20B
        res.bits = 64 if plus else 32
        res.entry_point = struct.unpack_from("<I", data, opt + 16)[0]
        res.header_checksum = struct.unpack_from("<I", data, opt + 64)[0]
        subsystem = struct.unpack_from("<H", data, opt + 68)[0]
        res.kind = ("driver" if subsystem == _SUBSYSTEM_NATIVE
                    else "DLL" if characteristics & _IMAGE_FILE_DLL else "executable")
        n_dirs_at = opt + (108 if plus else 92)
        dirs_at = n_dirs_at + 4
        n_dirs = 0
        if opt_size >= (dirs_at - opt):
            n_dirs = min(struct.unpack_from("<I", data, n_dirs_at)[0], 16,
                         (opt_size - (dirs_at - opt)) // 8)
        dirs = [struct.unpack_from("<II", data, dirs_at + 8 * i) for i in range(max(n_dirs, 0))]
        if n_sections == 0 or n_sections > _MAX_SECTIONS:
            res.malformed.append(f"{n_sections} sections")
        return opt + opt_size, n_sections, dirs

    # ----------------------------------------------------------------- sections
    @staticmethod
    def _sections(data: bytes, table: int, count: int, res: PeResult) -> None:
        for i in range(min(count, _MAX_SECTIONS)):
            off = table + i * 40
            if off + 40 > len(data):
                if not res.truncated:
                    res.malformed.append("section table runs past the end of the file")
                break
            name = data[off:off + 8].split(b"\x00", 1)[0].decode("latin-1")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            chars = struct.unpack_from("<I", data, off + 36)[0]
            sec = Section(name, vaddr, vsize, raw_ptr, raw_size, chars)
            if raw_size and raw_ptr >= len(data) and not res.truncated:
                res.malformed.append(f"section {name!r} starts past the end of the file")
            elif raw_size:
                sec.entropy = shannon_entropy(
                    data[raw_ptr:raw_ptr + min(raw_size, _ENTROPY_SAMPLE)])
            res.sections.append(sec)

    # ------------------------------------------------------------------ imports
    def _imports(self, data: bytes, dirs: Sequence[Tuple[int, int]], res: PeResult) -> None:
        total = self._import_table(data, dirs, res)
        self._delay_imports(data, dirs, res, total)     # also when there is no import table

    def _import_table(self, data: bytes, dirs: Sequence[Tuple[int, int]], res: PeResult) -> int:
        total = 0
        if len(dirs) <= DIR_IMPORT or not dirs[DIR_IMPORT][0]:
            return total
        desc = _rva_to_offset(res.sections, dirs[DIR_IMPORT][0])
        if desc is None:
            res.malformed.append("import table outside every section")
            return total
        for _ in range(_MAX_DLLS):
            if desc + 20 > len(data):
                break
            oft, _ts, _fw, name_rva, ft = struct.unpack_from("<IIIII", data, desc)
            if not (oft or name_rva or ft):
                break
            desc += 20
            dll = _cstring(data, _rva_to_offset(res.sections, name_rva)).lower() or "?"
            total = self._thunks(data, res, oft or ft, res.imports.setdefault(dll, []), total)
        return total

    def _delay_imports(self, data: bytes, dirs: Sequence[Tuple[int, int]], res: PeResult,
                       total: int) -> None:
        """The delay-load table: DLLs and functions bound on first use. They count as
        imports (a program can hide its injection chain there); `delay_loaded` names
        the DLLs. Only the RVA form (every linker since 2000) is read."""
        if len(dirs) <= DIR_DELAY_IMPORT or not dirs[DIR_DELAY_IMPORT][0]:
            return
        desc = _rva_to_offset(res.sections, dirs[DIR_DELAY_IMPORT][0])
        if desc is None:
            res.malformed.append("delay-import table outside every section")
            return
        for _ in range(_MAX_DLLS):
            if desc + 32 > len(data):
                break
            attrs, name_rva, _hmod, _iat, int_rva = struct.unpack_from("<IIIII", data, desc)
            if not (name_rva or int_rva):
                break
            desc += 32
            if not attrs & 1:                      # old VA form (VC6): not read
                continue
            dll = _cstring(data, _rva_to_offset(res.sections, name_rva)).lower() or "?"
            if dll not in res.delay_loaded:
                res.delay_loaded.append(dll)
            total = self._thunks(data, res, int_rva, res.imports.setdefault(dll, []), total)

    @staticmethod
    def _thunks(data: bytes, res: PeResult, rva: int, names: List[str], total: int) -> int:
        """Append the function names of one lookup table; returns the running total."""
        width, flag = (8, 1 << 63) if res.bits == 64 else (4, 1 << 31)
        fmt = "<Q" if width == 8 else "<I"
        thunk = _rva_to_offset(res.sections, rva)
        while thunk is not None and thunk + width <= len(data) and total < _MAX_IMPORTS:
            value = struct.unpack_from(fmt, data, thunk)[0]
            if not value:
                break
            thunk += width
            total += 1
            if value & flag:
                names.append(f"#{value & 0xFFFF}")
                continue
            hint = _rva_to_offset(res.sections, value & 0x7FFFFFFF)
            names.append(_cstring(data, None if hint is None else hint + 2))
        return total

    # ------------------------------------------------------------------ overlay
    @staticmethod
    def _overlay(data: bytes, dirs: Sequence[Tuple[int, int]], res: PeResult,
                 file_size: Optional[int] = None,
                 cert_reader: Optional[Callable[[int], bytes]] = None) -> None:
        sig_off, sig_size = dirs[DIR_SECURITY] if len(dirs) > DIR_SECURITY else (0, 0)
        end = max((s.raw_pointer + s.raw_size for s in res.sections if s.raw_size), default=0)
        if res.truncated and file_size and cert_reader is not None:
            # the certificate ends the file, past what was read: check its header on disk
            header = cert_reader(sig_off) if sig_off and sig_off + 9 <= file_size else b""
            res.signature_present = _plausible_certificate_header(header, sig_off, sig_size,
                                                                  end, file_size)
        else:
            res.signature_present = _plausible_certificate(data, sig_off, sig_size, end)
        if not end or end >= len(data) or res.truncated:
            return
        overlay = data[end:]
        cert = b""
        if res.signature_present:                         # the certificate is not overlay
            cut = sig_off - end
            cert = overlay[cut:cut + sig_size]
            overlay = overlay[:cut] + overlay[cut + sig_size:]
        res.overlay_size = len(overlay)
        # M23: a program inside the certificate's bytes is still an appended program
        hidden = bool(cert) and _embedded_pe(cert)
        if not overlay and not hidden:
            return
        res.overlay_entropy = shannon_entropy(overlay[:_ENTROPY_SAMPLE]) if overlay else 0.0
        res.overlay_executable = (hidden or pe_header_offset(overlay[:4096]) is not None
                                  or _embedded_pe(overlay))
        if not overlay:
            return
        head = overlay[:4096]
        known = (any(m in head for m in _INSTALLER_MARKERS)
                 or any(m in data[:end] for m in _INSTALLER_NAMES))
        res.overlay_encrypted = (res.overlay_size >= OVERLAY_MIN_SIZE
                                 and res.overlay_entropy >= OVERLAY_ENTROPY and not known)

    # ------------------------------------------------------------- unpacking signs
    @staticmethod
    def _unpacking(data: bytes, pe: int, dirs: Sequence[Tuple[int, int]], res: PeResult) -> None:
        """Static signs of a program that unpacks itself (scored only with other evidence)."""
        signs = res.unpacking
        sections = res.sections
        ep = res.entry_point
        where = next((s for s in sections
                      if s.virtual_address <= ep < s.virtual_address
                      + max(s.virtual_size, s.raw_size)), None) if ep else None
        if ep and sections and where is None:
            signs.append("entry_outside_sections")
        if where is not None:
            res.entry_section = where.name
            if len(sections) > 1 and where is sections[-1]:
                signs.append("entry_in_last_section")
            if where.characteristics & SCN_MEM_WRITE:
                signs.append("entry_in_writable_section")
            if not where.executable:
                signs.append("entry_in_non_code_section")
            off = _rva_to_offset(sections, ep)
            head = data[off:off + 16] if off is not None else b""
            for name, pattern in STUB_PATTERNS:
                if len(head) >= len(pattern) and all(
                        p is None or head[i] == p for i, p in enumerate(pattern)):
                    signs.append(f"stub:{name}")
                    break
        for s in sections:
            if (s.raw_size == 0 and s.virtual_size >= VIRTUAL_ONLY_MIN
                    and s.characteristics & (SCN_MEM_WRITE | SCN_MEM_EXECUTE)):
                signs.append("virtual_only_section")
                break
        if len(dirs) > DIR_TLS and dirs[DIR_TLS][0]:
            signs.append("tls_callbacks")
        if res.header_checksum and not res.truncated:
            if pe_checksum(data, pe + 24 + 64) != res.header_checksum:
                signs.append("checksum_mismatch")

    # ------------------------------------------------------------------ strings
    @staticmethod
    def _strings(data: bytes, res: PeResult) -> None:
        blob = data[:_MAX_STRING_BYTES]
        low = blob.lower()
        if not any(a in low for a in _ANCHORS):
            return
        parts = [m.group().decode("ascii", "replace") for m in _ASCII.finditer(blob)]
        parts += [m.group().decode("utf-16-le", "replace") for m in _WIDE.finditer(blob)]
        text = "\n".join(parts).lower()
        for pat in _RECOVERY:
            m = pat.search(text)
            if m:
                res.recovery_inhibition.append(m.group()[:80])

    # ----------------------------------------------------------------- verdicts
    @staticmethod
    def _verdicts(res: PeResult) -> None:
        for s in res.sections:
            low = s.name.lower()
            if low in PACKER_SECTIONS and not res.packer:
                res.packer = PACKER_SECTIONS[low]
            if s.writable_executable:
                res.wx_sections.append(s.name)
            if (s.executable and s.raw_size >= _MIN_PACKED_SECTION
                    and s.entropy >= PACKED_ENTROPY):
                res.high_entropy_sections.append(s.name)
        if not res.packer and res.high_entropy_sections:
            res.packer = "unknown (near-random code section)"
        res.packed = bool(res.packer)

        shown = {n.lower(): n for v in res.imports.values() for n in v}   # original case
        names: Set[str] = set(shown)
        alloc, write, run = (sorted(names & g) for g in (_INJECT_ALLOC, _INJECT_WRITE,
                                                          _INJECT_EXEC))
        if alloc and write and run:
            res.injection = [shown[alloc[0]], shown[write[0]], shown[run[0]]]
        crypt, walk, writes = (sorted(names & g) for g in (_CRYPT_ENCRYPT, _FILE_WALK,
                                                            _FILE_WRITE))
        if crypt and walk and writes:
            res.ransom_chain = [shown[crypt[0]], shown[walk[0]], shown[writes[0]]]
        resolvers = names & _RUNTIME_RESOLVE
        res.runtime_imports_only = (bool(res.imports) and "getprocaddress" in resolvers
                                    and len(resolvers) >= 2 and res.import_count <= 6)
        res.overlay_encrypted_raw = res.overlay_encrypted
        _apply_signature(res)


def _apply_signature(res: PeResult) -> None:
    """Only a signature that vouches for the file switches off the unsigned
    ransomware-imports and encrypted-overlay checks (a program changed after
    signing gets them)."""
    vouched = res.signature_vouches
    res.ransomware_apis = [] if vouched else list(res.ransom_chain)
    res.overlay_encrypted = res.overlay_encrypted_raw and not vouched


# Unpacking signs that count toward the score when other evidence backs them.
# TLS callbacks and a stale header checksum are common in ordinary programs, so
# they stay in the report only.
WEAK_UNPACKING_SIGNS = frozenset({"tls_callbacks", "checksum_mismatch"})


def strong_unpacking_signs(signs: Sequence[str]) -> List[str]:
    return [s for s in signs if s not in WEAK_UNPACKING_SIGNS]


def pe_checksum(data: bytes, checksum_offset: int) -> int:
    """The optional-header checksum Windows computes (ImageHlp CheckSumMappedFile):
    16-bit one's-complement sum of the file, the checksum field read as zero,
    plus the file length."""
    import array
    import sys
    body = bytearray(data)
    body[checksum_offset:checksum_offset + 4] = b"\x00\x00\x00\x00"
    if len(body) % 2:
        body += b"\x00"
    words = array.array("H", bytes(body))
    if sys.byteorder == "big":
        words.byteswap()
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


UNPACKING_TEXT = {
    "entry_outside_sections": "entry point outside every section",
    "entry_in_last_section": "entry point in the last section",
    "entry_in_writable_section": "entry point in a writable section",
    "entry_in_non_code_section": "entry point in a section not marked as code",
    "virtual_only_section": "a section reserves memory but has no bytes on disk",
    "tls_callbacks": "TLS callbacks (code that runs before the entry point)",
    "checksum_mismatch": "header checksum does not match the file",
}


def unpacking_text(code: str) -> str:
    if code.startswith("stub:"):
        return f"entry-point code matches the {code[5:]} unpacking stub"
    return UNPACKING_TEXT.get(code, code)


def _rva_to_offset(sections: Sequence[Section], rva: int) -> Optional[int]:
    if not rva:
        return None
    for s in sections:
        span = max(s.virtual_size, s.raw_size)
        if s.virtual_address <= rva < s.virtual_address + span:
            off = rva - s.virtual_address + s.raw_pointer
            return off if off < s.raw_pointer + max(s.raw_size, 1) else None
    first = min((s.raw_pointer for s in sections if s.raw_size), default=0)
    return rva if first and rva < first else None      # inside the headers


def _cstring(data: bytes, off: Optional[int], limit: int = 256) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    raw = data[off:off + limit].split(b"\x00", 1)[0]
    return raw.decode("ascii") if _PRINTABLE.fullmatch(raw) else ""


# WIN_CERTIFICATE: dwLength, wRevision (1.0 or 2.0), wCertificateType (X.509,
# PKCS#7 signed data, reserved, TS stack), then the certificate (DER for PKCS#7).
_CERT_REVISIONS = (0x0100, 0x0200)
_CERT_TYPES = (1, 2, 3, 4)


def _plausible_certificate(data: bytes, offset: int, size: int, sections_end: int) -> bool:
    """M23: the security directory counts as an Authenticode signature only when it
    sits after the sections, ends the file (padded to 8 bytes) and starts with a
    plausible WIN_CERTIFICATE header. The signature itself is not verified."""
    return _plausible_certificate_header(data[offset:offset + 9] if offset else b"", offset,
                                         size, sections_end, len(data))


def _plausible_certificate_header(header: bytes, offset: int, size: int, sections_end: int,
                                  file_size: int) -> bool:
    """The M23 test on the 9 bytes at `offset` of a file of `file_size` bytes."""
    if not (offset and size >= 9 and offset >= sections_end
            and offset + size == file_size and len(header) == 9):
        return False
    length, revision, kind = struct.unpack_from("<IHH", header, 0)
    return (8 < length <= size and revision in _CERT_REVISIONS and kind in _CERT_TYPES
            and header[8] == 0x30)


def _read_at(path: PathLike, offset: int, count: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            return fh.read(count)
    except OSError:
        return b""


def _embedded_pe(overlay: bytes, window: int = 1024 * 1024, limit: int = 64) -> bool:
    """A complete PE header somewhere in the first megabyte of the overlay."""
    pos, seen = 0, 0
    chunk = overlay[:window]
    while seen < limit:
        pos = chunk.find(b"MZ", pos)
        if pos < 0:
            return False
        seen += 1
        if pe_header_offset(chunk[pos:pos + 4096]) is not None:
            return True
        pos += 2
    return False


def _summary(res: PeResult) -> str:
    if not res.is_pe:
        return res.detail
    bits = [f"{res.bits}-bit {res.machine} {res.kind}".strip() if res.bits
            else "PE file"]
    bits.append(f"{len(res.sections)} section(s), {res.import_count} import(s) "
                f"from {len(res.imports)} DLL(s)"
                + (f" ({len(res.delay_loaded)} delay-loaded)" if res.delay_loaded else ""))
    if res.packed:
        bits.append(f"packed ({res.packer})")
    if res.wx_sections:
        bits.append("writable+executable: " + ", ".join(res.wx_sections[:3]))
    if res.injection:
        bits.append("injection imports: " + " + ".join(res.injection))
    if res.ransomware_apis:
        bits.append("encrypt/walk/write imports: " + " + ".join(res.ransomware_apis))
    if res.runtime_imports_only:
        bits.append("imports resolved at run time")
    if res.recovery_inhibition:
        bits.append("deletes backups: " + res.recovery_inhibition[0])
    if res.overlay_executable:
        bits.append(f"a program is appended after the sections ({res.overlay_size} bytes)")
    elif res.overlay_encrypted:
        bits.append(f"near-random overlay of {res.overlay_size} bytes")
    if res.unpacking:
        bits.append("unpacking signs: " + ", ".join(unpacking_text(c) for c in res.unpacking[:4]))
    if res.malformed:
        bits.append("malformed: " + "; ".join(res.malformed[:2]))
    if res.authenticode:
        from .authenticode import AuthenticodeResult
        check = AuthenticodeResult(**{k: v for k, v in res.authenticode.items()})
        bits.append(check.summary)
    else:
        bits.append("Authenticode signature present (not verified)" if res.signature_present
                    else "unsigned")
    return "; ".join(bits) + "."
