"""
Authenticode checks for signed Windows programs, without running them.

Until now the PE layer only saw that a signature *directory* was present
(pe_analysis.py, M23). This module checks the signature itself, as far as each
platform allows, and says plainly how far it got:

1. **Digest** (every platform). The Authenticode hash of the file (every byte
   except the checksum field, the certificate-table entry and the certificate
   table itself) is computed and compared with the hash the signer signed. A
   mismatch means the program was changed after it was signed.
2. **Signer signature** (every platform, needs `cryptography`, a core
   dependency). The signer's certificate is found in the signature block and
   its public key checks the signature over the signed attributes, and the
   signed attributes' message digest is checked against the signed content.
   This proves the block was produced by whoever holds that certificate's key.
   It does NOT prove that anyone trusts that certificate.
3. **Trust** (Windows only). `WinVerifyTrust` with the generic Authenticode
   policy builds the chain to the Windows trust store. No user interface, no
   revocation check and no network fetch (cache-only URL retrieval), so a scan
   never waits on a certificate server. On Linux and macOS there is no
   Authenticode trust store; the report says "chain not checked on this
   platform" rather than guessing.

A self-signed signer certificate (issuer equals subject) is reported: a valid
signature from a certificate that vouches for itself proves nothing.

Everything is bounded: the signature block (MAX_SIGNATURE_BYTES), the bytes
hashed (MAX_HASH_BYTES; a larger file is "not checked (too large)") and the DER
nesting. A malformed block is a finding, never an exception.

The result is reported only (`pe_analysis.authenticode`); no score changes.
"""

from __future__ import annotations

import hashlib
import os
import platform
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_SIGNATURE_BYTES = 4 * 1024 * 1024
MAX_HASH_BYTES = 512 * 1024 * 1024
_CHUNK = 1024 * 1024
_MAX_DEPTH = 32

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_COUNTERSIGNATURE = "1.2.840.113549.1.9.6"
OID_RFC3161_TIMESTAMP = "1.3.6.1.4.1.311.3.3.1"
OID_NESTED_SIGNATURE = "1.3.6.1.4.1.311.2.4.1"
DIGESTS = {
    "1.2.840.113549.2.5": "md5", "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
WEAK_DIGESTS = frozenset({"md5"})


# ------------------------------------------------------------------ DER reading
class DerError(ValueError):
    pass


@dataclass
class Tlv:
    tag: int
    start: int          # offset of the tag byte
    body: int           # offset of the value
    end: int            # offset just past the value

    def value(self, data: bytes) -> bytes:
        return data[self.body:self.end]

    def raw(self, data: bytes) -> bytes:
        return data[self.start:self.end]


def read_tlv(data: bytes, pos: int, limit: Optional[int] = None) -> Tlv:
    """One DER element at `pos`. Only definite lengths (DER); single-byte tags."""
    limit = len(data) if limit is None else limit
    if pos + 2 > limit:
        raise DerError("truncated element")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tag")
    first = data[pos + 1]
    body = pos + 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or body + n > limit:
            raise DerError("bad length")
        length = int.from_bytes(data[body:body + n], "big")
        body += n
    end = body + length
    if end > limit:
        raise DerError("element runs past its parent")
    return Tlv(tag, pos, body, end)


def children(data: bytes, parent: Tlv) -> List[Tlv]:
    out, pos = [], parent.body
    while pos < parent.end:
        t = read_tlv(data, pos, parent.end)
        out.append(t)
        pos = t.end
        if len(out) > 10000:
            raise DerError("too many elements")
    return out


def oid_text(raw: bytes) -> str:
    if not raw:
        raise DerError("empty OID")
    parts: List[int] = []
    value = 0
    for b in raw:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    first = min(parts[0] // 40, 2)
    return ".".join(str(p) for p in [first, parts[0] - 40 * first, *parts[1:]])


def _expect(t: Tlv, tag: int, what: str) -> Tlv:
    if t.tag != tag:
        raise DerError(f"{what}: tag 0x{t.tag:02x}, expected 0x{tag:02x}")
    return t


def _oid(data: bytes, t: Tlv) -> str:
    return oid_text(_expect(t, 0x06, "OID").value(data))


# ------------------------------------------------------------------ the signature block
@dataclass
class SignedBlock:
    digest_algorithm: str = ""          # of the file hash the signer signed
    file_digest: bytes = b""
    content_bytes: bytes = b""          # SpcIndirectDataContent value, for the message digest
    certificates: List[bytes] = field(default_factory=list)
    signer_issuer: bytes = b""          # DER Name
    signer_serial: int = 0
    signer_digest_algorithm: str = ""
    signed_attributes: bytes = b""      # re-tagged as SET (0x31), as signed
    message_digest: bytes = b""
    signature_algorithm: str = ""
    signature: bytes = b""
    timestamped: bool = False
    nested_signatures: int = 0


def parse_signed_data(data: bytes) -> SignedBlock:
    """The Authenticode PKCS#7 SignedData in a WIN_CERTIFICATE's bCertificate."""
    out = SignedBlock()
    top = _expect(read_tlv(data, 0), 0x30, "ContentInfo")
    ci = children(data, top)
    if len(ci) < 2 or _oid(data, ci[0]) != OID_SIGNED_DATA:
        raise DerError("not PKCS#7 signed data")
    explicit = _expect(ci[1], 0xA0, "content")
    sd = _expect(children(data, explicit)[0], 0x30, "SignedData")
    parts = children(data, sd)
    if len(parts) < 4:
        raise DerError("SignedData too short")
    inner = _expect(parts[2], 0x30, "encapContentInfo")
    inner_parts = children(data, inner)
    if len(inner_parts) < 2 or _oid(data, inner_parts[0]) != OID_SPC_INDIRECT_DATA:
        raise DerError("signed content is not Authenticode indirect data")
    spc = _expect(children(data, _expect(inner_parts[1], 0xA0, "content"))[0], 0x30,
                  "SpcIndirectDataContent")
    out.content_bytes = spc.value(data)
    spc_parts = children(data, spc)
    if len(spc_parts) < 2:
        raise DerError("SpcIndirectDataContent too short")
    digest_info = children(data, _expect(spc_parts[1], 0x30, "DigestInfo"))
    alg = children(data, _expect(digest_info[0], 0x30, "AlgorithmIdentifier"))
    out.digest_algorithm = DIGESTS.get(_oid(data, alg[0]), _oid(data, alg[0]))
    out.file_digest = _expect(digest_info[1], 0x04, "digest").value(data)

    rest = parts[3:]
    if rest and rest[0].tag == 0xA0:                       # certificates [0] IMPLICIT
        out.certificates = [c.raw(data) for c in children(data, rest[0]) if c.tag == 0x30]
        rest = rest[1:]
    if rest and rest[0].tag == 0xA1:                       # crls
        rest = rest[1:]
    if not rest:
        raise DerError("no signerInfos")
    signers = children(data, _expect(rest[0], 0x31, "signerInfos"))
    if not signers:
        raise DerError("no signer")
    _signer(data, signers[0], out)
    return out


def _signer(data: bytes, signer: Tlv, out: SignedBlock) -> None:
    p = children(data, _expect(signer, 0x30, "SignerInfo"))
    if len(p) < 5:
        raise DerError("SignerInfo too short")
    ias = children(data, _expect(p[1], 0x30, "issuerAndSerialNumber"))
    out.signer_issuer = ias[0].raw(data)
    out.signer_serial = int.from_bytes(_expect(ias[1], 0x02, "serial").value(data), "big",
                                       signed=True)
    out.signer_digest_algorithm = DIGESTS.get(_oid(data, children(data, p[2])[0]), "?")
    i = 3
    if p[i].tag == 0xA0:
        attrs = p[i]
        value = attrs.value(data)
        out.signed_attributes = _set_header(len(value)) + value
        for a in children(data, attrs):
            ap = children(data, a)
            if len(ap) == 2 and _oid(data, ap[0]) == OID_MESSAGE_DIGEST:
                vals = children(data, ap[1])
                if vals:
                    out.message_digest = _expect(vals[0], 0x04, "messageDigest").value(data)
        i += 1
    if i + 1 >= len(p):
        raise DerError("SignerInfo has no signature")
    out.signature_algorithm = _oid(data, children(data, p[i])[0])
    out.signature = _expect(p[i + 1], 0x04, "signature").value(data)
    if i + 2 < len(p) and p[i + 2].tag == 0xA1:            # unsigned attributes
        for a in children(data, p[i + 2]):
            oid = _oid(data, children(data, a)[0])
            if oid in (OID_COUNTERSIGNATURE, OID_RFC3161_TIMESTAMP):
                out.timestamped = True
            elif oid == OID_NESTED_SIGNATURE:
                out.nested_signatures += len(children(data, children(data, a)[1]))


def _set_header(length: int) -> bytes:
    if length < 0x80:
        return bytes([0x31, length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x31, 0x80 | len(raw)]) + raw


# ------------------------------------------------------------------ the file hash
def pe_layout(header: bytes) -> Optional[Tuple[int, int, int, int]]:
    """(checksum offset, security-directory entry offset, certificate offset,
    certificate size) from the first bytes of a PE file, or None."""
    if len(header) < 0x40 or header[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", header, 0x3C)[0]
    if pe + 24 + 2 > len(header) or header[pe:pe + 4] != b"PE\x00\x00":
        return None
    opt = pe + 24
    magic = struct.unpack_from("<H", header, opt)[0]
    if magic not in (0x10B, 0x20B):
        return None
    dirs = opt + (112 if magic == 0x20B else 96)
    entry = dirs + 4 * 8
    if entry + 8 > len(header):
        return None
    cert_off, cert_size = struct.unpack_from("<II", header, entry)
    return opt + 64, entry, cert_off, cert_size


def authenticode_hash(read: Callable[[int, int], bytes], size: int, layout: Tuple[int, int, int, int],
                      algorithm: str) -> bytes:
    """The Authenticode digest. `read(offset, count)` returns file bytes."""
    checksum, entry, cert_off, cert_size = layout
    skip = sorted([(checksum, checksum + 4), (entry, entry + 8),
                   (cert_off, cert_off + cert_size)])
    h = hashlib.new(algorithm)
    pos = 0
    for a, b in skip + [(size, size)]:
        a, b = min(a, size), min(b, size)
        while pos < a:
            chunk = read(pos, min(_CHUNK, a - pos))
            if not chunk:
                raise OSError("file shorter than expected")
            h.update(chunk)
            pos += len(chunk)
        pos = max(pos, b)
    return h.digest()


# ------------------------------------------------------------------ the checks
@dataclass
class AuthenticodeResult:
    status: str = "absent"     # absent | malformed | not_checked | digest_mismatch |
    #                            bad_signature | signed | trusted | untrusted
    digest_algorithm: str = ""
    digest_match: Optional[bool] = None
    signer_signature_ok: Optional[bool] = None
    trust: str = ""            # Windows verdict, or "chain not checked on this platform"
    signer: str = ""
    issuer: str = ""
    self_signed: bool = False
    timestamped: bool = False
    nested_signatures: int = 0
    data_after_signature: int = 0
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {"status": self.status, "digest_algorithm": self.digest_algorithm,
                "digest_match": self.digest_match,
                "signer_signature_ok": self.signer_signature_ok, "trust": self.trust,
                "signer": self.signer, "issuer": self.issuer, "self_signed": self.self_signed,
                "timestamped": self.timestamped, "nested_signatures": self.nested_signatures,
                "data_after_signature": self.data_after_signature, "notes": self.notes}

    @property
    def summary(self) -> str:
        texts = {
            "absent": "no Authenticode signature",
            "malformed": "Authenticode signature unreadable",
            "not_checked": "Authenticode signature present (not checked)",
            "digest_mismatch": "Authenticode signature does NOT match the file "
                               "(changed after signing)",
            "bad_signature": "Authenticode signature block fails its own check",
            "signed": "Authenticode signature matches the file; signer not checked "
                      "against a trust store",
            "trusted": "Authenticode signature verified by Windows",
            "untrusted": "Authenticode signature matches the file but Windows does not "
                         "trust it",
        }
        out = texts.get(self.status, self.status)
        if self.signer and self.status in ("signed", "trusted", "untrusted"):
            out += f" (signer: {self.signer})"
        if self.self_signed:
            out += "; self-signed certificate"
        return out


def check_file(path: str, system: str = "") -> AuthenticodeResult:
    """Check the Authenticode signature of the PE file at `path`. Never raises."""
    res = AuthenticodeResult()
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            def read(off: int, count: int) -> bytes:
                fh.seek(off)
                return fh.read(count)
            _check(read, size, res)
    except OSError as e:
        res.status, res.notes = "not_checked", [f"could not read the file ({type(e).__name__})"]
        return res
    system = system or platform.system()
    if res.status == "signed":
        if system == "Windows":
            res.trust, trusted = win_verify_trust(path)
            res.status = "trusted" if trusted else "untrusted"
        else:
            res.trust = "chain not checked on this platform"
    return res


def check_bytes(data: bytes) -> AuthenticodeResult:
    """The digest and signer checks on a whole file held in memory (no trust)."""
    res = AuthenticodeResult()
    _check(lambda off, count: data[off:off + count], len(data), res)
    if res.status == "signed":
        res.trust = "chain not checked on this platform"
    return res


def _check(read: Callable[[int, int], bytes], size: int, res: AuthenticodeResult) -> None:
    layout = pe_layout(read(0, 4096))
    if layout is None or not layout[2] or not layout[3]:
        return
    _checksum, _entry, cert_off, cert_size = layout
    if cert_off + cert_size > size or cert_size < 8:
        res.status, res.notes = "malformed", ["certificate table runs past the end of the file"]
        return
    if cert_size > MAX_SIGNATURE_BYTES:
        res.status, res.notes = "not_checked", ["signature block too large"]
        return
    res.data_after_signature = size - (cert_off + cert_size)
    blob = read(cert_off, cert_size)
    length, _revision, ctype = struct.unpack_from("<IHH", blob, 0)
    if ctype != 2 or length < 8 or length > cert_size:
        res.status, res.notes = "malformed", [f"certificate type {ctype} is not PKCS#7"]
        return
    try:
        block = parse_signed_data(blob[8:length])
    except (DerError, IndexError, struct.error) as e:
        res.status, res.notes = "malformed", [f"signature block: {e}"]
        return
    res.digest_algorithm = block.digest_algorithm
    res.timestamped, res.nested_signatures = block.timestamped, block.nested_signatures
    if block.digest_algorithm not in hashlib.algorithms_available:
        res.status, res.notes = "not_checked", [f"digest {block.digest_algorithm}"]
        return
    if size > MAX_HASH_BYTES:
        res.status, res.notes = "not_checked", ["file too large to hash"]
        return
    computed = authenticode_hash(read, size, layout, block.digest_algorithm)
    res.digest_match = computed == block.file_digest
    if block.digest_algorithm in WEAK_DIGESTS:
        res.notes.append(f"weak digest ({block.digest_algorithm})")
    if not res.digest_match:
        res.status = "digest_mismatch"
        return
    res.signer_signature_ok, why = _verify_signer(block, res)
    if why:
        res.notes.append(why)
    res.status = "signed" if res.signer_signature_ok else "bad_signature"


def _verify_signer(block: SignedBlock, res: AuthenticodeResult) -> Tuple[bool, str]:
    """The signer's certificate signed these attributes, and they name this content."""
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    except ImportError:                                     # pragma: no cover - core dependency
        return False, "cryptography is not installed"
    signer = None
    for der in block.certificates[:64]:
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        if (cert.serial_number == block.signer_serial
                and cert.issuer.public_bytes() == block.signer_issuer):
            signer = cert
            break
    if signer is None:
        return False, "the signer's certificate is not in the signature"
    res.signer = _common_name(signer.subject)
    res.issuer = _common_name(signer.issuer)
    res.self_signed = signer.subject == signer.issuer
    algorithm = block.signer_digest_algorithm
    if algorithm not in ("sha1", "sha256", "sha384", "sha512", "md5"):
        return False, f"signer digest {algorithm}"
    if not block.signed_attributes or not block.message_digest:
        return False, "no signed attributes"
    content = hashlib.new(algorithm, block.content_bytes).digest()
    if content != block.message_digest:
        return False, "signed attributes name other content"
    # the signer chose the algorithm; checking an old SHA-1 signature is reading, not using it
    chosen: Any = getattr(hashes, algorithm.upper())()
    key = signer.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(block.signature, block.signed_attributes, padding.PKCS1v15(), chosen)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(block.signature, block.signed_attributes, ec.ECDSA(chosen))
        else:
            return False, f"signer key type {type(key).__name__}"
    except InvalidSignature:
        return False, "the signature does not verify with the signer's key"
    except (ValueError, TypeError) as e:
        return False, f"signature check failed ({type(e).__name__})"
    return True, ""


def _common_name(name: Any) -> str:
    from cryptography.x509.oid import NameOID
    try:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME) or \
            name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        text = str(attrs[0].value) if attrs else name.rfc4514_string()
    except Exception:
        return ""
    return "".join(ch for ch in text if ch.isprintable())[:120]


# ------------------------------------------------------------------ Windows trust
TRUST_RESULTS = {
    0: "trusted",
    0x800B0100: "no signature",
    0x80096010: "digest does not match",
    0x800B0109: "root certificate not trusted",
    0x800B0101: "certificate expired",
    0x800B010A: "certificate chain incomplete",
    0x800B010C: "certificate revoked",
    0x800B0111: "explicitly distrusted",
    0x800B0004: "not trusted by policy",
    0x80092026: "blocked by security settings",
    0x800B0003: "unknown file form",
    0x80096019: "basic-constraints check failed",
    0x80096001: "system error during the check",
}


def win_verify_trust(path: str) -> Tuple[str, bool]:  # pragma: no cover - Windows only
    """WinVerifyTrust, generic Authenticode policy, no UI, no revocation, no
    network. Returns (text, trusted)."""
    import ctypes
    from ctypes import wintypes

    class Guid(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class FileInfo(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

    class TrustData(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD),
                    ("dwUnionChoice", wintypes.DWORD), ("pFile", ctypes.POINTER(FileInfo)),
                    ("dwStateAction", wintypes.DWORD), ("hWVTStateData", wintypes.HANDLE),
                    ("pwszURLReference", wintypes.LPCWSTR), ("dwProvFlags", wintypes.DWORD),
                    ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", ctypes.c_void_p)]

    action = Guid(0x00AAC56B, 0xCD44, 0x11D0,
                  (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    info = FileInfo(ctypes.sizeof(FileInfo), os.path.abspath(path), None, None)
    data = TrustData()
    data.cbStruct = ctypes.sizeof(TrustData)
    data.dwUIChoice = 2                  # WTD_UI_NONE
    data.fdwRevocationChecks = 0         # WTD_REVOKE_NONE
    data.dwUnionChoice = 1               # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(info)
    data.dwStateAction = 1               # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x1000 | 0x10     # cache-only URL retrieval, no revocation
    wintrust = getattr(ctypes, "WinDLL")("wintrust", use_last_error=True)  # noqa: B009 - Windows only
    fn = wintrust.WinVerifyTrust
    fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(Guid), ctypes.c_void_p]
    fn.restype = ctypes.c_long
    no_window = wintypes.HANDLE(-1)      # INVALID_HANDLE_VALUE: never show UI
    try:
        code = fn(no_window, ctypes.byref(action), ctypes.byref(data)) & 0xFFFFFFFF
    finally:
        data.dwStateAction = 2           # WTD_STATEACTION_CLOSE
        fn(no_window, ctypes.byref(action), ctypes.byref(data))
    return TRUST_RESULTS.get(code, f"not trusted (0x{code:08X})"), code == 0
