"""
File-integrity heuristics: format/magic validation, disguised executables, and
encrypted-content detection (ransomware impact).

WHY THIS EXISTS
---------------
The other layers ask "is this document a *weapon*?" (macros, YARA, reputation).
This layer asks two questions they cannot answer:

1. **Is it really what its extension claims?**  A Windows executable or shortcut
   (`MZ`, `ELF`, Mach-O, `.lnk`, `#!` script) saved as `invoice.pdf` is a classic
   lure - the extension is chosen for the victim, the content for the attacker.

2. **Has it already been encrypted?**  Ransomware rewrites documents in place
   (sometimes only the first few KB - "intermittent encryption", used by LockBit
   3.0 and BlackCat for speed). An encrypted file loses its format signature
   (`%PDF-`, `PK\\x03\\x04`, `D0 CF 11 E0`, ...) and its bytes become
   statistically indistinguishable from random noise. Finding that is evidence of
   *impact* (MITRE ATT&CK T1486), not of a malicious payload - but it means
   ransomware already ran on this machine.

WHY NOT "HIGH ENTROPY = BAD"?
-----------------------------
Because .docx/.xlsx (ZIP-compressed) and most PDFs (Flate streams) are *already*
high-entropy. A naive entropy threshold flags almost every Office file. This
module only looks at randomness when the format signature is **missing**, and it
uses two statistics together:

* Shannon entropy, compared with the value expected for truly random data *of
  the same length* (short samples can never reach 8.0 bits/byte), and
* a chi-square test against a uniform byte distribution. Ciphertext stays
  uniform (chi-square ~255 at any size); many compressed streams are measurably
  less uniform, which removes a class of false positives.

Honest limit: a raw, headerless compressed stream of high-entropy input can be
as uniform as ciphertext. Legitimate compressed formats carry a signature
(ZIP, gzip, PNG, ...), which is why the randomness test only runs once the
expected signature is already missing. Thresholds were calibrated on random
vs. compressed samples; see `tests/test_file_integrity.py`.
"""

from __future__ import annotations

import math
import os
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

from engine.office_types import COMPOUND, ZIPPED

from . import partial_encryption
from .entropy import byte_counts, shannon_entropy

PathLike = Union[str, Path]

HEAD_BYTES = 64 * 1024            # sample used for format + randomness checks
# AppleDouble v2 (`._name` files from macOS tar, zip and Finder): magic + version
APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07\x00\x02\x00\x00"
APPLEDOUBLE_MAX = 1024 * 1024     # extended attributes are small; larger is not metadata
HEADER_BLOCK = 4 * 1024           # first block (catches intermittent encryption)
CHI_SQUARE_MAX_RANDOM = 400.0     # random data: mean 255, max ~350 in calibration
MIN_RANDOMNESS_SAMPLE = 1024      # below this, statistics are too noisy to judge

# Document extensions -> acceptable primary formats.
EXPECTED_FORMATS: Dict[str, Sequence[str]] = {".pdf": ("pdf",), ".rtf": ("rtf",),
                                              ".zip": ("zip",), ".7z": ("7z",), ".rar": ("rar",)}
EXPECTED_FORMATS.update({e: ("zip",) for e in ZIPPED})
EXPECTED_FORMATS.update({e: ("ole",) for e in (*COMPOUND, ".msg")})
# Images: an executable renamed photo.jpg is a disguise, a photo ransomware has
# encrypted loses its signature, and a payload can be appended after the image.
_IMAGES: Dict[str, Sequence[str]] = {".jpg": ("jpeg",), ".jpeg": ("jpeg",), ".png": ("png",),
                                     ".gif": ("gif",), ".bmp": ("bmp",), ".webp": ("webp",)}
EXPECTED_FORMATS.update(_IMAGES)
IMAGE_EXTENSIONS = frozenset(_IMAGES)
IMAGE_FORMATS = frozenset({"jpeg", "png", "gif", "bmp", "webp"})
# Formats that have no business sitting after the end of an image.
APPENDED_PAYLOAD_FORMATS = frozenset({"pe", "elf", "macho", "lnk", "script", "zip", "7z",
                                      "rar", "cab", "ole"})
MAX_IMAGE_SCAN = 64 * 1024 * 1024

# Other formats Office happily opens under these extensions - not suspicious on
# their own (e.g. many web apps export an HTML table as "statement.xls").
BENIGN_ALTERNATES: Dict[str, Sequence[str]] = {
    ".doc": ("rtf", "html", "mht", "xml", "text"),
    ".dot": ("rtf", "html", "mht", "xml", "text"),
    ".xls": ("html", "mht", "xml", "text"),
    ".xlt": ("html", "mht", "xml", "text"),
    ".xla": ("html", "mht", "xml", "text"),
    ".xlm": ("html", "mht", "xml", "text"),
    ".pot": ("text",),         # gettext gives its translation templates the same ending
}
# A password-protected .docx/.xlsx is stored as an OLE "EncryptedPackage".
BENIGN_ALTERNATES.update({e: ("ole",) for e in ZIPPED})
# A PNG saved as .jpg (and the like) is harmless: every viewer sniffs the format.
BENIGN_ALTERNATES.update({e: tuple(IMAGE_FORMATS) for e in _IMAGES})

DOCUMENT_EXTENSIONS = frozenset(EXPECTED_FORMATS) - {".zip", ".7z", ".rar"}
EXECUTABLE_FORMATS = {"pe": "Windows PE executable", "elf": "Linux ELF executable",
                      "macho": "macOS Mach-O executable", "lnk": "Windows shortcut (.lnk)",
                      "script": "shebang script"}

# Ransomware impact indicators used while walking folders.
RANSOM_EXTENSIONS = frozenset({
    ".locked", ".encrypted", ".crypt", ".crypted", ".crypto", ".cry", ".enc",
    ".lockbit", ".ryuk", ".conti", ".blackcat", ".akira", ".royal", ".basta",
    ".hive", ".clop", ".cl0p", ".phobos", ".dharma", ".wallet", ".wncry", ".wnry",
    ".wcry", ".locky", ".zepto", ".cerber", ".djvu", ".makop", ".medusa",
    ".rhysida", ".8base", ".lockfile", ".deadbolt", ".babuk", ".avos", ".nefilim",
})
_DHARMA_STYLE = re.compile(r"\.id[-_][a-z0-9]{6,}\.\[[^\]]+@[^\]]+\]", re.I)
# Ransom-note file names. L-E12: these used to be one regular expression,
#   ^(?:_readme\.txt | !+[^\\/]*read[_\-\s]?me[^\\/]*!+\.txt
#      | [^\\/]*(?:KEYWORDS)[^\\/]*\.(?:txt|html?|hta|rtf|url))$   (case-insensitive)
# which took quadratic time on a long name. The same names are matched in linear
# time from its parts (tests/test_ransom_note_name_linear.py checks the equivalence).
_NOTE_PLAIN = re.compile(r"(?i)_readme\.txt")
_NOTE_BANG_TAIL = re.compile(r"(?i)!\.txt")
_NOTE_READ_ME = re.compile(r"(?i)read[_\-\s]?me")
_NOTE_EXTENSION = re.compile(r"(?i)\.(?:txt|html?|hta|rtf|url)")
_NOTE_WORDS = re.compile(
    r"(?i)decrypt|ransom|unlock[_\-\s]?files"
    r"|(?:restore|recover)[_\-\s]?(?:my|your|all)?[_\-\s]?(?:files|data)"
    r"|how[_\-\s]?to[_\-\s]?(?:restore|recover|unlock|get[_\-\s]?back)"
    r"|files[_\-\s]?(?:are|were|have[_\-\s]?been)[_\-\s]?encrypted")


def _note_name(name: str) -> bool:
    """The whole of `name` is a ransom-note name (the old pattern with \\Z)."""
    if _NOTE_PLAIN.fullmatch(name):
        return True
    if "/" in name or "\\" in name:
        return False
    if (name.startswith("!") and len(name) >= 6 and _NOTE_BANG_TAIL.fullmatch(name, len(name) - 5)
            and _NOTE_READ_ME.search(name, 1, len(name) - 5)):
        return True
    dot = name.rfind(".")                    # no extension holds a dot: the last one
    return (dot >= 0 and _NOTE_EXTENSION.fullmatch(name, dot) is not None
            and _NOTE_WORDS.search(name, 0, dot) is not None)


class _RansomNoteName:
    """`RANSOM_NOTE_RE.search(name)`, as the callers used the old pattern."""

    @staticmethod
    def search(name: str) -> bool:
        # "$" also matched before one final newline
        return _note_name(name) or (name.endswith("\n") and _note_name(name[:-1]))


RANSOM_NOTE_RE = _RansomNoteName()


# ------------------------------------------------------------------ math

def chi_square_uniform(data: bytes) -> float:
    """Chi-square statistic of the byte histogram vs. a uniform distribution."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = byte_counts(data)
    expected = n / 256.0
    return sum((counts[i] - expected) ** 2 for i in range(256)) / expected


def random_entropy_threshold(n: int) -> float:
    """Lowest entropy we still accept as 'random' for an n-byte sample.

    Random data of finite length has expected entropy ~ 8 - 255/(2 n ln 2);
    its spread shrinks roughly as 17/n. We accept anything within five of
    those 'standard deviations' of the expectation (plus a small bias term).
    """
    expected = 8.0 - 255.0 / (2.0 * n * math.log(2))
    return expected - 0.012 - 5.0 * 17.0 / n


def looks_random(block: bytes) -> bool:
    """True if `block` is statistically indistinguishable from random bytes."""
    n = len(block)
    if n < MIN_RANDOMNESS_SAMPLE:
        return False
    return (shannon_entropy(block) >= random_entropy_threshold(n)
            and chi_square_uniform(block) <= CHI_SQUARE_MAX_RANDOM)


def looks_encrypted(head: bytes) -> bool:
    """Whole sample random, or its first 4 KiB random (intermittent encryption)."""
    return looks_random(head) or looks_random(head[:HEADER_BLOCK])


# --------------------------------------------------------------- formats
# Legitimate encrypted containers: their bytes are random by design, but each
# starts with a recognisable header. Headers can be forged, so detect_format()
# deliberately does NOT use these: a document whose signature is gone stays
# "unknown" (and can be flagged as encrypted) even if it starts with one. The
# ML layer uses them only when the file's extension agrees (VAULT_EXTENSIONS).
KDBX_MAGIC = (b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5",   # KeePass 2.x (.kdbx)
              b"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5")   # KeePass 1.x (.kdb)
AGE_MAGIC = b"age-encryption.org/v1\n"
LUKS_MAGIC = b"LUKS\xba\xbe"                        # LUKS1/LUKS2 encrypted volume
OPENSSL_SALTED = b"Salted__"                        # `openssl enc` output


# OpenPGP (RFC 4880, LibrePGP, RFC 9580) values an encrypted message can use.
_PGP_SYM = frozenset({1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13})     # IDEA .. Camellia-256
_PGP_HASH = frozenset({1, 2, 3, 8, 9, 10, 11, 12, 14})          # MD5 .. SHA3-512
_PGP_PK_ENCRYPT = frozenset({1, 2, 16, 18, 25, 26})             # RSA, Elgamal, ECDH, X25519, X448
_PGP_AEAD_IV = {1: 16, 2: 15, 3: 12}                            # EAX, OCB, GCM nonce sizes
_PGP_S2K_LEN = {0: 2, 1: 10, 3: 11}                             # simple, salted, iterated
_PGP_ARGON2 = 4                                                  # RFC 9580 only (v6), 20 bytes
_PGP_AFTER_ESK = frozenset({1, 3, 9, 18, 20})                   # more key packets, then data
# ECDH ephemeral points, MPI bit count: first byte: Curve25519 and X448 in
# native form, NIST P-256/384/521 and Brainpool P-256/384/512 uncompressed.
_PGP_ECDH_POINTS = {263: 0x40, 455: 0x40, 515: 0x04, 771: 0x04, 1027: 0x04, 1059: 0x04}


def _pgp_packet(head: bytes, off: int) -> Optional[Tuple[int, int, int]]:
    """(tag, body offset, body length) of the packet at `off`, or None. Partial
    and indeterminate lengths return length -1 (allowed only for data packets)."""
    if off >= len(head) or not head[off] & 0x80:
        return None
    b0 = head[off]
    if b0 & 0x40:                                   # new packet format
        if off + 1 >= len(head):
            return None
        tag, l1 = b0 & 0x3F, head[off + 1]
        if l1 < 192:
            return tag, off + 2, l1
        if l1 < 224:
            if off + 2 >= len(head):
                return None
            return tag, off + 3, ((l1 - 192) << 8) + head[off + 2] + 192
        if l1 == 255:
            if off + 5 >= len(head):
                return None
            return tag, off + 6, int.from_bytes(head[off + 2:off + 6], "big")
        return tag, off + 2, -1                     # partial body length
    tag, kind = (b0 >> 2) & 0x0F, b0 & 0x03         # old packet format
    if kind == 3:
        return tag, off + 1, -1                     # indeterminate length
    n = (1, 2, 4)[kind]
    if off + n >= len(head):
        return None
    return tag, off + 1 + n, int.from_bytes(head[off + 1:off + 1 + n], "big")


def _pgp_mpi(body: bytes, at: int, length: int) -> Optional[int]:
    """Byte size of a well-formed MPI at `at`: its bit count fits the packet and
    agrees with its first byte (checked when that byte is in the sample). None
    when malformed, -1 when the sample ends before its 2-byte bit count."""
    if at + 3 > length:
        return None
    if at + 2 > len(body):
        return -1
    bits = int.from_bytes(body[at:at + 2], "big")
    size = 2 + (bits + 7) // 8
    if not 1 <= bits <= 16384 or at + size > length:
        return None
    if at + 2 < len(body) and body[at + 2].bit_length() != (bits - 1) % 8 + 1:
        return None
    return size


def _pgp_s2k(body: bytes, at: int, argon2: bool) -> Optional[int]:
    """Size of a valid string-to-key specifier at `at`, or None."""
    if at >= len(body):
        return None
    kind = body[at]
    if kind == _PGP_ARGON2:
        return 20 if argon2 else None
    if kind not in _PGP_S2K_LEN or at + 1 >= len(body) or body[at + 1] not in _PGP_HASH:
        return None
    return _PGP_S2K_LEN[kind]


def _pgp_skesk(body: bytes, length: int) -> bool:
    """Symmetric-key encrypted session key packet (tag 3), versions 4, 5 and 6."""
    ver = body[0]
    if ver == 4:                                    # RFC 4880
        if body[1] not in _PGP_SYM:
            return False
        s2k = _pgp_s2k(body, 2, argon2=False)
        # optionally followed by an encrypted session key: algorithm + 8..32 bytes
        return s2k is not None and (length == 2 + s2k or 2 + s2k + 9 <= length <= 2 + s2k + 33)
    if ver == 5:                                    # LibrePGP (GnuPG 2.3+ AEAD)
        if len(body) < 4 or body[1] not in _PGP_SYM or body[2] not in _PGP_AEAD_IV:
            return False
        s2k = _pgp_s2k(body, 3, argon2=False)
        # IV, encrypted session key (8..32 bytes) and a 16-byte tag follow
        return s2k is not None and 3 + s2k + _PGP_AEAD_IV[body[2]] + 24 <= length <= 3 + s2k + _PGP_AEAD_IV[body[2]] + 48
    if ver == 6:                                    # RFC 9580
        if len(body) < 6 or body[2] not in _PGP_SYM or body[3] not in _PGP_AEAD_IV:
            return False
        s2k = _pgp_s2k(body, 5, argon2=True)
        iv = _PGP_AEAD_IV[body[3]]
        return (s2k is not None and body[4] == s2k and body[1] == 3 + s2k + iv
                and 2 + body[1] + 24 <= length <= 2 + body[1] + 48)
    return False


def _pgp_pkesk(body: bytes, length: int) -> bool:
    """Public-key encrypted session key packet (tag 1), versions 3 and 6."""
    ver = body[0]
    if ver == 3:                                    # key ID (8), algorithm, key material
        at = 10
        if len(body) <= at or body[9] not in _PGP_PK_ENCRYPT:
            return False
        algo = body[9]
    elif ver == 6:                                  # RFC 9580: [key version + fingerprint]
        n = body[1] if len(body) > 1 else -1
        if n not in (0, 21, 33) or (n and len(body) <= 2) or (n and body[2] != (4 if n == 21 else 6)):
            return False
        at = 2 + n + 1
        if len(body) < at or body[at - 1] not in _PGP_PK_ENCRYPT:
            return False
        algo = body[at - 1]
    else:
        return False
    if algo in (25, 26):                            # X25519 / X448: fixed-size point
        # then a 1-byte size and the AES-wrapped key (24, 32 or 40 bytes), which
        # v3 prefixes with the cleartext symmetric algorithm
        wrapped = {24, 32, 40} if ver == 6 else {25, 33, 41}
        point = 32 if algo == 25 else 56
        if length not in {at + point + 1 + n for n in wrapped}:
            return False
        return len(body) <= at + point or at + point + 1 + body[at + point] == length
    first = _pgp_mpi(body, at, length)
    if first is None:
        return False
    if first < 0:
        return True                                 # ran past the sample; what we saw holds
    if algo in (1, 2):                              # RSA: exactly one MPI
        return length == at + first
    if algo == 16:                                  # Elgamal: two MPIs, both modulo p,
        if abs(length - at - 2 * first) > 8:        # so about the same size
            return False
        second = _pgp_mpi(body, at + first, length)
        return second is not None and (second < 0 or length == at + first + second)
    # ECDH: an elliptic-curve point (native 0x40 or uncompressed 0x04 form),
    # then the AES-wrapped key with a 1-byte size
    bits = int.from_bytes(body[at:at + 2], "big")
    if bits not in _PGP_ECDH_POINTS or (at + 2 < len(body) and body[at + 2] != _PGP_ECDH_POINTS[bits]):
        return False
    if len(body) <= at + first:
        return length > at + first + 1
    return length == at + first + 1 + body[at + first]


def is_openpgp_message(head: bytes) -> bool:
    """A binary OpenPGP message: it starts with a public-key (tag 1) or
    symmetric-key (tag 3) encrypted session key packet whose fields hold: a valid
    version, a known algorithm, a well-formed string-to-key or key material, and
    a body length that matches them. When the whole first packet fits in `head`,
    the next packet must be another key packet or the encrypted data.

    Validating the structure (not just one byte) keeps a fake prefix from hiding
    ransomware output. Before 2026-12-13 only the tag and version were checked,
    and about 1 random buffer in 2,000 passed; now no random buffer passes in
    10 million (tests/test_encrypted_containers.py)."""
    pkt = _pgp_packet(head, 0)
    if pkt is None:
        return False
    tag, start, length = pkt
    if tag not in (1, 3) or length < 4:
        return False
    body = head[start:start + length]
    if not (_pgp_pkesk(body, length) if tag == 1 else _pgp_skesk(body, length)):
        return False
    nxt = start + length
    if nxt < len(head):                             # the next packet's tag is in its first byte
        b0 = head[nxt]
        return bool(b0 & 0x80) and (b0 & 0x3F if b0 & 0x40 else (b0 >> 2) & 0x0F) in _PGP_AFTER_ESK
    return True


VAULT_EXTENSIONS = {"kdbx": frozenset({".kdbx", ".kdb"}),
                    "pgp": frozenset({".gpg", ".pgp"}),
                    "age": frozenset({".age"}),
                    "luks": frozenset({".luks", ".img"}),
                    "openssl": frozenset({".enc"})}


def encrypted_container_format(head: bytes) -> str:
    """'kdbx' | 'pgp' | 'age' | 'luks' | 'openssl' for a known encrypted container,
    else ''."""
    if head.startswith(KDBX_MAGIC):
        return "kdbx"
    if head.startswith(LUKS_MAGIC):
        return "luks"
    if head.startswith(OPENSSL_SALTED) and len(head) >= 16:
        return "openssl"
    if head.startswith(AGE_MAGIC):
        return "age"
    if is_openpgp_message(head):
        return "pgp"
    return ""


def trusted_vault(head: bytes, extension: str) -> str:
    """The vault kind when BOTH the header and the extension say so, else ''."""
    kind = encrypted_container_format(head)
    return kind if kind and extension.lower() in VAULT_EXTENSIONS[kind] else ""


# A real interpreter line: "#!", an absolute path of ordinary path characters,
# optional printable arguments, then the end of the line, all within 256 bytes.
# Requiring the whole line to be printable and terminated keeps ciphertext that
# happens to start with "#!/" (about 1 in 16 million files) from being called a
# script, and therefore from becoming a "disguised executable".
_SHEBANG = re.compile(rb"#![ \t]*/[A-Za-z0-9_.+/-]+(?:[ \t][ -~]*)?\r?\n")
_SHEBANG_MAX = 256


class _Head(NamedTuple):
    raw: bytes
    stripped: bytes          # without a BOM / leading whitespace
    low: bytes               # first 512 stripped bytes, lower-cased


def _starts(*magics: bytes) -> Callable[[_Head], bool]:
    return lambda h: h.raw.startswith(magics)


def _is_bmp(h: _Head) -> bool:
    r = h.raw
    return (len(r) >= 18 and r[:2] == b"BM" and r[6:10] == b"\x00\x00\x00\x00"
            and int.from_bytes(r[14:18], "little") in (12, 40, 52, 56, 64, 108, 124))


def _is_gzip(h: _Head) -> bool:
    """The mark is two bytes long, and 1 in 65,536 encrypted files begins with them. A gzip file
    also names packing method 8, and the three upper flag bits are zero (RFC 1952)."""
    return h.raw.startswith(b"\x1f\x8b\x08") and h.raw[3:4] < b"\x20"


def _is_zlib(h: _Head) -> bool:
    r = h.raw
    return len(r) >= 2 and r[0] == 0x78 and r[1] in (0x01, 0x5E, 0x9C, 0xDA) and _inflates(r)


# Media containers (2026-12-15). Their bodies are compressed audio/video and
# read as random, so without these a copied clip looked like ransomware output
# to the runtime guard (#134's video-copy trace). Each test checks a structure,
# not just a magic number, so random bytes match far less often than 1 in 2**32.
_ISO_FIRST_BOXES = (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot")
_EBML_DOCTYPES = (b"webm", b"matroska")


def _is_isobmff(h: _Head) -> bool:
    """MP4, MOV, M4A, 3GP, HEIF/AVIF: a first box with a sane size and a known
    type; `ftyp` also needs a printable major brand."""
    r = h.raw
    if len(r) < 12:
        return False
    size, kind = int.from_bytes(r[:4], "big"), r[4:8]
    if kind not in _ISO_FIRST_BOXES or not (size == 1 or 8 <= size):
        return False
    if kind == b"ftyp":
        return 16 <= size <= 4096 and all(0x20 <= c < 0x7F for c in r[8:12])
    return True


def _is_ebml_media(h: _Head) -> bool:
    """WebM / Matroska: the EBML magic and a DocType element naming one of them
    in the header."""
    r = h.raw
    if not r.startswith(b"\x1a\x45\xdf\xa3"):
        return False
    window = r[4:80]
    i = window.find(b"\x42\x82")
    while i >= 0:
        if i + 2 < len(window) and window[i + 2] & 0x80:
            n = window[i + 2] & 0x7F
            if window[i + 3:i + 3 + n] in _EBML_DOCTYPES:
                return True
        i = window.find(b"\x42\x82", i + 1)
    return False


def _is_ogg(h: _Head) -> bool:
    """Ogg (Vorbis, Opus, Theora, FLAC in Ogg): version 0, beginning of stream."""
    r = h.raw
    return len(r) >= 27 and r[:5] == b"OggS\x00" and r[5] & 0x02 == 0x02


def _is_flac(h: _Head) -> bool:
    """Native FLAC: the magic, then a STREAMINFO block of 34 bytes."""
    r = h.raw
    return len(r) >= 8 and r[:4] == b"fLaC" and r[4] & 0x7F == 0 and r[5:8] == b"\x00\x00\x22"


def _is_id3(h: _Head) -> bool:
    """MP3 (and others) behind an ID3v2 tag: version 2 to 4, syncsafe size."""
    r = h.raw
    return (len(r) >= 10 and r[:3] == b"ID3" and 2 <= r[3] <= 4 and r[4] < 0xFF
            and all(c < 0x80 for c in r[6:10]))


def _mostly_printable(h: _Head) -> bool:
    sample = h.raw[:4096]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    if printable / max(1, len(sample)) > 0.95:
        return True
    # The byte ratio excludes ordinary accented text and every UTF-16 file.
    # Require strict decoding, a BOM for wide characters, actual words and
    # printable text. Never infer a text format from the filename alone.
    encoding = "utf-16" if sample.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = sample.decode(encoding)
    except UnicodeDecodeError:
        return False
    return (any(c.isalpha() for c in text)
            and all(c.isprintable() or c in "\r\n\t" for c in text))


_MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
          b"\xca\xfe\xba\xbe")
_HTML_STARTS = (b"<!doctype html", b"<html", b"<head", b"<body", b"<meta")

# (format, test) in priority order: the first test that passes names the format.
FORMAT_RULES: Tuple[Tuple[str, Callable[[_Head], bool]], ...] = (
    ("pe", lambda h: h.raw.startswith(b"MZ") and _has_pe_header(h.raw)),
    ("elf", _starts(b"\x7fELF")),
    ("macho", lambda h: h.raw[:4] in _MACHO),
    ("lnk", _starts(b"\x4c\x00\x00\x00\x01\x14\x02\x00")),
    ("appledouble", _starts(APPLEDOUBLE_MAGIC)),
    ("script", lambda h: bool(_SHEBANG.match(h.raw[:_SHEBANG_MAX]))),
    ("zip", _starts(b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    ("ole", _starts(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
    ("pdf", lambda h: b"%PDF-" in h.raw[:1024]),
    ("rtf", lambda h: h.stripped.startswith(b"{\\rt")),
    ("gzip", _is_gzip),
    ("bzip2", _starts(b"BZh")),
    ("xz", _starts(b"\xfd7zXZ\x00")),
    ("7z", _starts(b"7z\xbc\xaf\x27\x1c")),
    ("rar", _starts(b"Rar!\x1a\x07")),
    ("zstd", _starts(b"\x28\xb5\x2f\xfd")),
    ("cab", _starts(b"MSCF")),
    ("png", _starts(b"\x89PNG")),
    ("jpeg", _starts(b"\xff\xd8\xff")),
    ("gif", _starts(b"GIF87a", b"GIF89a")),
    ("webp", lambda h: h.raw[:4] == b"RIFF" and h.raw[8:12] == b"WEBP"),
    ("isobmff", _is_isobmff),
    ("matroska", _is_ebml_media),
    ("ogg", _is_ogg),
    ("flac", _is_flac),
    ("id3", _is_id3),
    ("riff-media", lambda h: h.raw[:4] == b"RIFF" and h.raw[8:12] in (b"WAVE", b"AVI ")),
    ("bmp", _is_bmp),
    ("zlib", _is_zlib),
    ("mht", lambda h: h.low.startswith(b"mime-version:")
     or b"content-type: multipart/related" in h.low),
    ("html", lambda h: h.low.startswith(_HTML_STARTS)),
    ("xml", lambda h: h.low.startswith(b"<?xml")),
    ("text", _mostly_printable),
)


def appledouble_metadata(data: bytes) -> bool:
    """True only for a well-formed AppleDouble v2 file that holds nothing but
    Finder info / extended attributes (entry 9) and an empty resource fork
    (entry 2), as macOS `tar` and Finder write for `._name`. Every entry lies
    after the header, they do not overlap, and they end exactly at the end of
    the data: no room for anything else."""
    if len(data) > APPLEDOUBLE_MAX or not data.startswith(APPLEDOUBLE_MAGIC) or len(data) < 26:
        return False
    count = struct.unpack(">H", data[24:26])[0]
    header = 26 + 12 * count
    if not 1 <= count <= 2 or len(data) < header:
        return False
    entries = sorted(struct.unpack(">III", data[26 + 12 * i:38 + 12 * i]) for i in range(count))
    if [e[0] for e in entries] not in ([9], [2, 9]):
        return False
    regions = sorted((off, off + ln) for eid, off, ln in entries if not (eid == 2 and ln == 0))
    if any(eid == 2 and ln for eid, off, ln in entries):
        return False                                # a real resource fork: not metadata only
    pos = header
    for start, end in regions:
        if start != pos:
            return False
        pos = end
    return pos == len(data) and all(header <= off <= len(data) for _, off, _ in entries)


def detect_format(head: bytes) -> str:
    """Identify a file's real format from its first bytes (see FORMAT_RULES)."""
    if not head:
        return "empty"
    stripped = head.lstrip(b"\xef\xbb\xbf\xff\xfe\xfe\xff \t\r\n")
    h = _Head(head, stripped, stripped[:512].lower())
    return next((name for name, test in FORMAT_RULES if test(h)), "unknown")


def appended_payload_format(tail: bytes) -> Optional[str]:
    """Format of an executable/archive found at, or shortly after, the start of `tail`."""
    window = tail[:4096]
    offsets = {0}
    for magic in (b"MZ", b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MSCF",
                  b"\x7fELF", b"\xd0\xcf\x11\xe0", b"#!"):
        start = 0
        while True:
            i = window.find(magic, start)
            if i < 0:
                break
            offsets.add(i)
            start = i + 1
    for off in sorted(offsets):
        fmt = detect_format(tail[off:off + 65536])
        if fmt in APPENDED_PAYLOAD_FORMATS:
            return fmt
    return None


def _png_end(data: bytes) -> Optional[int]:
    pos = 8
    while pos + 12 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        pos += 12 + length
        if ctype == b"IEND":
            return pos
    return None


def _jpeg_skip_scan(data: bytes, pos: int) -> Optional[int]:
    """Past the entropy-coded data after SOS: FF00 is stuffing, FFD0-D7 a restart."""
    n = len(data)
    while True:
        i = data.find(b"\xff", pos)
        if i < 0 or i + 1 >= n:
            return None
        nxt = data[i + 1]
        if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
            pos = i + 2
            continue
        return i


def _jpeg_end(data: bytes) -> Optional[int]:
    pos, n = 2, len(data)
    while pos + 2 <= n:
        if data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker == 0xFF:                        # fill byte
            pos += 1
        elif marker == 0xD9:                      # EOI
            return pos + 2
        elif marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
        elif pos + 4 > n:
            return None
        else:
            pos += 2 + int.from_bytes(data[pos + 2:pos + 4], "big")
            if marker == 0xDA:                    # SOS: skip entropy-coded data
                skipped = _jpeg_skip_scan(data, pos)
                if skipped is None:
                    return None
                pos = skipped
    return None


def _gif_end(data: bytes) -> Optional[int]:
    pos = 13
    flags = data[10]
    if flags & 0x80:
        pos += 3 * (2 << (flags & 7))
    while pos < len(data):
        block = data[pos]
        if block == 0x3B:
            return pos + 1
        if block == 0x21:                         # extension: label + sub-blocks
            pos += 2
        elif block == 0x2C:                       # image descriptor
            lflags = data[pos + 9]
            pos += 10
            if lflags & 0x80:
                pos += 3 * (2 << (lflags & 7))
            pos += 1                              # LZW minimum code size
        else:
            return None
        while pos < len(data) and data[pos]:
            pos += data[pos] + 1
        pos += 1
    return None


def _bmp_end(data: bytes) -> Optional[int]:
    end = int.from_bytes(data[2:6], "little")
    return end if 26 <= end <= len(data) else None


def _webp_end(data: bytes) -> Optional[int]:
    end = 8 + int.from_bytes(data[4:8], "little")
    return end + (end & 1) if end <= len(data) + 1 else None


_IMAGE_END: Dict[str, Callable[[bytes], Optional[int]]] = {
    "png": _png_end, "jpeg": _jpeg_end, "gif": _gif_end, "bmp": _bmp_end, "webp": _webp_end}


def image_end(data: bytes, fmt: str) -> Optional[int]:
    """Offset just past the image's own data, or None if it cannot be parsed."""
    parser = _IMAGE_END.get(fmt)
    if parser is None:
        return None
    try:
        return parser(data)
    except IndexError:
        return None


def _has_pe_header(h: bytes) -> bool:
    """MZ stub whose e_lfanew points at a real 'PE\\0\\0' signature."""
    if len(h) < 0x40:
        return False
    offset = int.from_bytes(h[0x3C:0x40], "little")
    return 0x40 <= offset <= len(h) - 4 and h[offset:offset + 4] == b"PE\x00\x00"


def _inflates(h: bytes) -> bool:
    """A real zlib stream decompresses; random bytes with a lucky header don't."""
    try:
        zlib.decompressobj().decompress(h[:4096])
        return True
    except zlib.error:
        return False


def ransom_indicator(file_name: str) -> Optional[str]:
    """Classify a file *name* seen during a folder walk (no content read)."""
    name = os.path.basename(file_name)
    if RANSOM_NOTE_RE.search(name):
        return "ransom_note"
    suffix = os.path.splitext(name)[1].lower()
    if suffix in RANSOM_EXTENSIONS or _DHARMA_STYLE.search(name):
        return "ransom_extension"
    return None


# ----------------------------------------------------------------- result
@dataclass
class IntegrityResult:
    available: bool = True
    extension: str = ""
    detected_format: str = ""
    expected_formats: List[str] = field(default_factory=list)
    magic_ok: Optional[bool] = None       # None = extension not checked
    disguised_executable: Optional[str] = None
    encrypted_likely: bool = False
    format_mismatch: bool = False
    apple_metadata: bool = False      # a `._name` AppleDouble file of Finder metadata
    appended_bytes: int = 0                 # bytes after the end of an image
    appended_payload: Optional[str] = None  # their format, when it is executable/archive
    header_entropy: float = 0.0     # first 4 KiB
    sample_entropy: float = 0.0     # first 64 KiB
    sample_chi_square: float = 0.0  # first 64 KiB
    notes: List[str] = field(default_factory=list)
    detail: str = ""

    def as_dict(self) -> Dict:
        return {
            "available": self.available,
            "extension": self.extension,
            "detected_format": self.detected_format,
            "expected_formats": self.expected_formats,
            "magic_ok": self.magic_ok,
            "disguised_executable": self.disguised_executable,
            "encrypted_likely": self.encrypted_likely,
            "format_mismatch": self.format_mismatch,
            "apple_metadata": self.apple_metadata,
            "appended_bytes": self.appended_bytes,
            "appended_payload": self.appended_payload,
            "header_entropy": round(self.header_entropy, 4),
            "sample_entropy": round(self.sample_entropy, 4),
            "sample_chi_square": round(self.sample_chi_square, 1),
            "notes": self.notes,
            "detail": self.detail,
        }


class FileIntegrityAnalyzer:
    """Runs the format / disguise / encryption checks on one file."""

    def analyze_file(self, file_path: PathLike, extension: Optional[str] = None,
                     name: Optional[str] = None) -> IntegrityResult:
        """`name`: the name the file is reported under (an archive member's own
        name, where `file_path` is where its bytes were put)."""
        path = Path(file_path)
        ext = (extension or path.suffix).lower()
        res = IntegrityResult(extension=ext)
        try:
            size = path.stat().st_size
            with path.open("rb") as fh:
                head = fh.read(HEAD_BYTES)
        except OSError as e:
            res.available = False
            res.detail = f"Integrity check skipped: {e}"
            return res

        res.detected_format = detect_format(head)
        res.header_entropy = shannon_entropy(head[:HEADER_BLOCK])
        res.sample_entropy = shannon_entropy(head)
        res.sample_chi_square = chi_square_uniform(head)
        expected = list(EXPECTED_FORMATS.get(ext, ()))
        res.expected_formats = expected

        if size == 0:
            res.notes.append("Empty file.")
            res.detail = "Empty file - nothing to check."
            return res

        fmt = res.detected_format
        if fmt == "appledouble" and self._apple_metadata(path, name, size):
            res.apple_metadata = True
            res.detail = "macOS AppleDouble metadata (Finder info and extended attributes)."
            return res
        if fmt in EXECUTABLE_FORMATS and ext in DOCUMENT_EXTENSIONS:
            res.disguised_executable = fmt
            res.magic_ok = False
            kind = "image" if ext in IMAGE_EXTENSIONS else "document"
            res.detail = (f"{EXECUTABLE_FORMATS[fmt]} disguised with a '{ext}' "
                          f"{kind} extension.")
            return res

        if not expected:
            if partial_encryption.whole_text_encrypted(ext, fmt, head, looks_encrypted):
                res.encrypted_likely = True
                res.detail = (f"A '{ext}' text file whose content is statistically random - "
                              f"consistent with ransomware encryption.")
                return res
            if self._partly_encrypted(path, fmt, ext, size, head, res):
                return res
            res.detail = f"Detected format: {fmt} (extension '{ext}' not validated)."
            return res

        if fmt in expected:
            res.magic_ok = True
            if fmt == "zip" and ext in ZIPPED and not self._is_ooxml(path):
                res.format_mismatch = True
                res.notes.append("ZIP archive without [Content_Types].xml - not a real "
                                 "Office document despite its extension.")
            if ext in IMAGE_EXTENSIONS:
                self._check_image_tail(path, fmt, size, res)
            if self._partly_encrypted(path, fmt, ext, size, head, res):
                return res
            res.detail = res.notes[-1] if res.notes else f"Format signature OK ({fmt})."
            return res

        res.magic_ok = False
        if fmt in BENIGN_ALTERNATES.get(ext, ()):
            if fmt == "ole" and ext in ZIPPED:
                res.notes.append("OLE container under an OOXML extension - usually a "
                                 "password-protected Office file (EncryptedPackage).")
            elif ext in IMAGE_EXTENSIONS:
                res.notes.append(f"{fmt.upper()} image saved as '{ext}' - harmless, viewers "
                                 f"detect the real format.")
                self._check_image_tail(path, fmt, size, res)
            elif ext == ".pot":
                res.notes.append("Text under '.pot' - a translation template (gettext).")
            else:
                res.notes.append(f"{fmt.upper()} content under '{ext}' - Office opens this "
                                 f"format natively (common for web exports).")
            if self._partly_encrypted(path, fmt, ext, size, head, res):
                return res
            res.detail = res.notes[-1]
            return res

        # Only an *unrecognisable* blob can be ciphertext; a gzip/PNG/... file under
        # a document extension is a mismatch, not encryption.
        if fmt == "unknown" and looks_encrypted(head):
            res.encrypted_likely = True
            partial = not looks_random(head) and looks_random(head[:HEADER_BLOCK])
            res.detail = ("Format signature missing and the first 4 KiB is random-looking "
                          "(partial/intermittent encryption)." if partial else
                          "Format signature missing and the content is statistically "
                          "random - consistent with ransomware encryption.")
            return res

        res.format_mismatch = True
        res.detail = (f"Content does not match its '{ext}' extension "
                      f"(expected {'/'.join(expected)}, found {fmt}).")
        return res

    @staticmethod
    def _partly_encrypted(path: Path, fmt: str, ext: str, size: int, head: bytes,
                          res: IntegrityResult) -> bool:
        """Header intact but sampled blocks further in are ciphertext (LockBit-style
        intermittent encryption); see detectors/partial_encryption.py."""
        reason = partial_encryption.check(path, fmt, ext, size, head, looks_random, image_end)
        if not reason:
            return False
        res.encrypted_likely = True
        res.notes.append(f"Partial/intermittent encryption: the {fmt.upper()} signature is "
                         f"intact but {reason}.")
        res.detail = res.notes[-1]
        return True

    @staticmethod
    def _apple_metadata(path: Path, name: Optional[str], size: int) -> bool:
        """Both the `._` name macOS gives it and a valid metadata-only layout."""
        if not os.path.basename(name or path.name).startswith("._") or size > APPLEDOUBLE_MAX:
            return False
        try:
            return appledouble_metadata(path.read_bytes())
        except OSError:
            return False

    @staticmethod
    def _check_image_tail(path: Path, fmt: str, size: int, res: IntegrityResult) -> None:
        """Data after the image's own end marker; flag it when it is a payload."""
        if size > MAX_IMAGE_SCAN:
            return
        try:
            data = path.read_bytes()
        except OSError:
            return
        end = image_end(data, fmt)
        if end is None or end >= len(data):
            return
        tail = data[end:]
        if not tail.strip(b"\x00"):
            return                                    # zero padding
        res.appended_bytes = len(tail)
        found = appended_payload_format(tail)
        if found:
            res.appended_payload = found
            res.notes.append(f"{found.upper()} data appended after the end of the {fmt.upper()} "
                             f"image ({len(tail):,} bytes) - a payload hidden in a picture.")
        else:
            res.notes.append(f"{len(tail):,} bytes after the end of the image (often camera "
                             f"or editor metadata; not scored).")

    @staticmethod
    def _is_ooxml(path: Path) -> bool:
        try:
            with zipfile.ZipFile(path) as zf:
                return "[Content_Types].xml" in zf.namelist()
        except Exception:
            return False
