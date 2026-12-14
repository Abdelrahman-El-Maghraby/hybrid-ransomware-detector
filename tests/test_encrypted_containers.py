"""Legitimate encrypted files (KeePass, GPG, age) are random by design; they
must not be reported as ransomware output, while a forged header must not hide
real ransomware output: the ML layer trusts a header only when the extension
agrees, and the file-integrity layer never trusts it for a document."""

import os
import random

import pytest

import RansomwareScanner as RS
from detectors.file_integrity import (
    detect_format,
    encrypted_container_format,
    is_openpgp_message,
    trusted_vault,
)
from detectors.ml_classifier import MLClassifier, extract_features
from tests.test_scanner_integration import _config, _indicators

KDBX4 = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00"
KDB1 = b"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5"
# Real GnuPG 2.4 output (throwaway test keys and passphrase): the session-key
# packet that starts the message and the next packet's tag byte. The rest of a
# real message is random-looking, as _random_file() makes it.
# RSA-2048 (tag 1 v3): real first 16 bytes, the rest of the 2,042-bit MPI (random,
# as in a real message), then the encrypted-data packet's tag byte.
_MPI_REST = random.Random(1).randbytes(255)
PGP_PKESK_OLD = bytes.fromhex("85010c03a3aa1c6625bae2c30107fa03") + _MPI_REST + b"\xd2"
# Elgamal-2048: real first 16 bytes, then two 2,047-bit MPIs in the same shape.
PGP_PKESK_ELG = (bytes.fromhex("85020e03443fc79b2de3fdfa1007ff58") + _MPI_REST
                 + b"\x07\xff\x58" + _MPI_REST + b"\xd2")
PGP_PKESK_X25519 = bytes.fromhex(                                     # ECDH cv25519, whole packet
    "845e03ac25400259ef465412010740e8a1d5e60e2058a1d2fa560db10f18d8edcbcbc74f4b0a23918e"
    "807d1774c279307272e7b6fc04864418c1787ace7aa1b85b64650d86b2f6921988f91882857fb9e5e3"
    "ecc97fcff3fb77332e4ec429d676d4")                                 # + SEIPD/AEAD tag byte
PGP_PKESK_P256 = bytes.fromhex(                                       # ECDH NIST P-256
    "847e03f6048c6c29bd535112020304e65945a5254694e3af5d9093c1d6def17c9bba97570a56061d04"
    "c71b33a2d7dea01bd753cc1349b0d071beb9ae16d59018ca82d835800025ae4a8516b4ea7c7c30c4a2"
    "40b60f7a890fec1bb385c8b6671534c6086869f615f7c9bc39cd9d589fb15dfe1ffa9e914e09c27506"
    "39cb7296e8d4")
PGP_SKESK_OLD = bytes.fromhex("8c0d0409030aa9f637a0018216faffd2")    # gpg -c: AES-256, iterated S2K
PGP_SKESK_SIMPLE = bytes.fromhex("8c040409000ad2")                   # --s2k-mode 0
PGP_SKESK_V5 = bytes.fromhex(                                         # --force-ocb (LibrePGP v5)
    "8c4d050902030aa284cc3ce3af74d4ff82ba41b3042e14217f6470d19b1128d10724cd15008d439d0f"
    "419082e106faf3b76d2352dc2e92e3b34c7d2d4949172781390e7066652151d8b766fe5a6d05d4")
# The same v4 key packet in the new packet format (other OpenPGP programs use it).
PGP_SKESK_NEW = b"\xc3" + PGP_SKESK_OLD[1:]
PGP_PKESK_NEW = b"\xc1\xc0\x4c" + PGP_PKESK_OLD[3:]                # 268-byte body, 2-octet length
# RFC 9580 v6 packets, built field by field from the RFC (GnuPG 2.4 cannot make them):
# SKESK v6: AES-256, OCB, iterated S2K (11 bytes), 15-byte nonce, 32-byte key, 16-byte tag.
PGP_SKESK_V6 = (b"\xc3\x4f\x06\x1d\x09\x02\x0b\x03\x0a" + b"\x5a" * 8 + b"\xff"
                + b"\x33" * (15 + 32 + 16) + b"\xd2")
# SKESK v6 with Argon2 (S2K type 4, 20 bytes), EAX (16-byte nonce).
PGP_SKESK_V6_ARGON2 = (b"\xc3\x59\x06\x27\x09\x01\x14\x04" + b"\x5a" * 16 + b"\x01\x04\x15"
                       + b"\x33" * (16 + 32 + 16) + b"\xd2")
# PKESK v6 to a v4 key: size 21, key version 4, fingerprint, X25519, point, wrapped key.
PGP_PKESK_V6 = (b"\xc1\x61\x06\x15\x04" + b"\x44" * 20 + b"\x19" + b"\x55" * 32 + b"\x28"
                + b"\x66" * 40 + b"\xd2")
AGE = b"age-encryption.org/v1\n-> X25519 abc\nxyz\n--- def\n"


def _random_file(path, header=b"", size=200_000):
    path.write_bytes(header + os.urandom(size))
    return path


REAL_PGP = [PGP_PKESK_OLD, PGP_PKESK_ELG, PGP_PKESK_X25519, PGP_PKESK_P256, PGP_SKESK_OLD,
            PGP_SKESK_SIMPLE, PGP_SKESK_V5, PGP_SKESK_NEW, PGP_PKESK_NEW, PGP_SKESK_V6,
            PGP_SKESK_V6_ARGON2, PGP_PKESK_V6]


@pytest.mark.parametrize("header,kind", [
    (KDBX4, "kdbx"), (KDB1, "kdbx"), (AGE, "age"), *((h, "pgp") for h in REAL_PGP),
])
def test_known_encrypted_headers(header, kind):
    head = header + os.urandom(64)
    assert encrypted_container_format(head) == kind
    # The integrity layer never takes a header's word for it.
    assert detect_format(head) == "unknown"


@pytest.mark.parametrize("fake", [
    b"\x85\x01\x0c\x09",       # PKESK tag, impossible version 9
    b"\x8c\x0d\x01",           # SKESK tag, impossible version 1
    b"\xc1",                   # truncated
    b"\x99\x01\x0c\x04",       # public-key packet (tag 6), not an encrypted message
])
def test_one_byte_lookalikes_are_not_trusted(fake):
    assert not is_openpgp_message(fake + b"\x00" * 3)


@pytest.mark.parametrize("header", REAL_PGP)
def test_real_message_headers_pass_however_much_is_read(header):
    # trusted_vault() reads 64 bytes, the runtime guard and recovery 64 KiB.
    tail = os.urandom(70_000)
    for n in (16, 64, 4096, 65536):
        if n >= len(header):
            assert is_openpgp_message((header + tail)[:n]), n


@pytest.mark.parametrize("fake", [
    PGP_PKESK_OLD[:12] + b"\x11" + PGP_PKESK_OLD[13:],        # unknown public-key algorithm 17
    PGP_PKESK_OLD[:13] + b"\x08" + PGP_PKESK_OLD[14:],        # RSA bit count too big for the packet
    PGP_PKESK_OLD[:15] + b"\x83",                             # MPI's first byte disagrees with its bit count
    PGP_PKESK_OLD[:-1] + b"\xcb",                             # next packet is literal data, not encrypted
    PGP_PKESK_X25519[:-1] + b"\x0b",                          # next packet is a literal-data packet
    PGP_SKESK_OLD[:3] + b"\x05" + PGP_SKESK_OLD[4:],          # unknown symmetric algorithm 5
    PGP_SKESK_OLD[:4] + b"\x02" + PGP_SKESK_OLD[5:],          # S2K type 2 does not exist
    PGP_SKESK_OLD[:5] + b"\x05" + PGP_SKESK_OLD[6:],          # unknown hash 5
    b"\x8c\x0e" + PGP_SKESK_OLD[2:],                          # body one byte longer than its fields
    PGP_SKESK_V6[:3] + b"\x1e" + PGP_SKESK_V6[4:],            # v6 field count that does not add up
])
def test_structural_lookalikes_are_not_trusted(fake):
    assert not is_openpgp_message(fake + os.urandom(64))


def test_random_bytes_do_not_pass_for_a_pgp_message():
    # Before 2026-12-13 about 1 random buffer in 2,600 passed (tag and version
    # only). Seeded, so the test is stable: 400,000 buffers hold 42 whose new-format
    # header the old check accepted; the new check accepts none of the 400,000.
    rng = random.Random(20261213)
    old_style = 0
    for _ in range(400_000):
        head = rng.randbytes(64)
        b0 = head[0]
        if b0 & 0xC0 == 0xC0 and b0 & 0x3F in (1, 3) and head[2] in (3, 4, 5, 6):
            old_style += 1
        assert not is_openpgp_message(head), head[:16].hex()
    assert old_style > 30


@pytest.mark.parametrize("name,header", [
    ("Passwords.kdbx", KDBX4), ("backup.tar.gpg", PGP_PKESK_OLD),
    ("notes.txt.age", AGE), ("secret.asc.gpg", PGP_SKESK_NEW),
])
def test_ml_rule_engine_leaves_vaults_alone(tmp_path, name, header):
    p = _random_file(tmp_path / name, header)
    f = extract_features(p)
    assert f["known_compressed_format"] == 1 and f["entropy_full"] > 7.9
    r = MLClassifier().classify(p)
    assert r.label == "benign" and r.indicators == []


def test_random_bytes_with_a_fake_header_are_still_flagged(tmp_path):
    p = _random_file(tmp_path / "invoice.docx.locked", b"\x85\x01\x0c\x09")
    assert MLClassifier().classify(p).label == "suspicious"


@pytest.mark.parametrize("name,header", [
    ("invoice.docx.locked", KDBX4),       # real KeePass header, ransomware extension
    ("report.pdf.enc", PGP_PKESK_OLD),
    ("Passwords.dat", KDBX4),
])
def test_header_without_matching_extension_is_not_trusted(tmp_path, name, header):
    p = _random_file(tmp_path / name, header)
    assert trusted_vault(p.read_bytes()[:64], p.suffix) == ""
    assert MLClassifier().classify(p).label == "suspicious"


def test_scanner_reports_a_vault_as_clean(tmp_path):
    s = RS.RansomwareScanner(_config(tmp_path, file_extensions=[".kdbx"]))
    p = _random_file(tmp_path / "scan" / "Passwords.kdbx", KDBX4)
    r = s.scan_file(str(p))
    assert r["verdict"] == "Clean", r["score_breakdown"]


def test_forged_header_on_an_encrypted_document_does_not_lower_the_score(tmp_path):
    # Ransomware that keeps "budget.xlsx" and writes a KeePass/GPG header first
    # must still be reported as encrypted content, not as a mere mismatch.
    s = RS.RansomwareScanner(_config(tmp_path))
    for i, header in enumerate((KDBX4, PGP_PKESK_OLD, AGE)):
        p = _random_file(tmp_path / "scan" / f"budget{i}.xlsx", header)
        r = s.scan_file(str(p))
        assert "encrypted_content" in _indicators(r) and r["verdict"] in ("High", "Critical")
