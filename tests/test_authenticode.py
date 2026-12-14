"""detectors/authenticode.py, the PE layer's signature fields and unpacking signs.

The signed programs are built here: a NOP-only PE from tests/helpers.make_pe,
signed with a throwaway self-signed certificate made by `cryptography`, in the
exact Authenticode layout (PKCS#7 SignedData around SpcIndirectDataContent).
Nothing is executed."""

import datetime
import hashlib
import os
import platform
import struct
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from detectors import authenticode as A
from detectors.pe_analysis import PeAnalyzer, pe_checksum
from tests.helpers import SCN_CODE_RX, make_pe

OIDS = {"sha256": "2.16.840.1.101.3.4.2.1", "sha1": "1.3.14.3.2.26",
        "rsa": "1.2.840.113549.1.1.1", "ecdsa": "1.2.840.10045.4.3.2"}


# ------------------------------------------------------------------ a tiny DER writer
def der(tag, body):
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def seq(*parts):
    return der(0x30, b"".join(parts))


def oid(text):
    nums = [int(x) for x in text.split(".")]
    out = bytearray([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return der(0x06, bytes(out))


def integer(n):
    return der(0x02, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


NULL = b"\x05\x00"


def make_cert(key, cn="Aegis Test Signer", issuer_key=None, issuer_cn=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
            .sign(issuer_key or key, hashes.SHA256()))


def signature_block(file_digest, key, cert, digest="sha256", tamper_signature=False,
                    wrong_message_digest=False, timestamp=False):
    """bCertificate: ContentInfo(SignedData(SpcIndirectDataContent))."""
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq(der(0x03, b"\x00"))),
              seq(seq(oid(OIDS[digest]), NULL), der(0x04, file_digest)))
    spc_value = spc[2:] if spc[1] < 0x80 else spc[2 + (spc[1] & 0x7F):]
    content_digest = hashlib.sha256(spc_value).digest()
    if wrong_message_digest:
        content_digest = hashlib.sha256(b"other").digest()
    attrs = (seq(oid(A.OID_CONTENT_TYPE), der(0x31, oid(A.OID_SPC_INDIRECT_DATA)))
             + seq(oid(A.OID_MESSAGE_DIGEST), der(0x31, der(0x04, content_digest))))
    to_sign = der(0x31, attrs)
    if isinstance(key, rsa.RSAPrivateKey):
        sig = key.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())
        sig_alg = seq(oid(OIDS["rsa"]), NULL)
    else:
        sig = key.sign(to_sign, ec.ECDSA(hashes.SHA256()))
        sig_alg = seq(oid(OIDS["ecdsa"]))
    if tamper_signature:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    unsigned = b""
    if timestamp:
        unsigned = der(0xA1, seq(oid(A.OID_RFC3161_TIMESTAMP), der(0x31, seq())))
    signer = seq(integer(1), seq(cert.issuer.public_bytes(), integer(cert.serial_number)),
                 seq(oid(OIDS["sha256"]), NULL), der(0xA0, attrs), sig_alg,
                 der(0x04, sig), unsigned)
    signed_data = seq(integer(1), der(0x31, seq(oid(OIDS["sha256"]), NULL)),
                      seq(oid(A.OID_SPC_INDIRECT_DATA), der(0xA0, spc)),
                      der(0xA0, cert_der), der(0x31, signer))
    return seq(oid(A.OID_SIGNED_DATA), der(0xA0, signed_data))


def win_cert(block):
    cert = struct.pack("<IHH", 8 + len(block), 0x0200, 0x0002) + block
    return cert + b"\x00" * (-len(cert) % 8)


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def signed_pe(key, cert=None, overlay=b"", pe=None, **kw):
    """A PE signed over its real Authenticode hash. The hash ignores the
    certificate table and its directory entry, so a placeholder of any size
    gives the same digest as the final block. `pe` holds more make_pe arguments."""
    cert = cert or make_cert(key)
    pe = dict(pe or {})
    placeholder = make_pe(overlay=overlay, cert=win_cert(b"\x30\x00"), **pe)
    layout = A.pe_layout(placeholder)
    digest = A.authenticode_hash(lambda o, c: placeholder[o:o + c], len(placeholder), layout,
                                 kw.get("digest", "sha256"))
    return make_pe(overlay=overlay, cert=win_cert(signature_block(digest, key, cert, **kw)), **pe)


def ca_signed_pe(ca_key, overlay=b"", pe=None):
    """Signed by a leaf certificate that a (test) CA issued: not self-signed."""
    leaf = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(leaf, cn="Aegis Test Publisher", issuer_key=ca_key, issuer_cn="Aegis Test CA")
    return signed_pe(leaf, cert=cert, overlay=overlay, pe=pe)


def tamper(data):
    out = bytearray(data)
    out[A.pe_layout(bytes(out))[0] + 0x200] ^= 0xFF      # a byte of the code section
    return bytes(out)


def check(data):
    return A.check_bytes(data)


# ------------------------------------------------------------------ the checks
def test_a_correctly_signed_program_matches_but_is_not_called_trusted(rsa_key):
    r = check(signed_pe(rsa_key, timestamp=True))
    assert r.status == "signed" and r.digest_match and r.signer_signature_ok
    assert r.signer == "Aegis Test Signer" and r.self_signed and r.timestamped
    assert r.trust == "chain not checked on this platform"
    assert "self-signed" in r.summary and "not checked against a trust store" in r.summary


def test_ecdsa_signer(rsa_key):
    key = ec.generate_private_key(ec.SECP256R1())
    ca = make_cert(rsa_key, cn="Aegis Test CA")
    cert = make_cert(key, cn="Aegis EC Signer", issuer_key=rsa_key, issuer_cn="Aegis Test CA")
    r = check(signed_pe(key, cert=cert))
    assert r.status == "signed" and r.signer == "Aegis EC Signer"
    assert r.issuer == "Aegis Test CA" and not r.self_signed
    assert ca                                               # the CA itself is not needed


def test_a_program_changed_after_signing(rsa_key):
    data = bytearray(signed_pe(rsa_key))
    code = A.pe_layout(bytes(data))[0] + 0x200              # somewhere in the code section
    data[code] ^= 0xFF
    r = check(bytes(data))
    assert r.status == "digest_mismatch" and r.digest_match is False
    assert "changed after signing" in r.summary


def test_data_appended_after_the_signature_is_counted_and_breaks_the_digest(rsa_key):
    r = check(signed_pe(rsa_key) + b"PAYLOAD" * 100)
    assert r.data_after_signature == 700 and r.status == "digest_mismatch"


def test_a_forged_signature_block(rsa_key):
    assert check(signed_pe(rsa_key, tamper_signature=True)).status == "bad_signature"
    r = check(signed_pe(rsa_key, wrong_message_digest=True))
    assert r.status == "bad_signature" and "other content" in r.notes[0]
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # signed with one key, but carrying another key's certificate
    r = check(signed_pe(other, cert=make_cert(rsa_key)))
    assert r.status == "bad_signature"


def test_garbage_and_absent_signatures():
    assert check(make_pe()).status == "absent"
    garbage = make_pe(cert=win_cert(b"\x30\x03\x02\x01\x01"))
    r = check(garbage)
    assert r.status == "malformed" and r.digest_match is None
    huge = bytearray(make_pe(cert=win_cert(b"\x30\x00")))
    layout = A.pe_layout(bytes(huge))
    struct.pack_into("<I", huge, layout[1] + 4, 10 ** 9)    # size beyond the file
    assert check(bytes(huge)).status == "malformed"


def test_der_reader_limits():
    with pytest.raises(A.DerError):
        A.read_tlv(b"\x30\x85\x01\x02\x03\x04\x05", 0)      # 5-byte length
    with pytest.raises(A.DerError):
        A.read_tlv(b"\x30\x10\x00", 0)                       # runs past the data
    with pytest.raises(A.DerError):
        A.parse_signed_data(seq(oid("1.2.3.4"), der(0xA0, seq())))
    assert A.oid_text(oid(A.OID_SPC_INDIRECT_DATA)[2:]) == A.OID_SPC_INDIRECT_DATA


def test_check_file_reads_from_disk(tmp_path, rsa_key):
    p = tmp_path / "signed.exe"
    p.write_bytes(signed_pe(rsa_key))
    r = A.check_file(str(p), system="Linux")
    assert r.status == "signed" and r.trust == "chain not checked on this platform"
    assert A.check_file(str(tmp_path / "gone.exe")).status == "not_checked"


@pytest.mark.skipif(platform.system() != "Windows", reason="WinVerifyTrust is Windows only")
def test_windows_does_not_trust_a_self_signed_program(tmp_path, rsa_key):
    p = tmp_path / "selfsigned.exe"
    p.write_bytes(signed_pe(rsa_key))
    r = A.check_file(str(p))
    assert r.status == "untrusted" and r.trust != "trusted"


@pytest.mark.skipif(platform.system() != "Windows", reason="WinVerifyTrust is Windows only")
def test_windows_trusts_its_own_signed_python():
    """The CI's python.exe carries an embedded signature from the Python Software
    Foundation on Windows builds; when it does, every step must agree."""
    r = A.check_file(sys.executable)
    if r.status == "absent":
        pytest.skip("this python.exe is not signed")
    assert r.digest_match and r.signer_signature_ok
    assert r.status == "trusted", r.as_dict()


# ------------------------------------------------------------------ the PE layer
def test_pe_layer_reports_the_check(rsa_key, tmp_path):
    from detectors.scoring import ScoringMatrix
    from tests.test_pe_analysis import _signals
    data = signed_pe(rsa_key)
    p = tmp_path / "s.exe"
    p.write_bytes(data)
    r = PeAnalyzer().analyze_file(p)
    d = r.as_dict()
    assert d["authenticode"]["status"] in ("signed", "untrusted")
    assert d["signature_verified"] is False and r.signature_present
    assert "Authenticode signature matches the file" in r.detail
    # a plain program scores the same signed or not
    stub = PeAnalyzer().analyze_bytes(make_pe(cert=win_cert(b"\x30\x00")), check_signature=False)
    assert (ScoringMatrix().score({"pe": _signals(r)}).risk_score
            == ScoringMatrix().score({"pe": _signals(stub)}).risk_score)


def stub_section(code):
    return [(".text", b"\x90" * 0x400, SCN_CODE_RX), ("UPX1", code + b"\x90" * 0x200, 0xE0000020)]


def entry_at(data, rva):
    data = bytearray(data)
    opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
    struct.pack_into("<I", data, opt + 16, rva)
    return bytes(data)


def test_unpacking_signs():
    upx = bytes([0x60, 0xBE, 1, 2, 3, 4, 0x8D, 0xBE, 5, 6, 7, 8])
    data = entry_at(make_pe(sections=stub_section(upx)), 0x2000)
    r = PeAnalyzer().analyze_bytes(data)
    assert r.entry_section == "UPX1"
    assert {"entry_in_last_section", "entry_in_writable_section", "stub:UPX"} <= set(r.unpacking)
    assert "unpacking stub" in r.detail and "UPX" in r.detail
    clean = PeAnalyzer().analyze_bytes(entry_at(make_pe(), 0x1000))
    assert clean.unpacking == [] and clean.entry_section == ".text"
    assert "entry_outside_sections" in PeAnalyzer().analyze_bytes(
        entry_at(make_pe(), 0x90000)).unpacking


def test_unpacking_signs_do_not_change_the_score():
    from detectors.scoring import ScoringMatrix
    from tests.test_pe_analysis import _signals
    upx = bytes([0x60, 0xBE, 1, 2, 3, 4, 0x8D, 0xBE, 5, 6, 7, 8])
    signs = PeAnalyzer().analyze_bytes(entry_at(make_pe(sections=stub_section(upx)), 0x2000))
    plain = PeAnalyzer().analyze_bytes(entry_at(make_pe(sections=stub_section(b"\x90")), 0x1000))
    assert signs.unpacking and not plain.unpacking
    assert (ScoringMatrix().score({"pe": _signals(signs)}).risk_score
            == ScoringMatrix().score({"pe": _signals(plain)}).risk_score)


def test_virtual_only_section_and_tls():
    data = bytearray(make_pe(sections=[(".text", b"\x90" * 0x400, SCN_CODE_RX),
                                       (".bss", b"", 0xC0000080)]))
    table = struct.unpack_from("<I", data, 0x3C)[0] + 24 + 224
    struct.pack_into("<I", data, table + 40 + 8, 0x100000)    # .bss virtual size 1 MiB
    opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
    struct.pack_into("<II", data, opt + 96 + 9 * 8, 0x1000, 0x18)   # a TLS directory
    r = PeAnalyzer().analyze_bytes(bytes(data))
    assert "virtual_only_section" in r.unpacking and "tls_callbacks" in r.unpacking


def test_checksum():
    data = bytearray(make_pe())
    opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
    assert "checksum_mismatch" not in PeAnalyzer().analyze_bytes(bytes(data)).unpacking  # 0 = unset
    struct.pack_into("<I", data, opt + 64, pe_checksum(bytes(data), opt + 64))
    assert "checksum_mismatch" not in PeAnalyzer().analyze_bytes(bytes(data)).unpacking
    data[-1] ^= 0x55
    assert "checksum_mismatch" in PeAnalyzer().analyze_bytes(bytes(data)).unpacking


@pytest.mark.skipif(platform.system() != "Windows", reason="needs a real Windows program")
def test_checksum_matches_windows_on_a_real_program():
    """pe_checksum agrees with the linker on a Windows system file."""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "kernel32.dll")
    data = open(path, "rb").read()
    opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
    stored = struct.unpack_from("<I", data, opt + 64)[0]
    assert stored and pe_checksum(data, opt + 64) == stored


# ------------------------------------------------- what a signature may switch off
RANSOM = {"ADVAPI32.dll": ["CryptEncrypt"], "KERNEL32.dll": ["FindFirstFileW", "MoveFileExW"]}


def test_only_a_signature_that_holds_switches_off_the_unsigned_checks(rsa_key):
    analyze = PeAnalyzer().analyze_bytes
    good = analyze(ca_signed_pe(rsa_key, pe={"imports": RANSOM}))
    assert good.authenticode["status"] == "signed" and good.signature_vouches
    assert not good.ransomware_apis and good.signature_problem == ""
    changed = analyze(tamper(ca_signed_pe(rsa_key, pe={"imports": RANSOM})))
    assert changed.authenticode["status"] == "digest_mismatch" and not changed.signature_vouches
    assert changed.ransomware_apis == ["CryptEncrypt", "FindFirstFileW", "MoveFileExW"]
    assert changed.signature_problem == "signed, but the file was changed after signing"
    assert changed.as_dict()["signature_problem"] == changed.signature_problem
    assert "changed after signing" in changed.detail
    forged = analyze(signed_pe(rsa_key, tamper_signature=True, pe={"imports": RANSOM}))
    assert forged.ransomware_apis and "does not verify" in forged.signature_problem
    # self-signed: anyone can make one, so it vouches for nothing (not a "problem" either)
    own = analyze(signed_pe(rsa_key, pe={"imports": RANSOM}))
    assert own.authenticode["self_signed"] and not own.signature_vouches
    assert own.ransomware_apis and own.signature_problem == ""


def test_encrypted_overlay_is_judged_unless_the_signature_holds(rsa_key):
    import random
    blob = random.Random(5).randbytes(128 * 1024)
    analyze = PeAnalyzer().analyze_bytes
    good = analyze(ca_signed_pe(rsa_key, overlay=blob))
    assert good.signature_vouches and not good.overlay_encrypted
    changed = analyze(tamper(ca_signed_pe(rsa_key, overlay=blob)))
    assert changed.overlay_encrypted and changed.overlay_size == len(blob)


def test_windows_distrust_withdraws_the_signature(monkeypatch, rsa_key, tmp_path):
    p = tmp_path / "tool.exe"
    p.write_bytes(ca_signed_pe(rsa_key, pe={"imports": RANSOM}))
    real = A.check_file

    def untrusted(path, system=""):
        r = real(path, system="Linux")
        r.status = "untrusted"
        return r
    monkeypatch.setattr(A, "check_file", untrusted)
    r = PeAnalyzer().analyze_file(p)
    assert not r.signature_vouches and r.ransomware_apis
    assert r.signature_problem == "Windows does not trust the signature"


# ------------------------------------------------- unpacking signs in the score
def _unpacking_score(**kw):
    from detectors.scoring import ScoringMatrix
    from detectors.signals import PeSignal, Signals, YaraSignal
    yara = kw.pop("yara", False)
    s = Signals(pe=PeSignal(**kw), yara=YaraSignal(matched=True, top_severity="low",
                                                    rules=["r"]) if yara else None)
    out = ScoringMatrix().score(s)
    return [c for c in out.contributions if c.indicator == "pe_unpacking_corroborated"]


def test_unpacking_signs_count_only_with_independent_evidence():
    strong = ["entry_in_last_section", "virtual_only_section"]
    assert _unpacking_score(unpacking_signs=strong) == []                       # alone
    assert _unpacking_score(unpacking_signs=strong, packed=True, packer="UPX") == []
    assert _unpacking_score(unpacking_signs=["tls_callbacks", "checksum_mismatch"],
                            injection=["a", "b", "c"]) == []                    # weak signs
    hit = _unpacking_score(unpacking_signs=strong, injection=["a", "b", "c"])
    assert len(hit) == 1 and hit[0].points == 5.0 and "injection imports" in hit[0].detail
    assert _unpacking_score(unpacking_signs=strong, injection=["a", "b", "c"],
                            signature_present=True, signature_vouches=True) == []
    assert _unpacking_score(unpacking_signs=strong, signature_present=True,
                            signature_vouches=False,
                            signature_problem="signed, but the file was changed after signing")
    assert _unpacking_score(unpacking_signs=strong, yara=True)
    assert _unpacking_score(unpacking_signs=strong, overlay_executable=True)
