"""CR-8 and CR-10: scores that depend on context.

CR-8: the process-injection import chain alone stays Low (debuggers, security tools
and installers import it), but in an unsigned program that also hides its code
(packed, writable code, run-time imports, an appended program or encrypted data)
it is corroborated and reaches High. A signed program is not raised.

CR-10: a disc image with a program in it, attached to an e-mail (the loader route),
is Critical; on its own it scores like a ZIP, as installer images carry setup.exe."""

from email.message import EmailMessage

from tests.helpers import SCN_RWX, make_pe
from tests.test_archive_formats import iso_image
from tests.test_ocr_text_layers import _scanner
from tests.test_pe_analysis import win_certificate

K32 = "KERNEL32.dll"
NOP = b"\x90" * 0x400
INJ = {K32: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess"]}
UPX = (("UPX0", bytes(0x200), SCN_RWX), ("UPX1", NOP, SCN_RWX))


def _scan(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    r = _scanner(tmp_path).scan_file(str(tmp_path / name))
    return r["risk_score"], [c["indicator"] for c in r["score_breakdown"]["contributions"]]


def test_injection_alone_stays_low(tmp_path):
    score, indicators = _scan(tmp_path, "dbg.exe", make_pe(imports=INJ))
    assert score == 20 and indicators == ["pe_injection_imports"]


def test_unsigned_packed_injector_is_high(tmp_path):
    score, indicators = _scan(tmp_path, "x.exe", make_pe(sections=UPX, imports=INJ))
    assert "pe_injection_corroborated" in indicators and score >= 50


def test_unsigned_injector_with_writable_code_is_high(tmp_path):
    score, indicators = _scan(tmp_path, "y.exe", make_pe(sections=((".text", NOP, SCN_RWX),),
                                                         imports=INJ))
    assert "pe_injection_corroborated" in indicators and score >= 50


def test_a_signed_packed_injector_is_not_raised(tmp_path, monkeypatch):
    from detectors import authenticode
    from tests.test_authenticode import ca_signed_pe, rsa
    real = authenticode.check_file       # the test CA is not in the Windows trust store
    monkeypatch.setattr(authenticode, "check_file", lambda p, system="": real(p, system="Linux"))
    ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    score, indicators = _scan(tmp_path, "z.exe", ca_signed_pe(ca, pe={"sections": UPX,
                                                                       "imports": INJ}))
    assert "pe_injection_corroborated" not in indicators and score == 40


def test_a_fake_signature_does_not_hide_a_packed_injector(tmp_path):
    score, indicators = _scan(tmp_path, "z.exe", make_pe(sections=UPX, imports=INJ,
                                                         cert=win_certificate(b"c" * 300)))
    assert "pe_injection_corroborated" in indicators and score >= 50


def test_a_disc_image_with_a_program_in_a_mail_is_critical(tmp_path):
    iso_image(tmp_path / "invoice.iso", {"invoice.exe": make_pe(imports={K32: ["ExitProcess"]})})
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@vendor.example", "u@corp.example", "Documents"
    msg.set_content("See attached.")
    msg.add_attachment((tmp_path / "invoice.iso").read_bytes(), maintype="application",
                       subtype="octet-stream", filename="invoice.iso")
    score, indicators = _scan(tmp_path, "m.eml", msg.as_bytes())
    assert score >= 80 and "mail_risky_attachment" in indicators
    alone, _ = _scan(tmp_path, "setup.iso", (tmp_path / "invoice.iso").read_bytes())
    assert alone == 35
