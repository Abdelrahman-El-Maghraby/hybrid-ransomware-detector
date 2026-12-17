"""SIEM export (core/siem.py): ECS JSON and CEF over RFC 5424 syslog, framed by
octet counting (RFC 5425), on TCP or TLS, as a third channel of the outbox.

The collectors are real sockets on 127.0.0.1 (TLS with throwaway certificates
made here with `cryptography`); nothing leaves this machine."""

from __future__ import annotations

import datetime
import json
import re
import socket
import ssl
import threading

import pytest

from core import outbox as OB
from core import siem as S
from engine.validation import validate_config

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

SHA = "ab" * 32
RESULT = {"file_path": "/home/u/Downloads/inv=1|x.docm", "file_name": "inv=1|x.docm",
          "sha256_hash": SHA, "scan_time": "2026-12-14T10:00:00", "verdict": "High",
          "risk_score": 81, "engine_version": "4.9.0", "schema_version": 1,
          "score_breakdown": {"contributions": [
              {"indicator": "vba_autoexec", "points": 30},
              {"indicator": "archive_member:ole_macro", "points": 20}]}}


def webhook_payload(**extra):
    return dict(OB.verdict_alert(dict(RESULT, **extra))["webhook"])


# ------------------------------------------------------------------ collectors
def read_frames(conn, wanted=1):
    """Octet-counted frames ("LEN SP MSG") from one connection."""
    data, frames = b"", []
    conn.settimeout(5)
    while len(frames) < wanted:
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
        while b" " in data:
            length, _, rest = data.partition(b" ")
            if not length.isdigit() or len(rest) < int(length):
                break
            frames.append(rest[:int(length)])
            data = rest[int(length):]
    return frames


class Collector:
    def __init__(self, tls_ctx=None):
        self.frames, self.peers = [], []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.tls_ctx = tls_ctx
        self.errors = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.tls_ctx is not None:
                    conn = self.tls_ctx.wrap_socket(conn, server_side=True)
                    self.peers.append(conn.getpeercert())
                self.frames += read_frames(conn)
            except (OSError, ssl.SSLError) as e:
                self.errors.append(e)
            finally:
                conn.close()

    def wait(self, n=1):
        import time
        end = time.time() + 5
        while len(self.frames) < n and time.time() < end:
            time.sleep(0.02)
        return self.frames

    def close(self):
        self.sock.close()


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _cert(key, issuer_key, issuer, cn, ca=False, eku=None, names=()):
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(subject)
         .issuer_name(issuer.subject if issuer is not None else subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             issuer_key.public_key()), critical=False)
         .add_extension(x509.KeyUsage(
             digital_signature=not ca, content_commitment=False, key_encipherment=False,
             data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
             encipher_only=False, decipher_only=False), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
                            critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def _write(path, obj):
    if hasattr(obj, "private_bytes"):
        path.write_bytes(obj.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    else:
        path.write_bytes(obj.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("siem-pki")
    ca_key = _key()
    ca = _cert(ca_key, ca_key, None, "SIEM test CA", ca=True)
    srv_key = _key()
    srv = _cert(srv_key, ca_key, ca, "localhost", eku=ExtendedKeyUsageOID.SERVER_AUTH,
                names=("localhost",))
    cli_key = _key()
    cli = _cert(cli_key, ca_key, ca, "agent-01", eku=ExtendedKeyUsageOID.CLIENT_AUTH)
    other_key = _key()
    other = _cert(other_key, other_key, None, "other CA", ca=True)
    return {"ca": _write(d / "ca.pem", ca), "other_ca": _write(d / "other.pem", other),
            "srv": (_write(d / "srv.pem", srv), _write(d / "srv.key", srv_key)),
            "cli": (_write(d / "cli.pem", cli), _write(d / "cli.key", cli_key))}


def server_ctx(pki, client_ca=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki["srv"][0]), str(pki["srv"][1]))
    if client_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(str(client_ca))
    return ctx


def syslog_parts(frame: bytes):
    m = re.match(rb"<(\d+)>1 (\S+) (\S+) aegis-sentinel - alert - \xef\xbb\xbf(.*)\Z", frame, re.S)
    assert m, frame[:120]
    return int(m.group(1)), m.group(2).decode(), m.group(3).decode(), m.group(4).decode("utf-8")


# ------------------------------------------------------------------ formats
def test_ecs_document_for_a_verdict():
    doc = S.to_ecs(webhook_payload(), host="pc1")
    assert doc["ecs"]["version"] == S.ECS_VERSION
    assert doc["event"]["kind"] == "alert" and doc["event"]["category"] == ["malware"]
    assert doc["event"]["risk_score"] == 81 and doc["event"]["severity"] == 73
    assert doc["file"] == {"path": RESULT["file_path"], "name": "inv=1|x.docm",
                           "hash": {"sha256": SHA}}
    assert doc["host"]["hostname"] == "pc1" and doc["observer"]["version"] == "4.9.0"
    assert doc["aegis"]["verdict"] == "High"
    assert doc["@timestamp"].startswith("2026-12-14T10:00:00.000")
    assert len(doc["event"]["id"]) == 32
    json.dumps(doc, allow_nan=False)


def test_ecs_for_a_canary_trip_and_a_notice():
    class Finding:
        def __init__(self, p, s):
            self.path, self.status = p, s

    class Report:
        findings = [Finding("/home/u/Documents/.aegis_canary.docx", "modified")]
        checked_at = "2026-12-14 10:05:00"

        def summary(self):
            return "1 canary modified"
    canary = S.to_ecs(OB.canary_alert(Report())["webhook"], host="pc1")
    assert canary["event"]["kind"] == "alert" and canary["aegis"]["kind"] == "canary"
    assert canary["aegis"]["canary"][0]["status"] == "modified"
    assert canary["event"]["severity"] == 99
    notice = S.to_ecs({"kind": "scan_failed", "detection": False, "verdict": "Clean",
                       "file_path": "/x", "gaps": [{"member_path": "a", "reason": "timeout"}]})
    assert notice["event"]["kind"] == "event" and notice["aegis"]["gaps"][0]["reason"] == "timeout"


def test_cef_line_escapes_header_and_extension():
    line = S.to_cef(webhook_payload(engine_version="4.9|x"), host="pc1")
    assert line.startswith("CEF:0|Aegis Sentinel|Aegis Sentinel|4.9\\|x|aegis-verdict|"
                           "verdict: High|8|")
    assert "filePath=/home/u/Downloads/inv\\=1|x.docm" in line
    assert f"fileHash={SHA}" in line and "cn1=81" in line and "cs1=High" in line
    assert "cs2=vba_autoexec,archive_member:ole_macro" in line
    nasty = S.to_cef({"kind": "verdict", "verdict": "Low",
                      "file_path": "C:\\a\nb=c", "alert_id": "id"}, host="h")
    assert "filePath=C:\\\\a\\nb\\=c" in nasty and "\n" not in nasty


def test_syslog_frame_counts_octets_and_sets_priority():
    frame = S.syslog_frame("héllo", "Critical", 16, "pc 1\x00", now=0)
    length, _, rest = frame.partition(b" ")
    assert int(length) == len(rest)
    pri, stamp, host, msg = syslog_parts(rest)
    assert pri == 16 * 8 + 2 and stamp == "1970-01-01T00:00:00.000+00:00"
    assert host == "pc1" and msg == "héllo"
    with pytest.raises(S.SiemError):
        S.syslog_frame("x" * (S.MAX_MESSAGE_BYTES + 1), "Low", 16, "h")


@pytest.mark.parametrize("url", ["udp://h", "tls://h", "https://h:6514", "tls://u:p@h:1",
                                 "tcp://h:1/path", "tls://:6514", "tcp://h:99999"])
def test_bad_urls(url):
    with pytest.raises(S.SiemError):
        S.parse_url(url)


def test_good_urls():
    assert S.parse_url("tls://siem.example.org:6514") == ("tls", "siem.example.org", 6514)
    assert S.parse_url("TCP://127.0.0.1:5514/") == ("tcp", "127.0.0.1", 5514)
    assert S.parse_url("udp://siem.example.org:514") == ("udp", "siem.example.org", 514)


# ------------------------------------------------------------------ transport
def test_tcp_delivery_in_both_formats():
    col = Collector()
    try:
        for fmt in ("ecs", "cef"):
            cfg = {"siem_url": f"tcp://127.0.0.1:{col.port}", "siem_format": fmt,
                   "siem_syslog_facility": "local4"}
            S.sender(cfg)(webhook_payload())
        frames = col.wait(2)
        assert len(frames) == 2
        pri, _, _, msg = syslog_parts(frames[0])
        assert pri == 20 * 8 + 3                                  # local4, error (High)
        assert json.loads(msg)["file"]["hash"]["sha256"] == SHA
        assert syslog_parts(frames[1])[3].startswith("CEF:0|Aegis Sentinel|")
    finally:
        col.close()


def test_tls_delivery_verified_and_with_a_client_certificate(pki):
    col = Collector(server_ctx(pki))
    try:
        cfg = {"siem_url": f"tls://localhost:{col.port}", "siem_ca_file": str(pki["ca"])}
        S.sender(cfg)(webhook_payload())
        assert json.loads(syslog_parts(col.wait(1)[0])[3])["aegis"]["verdict"] == "High"
    finally:
        col.close()
    mtls = Collector(server_ctx(pki, client_ca=pki["ca"]))
    try:
        cfg = {"siem_url": f"tls://localhost:{mtls.port}", "siem_ca_file": str(pki["ca"]),
               "siem_client_cert": str(pki["cli"][0]), "siem_client_key": str(pki["cli"][1])}
        S.sender(cfg)(webhook_payload())
        assert len(mtls.wait(1)) == 1
        assert dict(x[0] for x in mtls.peers[0]["subject"])["commonName"] == "agent-01"
    finally:
        mtls.close()


def test_tls_refuses_an_unknown_ca_and_a_wrong_name(pki):
    col = Collector(server_ctx(pki))
    try:
        with pytest.raises(S.SiemError, match="unreachable"):
            S.sender({"siem_url": f"tls://localhost:{col.port}",
                      "siem_ca_file": str(pki["other_ca"])})(webhook_payload())
        with pytest.raises(S.SiemError):
            S.sender({"siem_url": f"tls://127.0.0.1:{col.port}",      # not the cert's name
                      "siem_ca_file": str(pki["ca"])})(webhook_payload())
        assert col.frames == []
    finally:
        col.close()


def test_udp_delivery_sends_one_unframed_message_per_datagram():
    """RFC 5426: over UDP each datagram holds exactly one syslog message, with
    no octet count in front of it."""
    col = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    col.bind(("127.0.0.1", 0))
    col.settimeout(5)
    try:
        port = col.getsockname()[1]
        for fmt in ("ecs", "cef"):
            S.sender({"siem_url": f"udp://127.0.0.1:{port}", "siem_format": fmt,
                      "siem_syslog_facility": "local4"})(webhook_payload())
        got = [col.recvfrom(65535)[0] for _ in range(2)]
    finally:
        col.close()
    assert all(d.startswith(b"<") for d in got)
    pri, _, _, msg = syslog_parts(got[0])
    assert pri == 20 * 8 + 3                                      # local4, error (High)
    assert json.loads(msg)["file"]["hash"]["sha256"] == SHA
    assert syslog_parts(got[1])[3].startswith("CEF:0|Aegis Sentinel|")


def test_udp_refuses_a_message_too_large_for_one_datagram():
    with pytest.raises(S.SiemError, match="too large"):
        S.send(b"<134>1 " + b"x" * 70000, {"siem_url": "udp://127.0.0.1:9"})


def test_a_closed_port_is_an_error_naming_the_host_only():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(S.SiemError) as e:
        S.sender({"siem_url": f"tcp://127.0.0.1:{port}"})(webhook_payload())
    assert f"127.0.0.1:{port}" in str(e.value)


# ------------------------------------------------------------------ outbox
def test_outbox_channel_and_minimum_verdict():
    cfg = {"siem_url": "tcp://127.0.0.1:1", "siem_min_verdict": "High"}
    high = OB.verdict_alert(RESULT)
    low = OB.verdict_alert(dict(RESULT, verdict="Low", sha256_hash="cd" * 32))
    assert "siem" in OB.channels_for(high, cfg, False)
    assert "siem" not in OB.channels_for(low, cfg, False)
    assert "siem" not in OB.channels_for(high, {}, False)
    assert OB.channels_for(high, {"siem_url": "tcp://127.0.0.1:1"}, False) == ["siem"]
    notice = {"kind": "scan_failed", "verdict": "Clean"}
    assert OB.channels_for(notice, cfg, False) == ["siem"]
    assert OB.senders_for({})["siem"] is None


def test_outbox_keeps_a_siem_alert_until_the_collector_is_up(tmp_path):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    cfg = {"siem_url": f"tcp://127.0.0.1:{port}", "outbox_dir": str(tmp_path / "outbox")}
    counts = OB.queue_and_send(OB.results_alerts([RESULT]), cfg)
    assert counts["sent"] == 0 and counts["retry"] >= 1
    pending = list((tmp_path / "outbox" / "pending").glob("*.json"))
    assert len(pending) == 1
    entry = json.loads(pending[0].read_text())
    assert entry["siem"]["sha256"] == SHA and "unreachable" in entry["channels"]["siem"]["error"]
    col = Collector()
    try:
        cfg["siem_url"] = f"tcp://127.0.0.1:{col.port}"
        entry["channels"]["siem"]["next"] = 0
        pending[0].write_text(json.dumps(entry))
        assert OB.flush_pending(cfg)["sent"] == 1
        assert len(col.wait(1)) == 1
        assert not list((tmp_path / "outbox" / "pending").glob("*.json"))
        assert OB.queue_and_send(OB.results_alerts([RESULT]), cfg)["sent"] == 0   # once only
    finally:
        col.close()


# ------------------------------------------------------------------ validation
def test_validation(tmp_path):
    def check(**cfg):
        return validate_config(cfg)
    errors, warnings = check(siem_url="udp://h")
    assert any("SIEM_URL" in e for e in errors)
    errors, warnings = check(siem_url="udp://siem.example.org:514")
    assert not errors and any("udp" in w and "unencrypted" in w for w in warnings)
    errors, warnings = check(siem_url="udp://127.0.0.1:514")
    assert not errors and any("not confirmed" in w for w in warnings)
    errors, warnings = check(siem_url="tcp://siem.example.org:514")
    assert not errors and any("plain tcp" in w for w in warnings)
    errors, warnings = check(siem_url="tls://siem.example.org:6514", siem_format="leef")
    assert any("SIEM_FORMAT" in e for e in errors)
    errors, _ = check(siem_url="tls://siem.example.org:6514",
                      siem_ca_file=str(tmp_path / "none.pem"), siem_client_key="k.pem")
    assert any("SIEM_CA_FILE" in e for e in errors)
    assert any("SIEM_CLIENT_KEY" in e for e in errors)
    errors, warnings = check(siem_url="tls://siem.example.org:6514", siem_format="cef",
                             siem_min_verdict="Low", siem_syslog_facility="local7")
    assert not errors and not [w for w in warnings if "SIEM" in w]


def test_scan_results_reach_the_siem_with_no_webhook_or_email(tmp_path):
    from core.outputs import deliver
    col = Collector()
    try:
        cfg = {"siem_url": f"tcp://127.0.0.1:{col.port}", "outbox_dir": str(tmp_path / "ob")}
        out = deliver([RESULT, dict(RESULT, verdict="Clean", sha256_hash="ef" * 32)], cfg)
        assert out["alerts_undelivered"] == 0
        frames = col.wait(1)
        assert len(frames) == 1                                    # the Clean one is not sent
        assert json.loads(syslog_parts(frames[0])[3])["file"]["hash"]["sha256"] == SHA
    finally:
        col.close()
