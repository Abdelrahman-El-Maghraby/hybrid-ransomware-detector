"""4.8 GUI integration (F2) without a display: saving alert, cloud and monitoring
settings (validated first; secrets only in the keyring), the test e-mail and
test upload, the delivery status, and the quarantine key backup (F3)."""

from types import SimpleNamespace

import pytest

pytest.importorskip("customtkinter")

from aegis_gui import integration as GI
from core.mailer import MailError
from tests.test_scanner_integration import _config

SECRET = "GUI-SMTP-secret-31f"


class Keyring:
    def __init__(self):
        self.saved = {}

    def __call__(self, name, value):
        self.saved[name] = value


def _env_writer():
    written = {}
    return written, lambda path, name, value: written.__setitem__(name, value)


def test_valid_settings_are_saved_secrets_only_to_the_keyring(tmp_path, caplog):
    cfg = _config(tmp_path)
    ring = Keyring()
    written, set_key = _env_writer()
    errors, _ = GI.apply_settings(cfg, {"SMTP_HOST": "smtp.example.org", "SMTP_PORT": "587",
                                        "SMTP_SECURITY": "starttls",
                                        "ALERT_EMAIL_FROM": "aegis@example.org",
                                        "ALERT_EMAIL_TO": "soc@example.org"},
                                  {"SMTP_PASSWORD": SECRET}, tmp_path / ".env", store=ring,
                                  set_key=set_key)
    assert errors == []
    assert cfg["smtp_port"] == 587 and cfg["smtp_password"] == SECRET
    assert ring.saved == {"SMTP_PASSWORD": SECRET}
    assert "SMTP_PASSWORD" not in written and SECRET not in str(written)
    assert written["SMTP_HOST"] == "smtp.example.org"
    assert SECRET not in caplog.text


@pytest.mark.parametrize("updates, message", [
    ({"SMTP_HOST": "smtp.example.org"}, "ALERT_EMAIL_FROM"),
    ({"SMTP_SECURITY": "none"}, "SMTP_SECURITY"),
    ({"CLOUD_UPLOAD": "true", "CLOUD_ENDPOINT": "http://s3.example.org"}, "https://"),
    ({"SMTP_PORT": "five"}, "not a number"),
])
def test_invalid_settings_change_nothing(tmp_path, updates, message):
    cfg = _config(tmp_path)
    before = dict(cfg)
    ring = Keyring()
    written, set_key = _env_writer()
    errors, _ = GI.apply_settings(cfg, updates, {"SMTP_PASSWORD": SECRET}, tmp_path / ".env",
                                  store=ring, set_key=set_key)
    assert errors and any(message in e for e in errors)
    assert cfg == before and ring.saved == {} and written == {}
    assert not any(SECRET in e for e in errors)


def test_empty_secret_fields_keep_the_stored_value(tmp_path):
    cfg = _config(tmp_path, webhook_secret="kept")
    ring = Keyring()
    errors, _ = GI.apply_settings(cfg, {"WEBHOOK_URL": "https://siem.example.org/hook"},
                                  {"WEBHOOK_SECRET": ""}, None, store=ring)
    assert errors == [] and ring.saved == {} and cfg["webhook_secret"] == "kept"


def test_the_page_says_where_each_channel_sends_to_and_no_secret(tmp_path):
    """The path of a chat webhook is its password: only the host name is shown."""
    cfg = _config(tmp_path)
    assert set(GI.channel_states(cfg).values()) == {""}                       # all off
    cfg.update(webhook_url=f"https://user:{SECRET}@chat.example.org/hooks/{SECRET}?key={SECRET}",
               smtp_host="smtp.example.org", alert_email_from="a@example.org",
               alert_email_to="soc@example.org", siem_url="tls://siem.example.org:6514",
               cloud_upload=True, cloud_bucket="reports")
    states = GI.channel_states(cfg)
    assert states == {"webhook": "On, to chat.example.org", "email": "On, to soc@example.org",
                      "siem": "On, to siem.example.org", "cloud": "On, to reports"}
    cfg["webhook_url"] = f"https://[{SECRET}"                                 # not an address
    assert GI.channel_states(cfg)["webhook"] == "On, to the address you set"


def test_the_test_e_mail(tmp_path):
    cfg = _config(tmp_path)
    assert GI.send_test_email(cfg).startswith("E-mail is not configured")
    sent = []
    fake = type("M", (), {"send": lambda self, f: sent.append(f)})()
    assert GI.send_test_email(cfg, mailer=fake).startswith("Test e-mail sent")
    from core.mailer import validate_fields
    validate_fields(sent[0])
    assert sent[0]["reason_codes"] == ["test_message"]

    class Broken:
        def send(self, f):
            raise MailError("SSLCertVerificationError from smtp://x:465 (tls)")
    assert "SSLCertVerificationError" in GI.send_test_email(cfg, mailer=Broken())


def test_the_test_upload(tmp_path, monkeypatch):
    monkeypatch.setattr("engine.config.APP_DIR", tmp_path / "app")
    puts = []

    class Up:
        def put(self, kind, body):
            puts.append((kind, body))
            return "aegis/x/logs/k.json"
    assert GI.send_test_upload(_config(tmp_path), uploader=Up()) == \
        "Test upload stored as aegis/x/logs/k.json."
    assert puts[0][0] == "logs" and b"cloud_test" in puts[0][1]
    msg = GI.send_test_upload(_config(tmp_path, cloud_endpoint="http://insecure"))
    assert msg.startswith("The test upload failed") and "https" in msg


def test_delivery_status_lines(tmp_path):
    from core import cloud
    from core.outbox import outbox_for, verdict_alert
    cfg = _config(tmp_path, outbox_dir=str(tmp_path / "outbox"),
                  cloud_spool_dir=str(tmp_path / "spool"))
    box = outbox_for(cfg)
    box.enqueue(verdict_alert({"sha256_hash": "a" * 64, "scan_time": "t", "file_path": "/x",
                               "verdict": "High"}), ["webhook"])
    box.flush({"webhook": lambda p: (_ for _ in ()).throw(ConnectionError("down"))})
    cloud.spool_for(cfg).add("report", b"{}")
    lines = GI.status_lines(GI.delivery_status(cfg))
    assert lines[0] == "Alerts waiting: 1"
    assert "webhook: 1 pending - last error: ConnectionError: down" in lines[1]
    assert lines[2].startswith("Cloud spool: 1 item(s)") and "0 expired without upload" in lines[2]


def test_key_backup_export_and_import(tmp_path):
    pytest.importorskip("cryptography")
    from core.quarantine import QuarantineVault
    vault = QuarantineVault(tmp_path / "vault", tmp_path / "keys")
    vault.key_fingerprint()                                         # creates the key
    backup = str(tmp_path / "k.aegiskey")
    assert GI.export_key_backup(vault, backup, "long passphrase", "other phrase") \
        .startswith("The two passphrases differ")
    assert GI.export_key_backup(vault, backup, "short", "short").startswith("Not exported")
    assert GI.export_key_backup(vault, backup, "long passphrase", "long passphrase") \
        .startswith("Key backup written")
    assert GI.import_key_backup(vault, backup, "long passphrase").startswith("This key is already")
    assert GI.import_key_backup(vault, backup, "wrong passphrase!").startswith("Not imported")
    other = QuarantineVault(tmp_path / "vault2", tmp_path / "keys2")
    other.key_fingerprint()
    refused = GI.import_key_backup(other, backup, "long passphrase")
    assert "different quarantine key is already installed" in refused
    assert GI.import_key_backup(other, backup, "long passphrase", replace=True).startswith(
        "Key replaced")
    assert other.key_fingerprint() == vault.key_fingerprint()


# CR-30: GUI input and links that were not checked
@pytest.mark.parametrize("value", ["inf", "1e400", "-inf", "nan"])
def test_a_number_field_that_is_not_a_finite_number_is_refused(tmp_path, value):
    """`"inf"` or `"1e400"` raised OverflowError out of the save handler (no message)."""
    cfg = _config(tmp_path)
    errors, _ = GI.apply_settings(cfg, {"SCAN_INTERVAL_HOURS": value})
    assert errors == ["a number field holds something that is not a number"]


@pytest.mark.parametrize("link,ok", [
    ("https://www.virustotal.com/gui/file/" + "a" * 64 + "/detection", True),
    ("https://www.virustotal.com.evil.example/gui/file/x", False),
    ("http://www.virustotal.com/gui/file/x", False),
    ("file:///etc/passwd", False),
    ("x-apple.systempreferences:", False),
    ("", False), (None, False), (42, False)])
def test_only_a_virustotal_https_report_link_is_opened(link, ok):
    """A saved report file's `permalink` reached webbrowser.open unchecked; on macOS
    that goes through `open`, which starts other URL schemes too."""
    from aegis_gui.formatting import virustotal_link
    assert virustotal_link(link) == (link if ok else None)


def test_show_in_folder_has_no_folder_for_a_mailbox_result(tmp_path):
    """`imap://...` gave Path(...).parent `imap:/...`, a mail URL, not a folder."""
    from aegis_gui.formatting import local_folder
    assert local_folder("imap://me@example@imap.example/INBOX;UID=102") is None
    assert local_folder("") is None
    f = tmp_path / "a.pdf"
    assert local_folder(str(f)) == tmp_path


def test_importing_a_hash_database_creates_its_folder(tmp_path):
    """Called directly on a fresh home it failed: No such file or directory ...tmp."""
    import RansomwareScanner as RS
    src = tmp_path / "hashes.csv"
    src.write_text("FileName,md5Hash,Benign\nx.exe," + "a" * 32 + ",0\n")
    dest = tmp_path / "new" / "data" / "data_file.csv"
    summary = RS.import_hash_database(str(src), str(dest))
    assert summary["entries"] == 1 and dest.exists(), summary


@pytest.mark.parametrize("enabled, state", [(True, "uploads ON"), (False, "uploads OFF")])
def test_a_failed_save_of_the_upload_switch_is_shown(monkeypatch, tmp_path, enabled, state):
    """The error text was replaced at once by "uploads ON / OFF", so a setting that
    would be lost at the next start looked saved."""
    from aegis_gui.pages import settings as page

    def refuse(*_args):
        raise PermissionError("read-only folder")
    shown = {}
    config = {}
    monkeypatch.setattr(page, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(page, "set_key", refuse)
    monkeypatch.setitem(page.RS.CONFIG, "virustotal_upload_unknown", not enabled)
    page.SettingsPage._vt_upload_toggled(SimpleNamespace(
        vt_upload_var=SimpleNamespace(get=lambda: enabled),
        app=SimpleNamespace(scanner=SimpleNamespace(config=config)),
        keys_label=SimpleNamespace(configure=lambda **kw: shown.update(kw))))
    assert state in shown["text"] and "read-only folder" in shown["text"]
    assert shown["text_color"] == page.RED_SOFT
    assert config["virustotal_upload_unknown"] is enabled      # still applies to this session


# ------------------------------------------------------------------ SIEM settings
def test_siem_settings_are_validated_and_saved(tmp_path):
    cfg = _config(tmp_path)
    written, set_key = _env_writer()
    errors, warnings = GI.apply_settings(
        cfg, {"SIEM_URL": "udp://127.0.0.1:514", "SIEM_FORMAT": "cef",
              "SIEM_MIN_VERDICT": "High", "SIEM_SYSLOG_FACILITY": "local3"},
        None, tmp_path / ".env", set_key=set_key)
    assert errors == []
    assert cfg["siem_url"] == "udp://127.0.0.1:514" and cfg["siem_format"] == "cef"
    assert written["SIEM_SYSLOG_FACILITY"] == "local3"
    assert any("not confirmed" in w for w in warnings)
    before = dict(cfg)
    errors, _ = GI.apply_settings(cfg, {"SIEM_URL": "https://siem.example.org"}, None,
                                  tmp_path / ".env", set_key=set_key)
    assert any("SIEM_URL" in e for e in errors) and cfg == before


def test_the_test_siem_alert(tmp_path):
    import socket
    cfg = _config(tmp_path)
    assert GI.send_test_siem(cfg).startswith("SIEM export is not configured")
    col = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    col.bind(("127.0.0.1", 0))
    col.settimeout(5)
    try:
        cfg["siem_url"] = f"udp://127.0.0.1:{col.getsockname()[1]}"
        assert GI.send_test_siem(cfg).startswith("Test alert sent")
        assert b"test_message" in col.recvfrom(65535)[0]
    finally:
        col.close()

    def broken(payload):
        from core.siem import SiemError
        raise SiemError("SIEM h:6514 unreachable (ConnectionRefusedError)")
    assert "unreachable" in GI.send_test_siem(cfg, deliver=broken)
