"""Alerts & cloud page (F2 for F4, F5 and the outbox): e-mail, webhook and SIEM
alerts with a test send, optional cloud storage with a test upload, and what is still
waiting to be delivered."""

import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from aegis_gui.common import AMBER_SOFT, ENV_FILE, MUTED, OK, RED_SOFT, ctk
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import (
    Fold,
    Group,
    choice,
    entry,
    primary_button,
    quiet_button,
    switch,
    text_label,
)

VERDICTS = ["Low", "Medium", "High", "Critical"]
EMAIL_FIELDS = [("SMTP_HOST", "Mail server"), ("SMTP_PORT", "Port"),
                ("SMTP_USER", "User name"), ("ALERT_EMAIL_FROM", "From"),
                ("ALERT_EMAIL_TO", "To (comma-separated)")]
SIEM_FIELDS = [("SIEM_URL", "Address (tls://, tcp://, udp://)"),
               ("SIEM_SYSLOG_FACILITY", "Syslog facility"),
               ("SIEM_CA_FILE", "CA file (optional)"),
               ("SIEM_CLIENT_CERT", "Client certificate (optional)"),
               ("SIEM_CLIENT_KEY", "Client key file (optional)")]
CLOUD_FIELDS = [("CLOUD_ENDPOINT", "Address (https://)"), ("CLOUD_REGION", "Region"),
                ("CLOUD_BUCKET", "Bucket"), ("CLOUD_PREFIX", "Prefix"),
                ("CLOUD_ACCESS_KEY_ID", "Access key ID"),
                ("CLOUD_CA_BUNDLE", "CA bundle (optional)")]


class OutputsPage(BasePage):
    def __init__(self, app: Any) -> None:
        super().__init__(app, "Alerts & cloud", scroll=True)
        from aegis_gui.integration import FIELDS
        self._fields = FIELDS
        self.entries: Dict[str, Any] = {}
        self.secret_entries: Dict[str, Any] = {}
        cfg = app.scanner.config

        self.alerts = Group(self.body, app, "Tell me when a dangerous file is found",
                            "An alert holds the result, the file name and its fingerprint, never "
                            "what is in the file. Passwords are kept in the computer's keyring.").rows
        self._build_email(cfg)
        self._build_webhook(cfg)
        self._build_siem(cfg)
        self.storage = Group(self.body, app, "Keep reports in the cloud",
                             "Off unless you switch it on. File paths, file names, user names and "
                             "computer names are removed first. How long they are kept is set at the "
                             "bucket (90 days is a good value), and an upload does not prove that a "
                             "report was never changed. See docs/DATA_POLICY.md.").rows
        self._build_cloud(cfg)

        rows = Group(self.body, app, "Waiting to be sent").rows
        self.status_label = rows.add_widget(lambda master: text_label(master, app))

    # -- the four channels -------------------------------------------------------------
    def _build_email(self, cfg: Mapping[str, Any]) -> None:
        self.email_row = self.alerts.add("E-mail")
        form = self.alerts.fold(self.email_row, "Set up")
        for name, label in EMAIL_FIELDS:
            self._entry(form, name, label, cfg)
        self._secret(form, "SMTP_PASSWORD", "Password", cfg.get("smtp_password"))
        self._choice(form, "SMTP_SECURITY", "Encryption", ["tls", "starttls"],
                     str(cfg.get("smtp_security") or "tls"))
        self._choice(form, "ALERT_EMAIL_MIN_VERDICT", "Send from this result up", VERDICTS,
                     str(cfg.get("alert_email_min_verdict") or "High"))
        self.email_label = self._buttons(form, self._save_email, "Send a test", self._test_email)

    def _build_webhook(self, cfg: Mapping[str, Any]) -> None:
        self.webhook_row = self.alerts.add("Webhook")
        form = self.alerts.fold(self.webhook_row, "Set up")
        self._entry(form, "WEBHOOK_URL", "Address", cfg)
        self._secret(form, "WEBHOOK_SECRET", "Signing secret", cfg.get("webhook_secret"))
        self._choice(form, "WEBHOOK_MIN_VERDICT", "Send from this result up", VERDICTS,
                     str(cfg.get("webhook_min_verdict") or "High"))
        self.webhook_label = self._buttons(form, self._save_webhook)

    def _build_siem(self, cfg: Mapping[str, Any]) -> None:
        self.siem_row = self.alerts.add("SIEM (syslog)")
        form = self.alerts.fold(self.siem_row, "Set up")
        form.add("Prefer tls://", "udp:// is not encrypted, and nothing confirms that an alert "
                                  "arrived. See docs/SIEM.md.")
        for name, label in SIEM_FIELDS:
            self._entry(form, name, label, cfg)
        self._choice(form, "SIEM_FORMAT", "Format", ["ecs", "cef"],
                     str(cfg.get("siem_format") or "ecs"))
        self._choice(form, "SIEM_MIN_VERDICT", "Send from this result up", VERDICTS,
                     str(cfg.get("siem_min_verdict") or "Medium"))
        self.siem_label = self._buttons(form, self._save_siem, "Send a test", self._test_siem)

    def _build_cloud(self, cfg: Mapping[str, Any]) -> None:
        self.cloud_row = self.storage.add("Cloud storage")
        form = self.storage.fold(self.cloud_row, "Set up")
        self.cloud_var = ctk.BooleanVar(value=bool(cfg.get("cloud_upload")))
        switch(form.add("Upload reports and logs", "To one S3-compatible bucket, over HTTPS").right,
               self.cloud_var).pack()
        for name, label in CLOUD_FIELDS:
            self._entry(form, name, label, cfg)
        self._secret(form, "CLOUD_SECRET_ACCESS_KEY", "Secret access key",
                     cfg.get("cloud_secret_access_key"))
        self.full_var = ctk.BooleanVar(value=bool(cfg.get("cloud_upload_full")))
        switch(form.add("Also upload file paths and names", "Less private. Every upload records "
                                                            "that this was on.").right,
               self.full_var).pack()
        self.cloud_label = self._buttons(form, self._save_cloud, "Test upload", self._test_upload)

    # -- building blocks ---------------------------------------------------------------
    def _entry(self, form: Fold, name: str, label: str, cfg: Mapping[str, Any]) -> None:
        field = entry(form.add(label).right, self.app)
        value = cfg.get(self._fields[name][0])
        if value not in (None, ""):
            field.insert(0, str(value))
        field.pack()
        self.entries[name] = field

    def _choice(self, form: Fold, name: str, label: str, values: List[str],
                current: str) -> None:
        var = ctk.StringVar(value=current if current in values else values[0])
        choice(form.add(label).right, self.app, values, var).pack()
        self.entries[name] = var

    def _secret(self, form: Fold, name: str, label: str, current: Any) -> None:
        field = entry(form.add(label, "Saved. Leave it empty to keep it." if current else "").right,
                      self.app, show="•")
        field.pack()
        self.secret_entries[name] = field

    def _buttons(self, form: Fold, save: Callable[[], None], test: str = "",
                 send: Optional[Callable[[], None]] = None) -> Any:
        """The buttons of a form; the label that tells what happened."""
        row = form.add("")
        primary_button(row.right, text="Save", width=84, command=save).pack(side="right")
        if send is not None:
            quiet_button(row.right, text=test, command=send).pack(side="right", padx=8)
        return row.title

    # -- saving --------------------------------------------------------------------------
    def _values(self, names: Sequence[str]) -> Dict[str, str]:
        return {n: self.entries[n].get() for n in names}

    def _apply(self, label: Any, names: Sequence[str], secret_names: Sequence[str],
               extra: Optional[Dict[str, str]] = None) -> bool:
        from aegis_gui.integration import apply_settings
        from engine.secret_store import SecretStoreError
        updates = dict(self._values(names), **(extra or {}))
        secrets = {n: self.secret_entries[n].get().strip() for n in secret_names}
        try:
            errors, warnings = apply_settings(self.app.scanner.config, updates, secrets,
                                              ENV_FILE)
        except SecretStoreError as e:
            label.configure(text=f"Not saved: {e}. Nothing was written to disk.",
                            text_color=RED_SOFT)
            return False
        if errors:
            label.configure(text="Not saved: " + "; ".join(errors), text_color=RED_SOFT)
            return False
        for n in secret_names:
            self.secret_entries[n].delete(0, "end")
        label.configure(text="Saved." + (" " + "; ".join(warnings) if warnings else ""),
                        text_color=AMBER_SOFT if warnings else OK)
        self.app.config_changed()
        self._show_channels()
        return True

    def _save_email(self) -> None:
        names = [n for n, _ in EMAIL_FIELDS] + ["SMTP_SECURITY", "ALERT_EMAIL_MIN_VERDICT"]
        self._apply(self.email_label, names, ["SMTP_PASSWORD"])

    def _save_webhook(self) -> None:
        self._apply(self.webhook_label, ["WEBHOOK_URL", "WEBHOOK_MIN_VERDICT"], ["WEBHOOK_SECRET"])

    def _save_siem(self) -> None:
        self._apply(self.siem_label, [n for n, _ in SIEM_FIELDS]
                    + ["SIEM_FORMAT", "SIEM_MIN_VERDICT"], [])

    def _save_cloud(self) -> None:
        extra = {"CLOUD_UPLOAD": "true" if self.cloud_var.get() else "false",
                 "CLOUD_UPLOAD_FULL": "true" if self.full_var.get() else "false"}
        self._apply(self.cloud_label, [n for n, _ in CLOUD_FIELDS], ["CLOUD_SECRET_ACCESS_KEY"],
                    extra)

    # -- tests (off the UI thread; the answer arrives on the bus) --------------------------
    def _run(self, label: Any, work: Callable[[Any], str]) -> None:
        label.configure(text="Working…", text_color=MUTED)

        def go() -> None:
            try:
                message = work(self.app.scanner.config)
            except Exception as e:                       # never crash the window
                message = f"Failed: {type(e).__name__}"
            self.app.bus.put(("output_test", label, message))
        threading.Thread(target=go, daemon=True).start()

    def _test_email(self) -> None:
        from aegis_gui.integration import send_test_email
        self._run(self.email_label, send_test_email)

    def _test_siem(self) -> None:
        from aegis_gui.integration import send_test_siem
        self._run(self.siem_label, send_test_siem)

    def _test_upload(self) -> None:
        from aegis_gui.integration import send_test_upload
        self._run(self.cloud_label, send_test_upload)

    def show_test_result(self, label: Any, message: str) -> None:
        ok = message.startswith(("Test e-mail sent", "Test upload stored", "Test alert sent"))
        label.configure(text=message, text_color=OK if ok else RED_SOFT)

    # -- status --------------------------------------------------------------------------
    def on_show(self) -> None:
        self._show_channels()
        self.refresh_status()

    def _show_channels(self) -> None:
        """One line per channel: on, and where to; or off."""
        from aegis_gui.integration import channel_states
        states = channel_states(self.app.scanner.config)
        rows: List[Tuple[str, Any]] = [("email", self.email_row), ("webhook", self.webhook_row),
                                       ("siem", self.siem_row), ("cloud", self.cloud_row)]
        for name, row in rows:
            row.say(states[name] or "Off", OK if states[name] else MUTED)

    def refresh_status(self) -> None:
        from aegis_gui.integration import delivery_status, status_lines
        try:
            status = delivery_status(self.app.scanner.config)
            quiet = not (status["alerts"]["pending"] or status["cloud"]["pending"]
                         or status["cloud"]["expired_without_upload"])
            lines = ["Nothing"] if quiet else status_lines(status)
        except Exception as e:
            lines = [f"Status unavailable: {type(e).__name__}"]
        self.status_label.configure(text="\n".join(lines))
