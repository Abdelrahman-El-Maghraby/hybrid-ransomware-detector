"""
Host protection on the scanner: the encrypted quarantine vault, automatic
quarantine, and the canary tripwires with their containment response
(core/response.py). A mixin of engine.scanner.RansomwareScanner.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional

from core import QUARANTINE_AVAILABLE, QuarantineError, QuarantineVault
from core.canary import desktop_notify

from .config import KEYSTORE_DIR, QUARANTINE_DIR, VERDICT_RANK

if TYPE_CHECKING:  # pragma: no cover
    from core import CanaryManager

logger = logging.getLogger("RansomwareScanner")


class ProtectionMixin:
    config: Dict
    report_dir: str
    scan_dirs: List[str]
    canaries: CanaryManager
    _vault: Optional[QuarantineVault]
    _last_canary_signature: Optional[tuple]
    # S-03: the scheduled check, the real-time watcher and a scan's own check can
    # run at once (I-4 runs the scheduled one on its own thread). The compare and
    # set of the last signature is atomic under this lock, not by bytecode luck.
    _canary_lock = threading.Lock()

    @property
    def quarantine_vault(self) -> QuarantineVault:
        """The encrypted quarantine vault (created on first use)."""
        if self._vault is None:
            if not QUARANTINE_AVAILABLE:
                raise QuarantineError("Quarantine needs the 'cryptography' package: "
                                      "pip install cryptography")
            self._vault = QuarantineVault(self.config.get("quarantine_dir", str(QUARANTINE_DIR)),
                                          self.config.get("keystore_dir", str(KEYSTORE_DIR)))
        return self._vault

    # ------------------------------------------------------------ quarantine
    def quarantine_file(self, file_path: str, reason: str = "",
                        result: Optional[Dict] = None) -> Dict:
        """Move a file into the encrypted quarantine vault (verify-before-delete)."""
        extra = {}
        if result:
            extra = {k: result.get(k) for k in ("verdict", "risk_score", "sha256_hash")}
        # the file that was scanned, not one renamed into its place since (TMA-5)
        expected = str((result or {}).get("sha256_hash") or "")
        return self.quarantine_vault.quarantine(file_path, reason=reason, extra=extra,
                                                expected_sha256=expected)

    def _maybe_auto_quarantine(self, result: Dict) -> None:
        threshold = VERDICT_RANK.get(str(self.config.get("auto_quarantine") or "").capitalize())
        if not threshold or VERDICT_RANK.get(result.get("verdict", "Clean"), 0) < threshold:
            return
        if not result.get("sha256_hash"):
            # FI-1: without the scanned file's hash the guard against a file renamed
            # into its place cannot run; an automatic action needs that proof.
            why = ("The file was not quarantined automatically: there is no hash of the "
                   "scanned file to confirm it is still the same file.")
            logger.error("Auto-quarantine skipped for %s: %s", result.get("file_path"), why)
            result["quarantine"] = {"error": why}
            return
        try:
            meta = self.quarantine_file(
                result["file_path"],
                reason=f"auto-quarantine: {result.get('verdict')} "
                       f"(risk {result.get('risk_score')}/100)",
                result=result)
            result["quarantine"] = {"id": meta["id"], "vault_file": meta["vault_file"],
                                    "original_removed": meta["original_removed"]}
        except Exception as e:
            logger.error("Auto-quarantine failed for %s: %s", result.get('file_path'), e)
            result["quarantine"] = {"error": str(e)}

    # --------------------------------------------------------------- canaries
    def deploy_canaries(self, directories: Optional[List[str]] = None) -> List[Dict]:
        return self.canaries.deploy(directories or self.scan_dirs)

    def remove_canaries(self) -> int:
        return self.canaries.remove()

    def check_canaries(self, notify: bool = True, touched: Iterable[str] = ()):
        """Verify every canary. On a NEW trigger: run the configured containment
        actions (core/response.py), write an alert file next to the reports and
        raise a desktop notification (repeat findings stay quiet). `touched` are
        the paths the real-time watcher saw change."""
        report = self.canaries.verify()
        with self._canary_lock:
            if not report.triggered:
                self._last_canary_signature = None
                return report
            signature = tuple(sorted((f.path, f.status) for f in report.findings))
            new = signature != self._last_canary_signature
            if new:
                self._last_canary_signature = signature
        if new:
            self._canary_alert(report, touched, notify)
        return report

    def _canary_alert(self, report: Any, touched: Iterable[str], notify: bool) -> None:
        """Run the containment actions, then write the alert file and notify."""
        from core.response import respond
        # M25: a lost registry alone is an alert, never a containment action.
        tripped = [f for f in report.findings if f.status != "registry"]
        actions = respond(self.config, {"summary": report.summary(),
                                        "checked_at": report.checked_at,
                                        "_verified_decoys": getattr(report, "verified_decoys", {}),
                                        "touched": sorted(set(touched)),
                                        "findings": [{"path": f.path, "status": f.status,
                                                      "evidence": f.evidence}
                                                     for f in tripped]}) if tripped else []
        lines = ["RANSOMWARE CANARY TRIPWIRE - rapid containment & damage mitigation",
                 "=" * 68,
                 f"Time:    {report.checked_at}", f"Summary: {report.summary()}", ""]
        lines += [f"[{f.status}] {f.path}\n    {f.evidence}" for f in report.findings]
        if actions:
            lines += ["", "Automatic response:"] + [f"  {a.line()}" for a in actions]
        lines += ["", "This tripwire limits damage; it cannot undo encryption that already "
                      "happened.",
                  "Recommended: disconnect this machine from the network, do not reboot, "
                  "and investigate running processes."]
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        try:
            # exclusive creation: two trips in the same second (watcher and
            # scheduled check) keep both files and their containment records
            n = 1
            while True:
                alert = Path(self.report_dir) / (f"canary_alert_{stamp}.txt" if n == 1
                                                  else f"canary_alert_{stamp}_{n}.txt")
                try:
                    with open(alert, "x", encoding="utf-8") as fh:
                        fh.write("\n".join(lines) + "\n")
                    break
                except FileExistsError:
                    n += 1
        except OSError as e:
            logger.error("Could not write canary alert file: %s", e)
        if notify:
            desktop_notify("Ransomware tripwire triggered", report.summary())
        # PR-08: the alert outputs (webhook, e-mail) hear about it too, with retry
        from core.outbox import canary_alert, queue_and_send
        queue_and_send([canary_alert(report)], self.config)
