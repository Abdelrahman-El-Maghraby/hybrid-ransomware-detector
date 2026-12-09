"""4.8 background reliability (PR-07, PR-09, PR-10): a scheduled job that raises
does not end the background service, a file whose in-process scan raises is
reported as failed instead of being dropped, and the docs match the code."""

import argparse
import logging
import os
import signal
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import schedule

import RansomwareScanner as RS
from engine.metrics import METRICS
from tests.helpers import make_pdf
from tests.test_scanner_integration import _config

ROOT = Path(__file__).resolve().parent.parent


class FakeScanner:
    """run_scan fails like deliver() on a full disk; the canary check works."""

    def __init__(self):
        self.canary_checks = 0
        self.scans = 0
        self.canaries = SimpleNamespace(entries=list)

    def run_scan(self):
        self.scans += 1
        raise OSError(28, "No space left on device")

    def check_canaries(self):
        self.canary_checks += 1

    def scan_mailbox_safely(self):
        pass


class FakeWatcher:
    def __init__(self):
        self.refreshed = 0

    def start(self):
        return False

    def refresh(self):
        self.refreshed += 1
        raise RuntimeError("watcher refresh broke")


@pytest.fixture
def jobs():
    schedule.clear()
    RS.SERVICE_JOBS.clear()
    RS.CANARY_JOBS.clear()
    yield
    schedule.clear()
    RS.SERVICE_JOBS.clear()
    RS.CANARY_JOBS.clear()


def run_all_jobs():
    """Every job of both schedulers (scans; short jobs, I-4) runs once."""
    schedule.run_all()
    RS.SERVICE_JOBS.run_all()
    RS.CANARY_JOBS.run_all()


CONFIG = {"scan_interval_hours": 24, "canary_check_minutes": 5, "imap_check_minutes": 0}


def test_a_failing_job_is_logged_counted_and_the_others_still_run(jobs, caplog):
    scanner, watcher = FakeScanner(), FakeWatcher()
    RS._schedule_background_jobs(scanner, watcher, CONFIG)
    before = dict(METRICS.snapshot()["scheduled_job_failures"])
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        run_all_jobs()                        # unguarded, the first raise stopped everything
        run_all_jobs()
    assert scanner.scans == 2 and scanner.canary_checks == 2 and watcher.refreshed == 2
    after = METRICS.snapshot()["scheduled_job_failures"]
    assert after["scan"] == before.get("scan", 0) + 2
    assert after["canary_refresh"] == before.get("canary_refresh", 0) + 2
    events = [r for r in caplog.records if getattr(r, "event", "") == "scheduled_job_failed"]
    assert {r.job for r in events} == {"scan", "canary_refresh"}
    assert "No space left on device" in caplog.text
    # nothing cancelled: the scan here, canary check and refresh, outbox, cloud
    # upload and cleanup on the short-job scheduler (I-4)
    assert len(schedule.get_jobs()) == 1 and len(RS.SERVICE_JOBS.get_jobs()) == 3
    assert len(RS.CANARY_JOBS.get_jobs()) == 2                 # RV-C1


def test_the_loop_keeps_running_and_the_next_canary_check_runs(jobs, monkeypatch):
    scanner, watcher = FakeScanner(), FakeWatcher()
    RS._schedule_background_jobs(scanner, watcher, CONFIG)
    passes = []

    def run_pending():                                    # every job is due on each pass
        passes.append(1)
        if len(passes) == 1:
            raise RuntimeError("scheduler hiccup")
        run_all_jobs()
    monkeypatch.setattr(schedule, "run_pending", run_pending)
    sleeps = []
    RS._run_background_loop(sleep=sleeps.append, keep_going=lambda: len(passes) < 4)
    assert len(passes) == 4 and sleeps == [30] * 4
    assert scanner.canary_checks == 3 and scanner.scans == 3


def test_guarded_returns_the_job_result_when_it_works():
    assert RS._guarded("x", lambda: 42)() == 42
    assert RS._guarded("x", lambda: 1 / 0)() is None


def test_scan_failures_metric_in_prometheus():
    METRICS.job_failed("scan")
    assert 'aegis_scheduled_job_failures_total{job="scan"}' in METRICS.prometheus()


# ------------------------------------------------------------- PR-09
def test_a_file_that_vanishes_mid_scan_is_reported_as_failed(tmp_path):
    s = RS.RansomwareScanner(_config(tmp_path, isolate_scans=False))
    for n in ("a.pdf", "gone.pdf", "c.pdf"):
        (tmp_path / "scan" / n).write_bytes(make_pdf(n))
    targets = s._collect_target_files(str(tmp_path / "scan"), s._new_impact([]))
    assert len(targets) == 3
    (tmp_path / "scan" / "gone.pdf").unlink()             # after the walk, before the scan
    results = {r["file_name"]: r for r in s._scan_targets(targets)}
    assert sorted(results) == ["a.pdf", "c.pdf", "gone.pdf"]
    gone = results["gone.pdf"]
    assert gone["scan_status"] == "failed" and gone["file_size"] == 0
    assert "FileNotFoundError" in gone["scan_results"]["scan_failed"]["reason"]
    assert results["a.pdf"]["verdict"] == "Clean"


def test_a_raising_scan_gets_a_failed_result_with_its_reason(tmp_path, monkeypatch):
    s = RS.RansomwareScanner(_config(tmp_path, isolate_scans=False))
    for n in ("a.pdf", "bad.pdf"):
        (tmp_path / "scan" / n).write_bytes(make_pdf(n))
    real = s.scan_file

    def scan_file(path, *a, **k):
        if path.endswith("bad.pdf"):
            raise ValueError("parser bug")
        return real(path, *a, **k)
    monkeypatch.setattr(s, "scan_file", scan_file)
    seen = []
    results = s.scan_all_directories(progress_callback=lambda i, t, p, r: seen.append(i))
    assert sorted(seen) == [1, 2] and len(results) == 2
    bad = next(r for r in results if r["file_name"] == "bad.pdf")
    assert bad["scan_results"]["scan_failed"]["reason"] == "ValueError: parser bug"
    assert len(bad["sha256_hash"]) == 64


# ------------------------------------------------------------- PR-10
def _flat(text):
    return " ".join((text or "").split())


def test_docstrings_match_the_code():
    import api.limits
    assert "first X-Forwarded-For address is the client" not in _flat(api.limits.__doc__)
    assert "the LAST X-Forwarded-For entry" in _flat(api.limits.__doc__)
    assert "the LAST X-Forwarded-For entry" in _flat(api.limits.client_ip.__doc__)
    pytest.importorskip("fastapi")
    import api.server
    doc = _flat(api.server.__doc__)
    assert "each client (IP + token) gets" not in doc
    assert "every request is first limited per IP address" in doc
    assert "before the token is checked" in doc


def test_public_docs_name_no_local_download_paths():
    hits = [p.name for p in (ROOT / "docs").glob("*.md")
            if p.name != "PROJECT_REVIEW.md" and "~/Downloads" in p.read_text(encoding="utf-8")]
    assert hits == []


@pytest.mark.skipif(not hasattr(signal, "SIGTERM") or sys.platform == "win32",
                    reason="POSIX service stop")
def test_sigterm_takes_the_same_shutdown_path_as_ctrl_c(monkeypatch, caplog):
    """CR-19: a service manager's stop (launchd, systemd) sends SIGTERM; it ended
    --background with no log line and without stopping the monitor and job threads."""
    stopped = []

    class Part:
        def __init__(self, *a, **k):
            self.name = k.get("name", type(self).__name__)

        def start(self):
            pass

        def stop(self):
            stopped.append(self.name)

        def take_touched(self):
            return []

    def loop():
        os.kill(os.getpid(), signal.SIGTERM)
        for _ in range(500):                     # the handler interrupts this
            time.sleep(0.01)
        raise AssertionError("SIGTERM did not stop the loop")

    import core.folder_watch as FW
    monkeypatch.setattr(RS, "CanaryWatcher", Part)
    monkeypatch.setattr(RS, "_ServiceJobThread", Part)
    monkeypatch.setattr(RS, "_schedule_background_jobs", lambda *a: None)
    monkeypatch.setattr(RS, "_run_background_loop", loop)
    monkeypatch.setattr(FW, "monitor_from_config", lambda *a: None)
    unhandled = []                       # stands in for the default (kill pytest)
    placeholder = lambda *a: unhandled.append(1)
    before = signal.signal(signal.SIGTERM, placeholder)
    scanner = type("S", (), {"canaries": None, "run_scan": lambda self: None})()
    args = argparse.Namespace(background=True, scan_now=False, scan_file=None)
    with caplog.at_level(logging.INFO, logger="RansomwareScanner"):
        try:
            RS._scan_or_schedule(args, scanner)
            restored = signal.getsignal(signal.SIGTERM)
        finally:
            signal.signal(signal.SIGTERM, before)
    assert not unhandled
    assert sorted(stopped) == ["Part", "Part", "aegis-canary-jobs"]
    assert "stopped by the service manager (SIGTERM)" in caplog.text
    assert restored is placeholder                # the previous handler is back
