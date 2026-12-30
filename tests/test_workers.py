"""Isolated, parallel folder scans: a file that hangs, kills or exhausts its worker
is reported (scan_failed) and the scan carries on."""

import os
import sys
import threading
import time

import pytest

import RansomwareScanner as RS
from engine.workers import default_workers
from tests.helpers import make_pdf
from tests.test_scanner_integration import _config


def _setup(tmp_path, names, **over):
    opts = dict(_scanner_factory="tests.worker_fakes:make", scan_timeout_seconds=8, scan_workers=2)
    opts.update(over)
    cfg = _config(tmp_path, **opts)
    for n in names:
        (tmp_path / "scan" / n).write_bytes(make_pdf(f"text of {n}"))
    return RS.RansomwareScanner(cfg)


def test_parallel_scan_matches_in_process_results(tmp_path):
    names = [f"doc{i}.pdf" for i in range(5)]
    iso = _setup(tmp_path, names)
    a = iso.scan_all_directories()
    seq = RS.RansomwareScanner(dict(iso.config, isolate_scans=False))
    b = seq.scan_all_directories()
    key = lambda rs: [(r["file_name"], r["verdict"], r["risk_score"], r["sha256_hash"]) for r in rs]
    assert key(a) == key(b) and len(a) == 5


def test_hang_and_crash_become_findings_and_the_scan_continues(tmp_path):
    s = _setup(tmp_path, ["hang.pdf", "exit.pdf", "ok1.pdf", "ok2.pdf"])
    seen = []
    res = {r["file_name"]: r for r in s.scan_all_directories(
        progress_callback=lambda i, t, p, r: seen.append(i))}
    assert sorted(seen) == [1, 2, 3, 4]
    for bad, why in (("hang.pdf", "timed out"), ("exit.pdf", "died")):
        r = res[bad]
        assert r["verdict"] == "Medium" and why in r["scan_results"]["scan_failed"]["reason"]
        assert r["score_breakdown"]["contributions"][0]["indicator"] == "scan_failed"
        assert len(r["sha256_hash"]) == 64
    assert res["ok1.pdf"]["verdict"] == "Clean" and res["ok2.pdf"]["verdict"] == "Clean"


def test_a_worker_that_keeps_sending_messages_is_still_stopped_at_the_limit(tmp_path):
    """Every valid progress message used to end the step before the time and memory
    checks, so a worker sending them faster than the poll interval ran on and its
    late "complete" result was accepted."""
    import time
    s = _setup(tmp_path, ["chatty.pdf"], scan_timeout_seconds=2, scan_workers=1)
    started = time.monotonic()
    res = {r["file_name"]: r for r in s.scan_all_directories()}
    assert time.monotonic() - started < 20          # the stand-in chats for 30 s
    r = res["chatty.pdf"]
    assert r["scan_status"] == "failed" and r["verdict"] == "Medium"
    assert "timed out" in r["scan_results"]["scan_failed"]["reason"]


def test_a_killed_worker_leaves_no_extracted_files(tmp_path):
    """A worker killed mid-scan never runs its own clean-up; the parent removes the
    worker's temporary folder, so hostile files cannot fill /tmp one timeout at a time."""
    from pathlib import Path
    s = _setup(tmp_path, ["litter.pdf", "ok.pdf"], scan_timeout_seconds=4)
    res = {r["file_name"]: r for r in s.scan_all_directories()}
    assert "timed out" in res["litter.pdf"]["scan_results"]["scan_failed"]["reason"]
    left = Path((tmp_path / "scan" / "litter.pdf.tmpdir").read_text())
    assert left.parent.name.startswith("aegis_worker_")
    assert not left.exists() and not left.parent.exists()


def test_memory_limit_stops_runaway_allocation(tmp_path):
    """RLIMIT_AS on Linux, a Job Object on Windows, the RSS watchdog on macOS."""
    s = _setup(tmp_path, ["hog.pdf", "ok.pdf"], worker_memory_mb=1024)
    res = {r["file_name"]: r for r in s.scan_all_directories()}
    assert "MemoryError" in res["hog.pdf"]["scan_results"]["scan_failed"]["reason"]
    assert res["ok.pdf"]["verdict"] == "Clean"


@pytest.mark.skipif(sys.platform != "darwin" or not os.environ.get("CI"),
                    reason="real macOS watchdog; CI runners only, not the development Mac")
def test_macos_watchdog_counts_a_helper_that_allocates(tmp_path):
    """PR-M1: the worker stays under 1 GB, its helper grows to 2 GB. The scan ends
    as a memory failure (not the 60 s timeout) and the helper is stopped."""
    from tests.test_helper_cleanup import _gone
    s = _setup(tmp_path, ["helperhog.pdf"], worker_memory_mb=1024, scan_workers=1,
               scan_timeout_seconds=60)
    t = time.monotonic()
    res = {r["file_name"]: r for r in s.scan_all_directories()}
    assert time.monotonic() - t < 45
    assert "MemoryError" in res["helperhog.pdf"]["scan_results"]["scan_failed"]["reason"]
    helper = int((tmp_path / "scan" / "helperhog.pdf.helper").read_text())
    assert _gone(helper)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux process-group watchdog")
def test_linux_worker_and_helper_share_one_memory_limit(tmp_path):
    """PR-M1 option C: the worker holds 256 MB and its inert helper grows to 768 MB,
    each under the 1024 MB limit (RLIMIT_AS alone stops neither). Together they are
    over it: the scan ends as a memory failure, not the 60 s timeout, and the
    helper is stopped with its worker's process group."""
    from tests.test_helper_cleanup import _gone
    s = _setup(tmp_path, ["grouphog.pdf"], worker_memory_mb=1024, scan_workers=1,
               scan_timeout_seconds=60)
    t = time.monotonic()
    res = {r["file_name"]: r for r in s.scan_all_directories()}
    assert time.monotonic() - t < 45
    reason = res["grouphog.pdf"]["scan_results"]["scan_failed"]["reason"]
    assert reason.startswith("MemoryError: the worker used"), reason
    helper = int((tmp_path / "scan" / "grouphog.pdf.helper").read_text())
    assert _gone(helper)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux process-group watchdog")
def test_linux_helpers_starting_beside_a_large_worker_do_not_stop_it(tmp_path):
    """PR-M1 option C: a worker holding 1 GB (with Python, more than half its 2048 MB
    limit) starts short helpers for 3 s. A just-forked helper shares the worker's pages until it
    starts its program; that must not end the scan as a memory failure."""
    s = _setup(tmp_path, ["forker.pdf"], worker_memory_mb=2048, scan_workers=1,
               scan_timeout_seconds=60)
    res = {r["file_name"]: r for r in s.scan_all_directories()}
    r = res["forker.pdf"]
    assert r["scan_status"] != "failed", r["scan_results"].get("scan_failed")
    assert r["verdict"] == "Clean"


def test_cancel_stops_handing_out_files(tmp_path):
    s = _setup(tmp_path, [f"d{i}.pdf" for i in range(6)], scan_workers=1)
    stop = threading.Event()
    out = s.scan_all_directories(progress_callback=lambda i, t, p, r: stop.set(), cancel_event=stop)
    assert 1 <= len(out) < 6


def test_worker_count():
    assert default_workers({"scan_workers": 3}) == 3
    assert default_workers({"scan_workers": 3, "virustotal_api_key": "k",
                            "virustotal_requests_per_minute": 4}) == 1
    assert 1 <= default_workers({}) <= 4


def test_workers_that_cannot_start_fail_closed(tmp_path, monkeypatch):
    """PR-02 / D-E (this test asserted the in-process fallback before 4.8): no file
    is parsed in the main process; each one gets an isolation_unavailable result."""
    from engine.workers import ISOLATION_UNAVAILABLE, isolation_unavailable
    s = _setup(tmp_path, ["a.pdf", "b.pdf", "c.pdf"],
               _scanner_factory="tests.worker_fakes:does_not_exist")
    monkeypatch.setattr(s, "scan_file", lambda *a, **k: pytest.fail("parsed in the main process"))
    res = s.scan_all_directories()
    assert sorted(r["file_name"] for r in res) == ["a.pdf", "b.pdf", "c.pdf"]
    assert s.last_not_scanned == 3
    for r in res:
        assert isolation_unavailable(r) and r["scan_status"] == "failed"
        assert r["scan_results"]["scan_failed"]["code"] == ISOLATION_UNAVAILABLE
        assert r["provenance"]["isolation"] == "unavailable"
        assert r["incomplete_reasons"][0]["layer"] == "isolation"
        # never opened: no "file broke the scanner" indicator, so no quarantine or alert
        assert r["verdict"] == "Clean" and r["verdict_label"] == "Clean (failed scan)"
        assert not r["score_breakdown"]["contributions"] and len(r["sha256_hash"]) == 64


def test_a_script_without_main_guard_is_not_rerun_by_the_workers(tmp_path):
    """Library use from a plain script: spawn must not execute the script again in
    each worker (that would repeat its side effects - open a GUI, start scans)."""
    import subprocess
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for n in ("a.pdf", "b.pdf", "c.pdf"):
        (tmp_path / n).write_bytes(make_pdf(n))
    runs = tmp_path / "runs.log"  # keep the counter outside the default scan extensions
    script = tmp_path / "user_script.py"
    script.write_text(f"""
import sys
sys.path.insert(0, {str(root)!r})
open({str(runs)!r}, "a").write("run\\n")          # a side effect of running the script
import RansomwareScanner as RS
from tests.test_scanner_integration import _config
from pathlib import Path
cfg = _config(Path({str(tmp_path)!r}), scan_workers=2)
res = RS.RansomwareScanner(cfg).scan_directory({str(tmp_path)!r})
print(len(res))
""")
    out = subprocess.run([sys.executable, str(script)], capture_output=True, text=True,
                         timeout=240, cwd=tmp_path)
    assert out.stdout.strip().splitlines()[-1] == "3", out.stderr[-2000:]
    assert runs.read_text().count("run") == 1


def test_a_worker_that_fails_to_start_leaves_no_temp_folder(tmp_path, monkeypatch):
    """The folder is made before the process starts; when start() raises (no
    resources, spawn refused) nothing owns it, so it is removed at once."""
    import multiprocessing as mp
    import tempfile

    import engine.workers as W
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(W, "_SWEPT", True)
    ctx = mp.get_context("spawn")

    def refuse(self):
        raise OSError("cannot start")
    monkeypatch.setattr(ctx.Process, "start", refuse)
    with pytest.raises(OSError):
        W._Worker(ctx, {}, 0)
    assert [p.name for p in tmp_path.iterdir()] == []


def test_a_result_naming_another_file_is_refused(tmp_path):
    """RV-S2: a worker's final result names the file it scanned; it was not checked
    against the file it was given (snapshots were), so a compromised worker could
    make the main process auto-quarantine (remove) another file."""
    s = _setup(tmp_path, ["relabel.pdf"], scan_workers=1, auto_quarantine="High")
    decoy = tmp_path / "scan" / "relabel.pdf.decoy"
    decoy.write_text("an ordinary document\n", encoding="utf-8")
    res = s.scan_all_directories()
    assert decoy.exists() and decoy.read_text(encoding="utf-8") == "an ordinary document\n"
    r = next(x for x in res if x["file_name"] == "relabel.pdf")
    assert r["scan_status"] == "failed"
    assert "another file" in r["scan_results"]["scan_failed"]["reason"]
    assert not any(x.get("file_path") == str(decoy) and x.get("quarantine") for x in res)


def test_a_file_replaced_during_a_failed_scan_is_not_quarantined(tmp_path):
    """FI-1: a failed scan's hash was computed in the parent after the failure,
    from whatever file was then at the path. The quarantine guard (TMA-5) then
    compared the replacement with itself, and auto-quarantine (Medium covers a
    failed scan) removed a file that was never scanned."""
    pytest.importorskip("cryptography")
    s = _setup(tmp_path, ["swapexit.pdf"], scan_workers=1, auto_quarantine="medium",
               quarantine_dir=str(tmp_path / "vault"), keystore_dir=str(tmp_path / "keys"))
    target = tmp_path / "scan" / "swapexit.pdf"
    [r] = s.scan_all_directories()
    assert r["scan_status"] == "failed" and "died" in r["scan_results"]["scan_failed"]["reason"]
    assert target.exists() and b"unrelated document" in target.read_bytes()
    assert r["sha256_hash"] == "" and "error" in r["quarantine"]
    assert s.quarantine_vault.list() == []


def test_an_unchanged_file_of_a_failed_scan_keeps_its_hash(tmp_path):
    """FI-1: the hash is still recorded when the file is the one dispatched."""
    s = _setup(tmp_path, ["exit.pdf"], scan_workers=1)
    target = tmp_path / "scan" / "exit.pdf"
    [r] = s.scan_all_directories()
    assert r["scan_status"] == "failed"
    assert r["sha256_hash"] == s.calculate_hashes(str(target))["sha256"]


def _member_result(points=10, risk=40):
    return {"file_path": "/x/a.txt", "verdict": "Low", "risk_score": risk,
            "scan_status": "complete", "scan_results": {},
            "score_breakdown": {"contributions": [
                {"indicator": "yara_match", "category": "technical", "points": points}]}}


@pytest.mark.parametrize("points", [10**400, -1, -10**30, 1001, 10**30])
def test_cr33_member_points_out_of_range_is_an_invalid_reply(points):
    """CR-33: a huge integer must be InvalidReply, not OverflowError; points have bounds."""
    from engine import workers as W
    with pytest.raises(W.InvalidReply):
        W.check_reply(["member", {"container": "archive", "result": _member_result(points)}])


@pytest.mark.parametrize("risk", [10**400, -1, 100.5, -10**30, 10**30])
def test_cr33_risk_score_outside_0_to_100_is_an_invalid_reply(risk):
    from engine import workers as W
    with pytest.raises(W.InvalidReply):
        W.check_reply(["ok", _member_result(risk=risk)])
    with pytest.raises(W.InvalidReply):
        W.check_reply(["member", {"container": "archive", "result": _member_result(risk=risk)}])


def test_cr33_in_range_values_still_pass():
    from engine import workers as W
    assert W.check_reply(["member", {"container": "archive",
                                     "result": _member_result(0, 100)}])[0] == "member"
    assert W.check_reply(["ok", _member_result(1000, 0)])[0] == "ok"
