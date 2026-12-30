"""CR-1 and CR-17: a scan that did not cover everything, or whose outputs were
not delivered, must not read as a full, delivered scan.

Before the fix: a scan folder that could not be read was a log warning only; a
file whose scan failed (a dead worker) left --scan-now at exit 0; a JSON Lines
file that could not be written and alerts left in the outbox were log lines with
exit 0, and no command flushed the outbox. Now the report lists the folders not
read, the CLI prints what was not covered or delivered and exits 4, and
--flush-alerts delivers what is queued."""

import os
import sys
from types import SimpleNamespace

import pytest

import RansomwareScanner as RS
from core.outputs import deliver
from tests.test_alerts import _result
from tests.test_scanner_integration import _config

POSIX_MODES = pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0,
                                 reason="POSIX folder permissions as a normal user")


def _failed(name="f2.txt"):
    r = _result("Medium", name=name, score=50)
    r["scan_status"] = "failed"
    r["scan_results"] = {"scan_failed": {"code": "worker_died",
                                         "reason": "the worker process died (exit code -9)"}}
    return r


def _scanner(tmp_path, **over):
    return RS.RansomwareScanner(_config(tmp_path, isolate_scans=False, **over))


def _alert_config(tmp_path, **over):
    return _config(tmp_path, isolate_scans=False, webhook_url="https://siem.example/hook",
                   webhook_min_verdict="High", outbox_dir=str(tmp_path / "outbox"), **over)


@pytest.fixture
def receiver_down(monkeypatch):
    def post(*a, **k):
        raise ConnectionError("receiver down")
    monkeypatch.setattr("requests.post", post)


def _scan_now(scanner):
    args = SimpleNamespace(scan_file=None, scan_now=True, background=False)
    with pytest.raises(SystemExit) as info:
        RS._scan_or_schedule(args, scanner)
    return info.value.code


@POSIX_MODES
def test_an_unreadable_folder_is_reported_and_the_cli_exits_4(tmp_path, monkeypatch, capsys):
    s = _scanner(tmp_path)
    scan = tmp_path / "scan"
    (scan / "ok.txt").write_text("hello")
    locked = scan / "locked"
    locked.mkdir()
    (locked / "inside.txt").write_text("not reached")
    monkeypatch.setattr("builtins.input", lambda *a: "")
    locked.chmod(0)
    try:
        assert _scan_now(s) == RS.EXIT_INCOMPLETE == 4
    finally:
        locked.chmod(0o700)
    out = capsys.readouterr()
    assert "Folders not read: 1" in out.out and str(locked) in out.out
    assert "1 folder(s) could not be read" in out.err
    assert s.last_outcome["folders_not_read"] == [str(locked)]


def test_a_missing_scan_folder_is_named_even_when_no_file_was_scanned(tmp_path):
    missing = tmp_path / "gone"
    s = _scanner(tmp_path, scan_directories=[str(missing)])
    report = s.run_scan()
    assert "Folders not read: 1" in report and str(missing) in report
    assert "does not exist" in report
    assert s.last_outcome["folders_not_read"] == [str(missing)]


def test_a_full_scan_exits_0_and_reports_no_missing_folder(tmp_path, monkeypatch, capsys):
    s = _scanner(tmp_path)
    (tmp_path / "scan" / "ok.txt").write_text("hello")
    monkeypatch.setattr("builtins.input", lambda *a: "")
    RS._scan_or_schedule(SimpleNamespace(scan_file=None, scan_now=True, background=False), s)
    out = capsys.readouterr()
    assert "Folders not read" not in out.out and "not covered" not in out.err
    assert s.last_outcome == {"folders_not_read": [], "failed_scans": 0,
                              "jsonl_error": "", "alerts_undelivered": 0}


def test_scan_now_with_a_failed_file_exits_4(tmp_path, monkeypatch, capsys):
    s = _scanner(tmp_path)
    monkeypatch.setattr(s, "scan_all_directories", lambda: [_result("Low", score=5), _failed()])
    monkeypatch.setattr("builtins.input", lambda *a: "")
    assert _scan_now(s) == 4
    assert "1 file scan(s) failed" in capsys.readouterr().err


def test_scan_file_with_a_failed_scan_exits_4(tmp_path, monkeypatch, capsys):
    s = _scanner(tmp_path)
    target = tmp_path / "scan" / "f2.txt"
    target.write_text("x")
    monkeypatch.setattr(s, "scan_one", lambda p: _failed())
    args = SimpleNamespace(scan_file=str(target), scan_now=False, background=False)
    with pytest.raises(SystemExit) as info:
        RS._scan_or_schedule(args, s)
    assert info.value.code == 4
    assert "1 file scan(s) failed" in capsys.readouterr().err


def test_deliver_says_what_was_not_delivered(tmp_path, receiver_down):
    (tmp_path / "out.jsonl").mkdir()                   # JSONL_PATH is a directory
    cfg = _alert_config(tmp_path, jsonl_path=str(tmp_path / "out.jsonl"))
    outcome = deliver([_result("High")], cfg)
    assert outcome["jsonl_error"] and outcome["alerts_undelivered"] == 1
    ok = _config(tmp_path, jsonl_path=str(tmp_path / "ok.jsonl"), webhook_url="")
    assert deliver([_result("High")], ok) == {"jsonl_error": "", "alerts_undelivered": 0}
    assert (tmp_path / "ok.jsonl").read_text().count("\n") == 1


def test_scan_file_with_undelivered_outputs_exits_4(tmp_path, monkeypatch, receiver_down, capsys):
    (tmp_path / "out.jsonl").mkdir()
    s = RS.RansomwareScanner(_alert_config(tmp_path, jsonl_path=str(tmp_path / "out.jsonl")))
    target = tmp_path / "scan" / "a.pdf"
    target.write_text("x")
    monkeypatch.setattr(s, "scan_one", lambda p: _result("High"))
    args = SimpleNamespace(scan_file=str(target), scan_now=False, background=False)
    with pytest.raises(SystemExit) as info:
        RS._scan_or_schedule(args, s)
    assert info.value.code == 4
    err = capsys.readouterr().err
    assert "JSON Lines output was not written" in err
    assert "1 alert(s) not delivered yet" in err and "--flush-alerts" in err


def test_background_mode_never_exits_on_an_incomplete_scan(tmp_path, monkeypatch):
    s = _scanner(tmp_path)
    monkeypatch.setattr(s, "scan_all_directories", lambda: [_failed()])
    monkeypatch.setattr(RS, "_schedule_background_jobs", lambda *a: None)
    monkeypatch.setattr(RS, "_run_background_loop", lambda *a, **k: None)
    monkeypatch.setattr(RS, "CanaryWatcher", lambda *a: SimpleNamespace(stop=lambda: None,
                                                                        take_touched=list))
    RS._scan_or_schedule(SimpleNamespace(scan_file=None, scan_now=True, background=True), s)
    assert s.last_outcome["failed_scans"] == 1


def test_flush_alerts_delivers_the_outbox_and_exits_4_while_any_is_left(tmp_path, monkeypatch,
                                                                       capsys):
    cfg = _alert_config(tmp_path)
    monkeypatch.setattr("requests.post", lambda *a, **k: (_ for _ in ()).throw(
        ConnectionError("receiver down")))
    deliver([_result("High")], cfg)
    assert RS.flush_alerts(cfg) == 4
    assert "1 alert(s) still queued" in capsys.readouterr().out
    got, closed = [], []

    def delivered(url, data=None, **options):
        assert options["stream"] and not options["allow_redirects"]
        got.append(data)
        return SimpleNamespace(status_code=200, close=lambda: closed.append(True))

    monkeypatch.setattr("requests.post", delivered)
    import core.outbox as OB
    for f in (tmp_path / "outbox" / "pending").glob("*.json"):   # due now, not after backoff
        entry = OB.json.loads(f.read_text())
        for ch in entry["channels"].values():
            ch["next"] = 0
        f.write_text(OB.json.dumps(entry))
    assert RS.flush_alerts(cfg) == 0
    assert len(got) == 1 and "1 alert(s) sent" in capsys.readouterr().out
    assert closed == [True]
