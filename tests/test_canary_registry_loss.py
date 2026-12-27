"""M25 (owner-approved 2026-11-12, alert only): an overwritten or deleted canary
registry read as "No canaries deployed", so ransomware that hit the registry
silenced the tripwire. A second copy (in the reports folder) and the last good
list in memory now tell a lost registry from a first installation: the loss is
a "registry" finding that alerts but never starts the containment response,
and the remembered canaries are still checked."""

import json
import os
from pathlib import Path

import pytest

import RansomwareScanner as RS
from core import response
from core.canary import CanaryManager
from tests.test_scanner_integration import _config


@pytest.fixture
def folder(tmp_path):
    d = tmp_path / "docs"
    d.mkdir()
    return d


def _manager(tmp_path):
    return CanaryManager(tmp_path / "data" / "canaries.json",
                         copy_path=tmp_path / "reports" / ".canary_registry_copy.json")


def _statuses(report):
    return sorted(f.status for f in report.findings)


def test_a_first_installation_has_no_finding(tmp_path):
    report = _manager(tmp_path).verify()
    assert report.summary() == "No canaries deployed." and not report.triggered


@pytest.mark.parametrize("lose", ["overwrite", "delete"])
def test_a_lost_registry_trips_and_the_canaries_are_still_checked(tmp_path, folder, lose):
    """Check 7 of the review: one canary overwritten, then the registry lost."""
    m = _manager(tmp_path)
    m.deploy([folder])
    assert m.verify().summary() == "3/3 canaries intact."
    victim = next(folder.glob("!000_*.pdf"))
    victim.write_bytes(os.urandom(victim.stat().st_size))
    if lose == "overwrite":
        m.registry_path.write_bytes(os.urandom(200))
    else:
        m.registry_path.unlink()
    report = m.verify()
    assert report.triggered and _statuses(report) == ["encrypted", "registry"]
    assert report.deployed == 3 and report.intact == 2


def test_a_new_process_finds_the_loss_through_the_copy(tmp_path, folder):
    _manager(tmp_path).deploy([folder])
    (tmp_path / "data" / "canaries.json").unlink()
    report = _manager(tmp_path).verify()                    # nothing in memory
    assert _statuses(report) == ["registry"] and report.intact == 3
    assert "is missing" in report.findings[0].evidence
    assert len(_manager(tmp_path).paths()) == 3             # still excluded from scans


def test_the_last_good_list_covers_a_lost_copy_too(tmp_path, folder):
    m = _manager(tmp_path)
    m.deploy([folder])
    m.registry_path.unlink()
    m.copy_path.unlink()
    assert _statuses(m.verify()) == ["registry"]
    assert not _manager(tmp_path).verify().triggered        # a new process cannot know


def test_removing_canaries_is_not_a_loss(tmp_path, folder):
    m = _manager(tmp_path)
    m.deploy([folder])
    assert m.remove() == 3
    assert json.loads(m.copy_path.read_text())["canaries"] == []
    assert not m.verify().triggered and not _manager(tmp_path).verify().triggered


def test_an_existing_registry_without_a_copy_works_as_before(tmp_path, folder):
    """Registries written before M25 have no copy; the next save writes one."""
    old = CanaryManager(tmp_path / "data" / "canaries.json")
    old.deploy([folder])
    m = _manager(tmp_path)
    assert m.verify().summary() == "3/3 canaries intact." and not m.copy_path.exists()


def test_a_lost_registry_alerts_without_the_containment_response(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(response, "respond", lambda *a, **k: called.append(a) or [])
    sent = []
    monkeypatch.setattr("core.outbox.queue_and_send", lambda alerts, cfg: sent.extend(alerts))
    scanner = RS.RansomwareScanner(_config(tmp_path, canary_response="script"))
    scanner.deploy_canaries([str(tmp_path / "scan")])
    Path(scanner.canaries.registry_path).unlink()
    report = scanner.check_canaries(notify=False)
    assert _statuses(report) == ["registry"] and called == []
    alert = next(Path(scanner.report_dir).glob("canary_alert_*.txt")).read_text()
    assert "[registry]" in alert and "Automatic response:" not in alert
    assert [a["kind"] for a in sent] == ["canary"]
    assert sent[0]["email"]["reason_codes"] == ["canary_registry"]
    victim = next((tmp_path / "scan").glob("!000_*.pdf"))     # a real trip still responds
    victim.write_bytes(os.urandom(victim.stat().st_size))
    scanner.check_canaries(notify=False)
    assert len(called) == 1 and [f["status"] for f in called[0][1]["findings"]] == ["encrypted"]


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("entries", [[], [{}], [{"path": ""}], [{"path": 7}]])
def test_an_empty_list_cannot_silently_disarm_known_decoys(tmp_path, folder, entries, restart):
    mgr = _manager(tmp_path)
    placed = mgr.deploy([folder])
    mgr.registry_path.write_text(json.dumps({"version": 1, "canaries": entries}), encoding="utf-8")
    if restart:
        mgr = _manager(tmp_path)
    assert len(mgr.paths()) == 3
    report = mgr.verify()
    assert report.intact == 3 and _statuses(report) == ["registry"]
    Path(placed[0]["path"]).write_text("now changed", encoding="utf-8")
    report = mgr.verify()
    assert report.deployed == 3 and report.intact == 2 and "registry" in _statuses(report)


def test_a_known_canary_missing_from_an_otherwise_valid_registry_is_still_checked(
        tmp_path, folder):
    mgr = _manager(tmp_path)
    placed = mgr.deploy([folder])
    mgr.registry_path.write_text(json.dumps({"version": 1, "canaries": placed[1:]}),
                                 encoding="utf-8")
    Path(placed[0]["path"]).write_text("changed", encoding="utf-8")
    report = _manager(tmp_path).verify()
    assert report.deployed == 3 and report.intact == 2
    assert "registry" in _statuses(report)


def test_a_slow_clean_verification_cannot_clear_a_newer_trip(tmp_path, monkeypatch):
    import threading

    from core.canary import CanaryFinding, CanaryReport
    scanner = RS.RansomwareScanner(_config(tmp_path))
    first, release, second, done = (threading.Event() for _ in range(4))
    calls, alerts = [], []

    def verify():
        calls.append(True)
        if len(calls) == 1:
            first.set()
            release.wait(5)
            return CanaryReport(deployed=1, intact=1)
        return CanaryReport(deployed=1, findings=[CanaryFinding("doc", "modified", "changed")])

    def check():
        second.set()
        scanner.check_canaries(notify=False)
        done.set()

    monkeypatch.setattr(scanner.canaries, "verify", verify)
    monkeypatch.setattr(scanner, "_canary_alert", lambda *args: alerts.append(True))
    older = threading.Thread(target=scanner.check_canaries, kwargs={"notify": False})
    newer = threading.Thread(target=check)
    older.start()
    try:
        assert first.wait(5)
        newer.start()
        assert second.wait(5)
        done.wait(0.5)
    finally:
        release.set()
        older.join(6)
        if newer.ident is not None:
            newer.join(6)
    assert done.is_set() and not older.is_alive() and not newer.is_alive()
    scanner.check_canaries(notify=False)
    assert len(calls) == 3 and len(alerts) == 1


def test_independent_scanners_do_not_share_a_canary_lock(tmp_path):
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    first = RS.RansomwareScanner(_config(tmp_path / "one"))
    second = RS.RansomwareScanner(_config(tmp_path / "two"))
    assert first._canary_lock is not second._canary_lock


def test_recovered_list_survives_later_loss_of_copy(tmp_path, folder):
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    mgr.registry_path.unlink()
    fresh = _manager(tmp_path)
    assert _statuses(fresh.verify()) == ["registry"]
    fresh.copy_path.unlink()
    assert fresh.verify().intact == 3


@pytest.mark.parametrize("restart", [True, False])
def test_a_changed_decoy_cannot_be_blessed_by_rewriting_only_the_main_list(tmp_path, folder, restart):
    import hashlib
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    saved = json.loads(mgr.registry_path.read_text(encoding="utf-8"))
    row = saved["canaries"][0]
    Path(row["path"]).write_bytes(b"changed decoy")
    row["sha256"] = hashlib.sha256(b"changed decoy").hexdigest()
    mgr.registry_path.write_text(json.dumps(saved), encoding="utf-8")
    report = (_manager(tmp_path) if restart else mgr).verify()
    assert "registry" in _statuses(report)
    assert report.deployed == 3 and report.intact == 2


def test_damaged_kind_does_not_abort_verification_of_a_changed_file(tmp_path, folder):
    mgr = _manager(tmp_path)
    placed = mgr.deploy([folder])
    rows = json.loads(mgr.registry_path.read_text(encoding="utf-8"))
    rows["canaries"][0]["kind"] = []
    mgr.registry_path.write_text(json.dumps(rows), encoding="utf-8")
    Path(placed[0]["path"]).write_bytes(b"changed")
    report = _manager(tmp_path).verify()
    assert report.intact == 2 and "registry" in _statuses(report)


@pytest.mark.parametrize("restart", [True, False])
def test_one_registry_cannot_add_an_unrelated_file_to_removal(tmp_path, folder, restart):
    import hashlib
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    other = folder / "ordinary.txt"
    other.write_bytes(b"test-owned")
    rows = json.loads(mgr.registry_path.read_text(encoding="utf-8"))
    rows["canaries"].append({"path": str(other), "kind": "csv",
                             "sha256": hashlib.sha256(other.read_bytes()).hexdigest()})
    mgr.registry_path.write_text(json.dumps(rows), encoding="utf-8")
    if restart:
        mgr = _manager(tmp_path)
    report = mgr.verify()
    assert "registry" in _statuses(report) and report.deployed == 3
    assert mgr.remove() == 3 and other.read_bytes() == b"test-owned"


def test_new_deployment_saved_by_another_manager_is_recognised(tmp_path, folder):
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    second = tmp_path / "other"
    second.mkdir()
    _manager(tmp_path).deploy([second])
    report = mgr.verify()
    assert report.intact == 6 and not report.triggered


@pytest.mark.parametrize("which", ["main", "copy"])
def test_an_extra_row_requires_confirmation_even_with_a_valid_shape(tmp_path, folder, which):
    mgr = _manager(tmp_path)
    placed = mgr.deploy([folder])
    second = tmp_path / "another"
    second.mkdir()
    rows = json.loads(mgr.registry_path.read_text(encoding="utf-8"))
    path = Path(placed[0]["path"])
    other = second / path.name
    other.write_bytes(path.read_bytes())
    rows["canaries"].append(dict(placed[0], path=str(other)))
    registry = mgr.registry_path if which == "main" else mgr.copy_path
    registry.write_text(json.dumps(rows), encoding="utf-8")
    fresh = _manager(tmp_path)
    assert "registry" in _statuses(fresh.verify())
    assert fresh.remove() == 3 and other.exists()


def test_the_copy_cannot_register_a_non_decoy_for_removal(tmp_path, folder):
    import hashlib
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    other = folder / "ordinary.txt"
    other.write_bytes(b"test-owned")
    rows = json.loads(mgr.copy_path.read_text(encoding="utf-8"))
    rows["canaries"].append(dict(rows["canaries"][0], path=str(other),
                                 sha256=hashlib.sha256(other.read_bytes()).hexdigest()))
    mgr.copy_path.write_text(json.dumps(rows), encoding="utf-8")
    assert _manager(tmp_path).remove() == 3 and other.read_bytes() == b"test-owned"


@pytest.mark.parametrize("which", ["main", "copy"])
def test_a_damaged_only_record_cannot_look_like_a_first_installation(tmp_path, folder, which):
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    chosen, lost = mgr.registry_path, mgr.copy_path
    if which == "copy":
        chosen, lost = lost, chosen
    lost.unlink()
    chosen.write_bytes(b"{")
    report = _manager(tmp_path).verify()
    assert report.deployed == 0 and _statuses(report) == ["registry"]
    assert "registry" in report.summary() and "No canaries deployed" not in report.summary()


def test_a_bad_row_does_not_hide_the_other_deployed_files_without_a_backup(tmp_path, folder):
    legacy = CanaryManager(tmp_path / "legacy.json")
    placed = legacy.deploy([folder])
    legacy.registry_path.write_text(json.dumps({"canaries": [*placed, {}]}), encoding="utf-8")
    Path(placed[0]["path"]).write_bytes(b"changed")
    report = CanaryManager(legacy.registry_path).verify()
    assert report.deployed == 3 and report.intact == 2
    assert "registry" in _statuses(report)


def test_a_registry_replaced_by_a_special_file_uses_the_copy(tmp_path, folder, monkeypatch):
    from core import canary
    mgr = _manager(tmp_path)
    mgr.deploy([folder])
    real = canary.open_regular

    def inspect_file(path):
        return None if Path(path) == mgr.registry_path else real(path)

    monkeypatch.setattr(canary, "open_regular", inspect_file)
    report = _manager(tmp_path).verify()
    assert _statuses(report) == ["registry"] and report.intact == 3


@pytest.mark.parametrize("which", ["main", "copy"])
def test_a_changed_file_is_kept_if_either_registry_still_records_the_original(
        tmp_path, folder, which):
    import hashlib
    mgr = _manager(tmp_path)
    placed = mgr.deploy([folder])
    changed = Path(placed[0]["path"])
    changed.write_bytes(b"modified test file")
    registry = mgr.registry_path if which == "main" else mgr.copy_path
    rows = json.loads(registry.read_text(encoding="utf-8"))
    rows["canaries"][0]["sha256"] = hashlib.sha256(changed.read_bytes()).hexdigest()
    registry.write_text(json.dumps(rows), encoding="utf-8")
    result = _manager(tmp_path).remove_report()
    assert result.removed == 2 and result.kept == [str(changed)]
    assert changed.read_bytes() == b"modified test file"
