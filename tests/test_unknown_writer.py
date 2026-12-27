"""CR-79. Only the best-effort source's unresolved writes may trip without a PID."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core import containment, outbox, response
from core import runtime_guard as guard
from core import runtime_sources as sources
from core.mailer import build_message
from core.remote_sessions import SmbSessionSource
from core.runtime_guard import BehaviourTracker, FileEvent, RuntimeGuard, Verdict
from tests.test_writer_attribution import Stage, encrypt, make


def unknown(path, t=10.0, encrypted=True):
    return FileEvent(0, path, t, "unattributed", encrypted)


def ticks(monkeypatch, source, times):
    """Deliver batches from a fake clock and a scripted file watcher."""
    clock = SimpleNamespace(monotonic=lambda: now, perf_counter=lambda: now)
    monkeypatch.setattr(sources, "time", clock)
    monkeypatch.setattr(source, "available", lambda: True)
    monkeypatch.setattr(source, "_start", lambda: None)
    stop = SimpleNamespace(is_set=lambda: False, wait=lambda _: None)
    batches = source.events(stop)
    for now in times:
        yield next(batches)


@pytest.mark.parametrize("late", [sources.LOOK_SECONDS, sources.WAIT_SECONDS + 1])
def test_unknown_burst_reaches_alert_even_if_next_poll_is_late(tmp_path, monkeypatch, late):
    paths, stage = make(tmp_path, 10), Stage(tmp_path, known=False)
    encrypt(paths)
    stage.open = [(77, "reader", paths[0])]
    for path in paths:
        stage.source.note(path)
    first, pending, due = ticks(monkeypatch, stage.source, [10, 10.5, 10 + late])
    assert first == pending == []
    assert [(e.path, e.pid, e.kind, e.ts) for e in due] == [
        (path, 0, "unattributed", 10) for path in paths]
    stopped, allowed, sent, ran = Mock(), Mock(), [], Mock()
    monkeypatch.setattr(outbox, "queue_and_send", lambda alerts, cfg: sent.extend(alerts))
    monkeypatch.setattr(response, "respond", ran)
    callback = guard.make_on_trip({"runtime_guard_response": "stop_writers,network_off"})
    live = RuntimeGuard(stage.source, BehaviourTracker(), stopped, callback, allowed)
    live.recorder, live.fileless = Mock(), Mock()
    verdict, = live.handle(due)
    assert verdict.pid == 0 and "Unknown writer" in verdict.summary()
    assert not any(m.mock_calls for m in (allowed, stopped, ran, live.recorder, live.fileless))
    alert, = sent
    assert alert["webhook"]["mode"] == "alert_only"
    assert alert["webhook"]["action"]["stopped"] == []
    assert alert["webhook"]["files"] == sorted(paths)
    assert "runtime_writer_unknown" in alert["email"]["reason_codes"]


def test_no_duplicate_delivery_or_blame_and_proof_still_works(tmp_path, monkeypatch):
    paths, stage = make(tmp_path, 12), Stage(tmp_path)
    encrypt(paths[:10])
    for path in paths[:10]:
        stage.source.note(path)
    batches = ticks(monkeypatch, stage.source, [10, 12, 12.1, 12.2, 12.3])
    assert next(batches) == []
    tracker = BehaviourTracker()
    assert [v.pid for e in next(batches) if (v := tracker.feed(e))] == [0]
    assert not tracker.tripped and tracker.tracked() == 0
    assert next(batches) == []
    stage.open = [(500, "writer", p) for p in paths[10:]]
    stage.source.note(paths[10])
    encrypt(paths[10:11])
    assert not next(batches)
    stage.open = []
    encrypt(paths[10:])
    for path in paths[10:]:
        stage.source.note(path)
    writes = next(batches)
    assert len(writes) == 12 and {e.pid for e in writes} == {500}
    assert [v.pid for e in writes if (v := tracker.feed(e))] == [500]


def test_unknown_distinct_counts_expiry_and_rearm():
    tracker = BehaviourTracker(encrypted_files=3, window=4)
    for _ in range(10):
        assert tracker.feed(unknown("a", 1)) is None
    assert tracker.feed(unknown("b", 3)) is None
    assert tracker.feed(unknown("c", 6)) is None
    assert tracker.feed(unknown("d", 6, False)) is None
    assert tracker.feed(unknown("e", 6)).encrypted_files == ["b", "c", "e"]
    for p in "fgh":
        assert tracker.feed(unknown(p, 7)) is None
    assert tracker.feed(unknown("i", 12)) is None
    assert tracker.feed(unknown("j", 12)) is None
    assert tracker.feed(unknown("k", 12)).pid == 0
    assert not tracker.has_encrypted(0) and not tracker.tripped


def test_unknown_note_and_invalid_events_stay_separate():
    tracker = BehaviourTracker(encrypted_files=4, note_files=2)
    for pid, kind in [(0, "write"), (-1, "unattributed"), (0, "inhibit"), (2, "unattributed")]:
        for name in "abcd":
            assert tracker.feed(FileEvent(pid, name, 10, kind, True)) is None
    assert tracker.feed(unknown("a")) is None
    assert tracker.feed(unknown("HOW_TO_DECRYPT.txt", encrypted=False)) is None
    result = tracker.feed(unknown("b"))
    assert result.notes == ["HOW_TO_DECRYPT.txt"] and result.pid == 0


def test_replaced_by_ordinary_content_is_not_a_burst(tmp_path, monkeypatch):
    paths, stage = make(tmp_path, 10), Stage(tmp_path)
    encrypt(paths)
    assert stage.step(paths, 1) == []
    make(tmp_path, 10)
    for path in paths:
        stage.source.note(path)
    batch, = ticks(monkeypatch, stage.source, [3])
    assert len(batch) == 10 and all(e.kind == "write" and e.encrypted is False for e in batch)


def test_smb_second_observer_emits_no_duplicate(tmp_path, monkeypatch):
    source = SmbSessionSource([str(tmp_path)], poll=list)
    paths = make(tmp_path, 10)
    encrypt(paths)
    assert source.attribute(paths, now=10) == []
    assert list(ticks(monkeypatch, source, [13])) == [[]]


def test_unknown_writer_alert_does_not_claim_a_stop(monkeypatch):
    verdict = Verdict(0, "", "changed files", ["a"], [], 10, 1)
    monkeypatch.setattr(containment, "process_table", lambda system: {})
    stop = Mock()
    monkeypatch.setattr(containment, "contain_pids", stop)
    outcome = guard.make_stopper({"remote_guard": False})(verdict)
    stop.assert_not_called()
    assert outcome["mode"] == "alert_only" and outcome["pids"] == []
    fields = outbox.runtime_alert(verdict, outcome)["email"]
    message = build_message(fields, "a@example.com", ["b@example.com"])
    assert "unknown writer" in str(message["Subject"]).lower()
    assert "stopped" not in str(message["Subject"]).lower()
    assert "alert only" in message.get_content().lower()
