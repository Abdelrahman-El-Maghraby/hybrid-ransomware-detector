"""CR-132. Several processes that share the encryption are reported, and none of them is stopped."""

from unittest.mock import Mock

import pytest

from core import outbox
from core import runtime_guard as guard
from core.runtime_guard import BehaviourTracker, EventSource, FileEvent, RuntimeGuard


def write(pid, number, t, encrypted=True, name="openssl", path=""):
    return FileEvent(pid, path or f"/home/me/Documents/{number}.docx.locked", t, "write", encrypted, name)


def trips(events, tracker=None):
    tracker = tracker or BehaviourTracker()
    return [v for e in events if (v := tracker.feed(e))]


def test_one_process_for_each_file_is_reported():
    verdict, = trips([write(100 + i, i, i * 0.05) for i in range(30)])
    assert verdict.pid == 0 and len(verdict.encrypted_files) == 20
    assert verdict.summary().startswith("20 processes (openssl) wrote encrypted-looking files at ransomware speed")


def test_eight_workers_are_reported():
    events = sorted((write(100 + w, w * 10 + i, i * 0.2 + w * 0.01, name="") for w in range(8) for i in range(6)),
                    key=lambda e: e.ts)
    verdict, = trips(events)
    assert verdict.pid == 0 and "8 processes (pid 100, pid 101, pid 102, …)" in verdict.summary()


def test_a_note_of_the_script_and_files_of_its_helpers_are_reported():
    note = write(50, 0, 0.0, False, "bash", "/home/me/Documents/HOW_TO_DECRYPT.txt")
    verdict, = trips([note] + [write(100 + i, i, 1 + i * 0.1) for i in range(5)])
    assert verdict.pid == 0 and verdict.notes == [note.path] and len(verdict.encrypted_files) == 3


@pytest.mark.parametrize("events", [
    [write(100 + i, i, i * 0.05) for i in range(19)],                               # too few
    [write(100 + i, i, i * 0.6) for i in range(60)],                                # too slow
    [write(100 + i, i, i * 0.05, encrypted=False) for i in range(60)],              # ordinary files
    [write(100 + i, 1, i * 0.05) for i in range(60)],                               # always the same file
], ids=["few", "slow", "ordinary", "same-file"])
def test_ordinary_work_of_several_programs_is_not_reported(events):
    assert trips(events) == []


def test_one_program_beside_others_is_judged_alone():
    events = [write(7, i, i * 0.05, name="locker") for i in range(40)] + [write(8, 90, 0.3), write(9, 91, 0.4)]
    assert [v.pid for v in trips(sorted(events, key=lambda e: e.ts))] == [7]


def test_the_report_is_repeated_once_for_each_window():
    found = trips([write(100 + i, i, i * 0.05) for i in range(500)])                # 25 seconds
    assert [v.pid for v in found] == [0, 0, 0]


def test_the_memory_for_it_is_bounded():
    tracker = BehaviourTracker()
    trips([write(100 + i, i, 0.0) for i in range(5000)], tracker)
    assert len(tracker._shared) <= guard.MAX_EVENTS_PER_PID


def test_nothing_is_stopped_and_the_alert_is_sent(monkeypatch):
    sent, stopper = [], Mock()
    monkeypatch.setattr(outbox, "queue_and_send", lambda alerts, cfg: sent.extend(alerts))
    live = RuntimeGuard(EventSource(), BehaviourTracker(), stopper,
                        guard.make_on_trip({"runtime_guard_response": "stop_writers,network_off"}))
    live._own = -1
    assert len(live.handle([write(100 + i, i, i * 0.05) for i in range(20)])) == 1
    stopper.assert_not_called()
    alert, = sent
    assert alert["webhook"]["mode"] == "alert_only" and alert["webhook"]["action"]["stopped"] == []
    assert alert["webhook"]["action"]["skipped"] == ["several processes, alert only"]
    assert "20 processes (openssl)" in alert["webhook"]["summary"]
