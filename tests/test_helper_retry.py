"""A simulated process table changes while the kernel checks a signal (CR-78)."""

import logging

import pytest

from engine.helper_processes import Descendants, MacProcesses
from tests.test_helper_processes_libproc import FakeLibproc, _tree


class ChangingTable(FakeLibproc):
    """Record a refused request and change the table before user space sees the result."""

    def __init__(self, changes):
        super().__init__(_tree())
        self.changes = iter(changes)

    def _signal(self, ref, sig):
        super()._signal(ref, sig)
        pid = ref._obj[5]
        if pid != 30:
            return 0
        action = next(self.changes, None)
        if not action:
            return 0
        old = self.procs[pid]
        if action == "exec":
            self.procs[pid] = (*old[:3], old[3] + 1, *old[4:])
        elif action == "reused":
            self.procs[pid] = (901, 900, 90, 100, 99, 90)
        elif action == "gone":
            del self.procs[pid]
        elif action == "unreadable":
            self.short.add(pid)
        else:
            assert action == "denied"
        return -1


@pytest.mark.parametrize("count", [1, 2])
def test_signal_is_retried_with_a_fresh_token_after_exec(count):
    lib = ChangingTable(["exec"] * count)
    tracker = Descendants(10, MacProcesses(lib))
    tracker.stop(9)
    assert lib.sent == [(30, 9 + n, 9) for n in range(count + 1)] + [(20, 8, 9)]
    assert not tracker.known


@pytest.mark.parametrize("change", ["reused", "gone", "unreadable"])
def test_no_second_signal_without_a_verified_lifetime(change):
    lib = ChangingTable([change])
    tracker = Descendants(10, MacProcesses(lib))
    tracker.stop(9)
    assert lib.sent == [(30, 9, 9), (20, 8, 9)]


@pytest.mark.parametrize("refusal", ["exec", "denied"])
def test_a_persistent_refusal_is_bounded_and_reported(refusal, caplog):
    lib = ChangingTable([refusal] * 12)
    tracker = Descendants(10, MacProcesses(lib))
    with caplog.at_level(logging.WARNING):
        tracker.stop(9)
    attempts = [p for p in lib.sent if p[0] == 30]
    assert 1 <= len(attempts) <= 3
    assert lib.sent[-1] == (20, 8, 9)
    assert "helper" in caplog.text.lower() and "signal" in caplog.text.lower()
    assert tracker.known == {30: 300}
    lib.changes = iter(())
    lib.procs.pop(20)
    tracker.stop(9)
    assert not tracker.known and lib.sent[-1][0] == 30


@pytest.mark.parametrize("failure", [PermissionError, RuntimeError])
def test_a_signal_error_does_not_abandon_other_helpers(monkeypatch, caplog, failure):
    lib = FakeLibproc(_tree())
    procs = MacProcesses(lib)
    send = procs.signal

    def fail_one(pid, unique, sig):
        if pid == 30:
            raise failure("mock problem")
        return send(pid, unique, sig)

    monkeypatch.setattr(procs, "signal", fail_one)
    tracker = Descendants(10, procs)
    with caplog.at_level(logging.WARNING):
        tracker.stop(9)
    assert lib.sent == [(20, 8, 9)]
    assert tracker.known == {30: 300} and "helper" in caplog.text.lower()
    assert "mock problem" not in caplog.text


def test_pid_replacement_after_one_retry_is_not_signalled():
    lib = ChangingTable(["exec", "reused"])
    Descendants(10, MacProcesses(lib)).stop(9)
    assert lib.sent == [(30, 9, 9), (30, 10, 9), (20, 8, 9)]


def test_group_does_not_reintroduce_a_reused_helper_number():
    lib = FakeLibproc(_tree())
    tracker = Descendants(10, MacProcesses(lib))
    tracker.collect(force=True)
    # The group and apparent parent remain, but the original process is gone, and the
    # kernel names another parent at the start of the new one.
    lib.procs[30] = (999, 900, 20, 10, 8, 10)
    tracker.stop(9)
    assert lib.sent == [(20, 8, 9)]


@pytest.mark.parametrize("failed", ["read", "children", "group"])
def test_a_discovery_failure_does_not_block_known_siblings(monkeypatch, failed, caplog):
    lib = FakeLibproc(_tree())
    backend = MacProcesses(lib)
    tracker = Descendants(10, backend)
    tracker.collect(force=True)
    original = getattr(backend, failed)

    def denied(pid):
        if failed == "group" or pid == 30:
            raise PermissionError("sensitive diagnostic")
        return original(pid)

    monkeypatch.setattr(backend, failed, denied)
    with caplog.at_level(logging.WARNING):
        tracker.stop(9)
    assert (20, 8, 9) in lib.sent
    assert ((30, 9, 9) in lib.sent) == (failed != "read")
    assert "helper" in caplog.text.lower() and "sensitive diagnostic" not in caplog.text


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_no_unverified_group_fallback_on_mac(tmp_path, monkeypatch, platform, caplog):
    from types import SimpleNamespace

    from engine import workers

    calls = []
    monkeypatch.setattr(workers, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(workers, "signal", SimpleNamespace(SIGKILL=9))
    monkeypatch.setattr(workers, "os", SimpleNamespace(killpg=lambda p, s: calls.append((p, s))))
    w = object.__new__(workers._Worker)
    w.pgid, w.descendants = 123, None
    w.proc = SimpleNamespace(kill=lambda: calls.append("worker"), join=lambda timeout: None)
    w.parent = SimpleNamespace(close=lambda: None)
    w.temp_dir = str(tmp_path / "own-worker")
    with caplog.at_level(logging.WARNING):
        w.kill()
    assert ("helper" in caplog.text.lower()) == (platform == "darwin")
    assert calls == (["worker"] if platform == "darwin" else [(123, 9), "worker"])


@pytest.mark.parametrize("gone_between", [True, False])
def test_reuse_before_teardown_cannot_be_rediscovered_on_a_later_poll(gone_between):
    lib = FakeLibproc(_tree())
    tracker = Descendants(10, MacProcesses(lib))
    tracker.collect(force=True)
    assert tracker.known == {20: 200, 30: 300}
    if gone_between:
        del lib.procs[30]
        tracker.collect(force=True)
    lib.procs[30] = (999, 900, 20, 10, 8, 10)
    tracker.collect(force=True)
    tracker.collect(force=True)
    tracker.stop(9)
    assert lib.sent == [(20, 8, 9)]


def test_a_later_helper_of_the_worker_with_a_used_number_is_tracked():
    """Numbers come round in a long scan. The kernel's record of the parent at the start of a
    process proves the second helper as well as the first; it was left running. (CR-121)"""
    lib = FakeLibproc({10: (100, 1, 1, 7, 0, 10)})
    tracker = Descendants(10, MacProcesses(lib))
    for unique in range(200, 260):
        lib.procs[20] = (unique, 100, 10, unique, 7, 10)
        tracker.collect(force=True)
        assert tracker.known == {20: unique} and tracker.live_pids() == [20]
        del lib.procs[20]
    lib.procs[20] = (300, 100, 10, 41, 7, 10)
    tracker.stop(9)
    assert lib.sent == [(20, 41, 9)]


def test_a_temporary_read_error_before_stop_does_not_hide_the_original_helper():
    lib = FakeLibproc(_tree())
    tracker = Descendants(10, MacProcesses(lib))
    tracker.collect(force=True)
    lib.short.add(30)
    tracker.collect(force=True)
    lib.short.remove(30)
    tracker.stop(9)
    assert sorted(lib.sent) == [(20, 8, 9), (30, 9, 9)]


def test_two_missing_versions_do_not_prove_parentage():
    lib = FakeLibproc({10: (100, 1, 1, 0, 0, 10),
                       20: (200, 100, 10, 8, 0, 10),
                       40: (400, 900, 1, 9, 0, 10)})
    Descendants(10, MacProcesses(lib)).stop(9)
    assert lib.sent == [(20, 8, 9)]


def test_a_missing_version_does_not_authorise_a_signal():
    lib = FakeLibproc(_tree())
    lib.procs[30] = (300, 200, 20, 0, 8, 10)
    Descendants(10, MacProcesses(lib)).stop(9)
    assert lib.sent == [(20, 8, 9)]
