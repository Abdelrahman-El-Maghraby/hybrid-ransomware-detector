"""A program that the live protection suspended and that another program resumes (CR-128).

Synthetic events and stand-ins, one child process of this test, and the harmless simulator
(tools/encryption_simulator.py) on throwaway files in a temporary folder."""

import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from core import containment as C
from core import runtime_guard as G
from core import runtime_sources as S
from core.runtime_guard import BehaviourTracker, FileEvent, RuntimeGuard, make_stopper
from tests.test_runtime_guard import SIM, ListSource, make_victims, plain_left

PID = 4_000_077


@pytest.fixture
def world(monkeypatch):
    """What the system says about the stopped program: suspended, running or not known."""
    state = {"suspended": True, "start": "first", "user": False}
    monkeypatch.setattr(C, "is_suspended", lambda pid, system="": state["suspended"])
    monkeypatch.setattr(C, "process_start", lambda pid, *a, **k: state["start"])
    return state


def _guard(world):
    stops = []
    guard = RuntimeGuard(ListSource([]), BehaviourTracker(encrypted_files=5),
                         lambda v: stops.append(v) or {"stopped": ["it"], "pids": [v.pid]},
                         released=lambda pid: world["user"])
    return guard, stops


def _writes(guard, label, after=0.0, files=5):
    now = time.monotonic() + after
    return guard.handle([FileEvent(PID, f"/data/{label}{i}", now, "write", True, "sim")
                         for i in range(files)])


def test_late_writes_of_a_suspended_program_count_for_nothing(world):
    guard, stops = _guard(world)
    assert len(_writes(guard, "a")) == 1
    assert _writes(guard, "b", after=5, files=50) == [] and len(stops) == 1


@pytest.mark.parametrize("known", [False, None])
def test_a_program_that_another_one_resumed_is_judged_again(world, known):
    guard, stops = _guard(world)
    _writes(guard, "a")
    world["suspended"] = known
    assert _writes(guard, "b", after=0.3, files=50) == []       # written before the stop
    again, = _writes(guard, "c", after=5)
    assert again.resumed == 1 and "another program had resumed it" in again.summary()
    third, = _writes(guard, "d", after=12)
    assert third.resumed == 2 and [v.resumed for v in stops] == [0, 1, 2]


def test_a_program_that_the_user_resumed_is_left_alone(world):
    guard, stops = _guard(world)
    _writes(guard, "a")
    world.update(suspended=False, user=True)
    assert _writes(guard, "b", after=5, files=50) == []
    world["user"] = False                                       # for as long as it lives
    assert _writes(guard, "c", after=50, files=50) == [] and len(stops) == 1


def test_a_later_program_with_the_same_number_starts_without_a_record(world):
    guard, stops = _guard(world)
    _writes(guard, "a")
    world.update(suspended=False, start="second")
    later, = _writes(guard, "b", after=5)
    assert later.resumed == 0 and "resumed" not in later.summary() and len(stops) == 2


def test_the_third_stop_ends_the_program(monkeypatch, tmp_path):
    ended = []

    def contain(pids, terminate=False, **kwargs):
        ended.append(terminate)
        return C.ContainmentResult(stopped=["it"], pids=list(pids))

    monkeypatch.setattr(C, "contain_pids", contain)
    stop = make_stopper({"containment_state_file": str(tmp_path / "s.json"), "remote_guard": False})
    modes = [stop(G.Verdict(PID, "sim", "wrote", ["/data/a"], [], 10, 1.0, resumed=n))["mode"]
             for n in (0, 1, 2)]
    assert ended == [False, False, True] and modes == ["suspend", "suspend", "terminate"]


def test_the_service_asks_the_record_of_suspended_programs(tmp_path):
    state = tmp_path / "s.json"
    released = G.resumed_by_user({"containment_state_file": str(state)})
    C.record_suspended(state, [PID])
    assert not released(PID)
    C._save_state(state, {"suspended": {}})                     # what --resume-pid leaves
    assert released(PID)
    assert not G.resumed_by_user({"containment_state_file": str(state),
                                  "runtime_guard_mode": "terminate"})(PID)
    assert not G.resumed_by_user({})(PID)


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="read on Linux and macOS")
def test_a_suspended_child_is_recognised():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        assert C.is_suspended(child.pid) is False
        child.send_signal(signal.SIGSTOP)
        _until(lambda: C.is_suspended(child.pid) is True)
        child.send_signal(signal.SIGCONT)
        _until(lambda: C.is_suspended(child.pid) is False)
        child.kill()
        _until(lambda: C.is_suspended(child.pid) is None)       # ended, not yet collected
    finally:
        child.kill()
        child.wait(timeout=30)
    assert C.is_suspended(child.pid) is None
    assert C.is_suspended(os.getpid(), "Windows") is None


def _until(true):
    deadline = time.monotonic() + 10
    while not true():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_the_simulator_with_a_companion_that_resumes_it_is_ended():
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as state:
        folder, sim, modes = Path(d), None, []
        make_victims(folder, 400)
        config = {"containment_state_file": str(Path(state) / "s.json"), "remote_guard": False}
        stop = make_stopper(config)

        def with_companion(verdict):
            outcome = stop(verdict)
            modes.append(outcome["mode"])
            threading.Timer(0.1, C.resume, [sim.pid]).start()
            return outcome

        source = S.WatchdogSource([d])
        guard = RuntimeGuard(source, BehaviourTracker(), with_companion,
                             may_stop=lambda pid: sim is not None and pid == sim.pid,
                             released=G.resumed_by_user(config))
        if not guard.start():
            pytest.skip(f"{source.name} source unavailable here")
        time.sleep(0.5)
        try:
            sim = subprocess.Popen([sys.executable, str(SIM), d, "--hold", "0.04", "--delay", "0.03"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            code = sim.wait(timeout=90)
        finally:
            guard.stop()
            if sim is not None and sim.poll() is None:
                sim.kill()
                sim.wait(timeout=30)
        assert modes == ["suspend", "suspend", "terminate"] and code != 0
        assert plain_left(folder) > 0, "the simulator finished before it was ended"
