"""Replay of runtime-guard event traces (core/runtime_replay.py).

Every bundled trace in tests/data/replay must do what its header expects:
encryptor traces trip, busy benign traces do not, and the traces marked
known_gap record today's wrong result so a fix (or a regression) shows up.
No process is started or stopped and no protected file is read."""

import json
import os
import subprocess
import sys

import pytest

from core import runtime_replay as R
from tools import make_replay_traces

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRACES = os.path.join(ROOT, "tests", "data", "replay")
FILES = R.trace_files([TRACES])


def _trace(header, events):
    return R.parse([json.dumps(header)] + [json.dumps(e) for e in events], "t")


@pytest.mark.parametrize("path", FILES, ids=[os.path.basename(f)[:-6] for f in FILES])
def test_bundled_trace_does_what_it_expects(path):
    result = R.replay(R.load(path))
    assert result.ok, result.problems
    assert result.events > 0


def test_the_bundled_traces_match_their_generator(tmp_path):
    make_replay_traces.main(["--out", str(tmp_path)])
    made = sorted(os.listdir(tmp_path))
    assert made == sorted(os.path.basename(f) for f in FILES)
    for name in made:
        with open(tmp_path / name, encoding="utf-8") as a, \
                open(os.path.join(TRACES, name), encoding="utf-8") as b:
            assert a.read() == b.read(), f"{name}: run tools/make_replay_traces.py"


def test_the_set_covers_both_sources_and_both_outcomes():
    traces = [R.load(f) for f in FILES]
    assert {t.source for t in traces} == {"file", "etw"}
    assert sum(t.expect == "trip" and not t.known_gap for t in traces) >= 5
    assert sum(t.expect == "no_trip" and not t.known_gap for t in traces) >= 5


def test_the_times_of_a_trace_are_not_mixed_with_the_clock_of_this_computer(monkeypatch):
    """The clock of Python 3.9 starts at zero on macOS. A program that goes on after its trip, as nothing is
    stopped in a replay, was then taken for one that somebody had resumed, and judged again."""
    monkeypatch.setattr("core.runtime_guard.time.monotonic", lambda: 0.0)
    result = R.replay(R.load(os.path.join(TRACES, "encryptor-in-place.jsonl")))
    assert [(trip.pid, trip.lost) for trip in result.trips] == [(5150, 10)] and result.ok


def test_a_mismatch_is_reported_not_hidden():
    events = [{"t": i * 0.05, "pid": 10, "path": f"d/{i}.bin", "content": "random"}
              for i in range(20)]
    result = R.replay(_trace({"source": "file", "expect": "no_trip"}, events))
    assert not result.ok and "tripped" in result.problems[0]
    result = R.replay(_trace({"source": "file", "expect": "trip", "expect_pids": [11],
                              "max_lost": 3}, events))
    assert any("expected pid(s) [11]" in p for p in result.problems)
    assert any("more than 3" in p for p in result.problems)


def test_settings_from_the_header_and_the_caller_apply():
    events = [{"t": i * 0.05, "pid": 10, "path": f"d/{i}.bin", "content": "random"}
              for i in range(6)]
    trace = _trace({"source": "file", "expect": "trip",
                    "config": {"runtime_guard_encrypted_files": 5}}, events)
    assert R.replay(trace).trips[0].lost == 5
    assert not R.replay(trace, {"runtime_guard_encrypted_files": 50}).trips


def test_content_kinds_decide_whether_a_write_counts():
    for kind, counted in [("random", True), ("text", False), ("png", False), ("zip", False),
                          ("kdbx", False), ("age", False), ("openssl", False),
                          ("openpgp", False), ("luks", False), ("mp4", False),
                          ("webm", False)]:
        events = [{"t": i * 0.05, "pid": 10, "path": f"d/{i}", "content": kind}
                  for i in range(12)]
        tripped = bool(R.replay(_trace({"source": "file", "expect": "trip"}, events)).trips)
        assert tripped is counted, kind


def test_etw_writes_count_only_once_finished():
    # a file created and written but never closed counts after the settle time
    events = [{"t": 0.0, "event": "create", "pid": 20, "object": 8 * i, "path": f"d/{i}",
               "content": "random"} for i in range(1, 11)]
    events += [{"t": 0.01, "event": "write", "pid": 20, "object": 8 * i}
               for i in range(1, 11)]
    trace = _trace({"source": "etw", "expect": "trip"}, events)
    result = R.replay(trace)
    assert [t.pid for t in result.trips] == [20]
    assert result.trips[0].t >= 0.5                     # SETTLE_SECONDS after the writes


@pytest.mark.parametrize("lines, message", [
    ([], "empty trace"),
    (["{"], "not JSON"),
    (["[]"], "JSON object"),
    (['{"source": "x", "expect": "trip"}'], "source must be"),
    (['{"expect": "maybe"}'], "expect must be"),
    (['{"expect": "trip"}', '{"t": "a", "pid": 1, "path": "x"}'], "'t' must be a number"),
    (['{"expect": "trip"}', '{"t": 0, "pid": 1.5, "path": "x"}'], "whole number"),
    (['{"expect": "trip"}', '{"t": 0, "pid": 1, "path": "x", "content": "mp3"}'],
     "unknown content"),
    (['{"expect": "trip"}', '{"t": 0, "pid": 1}'], "needs a 'path'"),
    (['{"expect": "trip"}', '{"t": 0, "pid": 1, "kind": "inhibit"}'], "needs a 'command'"),
    (['{"expect": "trip"}', '{"t": 0, "pid": 1, "kind": "read", "path": "x"}'],
     "'write' or 'inhibit'"),
    (['{"expect": "trip"}', '{"t": 1, "pid": 1, "path": "x"}', '{"t": 0, "pid": 1, "path": "y"}'],
     "time order"),
    (['{"expect": "trip", "source": "etw"}', '{"t": 0, "pid": 1, "event": "open"}'],
     "unknown ETW event"),
    (['{"expect": "trip", "source": "etw"}', '{"t": 0, "pid": 1, "event": "write"}'],
     "integer 'object'"),
    (['{"expect": "trip", "source": "etw"}', '{"t": 0, "pid": 1, "event": "process_start"}'],
     "needs a 'command'"),
    (['{"expect": "trip", "max_lost": "3"}'], "max_lost"),
])
def test_malformed_traces_are_refused(lines, message):
    with pytest.raises(R.TraceError, match=message):
        R.parse(lines, "t")


def test_cli_prints_the_table_and_fails_on_a_mismatch(tmp_path):
    env = dict(os.environ, LLM_PROVIDER="none")
    tool = os.path.join(ROOT, "tools", "replay_events.py")
    ok = subprocess.run([sys.executable, tool, TRACES], capture_output=True, text=True,
                        env=env, timeout=300)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "| encryptor-fast-rename | file | trip | ok |" in ok.stdout
    assert f"{len(FILES)} of {len(FILES)} traces as expected" in ok.stdout
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"expect": "no_trip"}\n' + "".join(
        json.dumps({"t": i * 0.05, "pid": 3, "path": f"d/{i}", "content": "random"}) + "\n"
        for i in range(12)), encoding="utf-8")
    worse = subprocess.run([sys.executable, tool, str(bad)], capture_output=True, text=True,
                           env=env, timeout=300)
    assert worse.returncode == 1 and "MISMATCH" in worse.stdout
    (tmp_path / "broken.jsonl").write_text("{", encoding="utf-8")
    broken = subprocess.run([sys.executable, tool, str(tmp_path / "broken.jsonl")],
                            capture_output=True, text=True, env=env, timeout=300)
    assert broken.returncode == 2 and "not JSON" in broken.stderr
