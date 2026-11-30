"""fuzz/oom_trace.py: the memory tracer of the atheris harnesses (B4 attribution).

Fake memory readings only; nothing here allocates real memory or runs a fuzzer.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fuzz"))
import oom_trace


def _tracer(tmp_path, readings, **kw):
    values = iter(readings)
    out = (tmp_path / "trace.log").open("w+")
    tracer = oom_trace.Tracer(1000, lambda: "macro-doc", read_rss=lambda: next(values), out=out, **kw)
    return tracer, out


def _text(out):
    out.seek(0)
    return out.read()


def test_below_the_threshold_prints_nothing(tmp_path):
    tracer, out = _tracer(tmp_path, [10, 999])
    assert not tracer.sample() and not tracer.sample()
    assert _text(out) == ""


def test_crossing_names_the_target_and_dumps_the_python_stack(tmp_path):
    tracer, out = _tracer(tmp_path, [1500])
    assert tracer.sample()
    text = _text(out)
    assert "OOM-TRACE rss_mb=1500 threshold_mb=1000 target=macro-doc" in text
    assert "test_crossing_names_the_target_and_dumps_the_python_stack" in text   # the stack


def test_one_dump_per_crossing_and_again_after_memory_drops(tmp_path):
    tracer, out = _tracer(tmp_path, [1500, 1600, 900, 1200])
    assert [tracer.sample() for _ in range(4)] == [True, False, False, True]
    assert _text(out).count("OOM-TRACE") == 2


def test_the_number_of_dumps_is_capped(tmp_path):
    tracer, out = _tracer(tmp_path, [1500, 0, 1500, 0, 1500], max_dumps=2)
    assert sum(tracer.sample() for _ in range(5)) == 2


def test_no_reading_is_not_a_crossing(tmp_path):
    tracer, out = _tracer(tmp_path, [None])
    assert not tracer.sample()


def test_start_is_off_at_zero_and_without_proc(monkeypatch):
    monkeypatch.setenv("AEGIS_FUZZ_TRACE_MB", "0")
    assert oom_trace.start(lambda: "x") is None
    monkeypatch.setenv("AEGIS_FUZZ_TRACE_MB", "3072")
    monkeypatch.setattr(oom_trace, "rss_mb", lambda: None)
    assert oom_trace.start(lambda: "x") is None


def test_start_runs_a_daemon_thread_when_supported(monkeypatch):
    monkeypatch.delenv("AEGIS_FUZZ_TRACE_MB", raising=False)
    monkeypatch.setattr(oom_trace, "rss_mb", lambda: 1.0)
    started = []
    monkeypatch.setattr(oom_trace.Tracer, "start", lambda self, interval=0.1: started.append(self))
    tracer = oom_trace.start(lambda: "x")
    assert tracer is not None and tracer.threshold_mb == oom_trace.DEFAULT_MB and started == [tracer]


def test_rss_reader_returns_a_number_or_none():
    value = oom_trace.rss_mb()
    assert value is None or value > 0


def test_the_real_thread_samples_and_dumps(tmp_path):
    import time
    out = (tmp_path / "thread.log").open("w+")
    tracer = oom_trace.Tracer(1000, lambda: "hidden-pdf", read_rss=lambda: 2000.0, out=out)
    tracer.start(interval=0.01)
    deadline = time.monotonic() + 5
    while tracer.dumps == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert tracer.dumps == 1 and "target=hidden-pdf" in _text(out)
