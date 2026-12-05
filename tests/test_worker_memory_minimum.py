"""WM-1: on Linux a worker memory limit below 1024 MB stops every worker from
starting, so the configuration check refuses it instead of failing each scan."""

import pytest

import engine.validation as V


def _errors(monkeypatch, platform, **cfg):
    monkeypatch.setattr(V.sys, "platform", platform)
    return [e for e in V.validate_config(cfg)[0] if "WORKER_MEMORY_MB" in e]


@pytest.mark.parametrize("mb", [1, 512, 1023])
def test_a_low_limit_is_refused_on_linux(monkeypatch, mb):
    errors = _errors(monkeypatch, "linux", worker_memory_mb=mb)
    assert len(errors) == 1 and "too low on Linux" in errors[0] and "1024" in errors[0]


@pytest.mark.parametrize("mb", [0, 1024, 2048])
def test_no_limit_the_minimum_and_the_default_pass(monkeypatch, mb):
    assert _errors(monkeypatch, "linux", worker_memory_mb=mb) == []


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_other_platforms_keep_low_limits(monkeypatch, platform):
    assert _errors(monkeypatch, platform, worker_memory_mb=512) == []


def test_no_isolation_means_no_worker_to_limit(monkeypatch):
    assert not any("too low" in e for e in
                   _errors(monkeypatch, "linux", worker_memory_mb=512, isolate_scans=False))
