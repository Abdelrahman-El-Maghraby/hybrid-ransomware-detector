"""tools/demo_guard.py: the narrated demo stops the simulator and restores
every file it encrypted, with and without a ransom note. Throwaway files in a
new temporary folder only; only the simulator may be stopped."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import demo_guard


@pytest.mark.parametrize("extra", [[], ["--no-note"]], ids=["note", "speed"])
def test_the_demo_stops_the_encryptor_and_restores_the_files(capsys, extra):
    # 200 files (the demo's default), not 60: with 60 the simulator sometimes
    # finished before the best-effort watchdog source saw it (Linux CI, Python 3.9)
    assert demo_guard.main(["--files", "200", "--pause", "0", "--source", "watchdog",
                            "--no-colour", *extra]) == 0
    out = capsys.readouterr().out
    assert "STOPPED pid" in out and "match the originals byte for byte" in out
    assert "aegis-demo-" in out
