"""A2 (part 5.6): mypy checks the GUI, the tools and the CLI too, not only the
engine, core, detectors and API, so a wrong type there fails the quality job."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _mypy_files():
    if sys.version_info < (3, 11):
        pytest.skip("tomllib needs Python 3.11")
    import tomllib
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mypy"]["files"]


def test_mypy_covers_the_gui_tools_and_cli():
    files = _mypy_files()
    for target in ("engine", "core", "detectors", "api", "aegis_gui", "tools",
                   "RansomwareScanner.py"):
        assert target in files
