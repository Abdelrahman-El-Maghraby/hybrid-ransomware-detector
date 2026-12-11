"""Shared set-up for the end-to-end tests (part 5.8, A3): the Stage 2 driver runs
(VERIFICATION_MATRIX section 39, parts 2.1, 2.2, 2.11, 2.14 and 2.15) as
repeatable checks.

Each test starts a real entry point (`RansomwareScanner.py`, `api.server`) in a
child process, with HOME and USERPROFILE in a temporary folder, the null keyring,
no LLM and no external service. Inputs are the synthetic regression corpus and
generated inert files.

Entry points read the `.env` next to the code (engine/config.py, ENV_FILE) and the
first run may rewrite it (secrets moved to the keyring). The tests therefore refuse
to start one from a checkout that has a `.env`: run them from a worktree or clone
without it, as CI does. Every setting named in `.env.example` is also removed
from the child's environment, so nothing exported in the developer's shell
changes what the tests see."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "RansomwareScanner.py"
SCHEMA = ROOT / "api" / "scan_result.schema.json"

needs_no_env_file = pytest.mark.skipif(
    (ROOT / ".env").exists(),
    reason="end-to-end tests start entry points; run them from a checkout with no .env")


def _setting_names() -> List[str]:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    return sorted(set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", text, re.M)))


SETTING_NAMES = _setting_names()


def child_env(home: Path, **settings: str) -> Dict[str, str]:
    """The environment of an entry point: a temporary home and only `settings`."""
    env = {k: v for k, v in os.environ.items()
           if k not in SETTING_NAMES and not (k.endswith("_FILE") and k[:-5] in SETTING_NAMES)}
    home.mkdir(parents=True, exist_ok=True)
    env.update({"HOME": str(home), "USERPROFILE": str(home), "PYTHONIOENCODING": "utf-8",
                "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring",
                "LLM_PROVIDER": "none", "SCAN_DIRECTORIES": str(home / "nothing-here")})
    env.update(settings)
    return env


def run_cli(cwd: Path, home: Path, *args: str, timeout: float = 240,
            **settings: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCANNER), *args], cwd=cwd,
                          env=child_env(home, **settings), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout)


def app_dir(home: Path) -> Path:
    return home / "RansomwareScanner"


def read_jsonl(path: Path) -> List[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def schema_errors(records: List[dict]) -> List[str]:
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
    return [f"{r.get('file_name')}: {e.message}" for r in records
            for e in validator.iter_errors(r)]


def indicators(record: dict) -> set:
    """As tests/test_regression_corpus.py compares them (the ML opinion left out)."""
    return {c["indicator"] for c in record["score_breakdown"]["contributions"]} - {"ml_classifier"}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def output(run: subprocess.CompletedProcess, tail: int = 3000) -> str:
    return f"exit {run.returncode}\n--- stdout\n{run.stdout[-tail:]}\n--- stderr\n{run.stderr[-tail:]}"


def first(items: List[dict], **match) -> Optional[dict]:
    return next((i for i in items if all(i.get(k) == v for k, v in match.items())), None)
