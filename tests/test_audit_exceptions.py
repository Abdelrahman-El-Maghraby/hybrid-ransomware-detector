"""tools/audit_exceptions.py: an advisory that the dependency audits pass over for a while."""

import re
import subprocess
import sys
from datetime import date
from pathlib import Path

import tools.refresh_locks as R
from tools.audit_exceptions import EXCEPTIONS, options

ROOT = Path(__file__).resolve().parent.parent


def test_an_exception_ends_by_itself():
    assert options(date(2027, 1, 10)) == ["--ignore-vuln", "CVE-2026-137940"]
    assert options(date(2027, 1, 11)) == []


def test_every_audit_asks_the_same_list(monkeypatch, tmp_path):
    for name in ("quality.yml", "dependency-audit.yml"):
        text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
        assert re.search(r"pip-audit --require-hashes .*\$\(python tools/audit_exceptions\.py\)\n",
                         text), name
    said = subprocess.run([sys.executable, "tools/audit_exceptions.py"], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout.split()
    assert said == options()

    calls = []
    monkeypatch.setattr(R, "_tool", lambda name: name)
    monkeypatch.setattr(R, "options", lambda: ["--ignore-vuln", "CVE-0"])
    monkeypatch.setattr(R.subprocess, "run", lambda cmd, **kw: (
        calls.append(cmd) or subprocess.CompletedProcess(cmd, 0)))
    assert R.main(["--out", str(tmp_path)]) == 0
    audits = [c for c in calls if c[0] == "pip-audit"]
    assert len(audits) == len(R.LOCKS)
    assert all(c[c.index("--ignore-vuln") + 1] == "CVE-0" for c in audits)


def test_nothing_here_imports_the_part_of_pillow_with_the_fault():
    """The reason for the entry CVE-2026-137940. Delete this test together with it."""
    assert "CVE-2026-137940" in EXCEPTIONS
    sources = [ROOT / "RansomwareScanner.py"]
    for folder in ("engine", "detectors", "core", "api", "aegis_gui", "tools", "deploy", "plugins"):
        sources += (ROOT / folder).rglob("*.py")
    assert len(sources) > 100
    assert [str(p) for p in sources if p.name != "audit_exceptions.py"
            and "ImageMath" in p.read_text(encoding="utf-8")] == []
