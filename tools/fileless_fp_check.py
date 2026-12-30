"""
False-positive check for the fileless checks (core/fileless.py).

Starts ordinary, harmless processes of its own (interpreters, shells, script
hosts, a JIT runtime where one is installed), lets them run, then gives each
the full inspection the guard would give a flagged process: command line,
memfd, executable memory without a file, and the rules/memory YARA scan. It
looks at nothing it did not start.

Prints one row per process and a summary. Exit 1 if an ordinary process gets
a high or medium finding (those would stop it, or lower its bar). Low findings
(JIT memory) are counted, not failed. Rows marked "flagged by design" are
admin-style commands that are meant to be medium; they are reported apart.

    python tools/fileless_fp_check.py [--json out.json]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import fileless as F

SECONDS = 6


def _ps_encoded(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def benign_commands() -> List[Tuple[str, List[str], bool]]:
    """(label, argv, flagged_by_design) for this OS."""
    py = sys.executable
    out: List[Tuple[str, List[str], bool]] = [
        ("python sleep", [py, "-c", f"import time; time.sleep({SECONDS})"], False),
        ("python work", [py, "-c", "import hashlib,time\n"
                         "for i in range(200000): hashlib.sha256(str(i).encode()).digest()\n"
                         f"time.sleep({SECONDS})"], False),
        ("python base64 print", [py, "-c", "import base64,time; print(base64.b64encode(b'x'));"
                                 f" time.sleep({SECONDS})"], False),
    ]
    node = shutil.which("node")
    if node:
        out.append(("node (V8 JIT)", [node, "-e", "let s=0; for (let i=0;i<5e6;i++) s+=i; "
                                      f"setTimeout(()=>{{}}, {SECONDS * 1000})"], False))
    java = shutil.which("java")
    if java and shutil.which("jshell"):
        out.append(("jshell (JVM JIT)", [shutil.which("jshell") or "jshell", "-q"], False))
    if sys.platform == "win32":
        ps = shutil.which("powershell") or "powershell"
        out += [
            ("powershell command", [ps, "-NoProfile", "-Command",
                                    f"Get-ChildItem $env:TEMP | Out-Null; Start-Sleep {SECONDS}"],
             False),
            ("powershell script block", [ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                                         "-Command", f"& {{ $x = 1..1000 | Measure-Object; "
                                         f"Start-Sleep {SECONDS} }}"], False),
            ("cmd ping", ["cmd.exe", "/c", f"ping -n {SECONDS} 127.0.0.1 > nul"], False),
            ("powershell -EncodedCommand (admin style)",
             [ps, "-NoProfile", "-EncodedCommand", _ps_encoded(f"Start-Sleep {SECONDS}")], True),
        ]
        pwsh = shutil.which("pwsh")
        if pwsh:
            out.append(("pwsh command", [pwsh, "-NoProfile", "-Command",
                                         f"Start-Sleep {SECONDS}"], False))
        cscript = shutil.which("cscript")
        if cscript:
            vbs = Path(os.environ.get("TEMP", ".")) / "aegis_fp_check.vbs"
            vbs.write_text(f"WScript.Sleep {SECONDS * 1000}\n", encoding="ascii")
            out.append(("cscript local script", [cscript, "//nologo", str(vbs)], False))
    else:
        sh = shutil.which("sh") or "/bin/sh"
        out += [
            ("sh sleep", [sh, "-c", f"sleep {SECONDS}"], False),
            ("sh pipeline", [sh, "-c", f"ls / | wc -l > /dev/null; sleep {SECONDS}"], False),
            ("sh base64 encode", [sh, "-c", f"echo hi | base64 > /dev/null; sleep {SECONDS}"],
             False),
            ("sh base64 to shell (admin style)",
             [sh, "-c", f"echo {base64.b64encode(f'sleep {SECONDS}'.encode()).decode()} "
                        "| base64 -d | sh"], True),
        ]
        bash = shutil.which("bash")
        if bash:
            out.append(("bash loop", [bash, "-c", f"for i in $(seq {SECONDS}); do sleep 1; done"],
                        False))
        if sys.platform == "darwin" and shutil.which("osascript"):
            out.append(("osascript delay", ["osascript", "-e", f"delay {SECONDS}"], False))
    return out


def run(json_out: Optional[str] = None) -> Dict[str, Any]:
    scanner = F.MemoryScanner()
    cmds = benign_commands()
    # Each process gets the full warm-up before its own inspection. A slow
    # memory read must not let the remaining fixtures exit before their turn.
    rows: List[Dict[str, Any]] = []
    for label, argv, by_design in cmds:
        try:
            p = subprocess.Popen(argv, stdin=subprocess.PIPE if "jshell" in label  # nosec B603
                                 else subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        except OSError as e:
            print(f"skip {label}: {e}")
            continue
        try:
            time.sleep(2.0)
            alive = p.poll() is None
            name = os.path.basename(argv[0])
            found = F.inspect(p.pid, name, scanner=scanner, deep=True) if alive else []
            sev = [f.severity for f in found]
            rows.append({"process": label, "pid": p.pid, "alive": alive,
                         "by_design": by_design,
                         "high": sev.count(F.HIGH), "medium": sev.count(F.MEDIUM),
                         "low": sev.count(F.LOW),
                         "findings": [f.text()[:160] for f in found]})
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)
    ordinary = [r for r in rows if not r["by_design"] and r["alive"]]
    summary = {
        "os": sys.platform, "coverage": F.coverage(),
        "memory_rules": scanner.available,
        "memory_rules_error": getattr(scanner, "startup_warning", scanner.error),
        "memory_scans_completed": scanner.completed, "memory_scan_failures": scanner.failures,
        "processes": len(ordinary),
        "ordinary_with_high_or_medium": sum(1 for r in ordinary if r["high"] or r["medium"]),
        "ordinary_with_low_only": sum(1 for r in ordinary
                                      if r["low"] and not (r["high"] or r["medium"])),
        "flagged_by_design": [(r["process"], r["medium"], r["high"]) for r in rows
                              if r["by_design"]],
        "rows": rows,
    }
    print(f"{'process':42} {'high':>4} {'med':>4} {'low':>4}  alive")
    for r in rows:
        tag = " (by design)" if r["by_design"] else ""
        print(f"{(r['process'] + tag)[:42]:42} {r['high']:>4} {r['medium']:>4} {r['low']:>4}  "
              f"{r['alive']}")
        for f in r["findings"]:
            print(f"    {f}")
    print(f"coverage: {summary['coverage']}; memory rules: "
          f"{'yes' if scanner.available else summary['memory_rules_error']}")
    print(f"memory scans completed: {scanner.completed}, incomplete by cause: {scanner.failures}")
    print(f"ordinary processes: {summary['processes']}, with high/medium: "
          f"{summary['ordinary_with_high_or_medium']}, with low only: "
          f"{summary['ordinary_with_low_only']}")
    if json_out:
        Path(json_out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json")
    args = ap.parse_args(argv)
    summary = run(args.json)
    return 1 if summary["ordinary_with_high_or_medium"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
