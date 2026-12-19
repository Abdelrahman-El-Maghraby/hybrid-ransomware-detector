"""
Check the runtime guard of an installed Aegis Sentinel (CI, disposable runner).

The demo test (tools/demo_guard.py) runs the guard from the source tree. This
check runs the program a customer installs: it starts the installed
hrd-scanner in background mode with runtime protection and the recovery store
on, lets the harmless encryption simulator (tools/encryption_simulator.py)
overwrite throwaway files, and then asks the installed program to bring the
files back with --recover.

Harmless: the simulator only overwrites files this script makes, in a folder
under the system temporary folder that holds the simulator's marker file. No
real malware, no real cipher, no network.

    python tools/installed_guard_check.py PATH_TO_HRD_SCANNER [--files 90]

Exit status 0 when the guard stopped the simulator before it reached every
file and the installed program restored every overwritten file with its
original content; 1 otherwise (the reason is printed).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
SIM = ROOT / "tools" / "encryption_simulator.py"
MARKER = ".aegis-simulator-ok"

KINDS = [
    ("Quarterly report {i}.txt", "Quarterly report {i}\nRevenue grew in every region.\n" * 120),
    ("Invoice {i}.csv", "item,qty,price\n" + "paper,10,4.50\nink,2,19.99\n" * 150),
    ("Meeting notes {i}.md", "# Notes {i}\n- agreed the plan\n- next review in May\n" * 120),
]

BASELINE = re.compile(r"File recovery: baseline copied (\d+) file")
STARTED = re.compile(r"Runtime protection started \((\w+) source\)")
TRIP = re.compile(r"RUNTIME PROTECTION: .*\(pid (\d+)\).*Action: (.*)")


def make_files(folder: Path, count: int) -> Dict[str, bytes]:
    """Throwaway documents; returns name -> original bytes."""
    (folder / MARKER).write_text("inert test files\n", encoding="utf-8")
    originals: Dict[str, bytes] = {}
    for i in range(count):
        name, body = KINDS[i % len(KINDS)]
        data = body.format(i=i).encode("utf-8")
        (folder / name.format(i=i)).write_bytes(data)
        originals[name.format(i=i)] = data
    return originals


def overwritten(folder: Path, originals: Dict[str, bytes]) -> List[str]:
    """Names whose content is no longer the original."""
    out = []
    for name, data in originals.items():
        try:
            same = (folder / name).read_bytes() == data
        except OSError:
            same = False
        if not same:
            out.append(name)
    return sorted(out)


def restored_ok(dest: Path, names: List[str], originals: Dict[str, bytes]) -> List[str]:
    """Problems with the restored copies under dest (empty when all are right)."""
    found: Dict[str, Path] = {}
    for p in dest.rglob("*"):
        if p.is_file():
            found.setdefault(p.name, p)
    problems = []
    for name in names:
        copy = found.get(name)
        if copy is None:
            problems.append(f"{name}: not restored")
        elif copy.read_bytes() != originals[name]:
            problems.append(f"{name}: restored with different content")
    return problems


def wait_for(test: Callable[[], bool], seconds: float, step: float = 0.25) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if test():
            return True
        time.sleep(step)
    return test()


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def stop(p: Optional[subprocess.Popen[bytes]]) -> None:
    """End the process and its children (they would keep the install folder
    open, and the uninstall check after this one would fail)."""
    if p is None or p.poll() is not None:
        return
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)],
                       capture_output=True, check=False, timeout=60)
    else:
        p.kill()
    p.wait(timeout=30)


def run(cli: Path, files: int) -> List[str]:
    """The check; returns the problems found (empty on success)."""
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="aegis-installed-guard-")))
    folder, store, empty = work / "Documents", work / "recovery", work / "nothing-to-scan"
    for d in (folder, empty):
        d.mkdir()
    originals = make_files(folder, files)
    out_file = work / "guard-output.txt"

    env = dict(os.environ, RUNTIME_GUARD="1", RUNTIME_GUARD_DIRS=str(folder),
               RECOVERY_STORE="1", RECOVERY_DIR=str(store), SCAN_DIRECTORIES=str(empty),
               WATCH_DIRS="", LLM_PROVIDER="none", PYTHONIOENCODING="utf-8")
    guard: Optional[subprocess.Popen[bytes]] = None
    sim: Optional[subprocess.Popen[bytes]] = None
    try:
        with open(out_file, "wb") as out:
            guard = subprocess.Popen([str(cli), "--background"], env=env,
                                     stdout=out, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL)
        print(f"installed guard started (pid {guard.pid}); waiting for the baseline copy")
        ready = wait_for(lambda: bool(STARTED.search(read(out_file)))
                         and any(int(n) >= files for n in BASELINE.findall(read(out_file))),
                         180)
        text = read(out_file)
        if not ready:
            return ["the guard did not start or did not copy every file within 180 s:\n"
                    + text[-3000:]]
        source = STARTED.search(text)
        print(f"guard ready ({source.group(1) if source else '?'} source), "
              f"baseline holds every file; starting the simulator")

        sim = subprocess.Popen([sys.executable, str(SIM), str(folder),
                                "--hold", "0.04", "--delay", "0.01"])
        tripped = wait_for(lambda: bool(TRIP.search(read(out_file))) or sim.poll() is not None,
                           120)
        time.sleep(3)                    # anything still writing would show now
        text = read(out_file)
        trip = TRIP.search(text)
        problems: List[str] = []
        if not tripped or trip is None:
            problems.append("the guard did not trip:\n" + text[-3000:])
        elif int(trip.group(1)) != sim.pid:
            problems.append(f"the guard stopped pid {trip.group(1)}, not the simulator "
                            f"(pid {sim.pid}): {trip.group(0)}")
        else:
            print(f"guard tripped on the simulator: {trip.group(0)}")
        damaged = overwritten(folder, originals)
        print(f"{len(damaged)} of {files} file(s) overwritten before the stop")
        if len(damaged) >= files:
            problems.append("the simulator reached every file: it was not stopped in time")
        if not damaged:
            problems.append("no file was overwritten: the simulator did not run")
        stop(sim)
        stop(guard)                      # an abrupt end, as a crash or a power cut
        if problems:
            return problems

        dest = work / "restored"
        rec = subprocess.run([str(cli), "--recover", str(dest),
                              "--recover-under", str(folder)],
                             env=env, capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=300, check=False)
        print(rec.stdout[-3000:])
        if rec.returncode != 0:
            return [f"--recover exit {rec.returncode}: {rec.stderr[-2000:]}"]
        problems = restored_ok(dest, damaged, originals) if dest.is_dir() \
            else ["--recover wrote no folder"]
        if not problems:
            print(f"all {len(damaged)} overwritten file(s) restored with their original content")
        return problems
    finally:
        stop(sim)
        stop(guard)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    ap.add_argument("cli", help="the installed hrd-scanner program")
    ap.add_argument("--files", type=int, default=90)
    args = ap.parse_args(argv)
    cli = Path(args.cli)
    if not cli.is_file():
        print(f"no program at {cli}")
        return 1
    if args.files < 20:
        print("--files must be at least 20 (the guard trips at 10)")
        return 1
    problems = run(cli, args.files)
    for p in problems:
        print(f"FAIL: {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
