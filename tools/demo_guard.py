"""
Aegis Sentinel demo: an encryptor starts, the runtime guard stops it, the
files come back. Narrated, step by step, for a live demo or a screen recording
(see docs/DEMO.md for the shot list).

Harmless: the "encryptor" is tools/encryption_simulator.py, which only
overwrites throwaway files with random bytes, in a folder this script makes
under the system temporary folder with the simulator's marker file. Only that
simulator process may be stopped. No real malware, no real cipher, no network.

    python tools/demo_guard.py [--files 200] [--pause 2] [--source auto] [--no-note] [--keep]

--pause  seconds between steps (0 for a quick run, 2 to 4 for a recording)
--no-note  no ransom note first, so the guard trips on speed alone
--keep   leave the demo folder in place at the end to show it in a file manager
--source auto, fanotify (Linux, root), etw (Windows, administrator) or watchdog

Exit status: 0 when the encryptor was stopped and every encrypted file was
restored with its original content, 1 otherwise.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SIM = ROOT / "tools" / "encryption_simulator.py"
MARKER = ".aegis-simulator-ok"

KINDS = [
    ("Quarterly report {i}.txt", "Quarterly report {i}\nRevenue grew in every region.\n" * 120),
    ("Invoice {i}.csv", "item,qty,price\n" + "paper,10,4.50\nink,2,19.99\n" * 150),
    ("Meeting notes {i}.md", "# Notes {i}\n- agreed the plan\n- next review in May\n" * 120),
]


class Narrator:
    def __init__(self, pause: float, colour: bool):
        self.pause, self.colour, self.step = pause, colour, 0

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.colour else text

    def title(self, text: str) -> None:
        self.step += 1
        print()
        print(self._c("1;36", f"[{self.step}] {text}"))
        sys.stdout.flush()

    def say(self, text: str = "") -> None:
        print(f"    {text}")
        sys.stdout.flush()

    def good(self, text: str) -> None:
        self.say(self._c("1;32", text))

    def bad(self, text: str) -> None:
        self.say(self._c("1;31", text))

    def wait(self) -> None:
        if self.pause > 0:
            time.sleep(self.pause)


def make_documents(folder: Path, n: int) -> Dict[str, bytes]:
    originals: Dict[str, bytes] = {}
    for i in range(n):
        name, body = KINDS[i % len(KINDS)]
        p = folder / name.format(i=i + 1)
        data = body.format(i=i + 1).encode()
        p.write_bytes(data)
        originals[p.name] = data
    (folder / MARKER).write_text("demo files only", encoding="utf-8")
    return originals


def looks_original(path: Path, originals: Dict[str, bytes]) -> bool:
    try:
        return path.read_bytes() == originals[path.name]
    except (OSError, KeyError):
        return False


def run(args: argparse.Namespace) -> int:
    from core import runtime_sources as S
    from core.containment import ancestors, contain_pids, process_table
    from core.recovery import Recorder, RecoveryStore
    from core.runtime_guard import BehaviourTracker, RuntimeGuard

    n = Narrator(args.pause, sys.stdout.isatty() and not args.no_colour)
    base = Path(tempfile.mkdtemp(prefix="aegis-demo-"))
    docs, store_dir, restored_dir = base / "Documents", base / "recovery", base / "Restored"
    docs.mkdir()
    ok = False
    try:
        n.title("A folder of ordinary documents")
        originals = make_documents(docs, args.files)
        n.say(f"{args.files} files in {docs}")
        for name in [next(k for k in sorted(originals) if k.startswith(w))
                     for w in ("Quarterly", "Invoice", "Meeting")]:
            first = originals[name].decode().splitlines()[0]
            n.say(f"  {name:<28} {first[:40]}")
        n.wait()

        n.title("Aegis Sentinel starts watching it")
        store = RecoveryStore(store_dir)
        kept = store.baseline([str(docs)])
        keep = ancestors(os.getpid(), process_table())
        sim: Optional[subprocess.Popen] = None
        stops: List[Dict[str, Any]] = []

        def stopper(verdict: Any) -> Dict[str, Any]:
            at = time.monotonic()
            res = contain_pids([verdict.pid], keep=keep)
            stops.append({"verdict": verdict, "at": at, "pids": res.pids})
            return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                    "pids": res.pids}

        source = S.best_source([str(docs)], args.source)
        if source is None:
            n.bad(f"event source '{args.source}' is not available here")
            return 1
        guard = RuntimeGuard(source, BehaviourTracker(), stopper,
                             may_stop=lambda pid: sim is not None and pid == sim.pid)
        guard.recorder = Recorder(store)
        if not guard.start():
            n.bad(f"the {source.name} source could not start here")
            return 1
        n.say(f"runtime guard on, event source: {source.name}")
        n.say(f"last good copy kept of {kept} files (for recovery)")
        time.sleep(0.5)
        n.wait()

        n.title("Ransomware starts encrypting (a harmless simulator)")
        started = time.monotonic()
        sim = subprocess.Popen([sys.executable, str(SIM), str(docs),
                                *([] if args.no_note else ["--note"]),
                                *args.sim_args.split()],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        n.say(f"encryptor running, pid {sim.pid}")
        deadline = started + args.timeout
        while time.monotonic() < deadline and not stops and sim.poll() is None:
            time.sleep(0.02)

        n.title("The guard's verdict")
        if not stops or stops[0]["pids"][:1] != [sim.pid]:
            n.bad("the encryptor was NOT stopped")
            if sim.poll() is None:
                sim.kill()
            return 1
        v = stops[0]["verdict"]
        time.sleep(0.3)
        guard.recorder.drain()
        if sim.poll() is None:              # suspended by containment: end it for the demo
            sim.kill()
        sim.wait(timeout=10)
        encrypted = sorted(p.name for p in docs.iterdir()
                           if p.name in originals and not looks_original(p, originals))
        n.good(f"STOPPED pid {v.pid} ({v.process}): {v.reason}")
        n.say(f"{stops[0]['at'] - started:.2f} s after it started; "
              f"{len(encrypted)} of {args.files} files were encrypted before the stop")
        for name in encrypted[:3]:
            n.say(f"  {name:<28} now random bytes")
        n.wait()

        n.title("Recover the encrypted files")
        items = store.damaged([str(docs)])
        res = store.restore(items, restored_dir)
        back = [Path(p) for p in res["restored"]]
        same = sum(1 for p in back if looks_original(p, originals))
        n.say(f"{len(items)} damaged files found, {len(back)} restored into {restored_dir}")
        guard.stop()
        ok = bool(encrypted) and same == len(encrypted) == len(back) and not res["failed"]
        if ok:
            n.good(f"all {same} restored files match the originals byte for byte")
            n.good(f"{args.files - len(encrypted)} files were never touched")
        else:
            n.bad(f"{same} of {len(encrypted)} encrypted files restored correctly")
        n.wait()
        return 0 if ok else 1
    finally:
        if args.keep:
            print(f"\n    demo folder kept: {base}")
        else:
            shutil.rmtree(base, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--files", type=int, default=200)
    ap.add_argument("--pause", type=float, default=2.0, help="seconds between steps")
    ap.add_argument("--source", default="auto")
    ap.add_argument("--sim-args", default="--hold 0.04 --delay 0.01",
                    help="encryption simulator options")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--no-note", action="store_true",
                    help="no ransom note: the guard trips on speed alone (10 files)")
    ap.add_argument("--keep", action="store_true", help="keep the demo folder")
    ap.add_argument("--no-colour", action="store_true")
    args = ap.parse_args(argv)
    os.environ.setdefault("LLM_PROVIDER", "none")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
