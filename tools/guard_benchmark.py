"""
Runtime protection benchmark: what the guard costs and how fast it stops an
encryptor, measured on this machine.

Three phases, each on throwaway files in a new folder under the system
temporary folder:

1. idle     the guard watches a folder of documents and nothing writes there;
2. load     a child process does ordinary office work in the folder (saves
            text, CSV, JSON, zipped documents, a SQLite database, gzipped logs)
            at a steady rate. No trip may happen;
3. detect   tools/encryption_simulator.py overwrites the documents with random
            bytes, repeated --runs times. Each run reports how long the guard
            took from the first encrypted file to the stop, and how many files
            were encrypted by then.

Reported: CPU of the guard's process (percent of one core), its memory (RSS:
at the start, the peak, and the growth while the guard runs), how long the
guard spent on each batch of events, events seen, false trips, and the
detection numbers. The guard runs in this process, as in the background mode;
the workloads are child processes, as real programs are.

Safety: only the simulator this tool starts may be stopped (`may_stop`), only
files this tool made are written, and the simulator refuses any folder that is
not under the temporary folder with its marker file. No real malware.

    python tools/guard_benchmark.py [--source auto] [--runs 3] [--files 300]
                                    [--json out.json]

The numbers depend on the machine, the event source (fanotify as root on
Linux, ETW as administrator on Windows, otherwise the best-effort watchdog
source) and the load. Compare runs on the same machine and source.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SIM = ROOT / "tools" / "encryption_simulator.py"
MARKER = ".aegis-simulator-ok"

# The ordinary-work child: one file every 1/rate seconds, cycling through kinds
# that office programs write. Compressed kinds look random inside but carry a
# known header, so they must not count as encrypted.
WORKLOAD = r"""
import gzip, io, json, os, random, sqlite3, sys, time, zipfile
folder, rate, seconds = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
rnd = random.Random(7)
words = ("budget invoice meeting report draft review client project schedule "
         "summary forecast minutes contract quarter team").split()
def text(n):
    return " ".join(rnd.choice(words) for _ in range(n))
db = sqlite3.connect(os.path.join(folder, "work.sqlite"))
db.execute("create table if not exists notes(id integer primary key, body text)")
end = time.monotonic() + seconds
i = 0
while time.monotonic() < end:
    kind = i % 6
    base = os.path.join(folder, f"work_{i % 40:02d}")
    if kind == 0:
        with open(base + ".txt", "w", encoding="utf-8") as fh:
            fh.write(text(600))
    elif kind == 1:
        with open(os.path.join(folder, "ledger.csv"), "a", encoding="utf-8") as fh:
            fh.write(f"{i},{rnd.randint(1, 9999)},{rnd.choice(words)}\n")
    elif kind == 2:
        with open(base + ".json", "w", encoding="utf-8") as fh:
            json.dump({"id": i, "items": [text(5) for _ in range(40)]}, fh)
    elif kind == 3:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/document.xml", "<w:document>" + text(2000) + "</w:document>")
        with open(base + ".docx", "wb") as fh:
            fh.write(buf.getvalue())
    elif kind == 4:
        db.execute("insert into notes(body) values (?)", (text(80),))
        db.commit()
    else:
        with gzip.open(base + ".log.gz", "wb") as fh:
            fh.write(text(3000).encode())
    i += 1
    time.sleep(max(0.0, 1.0 / rate))
db.close()
print(i)
"""


# ------------------------------------------------------------------ memory
def rss_bytes() -> Dict[str, Optional[int]]:
    """This process's resident memory now and at its peak, where the OS says."""
    if sys.platform.startswith("linux"):
        out: Dict[str, Optional[int]] = {"now": None, "peak": None}
        try:
            with open("/proc/self/status", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        out["now"] = int(line.split()[1]) * 1024
                    elif line.startswith("VmHWM:"):
                        out["peak"] = int(line.split()[1]) * 1024
        except OSError:
            pass
        return out
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        k32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
        psapi = ctypes.WinDLL("psapi")  # type: ignore[attr-defined]
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC),
                                               wintypes.DWORD]
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return {"now": int(pmc.WorkingSetSize), "peak": int(pmc.PeakWorkingSetSize)}
        return {"now": None, "peak": None}
    import resource  # macOS and other POSIX: peak only, in bytes
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {"now": None, "peak": int(peak if sys.platform == "darwin" else peak * 1024)}


class Sampler:
    """Samples this process's CPU time and memory while a phase runs."""

    def __init__(self, interval: float = 0.2):
        self.interval = interval
        self.samples: List[int] = []
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def __enter__(self) -> Sampler:
        self.wall0, self.cpu0 = time.monotonic(), time.process_time()
        self.start_rss = rss_bytes()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            now = rss_bytes()["now"]
            if now:
                self.samples.append(now)

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(5)
        self.wall = time.monotonic() - self.wall0
        self.cpu = time.process_time() - self.cpu0
        self.end_rss = rss_bytes()

    def result(self) -> Dict[str, Any]:
        mb = lambda b: None if b is None else round(b / 1048576, 1)   # noqa: E731
        top = max(self.samples) if self.samples else self.end_rss["peak"]
        return {"seconds": round(self.wall, 2),
                "cpu_percent_of_one_core": round(100 * self.cpu / self.wall, 1)
                if self.wall else None,
                "rss_mb_start": mb(self.start_rss["now"]),
                "rss_mb_max_sampled": mb(top),
                "rss_mb_process_peak": mb(self.end_rss["peak"])}


# ------------------------------------------------------------------ helpers
def make_documents(folder: Path, n: int) -> None:
    for i in range(n):
        (folder / f"doc_{i:04d}.txt").write_text(f"quarterly report {i}\n" * 400,
                                                 encoding="utf-8")
    (folder / MARKER).write_text("benchmark files only", encoding="utf-8")


def plain_left(folder: Path) -> int:
    return sum(1 for p in folder.glob("doc_*.txt") if p.read_bytes().startswith(b"quarterly"))


def pct(values: Sequence[float], q: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))], 3)


class Bench:
    """One guard on one folder, with timing hooks around its batches and stops."""

    def __init__(self, folder: Path, source_name: str):
        from core import runtime_sources as S
        from core.runtime_guard import BehaviourTracker, RuntimeGuard
        self.folder = folder
        self.allowed: set = set()
        self.stops: List[Dict[str, Any]] = []
        self.batch_ms: List[float] = []
        source = S.best_source([str(folder)], source_name)
        if source is None:
            raise SystemExit(f"event source '{source_name}' is not available here")
        self.source = source
        self.guard = RuntimeGuard(self.source, BehaviourTracker(), self._stop,
                                  may_stop=lambda pid: pid in self.allowed)
        inner = self.guard.handle

        def timed(batch):                     # how long the guard spends per batch
            t = time.perf_counter()
            try:
                return inner(batch)
            finally:
                self.batch_ms.append((time.perf_counter() - t) * 1000)
        self.guard.handle = timed             # type: ignore[method-assign]

    def _stop(self, verdict) -> Dict[str, Any]:
        from core.containment import ancestors, contain_pids, process_table
        at = time.time()
        res = contain_pids([verdict.pid], keep=ancestors(os.getpid(), process_table()))
        self.stops.append({"pid": verdict.pid, "at": at, "verdict": verdict})
        return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                "pids": res.pids}

    def start(self) -> None:
        if not self.guard.start():
            raise SystemExit(f"the {self.source.name} source could not start here")
        time.sleep(0.5)                       # observer is up

    def close(self) -> None:
        self.guard.stop()


# ------------------------------------------------------------------ phases
def phase_idle(seconds: float, files: int, source: str) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="aegis-bench-") as d:
        folder = Path(d)
        make_documents(folder, files)
        bench = Bench(folder, source)
        bench.start()
        try:
            with Sampler() as s:
                time.sleep(seconds)
            return dict(s.result(), source=bench.source.name, events=bench.guard.events_seen)
        finally:
            bench.close()


def phase_load(seconds: float, rate: float, files: int, source: str) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="aegis-bench-") as d:
        folder = Path(d)
        make_documents(folder, files)
        bench = Bench(folder, source)
        bench.start()
        try:
            with Sampler() as s:
                out = subprocess.run([sys.executable, "-c", WORKLOAD, d, str(rate), str(seconds)],
                                     capture_output=True, text=True, timeout=seconds + 120)
                time.sleep(1.0)               # let the last events settle
            written = int(out.stdout.strip() or 0) if out.returncode == 0 else 0
            return dict(s.result(), source=bench.source.name, files_written=written,
                        events=bench.guard.events_seen, false_trips=len(bench.guard.verdicts),
                        batch_ms_p50=pct(bench.batch_ms, 0.5),
                        batch_ms_p95=pct(bench.batch_ms, 0.95),
                        batch_ms_max=round(max(bench.batch_ms), 3) if bench.batch_ms else None,
                        workload_error=out.stderr[-300:] if out.returncode else "")
        finally:
            bench.close()


def one_detection(files: int, source: str, sim_args: Sequence[str],
                  timeout: float) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="aegis-bench-") as d:
        folder = Path(d)
        make_documents(folder, files)
        bench = Bench(folder, source)
        bench.start()
        sim = None
        try:
            with Sampler() as s:
                sim = subprocess.Popen([sys.executable, str(SIM), d, *sim_args],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                bench.allowed.add(sim.pid)
                started = time.time()
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline and not bench.stops and sim.poll() is None:
                    time.sleep(0.01)
                time.sleep(0.3)               # let the stop land
            encrypted = files - plain_left(folder)
            row: Dict[str, Any] = {"stopped": bool(bench.stops), "files": files,
                                   "encrypted_before_stop": encrypted,
                                   "cpu_percent_of_one_core": s.result()["cpu_percent_of_one_core"],
                                   "simulator_finished": sim.poll() is not None
                                   and not bench.stops,
                                   # events the best-effort source could not tie
                                   # to a process (why a run was not stopped)
                                   "unattributed": getattr(bench.source, "unattributed", None)}
            if bench.stops:
                stop = bench.stops[0]
                firsts = [os.stat(p).st_mtime for p in stop["verdict"].encrypted_files
                          if os.path.exists(p)]
                first = min(firsts) if firsts else started
                row.update({
                    "seconds_first_encrypted_file_to_stop": round(stop["at"] - first, 3),
                    "seconds_simulator_start_to_stop": round(stop["at"] - started, 3),
                    "files_in_verdict": len(stop["verdict"].encrypted_files)})
            return row
        finally:
            bench.close()
            if sim is not None:
                if sim.poll() is None:
                    sim.kill()                # works on a suspended process
                sim.wait(timeout=30)


def phase_detect(runs: int, files: int, source: str, sim_args: Sequence[str],
                 timeout: float) -> Dict[str, Any]:
    rows = [one_detection(files, source, sim_args, timeout) for _ in range(runs)]
    lat = [r["seconds_first_encrypted_file_to_stop"] for r in rows
           if "seconds_first_encrypted_file_to_stop" in r]
    enc = [r["encrypted_before_stop"] for r in rows if r["stopped"]]
    return {"runs": rows, "stopped": sum(r["stopped"] for r in rows),
            "latency_s_median": round(statistics.median(lat), 3) if lat else None,
            "latency_s_max": max(lat) if lat else None,
            "encrypted_before_stop_median": statistics.median(enc) if enc else None,
            "encrypted_before_stop_max": max(enc) if enc else None,
            "simulator": " ".join(sim_args)}


def run(args: argparse.Namespace) -> Dict[str, Any]:
    from engine.config import ENGINE_VERSION  # loads the engine before the baseline
    sim_args = args.sim_args.split()
    report: Dict[str, Any] = {
        "engine_version": ENGINE_VERSION,
        "machine": {"system": platform.system(), "release": platform.release(),
                    "python": platform.python_version(), "cpus": os.cpu_count(),
                    "admin": (os.geteuid() == 0) if hasattr(os, "geteuid") else None},
        "settings": {"source": args.source, "files": args.files, "runs": args.runs,
                     "idle_seconds": args.idle_seconds, "load_seconds": args.load_seconds,
                     "load_rate_per_second": args.load_rate},
        "rss_mb_before_guard": None}
    before = rss_bytes()["now"]
    report["rss_mb_before_guard"] = None if before is None else round(before / 1048576, 1)
    report["idle"] = phase_idle(args.idle_seconds, args.files, args.source)
    report["load"] = phase_load(args.load_seconds, args.load_rate, args.files, args.source)
    report["detect"] = phase_detect(args.runs, args.files, args.source, sim_args, args.timeout)
    return report


def text_report(r: Dict[str, Any]) -> str:
    i, ld, dt = r["idle"], r["load"], r["detect"]
    lines = [
        f"Runtime protection benchmark ({i['source']} source, {r['machine']['system']}, "
        f"Python {r['machine']['python']}, {r['machine']['cpus']} CPUs)",
        f"  idle  : {i['cpu_percent_of_one_core']}% CPU, RSS {i['rss_mb_start']} -> "
        f"{i['rss_mb_max_sampled']} MB",
        f"  load  : {ld['files_written']} files in {ld['seconds']} s, "
        f"{ld['cpu_percent_of_one_core']}% CPU, RSS max {ld['rss_mb_max_sampled']} MB, "
        f"{ld['events']} events, batch p50/p95 {ld['batch_ms_p50']}/{ld['batch_ms_p95']} ms, "
        f"false trips {ld['false_trips']}",
        f"  detect: stopped {dt['stopped']}/{len(dt['runs'])}, first encrypted file to stop "
        f"median {dt['latency_s_median']} s (max {dt['latency_s_max']}), "
        f"encrypted before stop median {dt['encrypted_before_stop_median']} "
        f"(max {dt['encrypted_before_stop_max']})"]
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", default="auto",
                    help="auto, fanotify, etw or watchdog (as RUNTIME_GUARD_SOURCE)")
    ap.add_argument("--files", type=int, default=300, help="documents in the folder")
    ap.add_argument("--runs", type=int, default=3, help="detection runs")
    ap.add_argument("--idle-seconds", type=float, default=5.0)
    ap.add_argument("--load-seconds", type=float, default=10.0)
    ap.add_argument("--load-rate", type=float, default=40.0, help="files saved per second")
    ap.add_argument("--sim-args", default="--hold 0.04 --delay 0.01",
                    help="encryption simulator options (the default lets the best-effort "
                         "source see the writer; fanotify and ETW need none)")
    ap.add_argument("--timeout", type=float, default=60.0, help="per detection run")
    ap.add_argument("--json", help="also write the full report here")
    args = ap.parse_args(argv)
    os.environ.setdefault("LLM_PROVIDER", "none")
    report = run(args)
    print(text_report(report))
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
