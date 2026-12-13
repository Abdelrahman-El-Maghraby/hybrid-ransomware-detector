"""
Harmless fileless simulator for testing runtime protection (core/fileless.py).

Nothing here is malicious: it touches no file outside what it is given, runs
no downloaded code, and only sleeps.

  marker   put Aegis Sentinel's memory test marker (rules/memory, like EICAR
           for memory) in an anonymous executable region (RWX where the OS
           allows it), print "ready", then sleep.
  memfd    Linux: copy this Python interpreter into a memfd and run it from
           there (it only sleeps), so the process has no program file (as
           fileless ELF loaders do). Prints "ready" before the exec. Python is
           used, not `sleep`, because newer coreutils builds (uutils on
           Ubuntu 26.04) refuse to run under a name other than their own.

    python tools/fileless_simulator.py marker --seconds 30
    python tools/fileless_simulator.py memfd --seconds 30
"""

from __future__ import annotations

import argparse
import ctypes
import mmap
import os
import sys
import time
from typing import Any, List

# Built from parts so the marker is whole only in the memory region it is
# copied to (and in this process's own string objects).
_PARTS = ("AEGIS-FILELESS-", "SIMULATOR::", "7d41c09e-", "memory-marker")


def marker_bytes() -> bytes:
    return "".join(_PARTS).encode("ascii")


_keep: List[Any] = []                     # keeps the region alive while we sleep


def _windows_region(data: bytes) -> str:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                                 ctypes.c_uint32]
    addr = k32.VirtualAlloc(None, 4096, 0x3000, 0x40)   # MEM_COMMIT|RESERVE, RWX
    if not addr:
        raise OSError(ctypes.get_last_error(), "VirtualAlloc failed")  # type: ignore[attr-defined]
    ctypes.memmove(addr, data, len(data))
    _keep.append(addr)
    return "rwx"


def place_marker() -> str:
    """Copy the marker into anonymous executable memory; returns its protection."""
    data = marker_bytes() + b"\xc3" * 64            # padding: 'ret' bytes, never run
    if sys.platform == "win32":
        return _windows_region(data)
    prot_rw = mmap.PROT_READ | mmap.PROT_WRITE
    for prot, label in ((prot_rw | mmap.PROT_EXEC, "rwx"), (prot_rw, "rw")):
        try:                                   # macOS refuses RWX without MAP_JIT
            region = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                               prot=prot)
        except (OSError, ValueError):
            continue
        region.write(data)
        _keep.append(region)
        return label
    raise OSError("could not map memory")


def run_from_memfd(seconds: float) -> None:
    if not hasattr(os, "memfd_create"):
        raise SystemExit("memfd needs Linux")
    program = os.path.realpath(sys.executable)
    fd = os.memfd_create("aegis-fileless-sim", 0)
    with open(program, "rb") as src:
        while True:
            chunk = src.read(1 << 16)
            if not chunk:
                break
            os.write(fd, chunk)
    print("ready", flush=True)
    code = f"import time; time.sleep({max(1.0, seconds)!r})"
    os.execv(f"/proc/self/fd/{fd}", ["python3", "-I", "-S", "-c", code])  # nosec B606


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("marker", "memfd"))
    ap.add_argument("--seconds", type=float, default=30.0)
    args = ap.parse_args(argv)
    if args.mode == "memfd":
        run_from_memfd(args.seconds)
        return 0
    prot = place_marker()
    print(f"ready {prot}", flush=True)
    time.sleep(max(0.0, args.seconds))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
