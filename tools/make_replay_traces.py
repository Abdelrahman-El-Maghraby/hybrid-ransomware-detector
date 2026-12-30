#!/usr/bin/env python3
"""Write the bundled runtime-guard replay traces (tests/data/replay/*.jsonl).

The traces are synthetic and deterministic: each one is a scenario written
down as the events a source would report, not a recording of a real machine.
Run this after changing a scenario; the tests replay what is committed.

    python tools/make_replay_traces.py [--out tests/data/replay]
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, List

DOCS = ["report", "budget", "contract", "thesis", "invoice", "minutes", "plan", "notes",
        "letter", "slides", "photo", "scan"]


def _doc(i: int, ext: str = ".docx") -> str:
    return f"Documents/{DOCS[i % len(DOCS)]}-{i:03d}{ext}"


def file_writes(pid: int, process: str, n: int, start: float, gap: float, content: str,
                name=lambda i: _doc(i)) -> List[Dict[str, Any]]:
    return [{"t": round(start + i * gap, 3), "pid": pid, "process": process,
             "path": name(i), "content": content} for i in range(n)]


def etw_writes(pid: int, process: str, n: int, start: float, gap: float, content: str,
               name=lambda i: _doc(i), first_object: int = 0x1000) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i in range(n):
        t = start + i * gap
        obj = first_object + i * 8
        out += [{"t": round(t, 4), "event": "create", "pid": pid, "process": process,
                 "object": obj, "path": name(i), "content": content},
                {"t": round(t + gap * 0.3, 4), "event": "write", "pid": pid,
                 "process": process, "object": obj},
                {"t": round(t + gap * 0.6, 4), "event": "cleanup", "pid": pid,
                 "process": process, "object": obj}]
    return out


def scenarios() -> Dict[str, Dict[str, Any]]:
    s: Dict[str, Dict[str, Any]] = {}

    # ---------------------------------------------------------- must trip
    s["encryptor-fast-rename"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [4242],
                   "expect_reason": "ransomware speed", "max_lost": 10,
                   "about": "one process writes 60 renamed, headerless files at 20 per second"},
        "events": file_writes(4242, "invoice-viewer.exe", 60, 0.0, 0.05, "random",
                              lambda i: _doc(i, ".docx.locked"))}
    s["encryptor-in-place"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [5150],
                   "max_lost": 10,
                   "about": "overwrites documents in place, same names, 4 per second"},
        "events": file_writes(5150, "svch0st.exe", 40, 0.0, 0.25, "random")}
    s["encryptor-note-first"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [6100],
                   "expect_reason": "ransom note", "max_lost": 3,
                   "about": "drops a ransom note, then encrypts slowly (1 file per 2 s)"},
        "events": [{"t": 0.0, "pid": 6100, "process": "upd.exe",
                    "path": "Documents/README_RESTORE_FILES.txt", "content": "text"}]
        + file_writes(6100, "upd.exe", 6, 1.0, 2.0, "random", lambda i: _doc(i, ".docx.crypt"))}
    s["encryptor-next-to-a-backup"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [7300],
                   "max_lost": 10,
                   "about": "an encryptor runs while a backup tool writes ZIPs to the "
                            "same folder; only the encryptor trips"},
        "events": sorted(file_writes(7300, "enc.exe", 30, 0.02, 0.1, "random",
                                     lambda i: _doc(i, ".docx.enc"))
                         + file_writes(7400, "backup.exe", 80, 0.0, 0.05, "zip",
                                       lambda i: f"Backups/part-{i:03d}.zip"),
                         key=lambda e: e["t"])}
    s["shadow-copy-delete"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [8800],
                   "expect_reason": "shadow copies",
                   "about": "a process runs vssadmin to delete shadow copies, no file written"},
        "events": [{"t": 0.0, "pid": 8800, "process": "vssadmin.exe", "kind": "inhibit",
                    "command": "vssadmin.exe delete shadows /all /quiet"}]}
    s["etw-encryptor-fast"] = {
        "header": {"source": "etw", "expect": "trip", "expect_pids": [4300],
                   "max_lost": 10,
                   "about": "ETW records (Create, Write, Cleanup) of an encryptor, "
                            "through the same FileWrites bookkeeping as the live source"},
        "events": etw_writes(4300, "enc.exe", 40, 0.0, 0.05, "random")}
    s["etw-shadow-copy-delete"] = {
        "header": {"source": "etw", "expect": "trip", "expect_pids": [4400],
                   "expect_reason": "shadow copies",
                   "about": "ETW process start whose command line deletes shadow copies"},
        "events": [{"t": 0.0, "event": "process_start", "pid": 4400, "process": "wmic.exe",
                    "command": "wmic shadowcopy delete /nointeractive"}]}

    # ---------------------------------------------------------- must not trip
    s["benign-backup-zips"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "a backup tool writes 200 ZIP archives at 20 per second"},
        "events": file_writes(9100, "backup.exe", 200, 0.0, 0.05, "zip",
                              lambda i: f"Backups/part-{i:03d}.zip")}
    s["benign-photo-import"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "a photo import copies 300 JPEG and PNG files at 50 per second"},
        "events": file_writes(9200, "photos.exe", 300, 0.0, 0.02, "jpeg",
                              lambda i: f"Pictures/IMG_{i:04d}.jpg")
        + file_writes(9200, "photos.exe", 50, 6.0, 0.02, "png",
                      lambda i: f"Pictures/Screenshot_{i:03d}.png")}
    s["benign-video-copy"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "a file manager copies 30 short MP4 and WebM clips at 10 per "
                            "second (a false positive until 2026-12-15: MP4 and WebM "
                            "were not known formats)"},
        "events": file_writes(9800, "explorer.exe", 15, 0.0, 0.1, "mp4",
                              lambda i: f"Videos/clip-{i:03d}.mp4")
        + file_writes(9800, "explorer.exe", 15, 1.5, 0.1, "webm",
                      lambda i: f"Videos/clip-{i:03d}.webm")}
    s["benign-keepass-saves"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "KeePass saves its database 30 times in 6 seconds"},
        "events": file_writes(9300, "KeePass.exe", 30, 0.0, 0.2, "kdbx",
                              lambda i: "Documents/Passwords.kdbx")}
    s["benign-user-encryption"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "the user encrypts 20 files with gpg, 20 with age and 20 "
                            "with openssl enc, each at 10 per second"},
        "events": file_writes(9400, "gpg.exe", 20, 0.0, 0.1, "openpgp",
                              lambda i: _doc(i, ".docx.gpg"))
        + file_writes(9401, "age.exe", 20, 2.0, 0.1, "age", lambda i: _doc(i, ".docx.age"))
        + file_writes(9402, "openssl.exe", 20, 4.0, 0.1, "openssl",
                      lambda i: _doc(i, ".docx.enc"))}
    s["benign-archive-tools"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "7-Zip and gzip write 40 archives each at 10 per second"},
        "events": file_writes(9500, "7z.exe", 40, 0.0, 0.1, "7z",
                              lambda i: f"Archive/set-{i:03d}.7z")
        + file_writes(9501, "gzip", 40, 4.0, 0.1, "gzip",
                      lambda i: f"Archive/log-{i:03d}.gz")}
    s["benign-office-autosave"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "an editor saves 100 text and PDF files at 20 per second"},
        "events": file_writes(9600, "WINWORD.EXE", 50, 0.0, 0.05, "text",
                              lambda i: _doc(i, ".txt"))
        + file_writes(9600, "WINWORD.EXE", 50, 2.5, 0.05, "pdf", lambda i: _doc(i, ".pdf"))}
    s["etw-benign-backup"] = {
        "header": {"source": "etw", "expect": "no_trip",
                   "about": "ETW records of a backup tool writing 100 ZIPs"},
        "events": etw_writes(9700, "backup.exe", 100, 0.0, 0.05, "zip",
                             lambda i: f"Backups/part-{i:03d}.zip")}

    # ---------------------------------------------------- shared work (CR-132), alert only: pid 0
    s["encryptor-fan-out"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [0], "max_lost": 20,
                   "about": "8 worker processes encrypt 6 files each at the same time"},
        "events": sorted(sum((file_writes(6300 + w, "worker.exe", 6, w * 0.01, 0.2,
                                          "random", lambda i, w=w: _doc(w * 10 + i, ".docx.fan"))
                              for w in range(8)), []), key=lambda e: e["t"])}
    s["encryptor-one-process-per-file"] = {
        "header": {"source": "file", "expect": "trip", "expect_pids": [0], "max_lost": 20,
                   "about": "a script starts an encryption tool once for each of 60 documents"},
        "events": sum((file_writes(6500 + n, "enc.exe", 1, n * 0.1, 1.0, "random",
                                   lambda i, n=n: _doc(n, ".docx.enc")) for n in range(60)), [])}
    s["benign-several-programs"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "about": "four programs save 4 files each that look encrypted, in the same 3 seconds"},
        "events": sorted(sum((file_writes(9600 + w, f"app{w}.exe", 4, w * 0.1, 0.8, "random",
                                          lambda i, w=w: f"Vault{w}/item-{i:03d}.bin")
                              for w in range(4)), []), key=lambda e: e["t"])}

    # ---------------------------------------------------------- known gaps
    s["gap-forged-media-header"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "known_gap": "missed by the runtime guard: random bodies behind a "
                                "copied MP4 header count as video, as they do behind a "
                                "PNG or ZIP header",
                   "about": "encrypts 30 documents and writes each behind a valid MP4 "
                            "ftyp box"},
        "events": file_writes(6300, "locker.exe", 30, 0.0, 0.1, "mp4",
                              lambda i: f"Documents/report-{i:03d}.docx")}
    s["gap-slow-encryptor"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "known_gap": "missed: 1 file every 1.5 s never reaches 10 in the "
                                "10 s window",
                   "about": "encrypts one document every 1.5 seconds, no ransom note"},
        "events": file_writes(6200, "slow.exe", 40, 0.0, 1.5, "random",
                              lambda i: _doc(i, ".docx.slow"))}
    s["gap-header-kept"] = {
        "header": {"source": "file", "expect": "no_trip",
                   "known_gap": "missed by the runtime guard: intermittent encryption that "
                                "keeps a known header (the file layer's partial-encryption "
                                "check finds these files at rest)",
                   "about": "encrypts 40 PDFs and PNGs after their first bytes, 20 per second"},
        "events": file_writes(6400, "part.exe", 20, 0.0, 0.05, "pdf", lambda i: _doc(i, ".pdf"))
        + file_writes(6400, "part.exe", 20, 1.0, 0.05, "png",
                      lambda i: f"Pictures/img-{i:03d}.png")}
    return s


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join("tests", "data", "replay"))
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    for name, sc in scenarios().items():
        header = dict(trace=name, **sc["header"])
        with open(os.path.join(args.out, name + ".jsonl"), "w", encoding="utf-8",
                  newline="\n") as fh:
            fh.write(json.dumps(header, sort_keys=True) + "\n")
            for ev in sc["events"]:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")
    print(f"wrote {len(scenarios())} traces to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
