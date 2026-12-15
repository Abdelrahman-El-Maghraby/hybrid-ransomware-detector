#!/usr/bin/env python3
"""
Detection report: how well the file layer finds files that ransomware
encrypted, pattern by pattern, and how often it flags files it should not.

    python tools/detection_report.py --benign ~/Documents --out report_out
    python tools/detection_report.py --generate 40 --out report_out

What it does
------------
Every benign file of a format the integrity layer judges is copied into a
private temporary folder and damaged there the way ransomware does it, one
pattern at a time. The originals are only read; nothing outside the temporary
folder is written, and no real malware is involved: "encryption" here is an
XOR with random bytes, which is statistically the same as ciphertext.

Patterns (the first 4 KiB are kept, as intermittent ransomware does, so the
format signature survives):

  full             every byte (a whole-file encryptor that keeps nothing)
  rest_after_4k    everything after the first 4 KiB
  16k_every_64k    16 KiB out of every 64 KiB (LockBit/BlackCat "skip" mode)
  1m_every_2m      1 MiB out of every 2 MiB
  1pct_x10         ten chunks of 1 % of the file each

The untouched copy is scanned too: a flag on it is a false positive.

--generate N builds N benign files of each kind (text, CSV, JSON, Office
Open XML document, ZIP, PDF, PNG, JPEG) with the standard library and Pillow,
so the report can run anywhere, CI included. Real user files give the numbers
that matter; generated files show that the harness and the layer work.

Gates (for CI): --fail-on-false-positive exits 1 when an untouched copy is
flagged; --min-rate PATTERN=FRACTION (repeatable) exits 1 when fewer than that
share of files are flagged under PATTERN.

Outputs (in --out):
  results.csv   one row per file and pattern: format, size, pattern, flagged,
                milliseconds, detail
  summary.md    detection per format and pattern, false positives, cost
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import shutil
import statistics
import sys
import tempfile
import time
import zipfile
import zlib
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from detectors.file_integrity import FileIntegrityAnalyzer  # noqa: E402

KEEP = 4096
Span = Tuple[int, int]
PATTERNS: Dict[str, Callable[[int], List[Span]]] = {
    "full": lambda n: [(0, n)],
    "rest_after_4k": lambda n: [(KEEP, n)],
    "16k_every_64k": lambda n: [(o, o + 16384) for o in range(KEEP, n, 65536)],
    "1m_every_2m": lambda n: [(o, o + (1 << 20)) for o in range(KEEP, n, 2 << 20)],
    "1pct_x10": lambda n: [(max(KEEP, i * n // 10), i * n // 10 + max(1, n // 100))
                           for i in range(10) if i * n // 10 + max(1, n // 100) > KEEP],
}
FORMATS = {
    ".txt": "text", ".csv": "text", ".json": "text", ".md": "text", ".xml": "text",
    ".html": "text", ".log": "text", ".docx": "office", ".xlsx": "office",
    ".pptx": "office", ".odt": "office", ".zip": "zip", ".pdf": "pdf",
    ".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".doc": "ole", ".xls": "ole",
    ".ppt": "ole", ".msg": "ole",
}
MIN_SIZE = KEEP + 1024          # smaller files keep nothing to encrypt after 4 KiB


def damage(data: bytes, spans: Iterable[Span], rng: random.Random) -> bytes:
    """XOR the spans with random bytes (the simulator's 'encryption')."""
    buf = bytearray(data)
    for a, b in spans:
        b = min(b, len(buf))
        if b > a:
            buf[a:b] = bytes(x ^ y for x, y in zip(buf[a:b], rng.randbytes(b - a)))
    return bytes(buf)


# ------------------------------------------------------------ benign files
def _words(rng: random.Random, n: int) -> str:
    vocab = ("invoice report quarter budget meeting project customer order "
             "delivery contract payment account review schedule team update").split()
    return " ".join(rng.choice(vocab) for _ in range(n))


def _ooxml(rng: random.Random) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        for i in range(rng.randint(5, 30)):
            zf.writestr(f"word/part{i}.xml", f"<w:p>{_words(rng, rng.randint(200, 2000))}</w:p>")
        if rng.random() < 0.5:
            zf.writestr("word/media/image1.bin", rng.randbytes(rng.randint(10_000, 300_000)),
                        zipfile.ZIP_STORED)
    return buf.getvalue()


def _zip(rng: random.Random) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(rng.randint(3, 20)):
            method = rng.choice((zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED,
                                 zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA))
            zf.writestr(f"docs/file{i}.txt", _words(rng, rng.randint(300, 5000)), method)
    return buf.getvalue()


def _pdf(rng: random.Random) -> bytes:
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>"]
    for _ in range(rng.randint(2, 12)):
        raw = ("BT /F1 12 Tf 72 712 Td (" + _words(rng, rng.randint(200, 3000)) + ") Tj ET").encode()
        flate = zlib.compress(raw)
        objs.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(flate)
                    + flate + b"\nendstream")
    out = io.BytesIO()
    out.write(b"%PDF-1.7\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
              % (len(objs) + 1, xref))
    return out.getvalue()


def _image(rng: random.Random, fmt: str) -> bytes:
    from PIL import Image, ImageDraw  # a runtime dependency already
    w, h = rng.randint(200, 1200), rng.randint(200, 900)
    img = Image.new("RGB", (w, h))
    draw = ImageDraw.Draw(img)
    for _ in range(rng.randint(5, 40)):             # a few coloured shapes ...
        x0, y0 = rng.randrange(w), rng.randrange(h)
        x1, y1 = min(w, x0 + rng.randint(10, w)), min(h, y0 + rng.randint(10, h))
        draw.rectangle((x0, y0, x1, y1),
                       fill=(rng.randrange(256), rng.randrange(256), rng.randrange(256)))
    noise = Image.frombytes("RGB", (w, h), rng.randbytes(w * h * 3))
    img = Image.blend(img, noise, rng.uniform(0.05, 0.6))   # ... and photo-like noise
    buf = io.BytesIO()
    if fmt == "png":
        img.save(buf, "PNG")
    else:
        img.save(buf, "JPEG", quality=rng.randint(60, 95), progressive=rng.random() < 0.3)
    return buf.getvalue()


BUILDERS: Dict[str, Callable[[random.Random], bytes]] = {
    ".txt": lambda r: _words(r, r.randint(1000, 40000)).encode(),
    ".csv": lambda r: "\n".join(f"{i},{_words(r, 4)},{r.random():.4f}"
                                for i in range(r.randint(300, 6000))).encode(),
    ".json": lambda r: json.dumps([{"id": i, "note": _words(r, 8)}
                                   for i in range(r.randint(200, 3000))]).encode(),
    ".docx": _ooxml, ".zip": _zip, ".pdf": _pdf,
    ".png": lambda r: _image(r, "png"), ".jpg": lambda r: _image(r, "jpeg"),
}


def generate(folder: Path, per_kind: int, seed: int) -> None:
    rng = random.Random(seed)
    folder.mkdir(parents=True, exist_ok=True)
    for ext, build in BUILDERS.items():
        for i in range(per_kind):
            (folder / f"gen{i:04d}{ext}").write_bytes(build(rng))


# ------------------------------------------------------------- measuring
def benign_files(folders: Sequence[Path], limit: Optional[int]) -> List[Path]:
    found: List[Path] = []
    for folder in folders:
        for dirpath, _dirs, names in os.walk(folder):
            for name in sorted(names):
                path = Path(dirpath, name)
                if path.suffix.lower() in FORMATS and path.is_file() and not path.is_symlink():
                    found.append(path)
    found.sort()
    return found[:limit] if limit else found


def measure(files: Sequence[Path], work: Path, patterns: Sequence[str], seed: int,
            max_bytes: int) -> List[Dict[str, object]]:
    analyzer = FileIntegrityAnalyzer()
    rng = random.Random(seed)
    rows: List[Dict[str, object]] = []
    for n, src in enumerate(files):
        try:
            data = src.read_bytes()
        except OSError:
            continue
        if not MIN_SIZE <= len(data) <= max_bytes:
            continue
        ext = src.suffix.lower()
        copy = work / f"f{n}{ext}"               # copies only, inside the private folder
        for pattern in ("untouched",) + tuple(patterns):
            body = data if pattern == "untouched" else damage(data, PATTERNS[pattern](len(data)), rng)
            copy.write_bytes(body)
            t0 = time.perf_counter()
            res = analyzer.analyze_file(copy)
            ms = (time.perf_counter() - t0) * 1000
            rows.append({"file": str(src), "format": FORMATS[ext], "ext": ext,
                         "size": len(data), "pattern": pattern,
                         "flagged": bool(res.encrypted_likely), "ms": round(ms, 2),
                         "detail": (res.detail or "")[:200]})
        copy.unlink()
    return rows


def _pct(hit: int, total: int) -> str:
    return f"{hit}/{total} ({100 * hit / total:.0f} %)" if total else "-"


def summarise(rows: Sequence[Dict[str, object]], patterns: Sequence[str], source: str) -> str:
    by: Dict[Tuple[str, str], List[bool]] = defaultdict(list)
    times: Dict[str, List[float]] = defaultdict(list)
    fps: List[Dict[str, object]] = []
    for r in rows:
        by[(str(r["format"]), str(r["pattern"]))].append(bool(r["flagged"]))
        times[str(r["format"])].append(float(r["ms"]))  # type: ignore[arg-type]
        if r["pattern"] == "untouched" and r["flagged"]:
            fps.append(r)
    formats = sorted({f for f, _ in by})
    lines = [
        "# Detection report (file integrity layer)", "",
        f"Source: {source}. Files: {len({r['file'] for r in rows})}. "
        "Encryption simulated with random XOR on copies in a temporary folder; "
        "the first 4 KiB kept except in `full`.", "",
        "## Detection (flagged / files)", "",
        "| Format | " + " | ".join(patterns) + " |",
        "|---|" + "---|" * len(patterns),
    ]
    for f in formats:
        cells = [_pct(sum(by[(f, p)]), len(by[(f, p)])) for p in patterns]
        lines.append(f"| {f} | " + " | ".join(cells) + " |")
    total = [_pct(sum(sum(by[(f, p)]) for f in formats), sum(len(by[(f, p)]) for f in formats))
             for p in patterns]
    lines += ["| **all** | " + " | ".join(total) + " |", "",
              "## False positives (untouched copies flagged)", ""]
    untouched = [r for r in rows if r["pattern"] == "untouched"]
    lines.append(f"{len(fps)} of {len(untouched)} untouched files.")
    lines += [f"- `{r['file']}`: {r['detail']}" for r in fps[:50]]
    lines += ["", "## Cost (milliseconds per scan of one file)", "",
              "| Format | median | p95 | max |", "|---|---|---|---|"]
    for f in formats:
        t = sorted(times[f])
        lines.append(f"| {f} | {statistics.median(t):.2f} | {t[int(0.95 * (len(t) - 1))]:.2f} "
                     f"| {t[-1]:.1f} |")
    lines += ["", "## Not covered", "",
              "GIF, BMP, WebP, 7z and RAR get no verdict from this layer "
              "(see docs/PARTIAL_ENCRYPTION.md). Only the file layer is measured: "
              "the runtime guard, YARA and the other layers are not part of these numbers.", ""]
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    ap.add_argument("--benign", type=Path, action="append", default=[],
                    help="folder of benign files (read only; may be given more than once)")
    ap.add_argument("--generate", type=int, default=0, metavar="N",
                    help="also build N benign files of each kind in the temporary folder")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--patterns", default=",".join(PATTERNS))
    ap.add_argument("--limit", type=int, default=None, help="at most this many benign files")
    ap.add_argument("--max-mb", type=float, default=64.0, help="skip files larger than this")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--fail-on-false-positive", action="store_true",
                    help="exit 1 when an untouched copy is flagged")
    ap.add_argument("--min-rate", action="append", default=[], metavar="PATTERN=FRACTION",
                    help="exit 1 when less than FRACTION of files are flagged under PATTERN")
    args = ap.parse_args(argv)
    patterns = [p for p in args.patterns.split(",") if p]
    unknown = [p for p in patterns if p not in PATTERNS]
    if unknown:
        ap.error(f"unknown pattern(s): {', '.join(unknown)}")
    if not args.benign and not args.generate:
        ap.error("give --benign FOLDER and/or --generate N")
    minimum: Dict[str, float] = {}
    for item in args.min_rate:
        name, _, value = item.partition("=")
        if name not in PATTERNS or name not in patterns:
            ap.error(f"--min-rate names a pattern that is not measured: {name}")
        try:
            minimum[name] = float(value)
        except ValueError:
            ap.error(f"--min-rate needs PATTERN=FRACTION, got {item}")
    work = Path(tempfile.mkdtemp(prefix="aegis-detection-report-"))
    try:
        folders = list(args.benign)
        sources = [str(f) for f in args.benign]
        if args.generate:
            generate(work / "generated", args.generate, args.seed)
            folders.append(work / "generated")
            sources.append(f"{args.generate} generated files per kind")
        scratch = work / "scratch"
        scratch.mkdir()
        rows = measure(benign_files(folders, args.limit), scratch, patterns, args.seed,
                       int(args.max_mb * 1024 * 1024))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    args.out.mkdir(parents=True, exist_ok=True)
    with open(args.out / "results.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["file", "format", "ext", "size", "pattern",
                                                "flagged", "ms", "detail"])
        writer.writeheader()
        writer.writerows(rows)
    summary = summarise(rows, patterns, "; ".join(sources))
    (args.out / "summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    return gate(rows, minimum, args.fail_on_false_positive)


def gate(rows: Sequence[Dict[str, object]], minimum: Dict[str, float],
         fail_on_false_positive: bool) -> int:
    """1 when a CI gate fails (printed), else 0."""
    failed = False
    if fail_on_false_positive:
        fps = [r for r in rows if r["pattern"] == "untouched" and r["flagged"]]
        if fps:
            failed = True
            print(f"GATE: {len(fps)} untouched file(s) flagged", file=sys.stderr)
    for pattern, floor in minimum.items():
        got = [bool(r["flagged"]) for r in rows if r["pattern"] == pattern]
        rate = sum(got) / len(got) if got else 0.0
        if rate < floor:
            failed = True
            print(f"GATE: {pattern} flagged {rate:.3f} of files, below {floor}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
