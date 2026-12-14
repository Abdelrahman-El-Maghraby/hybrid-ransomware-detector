#!/usr/bin/env python3
"""Import fuzzy-hash signatures (TLSH + ssdeep) from a MalwareBazaar CSV export.

MalwareBazaar (abuse.ch) publishes its sample metadata as CSV under CC0. Each
row carries the sample's SHA-256, its family ("signature"), its file type and
its TLSH and ssdeep digests - no sample bytes. This tool turns such an export
into the scanner's fuzzy database without downloading or touching a sample:

    python tools/import_fuzzy_feed.py recent.csv --out fuzzy_signatures.json \\
           --family LockBit --family Conti --file-type exe --file-type dll \\
           --benign C:\\Windows\\System32 [--merge existing.json]

Download the export yourself (https://bazaar.abuse.ch/export/, "recent" or
"full" CSV; a .zip with one CSV inside is read as is). The tool makes no
network request.

Quality gates, the same as tools/build_fuzzy_db.py:
  * rows with a malformed SHA-256 or digest are skipped and counted;
  * near-duplicates of the same family (TLSH distance < --dedup) are kept once;
  * with --benign, any signature that matches a known-good file under the
    scanner's own thresholds is dropped (the file names go to a separate
    .local.json report that should not leave the machine).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, TextIO

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.build_fuzzy_db import _near_duplicate, drop_benign_matches  # noqa: E402

SHA256 = re.compile(r"[0-9a-f]{64}")
TLSH = re.compile(r"T1[0-9A-F]{70}")
SSDEEP = re.compile(r"\d{1,10}:[0-9A-Za-z/+]{1,64}:[0-9A-Za-z/+]{1,64}")
MAX_SIGNATURES = 5000          # default cap: every signature is compared on every scan
MAX_CSV_BYTES = 8 * 1024 ** 3  # a zipped "full" export unpacks to a few GB at most
EMPTY = {"", "n/a", "na", "none", "null", "-"}


@contextmanager
def _open_csv(path: Path) -> Iterator[TextIO]:
    """The export as text: a .csv, or a .zip holding one .csv."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            members = [i for i in zf.infolist() if i.filename.lower().endswith(".csv")]
            if len(members) != 1:
                raise ValueError(f"{path.name}: expected one .csv inside, found {len(members)}")
            if members[0].file_size > MAX_CSV_BYTES:
                raise ValueError(f"{path.name}: the CSV inside is larger than expected")
            with zf.open(members[0]) as raw:
                yield io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
    else:
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            yield fh


def rows(lines: Iterable[str]) -> Iterator[Dict[str, str]]:
    """Rows of a MalwareBazaar export. Its header is a comment line
    (`# "first_seen_utc","sha256_hash",...`) under a block of other comments;
    a plain header line works too."""
    header: Optional[List[str]] = None
    body: List[str] = []

    def flush() -> Iterator[Dict[str, str]]:
        if header and body:
            reader = csv.reader(body, skipinitialspace=True)
            for values in reader:
                if len(values) == len(header):
                    yield {k: v.strip() for k, v in zip(header, values)}
        body.clear()

    for line in lines:
        text = line.lstrip("\ufeff")
        if header is None:
            candidate = text.lstrip("#").strip()
            if "sha256_hash" in candidate:
                header = [h.strip().lower() for h in
                          next(csv.reader([candidate], skipinitialspace=True))]
            continue
        if text.startswith("#") or not text.strip():
            continue
        body.append(text)
        if len(body) >= 1000:
            yield from flush()
    yield from flush()
    if header is None:
        raise ValueError("no header line with sha256_hash: not a MalwareBazaar CSV export")


def _value(row: Dict[str, str], key: str) -> str:
    v = (row.get(key) or "").strip()
    return "" if v.lower() in EMPTY else v


def import_feed(path: Path, families: Iterable[str] = (), file_types: Iterable[str] = (),
                since: str = "", merge: Optional[Path] = None, benign: Optional[Path] = None,
                dedup: int = 30, limit: int = MAX_SIGNATURES,
                local_report: Optional[List[Dict]] = None) -> Dict:
    wanted_families = {f.strip().lower() for f in families if f.strip()}
    wanted_types = {t.strip().lower().lstrip(".") for t in file_types if t.strip()}
    signatures: List[Dict] = []
    if merge and merge.exists():
        signatures = [s for s in json.loads(merge.read_text(encoding="utf-8")).get("signatures", [])
                      if s.get("family") != "Example.Placeholder"]
    seen = {s.get("sha256") for s in signatures}
    stats = {"rows": 0, "added": 0, "filtered": 0, "no_family": 0, "no_digest": 0,
             "malformed": 0, "duplicates": 0, "near_duplicates": 0, "over_limit": 0,
             "dropped_benign_match": 0}
    with _open_csv(path) as fh:
        for row in rows(fh):
            stats["rows"] += 1
            family = _value(row, "signature")
            ftype = _value(row, "file_type_guess").lower()
            first_seen = _value(row, "first_seen_utc")
            if (wanted_types and ftype not in wanted_types) or (since and first_seen < since):
                stats["filtered"] += 1
                continue
            if not family:
                stats["no_family"] += 1
                continue
            if wanted_families and family.lower() not in wanted_families:
                stats["filtered"] += 1
                continue
            sha = _value(row, "sha256_hash").lower()
            tlsh = _value(row, "tlsh").upper()
            ssdeep = _value(row, "ssdeep")
            if not SHA256.fullmatch(sha) or (tlsh and not TLSH.fullmatch(tlsh)) \
                    or (ssdeep and not SSDEEP.fullmatch(ssdeep)):
                stats["malformed"] += 1
                continue
            if not tlsh and not ssdeep:
                stats["no_digest"] += 1
                continue
            if sha in seen:
                stats["duplicates"] += 1
                continue
            entry = {"tlsh": tlsh, "ssdeep": ssdeep}
            if _near_duplicate(entry, family, signatures, dedup):
                stats["near_duplicates"] += 1
                continue
            if stats["added"] >= limit:
                stats["over_limit"] += 1
                continue
            signatures.append({"family": family, "tlsh": tlsh, "ssdeep": ssdeep, "sha256": sha,
                               "note": f"MalwareBazaar {first_seen[:10] or 'export'}"
                                       f"{', ' + ftype if ftype else ''}"})
            seen.add(sha)
            stats["added"] += 1
    dropped: List[Dict] = []
    if benign:
        signatures, dropped = drop_benign_matches(signatures, benign, local_report)
        stats["dropped_benign_match"] = len(dropped)
    return {"version": 1,
            "_comment": "Fuzzy-hash signatures imported from a MalwareBazaar CSV export "
                        "(CC0) with tools/import_fuzzy_feed.py. Digests only - no sample content.",
            "signatures": signatures, "stats": stats, "dropped": dropped}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("export", type=Path, help="MalwareBazaar CSV export (.csv or .zip)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--family", action="append", default=[],
                    help="keep only this family (repeatable); default: every labelled row")
    ap.add_argument("--file-type", action="append", default=[],
                    help="keep only this file type, e.g. exe, dll, doc (repeatable)")
    ap.add_argument("--since", default="", help="keep rows first seen on or after YYYY-MM-DD")
    ap.add_argument("--benign", type=Path, help="folder of known-good files (false-alarm check)")
    ap.add_argument("--merge", type=Path, help="existing database to extend")
    ap.add_argument("--dedup", type=int, default=30, help="TLSH distance treated as the same sample")
    ap.add_argument("--limit", type=int, default=MAX_SIGNATURES,
                    help=f"most new signatures to add (default {MAX_SIGNATURES})")
    a = ap.parse_args(argv)
    if not a.export.is_file():
        print(f"not a file: {a.export}", file=sys.stderr)
        return 2
    if a.since and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.since):
        print("--since takes a date as YYYY-MM-DD", file=sys.stderr)
        return 2
    if a.benign and not a.benign.is_dir():
        print(f"--benign: not a folder: {a.benign}", file=sys.stderr)
        return 2
    if not a.benign:
        print("Warning: no --benign folder, so no false-alarm check was made.", file=sys.stderr)
    local: List[Dict] = []
    try:
        db = import_feed(a.export, a.family, a.file_type, a.since, a.merge, a.benign,
                         a.dedup, a.limit, local_report=local)
    except (ValueError, OSError, zipfile.BadZipFile, json.JSONDecodeError) as e:
        print(f"{a.export}: {e}", file=sys.stderr)
        return 2
    a.out.write_text(json.dumps(db, indent=2), encoding="utf-8")
    if local:
        report = a.out.with_name(a.out.name + ".benign-matches.local.json")
        report.write_text(json.dumps(local, indent=2), encoding="utf-8")
        print(f"Benign files that matched a signature (keep this file local): {report}")
    s = db["stats"]
    print(f"{len(db['signatures'])} signature(s) in {a.out}: {s['added']} new from {s['rows']} "
          f"row(s); {s['filtered']} filtered out, {s['no_family']} without a family, "
          f"{s['no_digest']} without a digest, {s['malformed']} malformed, "
          f"{s['duplicates']} duplicate(s), {s['near_duplicates']} near-duplicate(s), "
          f"{s['over_limit']} over the limit, {s['dropped_benign_match']} dropped for "
          f"matching a benign file.")
    return 0 if db["signatures"] else 1


if __name__ == "__main__":
    sys.exit(main())
