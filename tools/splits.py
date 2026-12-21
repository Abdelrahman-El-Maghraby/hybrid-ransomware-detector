"""Shared by tools/evaluate.py and tools/calibrate_weights.py: one hash per file,
and one deterministic split of labelled files into a calibration part and a test
part, grouped by malware family.

Why grouped: samples of one family share code. With one family on both sides,
weights fitted on the calibration part look better on the test part than they
will on a family nobody has seen. Every file of a family therefore lands in the
same part; a file without a family label is its own group (its SHA-256).

Why deterministic: the same file is always in the same part, on every machine
and every run, so weights fitted on "calibration" are never evaluated on files
they were fitted on.
"""

from __future__ import annotations

import csv
import hashlib
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SPLITS = ("all", "calibration", "test")
TEST_SHARE = 0.3
SEED = "aegis-eval-1"


def sha256_file(path: str, chunk: int = 1024 * 1024) -> str:
    """The file's SHA-256 (the bytes are read, never executed)."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


_SHA256 = re.compile(r"[0-9a-f]{64}")


def load_families(path: Optional[str]) -> Dict[str, str]:
    """sha256 -> family from a labels CSV; {} without a file. Both layouts are read
    (CR-24): a header naming `sha256` and `family` columns (build_fuzzy_db.py's
    `sha256,family`), or no header with sha256 first and the family third
    (`sha256,type,family`) or second (a two-column file). MalwareBazaar's own export
    has other columns: convert it first (docs/DATASET_PLAN.md). A file that gives no
    label at all is reported on stderr, so a grouped split is never lost silently."""
    fam: Dict[str, str] = {}
    if not path or not Path(path).expanduser().exists():
        return fam
    with open(Path(path).expanduser(), newline="", encoding="utf-8") as f:
        rows = [r for r in csv.reader(f) if r]
    sha_col = fam_col = None
    if rows:
        head = [c.strip().lower() for c in rows[0]]
        if "sha256" in head and "family" in head:
            sha_col, fam_col = head.index("sha256"), head.index("family")
            rows = rows[1:]
    for row in rows:
        if sha_col is not None and fam_col is not None:
            sha, family = (row[sha_col] if len(row) > sha_col else ""), \
                (row[fam_col] if len(row) > fam_col else "")
        else:
            sha = row[0]
            family = row[2] if len(row) >= 3 else row[1] if len(row) == 2 else ""
        sha, family = sha.strip().lower(), family.strip()
        if _SHA256.fullmatch(sha) and family:
            fam[sha] = family
    if not fam:
        print(f"warning: {path}: no family label read (expected sha256,family or "
              "sha256,type,family rows); the split is grouped by file only", file=sys.stderr)
    return fam


def group_of(sha256: str, family: str = "") -> str:
    family = (family or "").strip().lower()
    return f"family:{family}" if family else f"sha256:{sha256.lower()}"


def split_of(group: str, test_share: float = TEST_SHARE, seed: str = SEED) -> str:
    """'test' or 'calibration' for a group, the same everywhere."""
    bucket = int(hashlib.sha256(f"{seed}|{group}".encode()).hexdigest()[:8], 16) / 0x100000000
    return "test" if bucket < test_share else "calibration"


def dedupe(rows: Iterable[Dict], key: str = "sha256",
           label: str = "label") -> Tuple[List[Dict], int, List[str]]:
    """(unique rows, duplicates dropped, hashes labelled both benign and malicious).
    A file present twice would count twice in every rate; one labelled both ways
    says nothing about either and is left out entirely. Rows without a hash (they
    could not be read) are kept as they are."""
    first: Dict[str, Dict] = {}
    labels: Dict[str, set] = {}
    keep: List[Dict] = []
    duplicates = 0
    for r in rows:
        h = str(r.get(key) or "").lower()
        if not h:
            keep.append(r)
            continue
        if r.get(label) in labels.setdefault(h, set()):
            duplicates += 1                     # the same file again, same label
            continue
        labels[h].add(r.get(label))
        first.setdefault(h, r)
    conflicts = sorted(h for h, ls in labels.items() if len(ls) > 1)
    keep += [r for h, r in first.items() if h not in conflicts]
    return keep, duplicates, conflicts


def group_folds(groups: List[str], folds: int, seed: str = SEED) -> List[int]:
    """A fold number per row such that one group never spans two folds."""
    return [int(hashlib.sha256(f"{seed}|fold|{g}".encode()).hexdigest()[:8], 16) % folds
            for g in groups]


def select(rows: Iterable[Dict], split: str, families: Optional[Dict[str, str]] = None,
           test_share: float = TEST_SHARE) -> List[Dict]:
    """The rows of one split ('all' keeps every row). Each row needs 'sha256';
    the family comes from `families` (sha256 -> family) for malicious rows."""
    families = families or {}
    out = []
    for r in rows:
        sha = str(r.get("sha256") or "").lower()
        fam = families.get(sha, "") if r.get("label") == "malicious" else ""
        r["split"] = split_of(group_of(sha, fam), test_share) if sha else "calibration"
        if split == "all" or r["split"] == split:
            out.append(r)
    return out
