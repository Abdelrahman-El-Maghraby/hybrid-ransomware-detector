#!/usr/bin/env python3
"""Propose scoring weights from labelled data, for a human to review.

The weights in detectors/scoring.py were set by reasoning about each technique.
This tool checks them against real files: it scans labelled folders with the
engine (no VirusTotal, no LLM, no cache - the same rules as tools/evaluate.py),
records which indicators fired on each file, fits a logistic regression of
"malicious" on those indicators, and turns the coefficients into points on the
engine's 0-100 scale, where 50 (the High threshold) means 50 % probability.

    python tools/calibrate_weights.py --malicious ~/samples/malicious \
           --benign ~/samples/benign --out calib_out [--features-in features.jsonl]

Outputs (in --out):
  features.jsonl  one line per file: label + the indicators that fired (re-usable
                  with --features-in, so the folders need to be scanned only once);
                  features.partial.jsonl until every file is scanned
  weights.json    current vs proposed points per indicator, with support counts
  weights.override.yaml  proposed points for indicators that have one plain weight in
                  detectors/indicators.yaml and enough files behind them. After
                  review, point WEIGHTS_OVERRIDE at it (or merge it into the registry).
  summary.md      the same as a table, plus detection / false-alarm rates at the
                  High threshold for the current and the proposed weights
                  (in-sample and 5-fold cross-validated)

Cross-validation folds are grouped by malware family (--labels), so a family is
never in both the training and the scoring part of a fold. --split calibration
fits only on the calibration part of the fixed split in tools/splits.py; measure
the result with tools/evaluate.py --split test, on families it never saw.

Nothing is applied automatically. Indicators seen fewer than --min-support
times are reported but keep their current weight: a handful of files cannot
justify a change. Run it inside the analysis VM; the outputs hold indicator
names, labels and SHA-256 hashes, and the path of a file that could not be scanned.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

HIGH = 50


def base_indicator(name: str) -> str:
    """'mail_attachment:archive_member:yara_match' -> 'yara_match'."""
    return name.rsplit(":", 1)[-1]


# ------------------------------------------------------------------ scanning
def _scanner():
    os.environ["LLM_PROVIDER"] = "none"
    from engine.config import CONFIG
    from engine.scanner import RansomwareScanner
    cfg = dict(CONFIG)
    cfg.update({"virustotal_api_key": "", "cache_enabled": False, "llm_provider": "none",
                "sandbox_url": ""})                          # L-C4: never to a sandbox
    return RansomwareScanner(cfg)


def _row_of(scanner: Any, label: str, path: Path) -> Dict[str, Any]:
    """One file's indicators and points, or the error that left it without them."""
    try:
        # L-C9: in the product's isolated worker, with its time and memory
        # limits: one hanging or exploding file no longer stops the run.
        r = scanner.scan_one(str(path))
    except Exception as exc:                          # recorded, never fatal
        return {"label": label, "error": type(exc).__name__, "path": str(path)}
    if r.get("scan_status") == "failed":
        reason = ((r.get("scan_results") or {}).get("scan_failed") or {}).get(
            "reason", "scan failed")
        return {"label": label, "error": str(reason), "path": str(path)}
    ind: Dict[str, float] = {}
    for c in (r.get("score_breakdown") or {}).get("contributions") or []:
        name = base_indicator(str(c.get("indicator", "")))
        ind[name] = max(ind.get(name, 0.0), float(c.get("points", 0) or 0))
    return {"label": label, "sha256": r.get("sha256_hash", ""),
            "risk": int(r.get("risk_score", 0)), "indicators": ind}


def scan_folders(malicious: Sequence[Path], benign: Sequence[Path],
                 on_row: Optional[Callable[[Dict[str, Any]], None]] = None) -> List[Dict]:
    """Scan every supported file; `on_row` gets each row as soon as its scan ends."""
    scanner = _scanner()
    supported = tuple(e.lower() for e in scanner.file_extensions) + (
        ".exe", ".dll", ".scr", ".elf", ".bin")
    rows: List[Dict[str, Any]] = []
    for label, roots in (("malicious", malicious), ("benign", benign)):
        for root in roots:
            for p in sorted(Path(root).expanduser().rglob("*")):
                if not p.is_file() or p.is_symlink():
                    continue
                if p.suffix.lower() not in supported and p.suffix:
                    continue
                rows.append(_row_of(scanner, label, p))
                if on_row:
                    on_row(rows[-1])
    return rows


# ------------------------------------------------------------------ model
def _sigmoid(z: float) -> float:
    if z < -40:
        return 0.0
    if z > 40:
        return 1.0
    return 1.0 / (1.0 + math.exp(-z))


def fit_logistic(X: List[List[float]], y: List[int], l2: float = 1.0, epochs: int = 600,
                 lr: float = 0.5) -> Tuple[float, List[float]]:
    """Plain L2 logistic regression (batch gradient descent), classes balanced."""
    n, d = len(X), len(X[0]) if X else 0
    pos = sum(y) or 1
    neg = (n - sum(y)) or 1
    wpos, wneg = n / (2 * pos), n / (2 * neg)
    b, w = 0.0, [0.0] * d
    for _ in range(epochs):
        gb, gw = 0.0, [0.0] * d
        for xi, yi in zip(X, y):
            err = (_sigmoid(b + sum(a * c for a, c in zip(w, xi))) - yi) * (wpos if yi else wneg)
            gb += err
            for j, v in enumerate(xi):
                if v:
                    gw[j] += err * v
        b -= lr * gb / n
        w = [wj - lr * (gwj / n + l2 * wj / n) for wj, gwj in zip(w, gw)]
    return b, w


def to_points(b: float, w: List[float]) -> List[float]:
    """Coefficients -> points: a file whose logit is 0 (p = 0.5) sits exactly on HIGH."""
    scale = HIGH / max(-b, 0.5)
    # CR-24: min(100, nan) is 100; a non-finite coefficient proposes nothing (nan)
    return [max(0.0, min(100.0, wj * scale)) if math.isfinite(wj * scale) else math.nan
            for wj in w]


def score_rows(rows: List[Dict], weights: Dict[str, float]) -> List[int]:
    """L-C10: scored as the engine scores (detectors/scoring.py): per-category caps,
    the semantic-only clamp and the overall maximum, so "current" and "proposed"
    rates are measured the same way."""
    from detectors.registry import REGISTRY
    from detectors.scoring import Contribution, ScoringMatrix
    from detectors.signals import as_signals
    matrix, nothing = ScoringMatrix(), as_signals({})
    scores = []
    for r in rows:
        contribs = [Contribution(k, str(REGISTRY.indicators.get(k, {}).get("category",
                                                                        "technical")),
                                 float(weights.get(k, v)), "")
                    for k, v in r["indicators"].items()]
        scores.append(matrix._aggregate(contribs, nothing).risk_score)
    return scores


def rates(rows: List[Dict], scores: List[int], thr: int = HIGH) -> Dict[str, float]:
    mal = [s for r, s in zip(rows, scores) if r["label"] == "malicious"]
    ben = [s for r, s in zip(rows, scores) if r["label"] == "benign"]
    return {"detection": sum(s >= thr for s in mal) / len(mal) if mal else 0.0,
            "false_alarm": sum(s >= thr for s in ben) / len(ben) if ben else 0.0,
            "malicious": len(mal), "benign": len(ben)}


def calibrate(rows: Iterable[Dict], min_support: int = 10, folds: int = 5,
              seed: int = 7, families: Optional[Dict[str, str]] = None) -> Dict:
    from tools.splits import dedupe, group_folds, group_of
    # L-C10: a file present twice counts once; one labelled both ways is left out
    rows, duplicates, conflicts = dedupe(r for r in rows if "indicators" in r)
    families = families or {}
    names = sorted({k for r in rows for k in r["indicators"]})
    current: Dict[str, float] = {}
    for k in names:
        pts = [r["indicators"][k] for r in rows if k in r["indicators"]]
        current[k] = sum(pts) / len(pts)
    support = {k: {"malicious": sum(1 for r in rows if r["label"] == "malicious" and k in r["indicators"]),
                   "benign": sum(1 for r in rows if r["label"] == "benign" and k in r["indicators"])}
               for k in names}

    def fit(train: List[Dict]) -> Dict[str, float]:
        X = [[1.0 if k in r["indicators"] else 0.0 for k in names] for r in train]
        y = [1 if r["label"] == "malicious" else 0 for r in train]
        if not X or len(set(y)) < 2:
            return dict(current)
        b, w = fit_logistic(X, y)
        pts = dict(zip(names, to_points(b, w)))
        return {k: (pts[k] if sum(support[k].values()) >= min_support
                    and math.isfinite(pts[k]) else current[k])
                for k in names}

    proposed = fit(rows)
    cur_scores = [min(100, r["risk"]) if "risk" in r else s
                  for r, s in zip(rows, score_rows(rows, current))]

    # one family never in both the training and the scored part of a fold
    groups = [group_of(str(r.get("sha256") or i), families.get(str(r.get("sha256") or "").lower(), "")
                       if r["label"] == "malicious" else "") for i, r in enumerate(rows)]
    fold_of = group_folds(groups, folds, seed=str(seed))
    cv_scores: List[Tuple[Dict, int]] = []
    if len(rows) >= folds * 2:
        for f in range(folds):
            test = [r for r, k in zip(rows, fold_of) if k == f]
            train = [r for r, k in zip(rows, fold_of) if k != f]
            if not test:
                continue
            wts = fit(train)
            cv_scores += list(zip(test, score_rows(test, wts)))

    table = [{"indicator": k, "current": round(current[k], 1), "proposed": round(proposed[k], 1),
              "change": round(proposed[k] - current[k], 1), **support[k],
              "kept_current": (sum(support[k].values()) < min_support
                               or proposed[k] == current[k])} for k in names]
    table.sort(key=lambda t: -abs(t["change"]))
    return {
        "indicators": table,
        "duplicates": duplicates, "conflicts": len(conflicts),
        "current": rates(rows, cur_scores),
        "proposed_in_sample": rates(rows, score_rows(rows, proposed)),
        "proposed_cross_validated": (rates([r for r, _ in cv_scores], [s for _, s in cv_scores])
                                     if cv_scores else None),
        "min_support": min_support,
        "files": len(rows),
    }


def override_yaml(res: Dict) -> str:
    """The reviewed-to-be override file: only indicators with a scalar weight."""
    from detectors.registry import REGISTRY
    lines = ["# Proposed by tools/calibrate_weights.py - review before using.",
             f"# Based on {res['files']} files; registry {REGISTRY.version}.", "weights:"]
    for t in res["indicators"]:
        if t["kept_current"]:
            continue
        entry = REGISTRY.indicators.get(t["indicator"]) or {}
        key = entry.get("weight")
        if key and not isinstance(REGISTRY.weights.get(key), dict):
            lines.append(f"  {key}: {t['proposed']}   # {t['indicator']}: was {t['current']}, "
                         f"seen in {t['malicious']} malicious / {t['benign']} benign")
    return "\n".join(lines) + "\n"


def summary_md(res: Dict) -> str:
    def pct(x): return f"{100 * x:.1f}%"
    lines = ["# Weight calibration", "",
             f"{res['files']} files. Rates at the High threshold ({HIGH}).", "",
             "| | detection | false alarms |", "|---|---:|---:|"]
    for label, key in (("current weights", "current"), ("proposed, in-sample", "proposed_in_sample"),
                       ("proposed, 5-fold CV", "proposed_cross_validated")):
        r = res.get(key)
        if r:
            lines.append(f"| {label} | {pct(r['detection'])} | {pct(r['false_alarm'])} |")
    lines += ["", "In-sample numbers flatter the proposal; decide on the cross-validated row.", "",
              "| indicator | current | proposed | change | malicious | benign |",
              "|---|---:|---:|---:|---:|---:|"]
    for t in res["indicators"]:
        note = " (kept: too few files)" if t["kept_current"] else ""
        lines.append(f"| {t['indicator']}{note} | {t['current']} | {t['proposed']} | "
                     f"{t['change']:+} | {t['malicious']} | {t['benign']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--malicious", nargs="*", type=Path, default=[])
    ap.add_argument("--benign", nargs="*", type=Path, default=[])
    ap.add_argument("--features-in", type=Path, help="reuse features.jsonl instead of scanning")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--min-support", type=int, default=10)
    ap.add_argument("--labels", help="CSV with sha256,type,family (groups the folds by family)")
    ap.add_argument("--split", choices=("all", "calibration", "test"), default="all",
                    help="fit only on this part of the family-grouped split (tools/splits.py); "
                         "use 'calibration', then evaluate.py --split test")
    a = ap.parse_args(argv)
    # CR-24: refuse missing inputs before anything is written
    if a.features_in:
        if not a.features_in.is_file():
            ap.error(f"features file not found: {a.features_in}")
        try:
            rows = [json.loads(line) for line in a.features_in.read_text().splitlines()
                    if line.strip()]
        except (ValueError, UnicodeDecodeError) as e:
            ap.error(f"{a.features_in} is not a JSON-lines features file ({e})")
    else:
        if not a.malicious or not a.benign:
            ap.error("give --malicious and --benign folders, or --features-in")
        for folder in [*a.malicious, *a.benign]:
            if not folder.expanduser().is_dir():
                ap.error(f"not a folder: {folder}")
    if a.labels and not Path(a.labels).expanduser().is_file():
        ap.error(f"labels file not found: {a.labels}")
    a.out.mkdir(parents=True, exist_ok=True)
    if not a.features_in:
        # Written as the scans end and renamed when all are done: a stopped run keeps its
        # rows, and --features-in never takes them for a finished run's.
        partial = a.out / "features.partial.jsonl"
        with open(partial, "w") as fh:
            def save(row: Dict[str, Any]) -> None:
                fh.write(json.dumps(row) + "\n")
                fh.flush()
            rows = scan_folders(a.malicious, a.benign, save)
        os.replace(partial, a.out / "features.jsonl")
    from tools.splits import load_families, select
    families = load_families(a.labels)
    rows = select(rows, a.split, families)
    res = calibrate(rows, min_support=a.min_support, families=families)
    res["split"] = a.split
    (a.out / "weights.json").write_text(json.dumps(res, indent=2))
    (a.out / "summary.md").write_text(summary_md(res))
    (a.out / "weights.override.yaml").write_text(override_yaml(res))
    print(summary_md(res).split("\n\n| indicator")[0])
    print(f"\nFull table: {a.out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
