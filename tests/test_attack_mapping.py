"""docs/ATTACK_MAPPING.md names every scoring indicator and every bundled YARA
rule, and every technique ID on it is well formed, so the mapping cannot fall
behind the code."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "ATTACK_MAPPING.md").read_text(encoding="utf-8")
CODE_NAMES = set(re.findall(r"`([A-Za-z0-9_]+)`", DOC))


def test_every_indicator_is_mapped():
    registry = yaml.safe_load((ROOT / "detectors" / "indicators.yaml").read_text(encoding="utf-8"))
    missing = sorted(set(registry["indicators"]) - CODE_NAMES)
    assert not missing, f"add these indicators to docs/ATTACK_MAPPING.md: {missing}"


def test_every_yara_rule_is_mapped():
    rules = {m for p in (ROOT / "rules").rglob("*.yar")
             for m in re.findall(r"^rule\s+(\w+)", p.read_text(encoding="utf-8"), re.M)}
    assert len(rules) >= 20
    missing = sorted(rules - CODE_NAMES)
    assert not missing, f"add these YARA rules to docs/ATTACK_MAPPING.md: {missing}"


def test_technique_ids_are_well_formed():
    ids = re.findall(r"(?<![.\w])T\d{4}(?:\.\d{3})?\b", DOC)  # not ATLAS AML.T0051
    assert len(ids) > 50
    # ATT&CK Enterprise technique numbers run from T1001 to below T1700.
    assert all(1000 < int(i[1:5]) < 1700 for i in ids), sorted(set(ids))
