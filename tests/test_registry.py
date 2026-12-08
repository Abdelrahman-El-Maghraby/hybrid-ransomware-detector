"""The indicator registry (detectors/indicators.yaml) is the single source of
weights, categories and labels."""

import re
from pathlib import Path

import pytest
import yaml

from detectors.registry import REGISTRY, load_overrides, load_registry
from detectors.scoring import ScoringMatrix

ROOT = Path(__file__).resolve().parent.parent
SCORING = (ROOT / "detectors" / "scoring.py").read_text()


def emitted():
    found = set(re.findall(r'\b(?:Contribution|C)\(\s*"([a-z_]+)",\s*"(\w+)"', SCORING))
    assert len(found) > 60                      # the pattern still finds the scorers
    return found


def test_every_emitted_indicator_is_registered_with_its_category():
    for name, category in emitted():
        assert name in REGISTRY.indicators, name
        assert REGISTRY.indicators[name]["category"] == category, name


def test_every_weight_used_in_code_exists_and_nothing_is_hardcoded():
    used = set(re.findall(r"\b(?:self|m)\.(W_[A-Z0-9_]+)", SCORING))
    assert len(used) > 50
    assert used <= set(REGISTRY.weights)
    assert not re.search(r"^\s+W_[A-Z0-9_]+\s*=", SCORING, re.M)      # no literals left
    for entry in REGISTRY.indicators.values():
        if "weight" in entry:
            assert entry["weight"] in REGISTRY.weights


def test_labels_and_caps():
    assert REGISTRY.label("mail_attachment:archive_member:yara_match") == "YARA rule match"
    assert REGISTRY.label("not_registered_thing") == "not registered thing"
    assert REGISTRY.caps["semantic"] < 50 and REGISTRY.semantic_only_max == 49


def test_overrides_change_one_instance_only(tmp_path):
    ov = tmp_path / "w.yaml"
    ov.write_text("weights:\n  W_DISGUISED_EXECUTABLE: 50.0\n")
    m = ScoringMatrix(load_overrides(ov))
    s = m.score({"integrity": {"disguised_executable": "pe"}})
    assert s.risk_score == 50 and s.registry_version.endswith("+override")
    assert ScoringMatrix().score({"integrity": {"disguised_executable": "pe"}}).risk_score == 90
    with pytest.raises(KeyError):
        ScoringMatrix({"W_NOT_A_WEIGHT": 1.0})
    with pytest.raises(TypeError):
        ScoringMatrix({"W_YARA": 10.0})
    assert load_overrides(tmp_path / "missing.yaml") == {}


def test_registry_file_round_trips(tmp_path):
    data = yaml.safe_load((ROOT / "detectors" / "indicators.yaml").read_text())
    p = tmp_path / "copy.yaml"
    p.write_text(yaml.safe_dump(data))
    assert load_registry(p).weights == REGISTRY.weights


# ---------------------------------------------------------------- CR-26
@pytest.mark.parametrize("override, why", [
    ({"W_LOCAL_DB": float("nan")}, "finite"),
    ({"W_LOCAL_DB": float("inf")}, "finite"),
    ({"W_LOCAL_DB": "100"}, "number"),
    ({"W_LOCAL_DB": True}, "number"),
    ({"W_LOCAL_DB": -5.0}, "0 or more"),
    ({"W_YARA": {"high": 65.0}}, "missing"),
    ({"W_YARA": {"critical": 90.0, "high": 65.0, "medium": 40.0, "low": "x"}}, "number"),
    ({"W_YARA": {"critical": 90.0, "high": 65.0, "medium": 40.0, "low": 18.0, "extra": 1.0}},
     "unknown"),
])
def test_bad_override_values_are_refused(override, why):
    with pytest.raises(ValueError, match=why):
        ScoringMatrix(override)


def test_a_valid_partial_override_still_loads():
    m = ScoringMatrix({"W_LOCAL_DB": 0, "W_YARA": {"critical": 80, "high": 60.5, "medium": 40,
                                                   "low": 10}})
    assert m.score({"local_db_hit": True}).risk_score == 0


def test_start_up_refuses_a_bad_override_file(tmp_path):
    from engine.validation import validate_config
    from tests.test_scanner_integration import _config
    bad = tmp_path / "w.yaml"
    bad.write_text("weights:\n  W_LOCAL_DB: .nan\n")
    errors, _ = validate_config(_config(tmp_path, weights_override=str(bad)))
    assert any("WEIGHTS_OVERRIDE" in e and "finite" in e for e in errors), errors
    bad.write_text("weights: [1, 2\n")
    errors, _ = validate_config(_config(tmp_path, weights_override=str(bad)))
    assert any("WEIGHTS_OVERRIDE" in e for e in errors), errors


def test_the_risk_score_stays_within_0_to_100():
    from detectors.scoring import Contribution
    from detectors.signals import Signals
    m = ScoringMatrix()
    assert m._aggregate([Contribution("x", "technical", -500.0, "")], Signals()).risk_score == 0
    nan = m._aggregate([Contribution("x", "reputation", float("nan"), "")], Signals())
    assert nan.risk_score == 80 and nan.verdict == "Critical"   # counted as the category cap
