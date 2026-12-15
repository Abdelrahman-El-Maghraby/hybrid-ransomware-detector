"""B1 (part 5.10, Claude Duet test run): the new YARA rules for current phishing
delivery (ClickFix pages, remote Internet shortcuts, search-ms WebDAV links, .msc
consoles that run script) and ransomware (ESXi encryptors, data-theft extortion
notes). Each rule fires on its inert harmful examples, not on a near miss without one
part of its condition, and on none of the benign examples (tests/b1_examples.py).
A full scan gives each harmful example a `yara_match` and leaves the benign ones as
they were. Synthetic only: the rules were not measured on real samples (M1)."""

from pathlib import Path

import pytest

import RansomwareScanner as RS
from detectors.yara_engine import YARA_AVAILABLE, YaraEngine
from tests.b1_examples import HARMFUL, HARMLESS, NEAR_MISS
from tests.test_scanner_integration import _config

pytestmark = pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python not installed")
RULES = Path(__file__).resolve().parent.parent / "rules"
NEW_RULES = {
    "ClickFix_Paste_And_Run_Lure", "Internet_Shortcut_Remote_Payload",
    "Search_MS_Remote_WebDAV_Location", "MSC_Console_Runs_Script_Or_Command",
    "ESXi_VM_Shutdown_Before_Encryption", "Data_Theft_Extortion_Note"}


@pytest.fixture(scope="module")
def engine():
    return YaraEngine(rules_dir=str(RULES))


def _rules(engine, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return {m.rule for m in engine.scan_file(str(p)).matches}


def _ids(items):
    return [f"{rule.split('_')[0]}-{name}" for rule, name, _ in items]


def test_every_new_rule_has_harmful_harmless_and_near_miss_examples():
    for group in (HARMFUL, HARMLESS, NEAR_MISS):
        assert {rule for rule, _, _ in group} == NEW_RULES
    defined = {line.split()[1] for p in RULES.glob("*.yar")
               for line in p.read_text(encoding="utf-8").splitlines() if line.startswith("rule ")}
    assert defined >= NEW_RULES


@pytest.mark.parametrize(("rule", "name", "data"), HARMFUL, ids=_ids(HARMFUL))
def test_the_rule_fires_on_its_harmful_example(engine, tmp_path, rule, name, data):
    assert rule in _rules(engine, tmp_path, name, data)


@pytest.mark.parametrize(("rule", "name", "data"), NEAR_MISS, ids=_ids(NEAR_MISS))
def test_a_near_miss_does_not_fire(engine, tmp_path, rule, name, data):
    assert rule not in _rules(engine, tmp_path, name, data)


@pytest.mark.parametrize(("rule", "name", "data"), HARMLESS, ids=_ids(HARMLESS))
def test_no_new_rule_fires_on_a_benign_example(engine, tmp_path, rule, name, data):
    assert _rules(engine, tmp_path, name, data) & NEW_RULES == set()


B1_MARK = "/*\n    B1 (part 5.10"


def _rules_without_b1(folder: Path) -> Path:
    """A copy of the bundled rules with the B1 blocks (from their header on) cut off."""
    folder.mkdir()
    for p in RULES.glob("*.yar"):
        text = p.read_text(encoding="utf-8")
        (folder / p.name).write_text(text.split(B1_MARK)[0], encoding="utf-8")
    return folder


@pytest.fixture(scope="module")
def scanners(tmp_path_factory):
    """(with the B1 rules, without them), same settings otherwise."""
    base = tmp_path_factory.mktemp("b1")
    old = _rules_without_b1(base / "old_rules")
    out = []
    for name, extra in (("new", {}), ("old", {"yara_rules_dir": str(old)})):
        (base / name).mkdir()
        out.append(RS.RansomwareScanner(_config(base / name, cache_enabled=False,
                                                isolate_scans=False, **extra)))
    return tuple(out)


def _scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    r = scanner.scan_file(str(p))
    rules = {m["rule"] for m in r["scan_results"]["yara"]["matches"]}
    return r, rules


@pytest.mark.parametrize(("rule", "name", "data"), HARMFUL, ids=_ids(HARMFUL))
def test_a_full_scan_scores_the_harmful_example(scanners, tmp_path, rule, name, data):
    r, rules = _scan(scanners[0], tmp_path, name, data)
    indicators = {c["indicator"] for c in r["score_breakdown"]["contributions"]}
    assert rule in rules and "yara_match" in indicators
    assert r["verdict"] in ("Medium", "High", "Critical") and r["scan_status"] == "complete"


def test_the_old_rules_are_unchanged_and_the_b1_blocks_are_last(tmp_path):
    old = _rules_without_b1(tmp_path / "old_rules")
    def rule_names(folder: Path) -> set:
        return {line.split()[1] for p in folder.glob("*.yar")
                for line in p.read_text(encoding="utf-8").splitlines() if line.startswith("rule ")}

    # Cutting each file at its B1 header removes exactly the B1 rules and nothing
    # else, so they are last and every other rule is untouched. (Compared with the
    # bundled set, not a fixed count, so other PRs may add rule files.)
    names = rule_names(old)
    assert names.isdisjoint(NEW_RULES)
    assert names == rule_names(RULES) - NEW_RULES and len(names) >= 23


def _outcome(result):
    return (result["verdict"], result["risk_score"], result["scan_status"],
            sorted(c["indicator"] for c in result["score_breakdown"]["contributions"]))


@pytest.mark.parametrize(("rule", "name", "data"), HARMLESS + NEAR_MISS,
                         ids=_ids(HARMLESS) + [f"near-{i}" for i in _ids(NEAR_MISS)])
def test_a_full_scan_of_a_benign_example_is_as_before(scanners, tmp_path, rule, name, data):
    """Some benign pages already score through older rules (an install page with a
    download cradle); the B1 rules add nothing to any of them."""
    (new, rules), (old, _) = (_scan(s, tmp_path, name, data) for s in scanners)
    assert rules & NEW_RULES == set()
    assert _outcome(new) == _outcome(old)
