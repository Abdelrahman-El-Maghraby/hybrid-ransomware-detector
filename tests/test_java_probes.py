"""Each combination and carrier must retain the original alarm. No package is started."""
import pytest

import RansomwareScanner as RS
from tests.java_records import COMBINATIONS, ROUTES, probe
from tests.test_scanner_integration import _config


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("java-probes")))


@pytest.mark.parametrize("combination", COMBINATIONS)
@pytest.mark.parametrize("route", ROUTES)
def test_combination_never_loses_its_program_alarm(scanner, tmp_path, combination, route, monkeypatch):
    if route == "padded":
        monkeypatch.setattr(scanner.container_extractor, "max_members", 8)
    path = tmp_path / "symbolic.jar"
    path.write_bytes(probe(combination, route))
    result = scanner.scan_file(str(path))
    assert result["risk_score"] >= (45 if route == "padded" else 35)
    assert result["verdict"] in {"Medium", "High", "Critical"}
    if route == "padded":
        assert result["scan_results"]["archive"]["skipped_members"] > 0


@pytest.mark.parametrize("kind", [
    "download and launch", "decoded code loading", "bulk encryption", "hidden shell", "persistence",
])
@pytest.mark.parametrize("route", ROUTES)
def test_linked_cases_hold_their_alarm_through_the_scanner(scanner, tmp_path, kind, route, monkeypatch):
    from tests.java_chains import chain

    if route == "padded":
        monkeypatch.setattr(scanner.container_extractor, "max_members", 8)
    path = tmp_path / "connected.jar"
    path.write_bytes(chain(kind, route))
    result = scanner.scan_file(str(path))
    assert result["risk_score"] >= (45 if route == "padded" else 35)
    assert result["verdict"] in {"Medium", "High", "Critical"}
