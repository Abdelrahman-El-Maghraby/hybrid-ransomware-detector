"""Detector plugins (engine/plugins.py): discovery through entry points, the
checks on what a plugin returns, where plugin layers run, and how (and whether)
they are scored. All plugins here are inert test code."""

import json
import textwrap
from pathlib import Path

import pytest

import RansomwareScanner as RS
from detectors.scoring import ScoringMatrix
from detectors.signals import MlSignal, PluginSignal, Signals
from engine import plugins as P
from engine.layers import default_pipeline, pipeline_order_problems
from engine.validation import validate_config

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_SRC = ROOT / "examples" / "plugins" / "aegis_marker_plugin" / "src"
MARKER = b"AEGIS-PLUGIN-TEST-MARKER"

TEST_PLUGINS = '''
from engine.plugins import DetectorPlugin, PluginFinding

class Boom(DetectorPlugin):
    name = "boom"
    def inspect(self, item):
        raise RuntimeError("plugin bug")

class WrongType(DetectorPlugin):
    name = "wrongtype"
    def inspect(self, item):
        return {"level": "high"}

class BadLevel(DetectorPlugin):
    name = "badlevel"
    def inspect(self, item):
        return PluginFinding(level="severe")

class NotJson(DetectorPlugin):
    name = "notjson"
    def inspect(self, item):
        return PluginFinding(level="low", details={"x": object()})

class Big(DetectorPlugin):
    name = "big"
    def inspect(self, item):
        return PluginFinding(level="low", reasons=["r" * 500] * 50,
                             details={"blob": "x" * 20000})

class Slow(DetectorPlugin):
    name = "slow"
    heavy = True
    def inspect(self, item):
        return PluginFinding(level="medium", reasons=["slow plugin ran"],
                             details={"size": item.size, "has_data": item.data is not None})

class Picky(DetectorPlugin):
    name = "picky"
    def applies(self, item):
        return item.display.endswith(".bin")
    def inspect(self, item):
        return PluginFinding(level="low", reasons=["picky ran"])

class OldApi(DetectorPlugin):
    name = "oldapi"
    api_version = 0

class Misnamed(DetectorPlugin):
    name = "other"

class NoInspect:
    name = "noinspect"
    api_version = 1
    def applies(self, item):
        return True

raise_on_import = None
'''

ENTRY_POINTS = """
[aegis_sentinel.detectors]
marker = aegis_marker_plugin:MarkerPlugin
boom = aegis_test_plugins:Boom
wrongtype = aegis_test_plugins:WrongType
badlevel = aegis_test_plugins:BadLevel
notjson = aegis_test_plugins:NotJson
big = aegis_test_plugins:Big
slow = aegis_test_plugins:Slow
picky = aegis_test_plugins:Picky
oldapi = aegis_test_plugins:OldApi
misnamed = aegis_test_plugins:Misnamed
noinspect = aegis_test_plugins:NoInspect
broken = aegis_missing_module:Nothing
"""


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """A fake installed distribution offering the test plugins and the example."""
    site = tmp_path / "site"
    dist = site / "aegis_test_plugins-1.0.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: aegis-test-plugins\n"
                                   "Version: 1.0\n")
    (dist / "entry_points.txt").write_text(textwrap.dedent(ENTRY_POINTS))
    (site / "aegis_test_plugins.py").write_text(TEST_PLUGINS)
    monkeypatch.syspath_prepend(str(site))
    monkeypatch.syspath_prepend(str(EXAMPLE_SRC))
    return site


def _config(tmp_path, **overrides):
    cfg = dict(RS.CONFIG)
    cfg.update({
        "scan_directories": [str(tmp_path / "scan")],
        "kaggle_database_path": str(tmp_path / "db.csv"),
        "report_directory": str(tmp_path / "reports"),
        "llm_provider": "none", "chatgpt_api_key": "", "virustotal_api_key": "",
        "cache_db_path": str(tmp_path / "cache.sqlite3"), "cache_enabled": False,
        "quarantine_dir": str(tmp_path / "vault"), "keystore_dir": str(tmp_path / "keys"),
        "canary_registry": str(tmp_path / "canaries.json"),
        "auto_quarantine": "", "isolate_scans": False,
    })
    cfg.update(overrides)
    (tmp_path / "scan").mkdir(exist_ok=True)
    return cfg


def _file(tmp_path, name="note.txt", body=b"quarterly notes, nothing to see\n" * 20):
    path = tmp_path / "scan" / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(body)
    return str(path)


def _names(pipeline):
    return [layer.name for layer in pipeline]


# ------------------------------------------------------------------ discovery
def test_no_plugins_listed_leaves_the_pipeline_as_it_was(tmp_path):
    sc = RS.RansomwareScanner(_config(tmp_path))
    assert _names(sc.pipeline) == _names(default_pipeline())
    assert sc.plugin_problems == []
    assert RS.CONFIG["plugins"] == [] and RS.CONFIG["plugin_max_points"] == 0


def test_an_installed_plugin_is_not_loaded_unless_listed(installed, tmp_path):
    assert "marker" in P.available() and "boom" in P.available()
    sc = RS.RansomwareScanner(_config(tmp_path))
    assert not [n for n in _names(sc.pipeline) if n.startswith(P.PREFIX)]


def test_the_example_plugin_loads_through_its_entry_point(installed):
    loaded, problems = P.load(["marker"])
    assert problems == [] and loaded[0].name == "marker"


@pytest.mark.parametrize("name, problem", [
    ("absent", "no installed package offers it"),
    ("broken", "failed to load (ModuleNotFoundError"),
    ("oldapi", "written for plugin API 0, this scanner has 1"),
    ("misnamed", "the entry point name and the plugin's name must match"),
    ("noinspect", "has no inspect() method"),
    ("Bad Name!", "not a valid plugin name"),
])
def test_a_plugin_that_cannot_load_is_a_problem_and_the_rest_still_load(installed, name,
                                                                         problem):
    loaded, problems = P.load([name.lower(), "marker"])
    assert [p.name for p in loaded] == ["marker"]
    assert len(problems) == 1 and problem in problems[0], problems


def test_load_problems_are_kept_on_the_scanner_and_do_not_stop_it(installed, tmp_path):
    sc = RS.RansomwareScanner(_config(tmp_path, plugins=["marker", "absent"]))
    assert "plugin:marker" in _names(sc.pipeline)
    assert len(sc.plugin_problems) == 1 and "absent" in sc.plugin_problems[0]


def test_a_plugin_listed_twice_runs_once(installed):
    loaded, problems = P.load(["marker", "marker"])
    assert len(loaded) == 1 and problems == ["marker: listed twice"]


# ------------------------------------------------------------------ placement
def test_fast_plugins_run_before_the_slow_layers_and_slow_ones_before_the_sandbox(installed):
    loaded, _ = P.load(["marker", "slow"])
    pipeline = P.place(default_pipeline(), [P.PluginLayer(p) for p in loaded])
    names = _names(pipeline)
    first_heavy = next(i for i, layer in enumerate(pipeline)
                       if layer.heavy and not layer.name.startswith(P.PREFIX))
    assert names.index("plugin:marker") == first_heavy - 1
    assert names[-1] == "sandbox" and names[-2] == "plugin:slow"
    assert pipeline_order_problems(pipeline) == []


# ------------------------------------------------------------------ results
def test_a_plugin_finding_is_reported_and_not_scored_by_default(installed, tmp_path):
    path = _file(tmp_path, body=b"hello " + MARKER + b" world\n" * 50)
    plain = RS.RansomwareScanner(_config(tmp_path)).scan_file(path)
    sc = RS.RansomwareScanner(_config(tmp_path, plugins=["marker"]))
    result = sc.scan_file(path)
    entry = result["scan_results"]["plugin:marker"]
    assert entry == {"level": "high", "reasons": ["contains the plugin test marker"],
                     "details": {"marker_found": True}, "scored_points": 0.0}
    assert (result["risk_score"], result["verdict"]) == (plain["risk_score"], plain["verdict"])
    assert result["score_breakdown"]["contributions"] == plain["score_breakdown"]["contributions"]
    assert "plugin:marker" in result["provenance"]["layers_run"]


def test_with_plugin_max_points_a_finding_is_scored_as_statistical(installed, tmp_path):
    path = _file(tmp_path, body=b"hello " + MARKER + b" world\n" * 50)
    sc = RS.RansomwareScanner(_config(tmp_path, plugins=["marker"], plugin_max_points=20))
    result = sc.scan_file(path)
    plugin = [c for c in result["score_breakdown"]["contributions"]
              if c["indicator"] == "detector_plugin"]
    assert len(plugin) == 1 and plugin[0]["category"] == "statistical"
    assert plugin[0]["points"] == 20 and plugin[0]["detail"].startswith("[marker]")
    assert result["scan_results"]["plugin:marker"]["scored_points"] == 20
    assert result["risk_score"] == 20 and result["verdict"] == "Low"


def test_a_file_the_plugin_does_not_apply_to_has_no_entry(installed, tmp_path):
    sc = RS.RansomwareScanner(_config(tmp_path, plugins=["picky"]))
    assert "plugin:picky" not in sc.scan_file(_file(tmp_path, "a.txt"))["scan_results"]
    got = sc.scan_file(_file(tmp_path, "a.bin"))["scan_results"]["plugin:picky"]
    assert got["reasons"] == ["picky ran"]


@pytest.mark.parametrize("name, error", [
    ("boom", "RuntimeError: plugin bug"),
    ("wrongtype", "ValueError: inspect() returned dict, not PluginFinding"),
    ("badlevel", "ValueError: level 'severe' is not one of"),
    ("notjson", "ValueError: details are not JSON"),
])
def test_a_failing_plugin_costs_its_layer_not_the_scan(installed, tmp_path, name, error):
    path = _file(tmp_path)
    plain = RS.RansomwareScanner(_config(tmp_path)).scan_file(path)
    result = RS.RansomwareScanner(_config(tmp_path, plugins=[name, "marker"])).scan_file(path)
    assert result["scan_results"]["layer_errors"][f"plugin:{name}"].startswith(error)
    assert f"plugin:{name}" not in result["scan_results"]
    assert result["scan_results"]["plugin:marker"]["level"] == "none"   # the next one ran
    assert result["risk_score"] == plain["risk_score"]
    assert result["provenance"]["layers_failed"] == [f"plugin:{name}"]
    assert result["scan_status"] == "partial"        # honest: one layer did not finish
    assert [r["layer"] for r in result["incomplete_reasons"]] == [f"plugin:{name}"]


def test_long_reasons_and_large_details_are_trimmed(installed, tmp_path):
    result = RS.RansomwareScanner(_config(tmp_path, plugins=["big"])).scan_file(_file(tmp_path))
    entry = result["scan_results"]["plugin:big"]
    assert len(entry["reasons"]) == P.MAX_REASONS
    assert all(len(r) == P.MAX_REASON_CHARS for r in entry["reasons"])
    assert entry["details"] == {"dropped": "details were 20012 bytes, over 8192"}


def test_a_slow_plugin_runs_with_the_slow_layers(installed, tmp_path):
    for parallel in (True, False):
        sc = RS.RansomwareScanner(_config(tmp_path, plugins=["slow"], ml_enabled=True,
                                          parallel_heavy_layers=parallel))
        entry = sc.scan_file(_file(tmp_path))["scan_results"]["plugin:slow"]
        assert entry["level"] == "medium" and entry["details"]["has_data"] is True


# ------------------------------------------------------------------ scoring
def _score(**extra):
    s = Signals()
    s.extra.update(extra)
    return ScoringMatrix().score(s)


def test_plugin_points_share_the_statistical_cap_and_stay_below_high():
    one = _score(**{"plugin:a": PluginSignal("a", "high", 20.0, ["x"])})
    assert one.risk_score == 20 and one.verdict == "Low"
    two = _score(**{"plugin:a": PluginSignal("a", "high", 20.0),
                    "plugin:b": PluginSignal("b", "high", 20.0)})
    assert two.risk_score == 20
    s = Signals(ml=MlSignal(suspicious=True, probability=1.0))
    s.extra["plugin:a"] = PluginSignal("a", "high", 20.0)
    assert ScoringMatrix().score(s).category_totals["statistical"] == 20


def test_zero_points_and_other_extra_signals_add_nothing():
    assert _score(**{"plugin:a": PluginSignal("a", "high", 0.0)}).contributions == []
    assert _score(legacy_third_party={"anything": 1}).contributions == []


# ------------------------------------------------------------------ settings
def test_settings_are_checked():
    errors, _ = validate_config({"plugins": ["Bad Name"], "plugin_max_points": 0})
    assert any("PLUGINS" in e for e in errors)
    for bad in (-1, 21, float("nan"), "5", True):
        errors, _ = validate_config({"plugins": ["marker"], "plugin_max_points": bad})
        assert any("PLUGIN_MAX_POINTS" in e for e in errors), bad
    errors, warnings = validate_config({"plugins": [], "plugin_max_points": 10})
    assert not [e for e in errors if "PLUGIN" in e]
    assert any("PLUGIN_MAX_POINTS is set but PLUGINS" in w for w in warnings)
    errors, warnings = validate_config({"plugins": "marker, other", "plugin_max_points": 20})
    assert not [m for m in errors + warnings if "PLUGIN" in m]


def test_the_tool_lists_and_tries_a_plugin(installed, tmp_path, capsys):
    import tools.plugins as tool
    assert tool.main([]) == 0
    assert "marker" in capsys.readouterr().out
    marked = tmp_path / "m.bin"
    marked.write_bytes(MARKER)
    assert tool.main(["--try", "marker", str(marked)]) == 0
    line = json.loads(capsys.readouterr().out.strip())
    assert line["level"] == "high" and line["applies"] is True
    assert tool.main(["--try", "boom", str(marked)]) == 1
    assert tool.main(["--try", "absent"]) == 1
