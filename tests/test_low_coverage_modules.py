"""CR-3: the least-covered modules of part 1.4 (engine/config.py,
detectors/fuzzy_hash.py, core/tools.py, engine/logs.py): tests for the paths
the suite did not reach in the main process. Behaviour only; nothing changed."""

import json
import logging
import os
import random
import sys
from pathlib import Path

import pytest

import engine.config as config
from core import tools
from detectors import fuzzy_hash
from engine import logs

# --------------------------------------------------------------------- engine/logs.py


def test_the_json_log_carries_the_event_fields_and_the_exception():
    try:
        raise ValueError("boom")
    except ValueError:
        record = logging.getLogger("t").makeRecord(
            "t", logging.WARNING, __file__, 1, "scan of %s", ("a.pdf",), sys.exc_info(),
            extra={"event": "scan_completed", "verdict": "Clean", "risk_score": 0})
    out = json.loads(logs.JsonFormatter().format(record))
    assert out["event"] == "scan_completed" and out["message"] == "scan of a.pdf"
    assert out["verdict"] == "Clean" and out["risk_score"] == 0
    assert "sha256" not in out and "ValueError: boom" in out["exception"]


def test_a_plain_json_log_line_is_still_an_event():
    record = logging.getLogger("t").makeRecord("t", logging.INFO, __file__, 1, "hi", (), None)
    assert json.loads(logs.JsonFormatter().format(record))["event"] == "log"


@pytest.mark.parametrize("value, expected", [("", 20.0), ("abc", 20.0), ("-3", 20.0),
                                             ("0", 20.0), ("2.5", 2.5)])
def test_log_size_settings_fall_back_on_bad_values(monkeypatch, value, expected):
    monkeypatch.setenv("LOG_MAX_MB", value)
    assert logs._env_number("LOG_MAX_MB", 20) == expected


def test_the_log_format_setting_picks_the_formatter(monkeypatch):
    monkeypatch.setenv("LOG_FORMAT", " JSON ")
    assert isinstance(logs.make_formatter(), logs.JsonFormatter)
    assert isinstance(logs.make_formatter("text"), logs.TextFormatter)

# --------------------------------------------------------------------- core/tools.py


def _exe(folder: Path, name: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


@pytest.mark.skipif(os.name == "nt", reason="POSIX executables")
def test_a_name_with_a_folder_is_used_only_when_absolute_and_present(tmp_path):
    tool = _exe(tmp_path / "bin", "7z")
    assert tools.trusted_which(str(tool)) == str(tool)
    assert tools.trusted_which(str(tmp_path / "bin" / "missing")) is None
    assert tools.trusted_which(os.path.join("bin", "7z")) is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX executables")
def test_relative_and_current_folder_path_entries_are_skipped(tmp_path, monkeypatch):
    here = tmp_path / "downloads"
    _exe(here, "7z")                                   # planted where the scan starts
    good = _exe(tmp_path / "usr" / "bin", "7z")
    monkeypatch.chdir(here)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "relative", str(here),
                                                str(good.parent)]))
    assert tools.trusted_which("7z") == str(good)


@pytest.mark.skipif(os.name == "nt", reason="POSIX executables")
def test_an_unreadable_current_folder_is_survived(tmp_path, monkeypatch):
    good = _exe(tmp_path / "bin", "unrar")
    monkeypatch.setenv("PATH", str(good.parent))

    def cwd():
        raise OSError("current folder removed")

    monkeypatch.setattr(tools.Path, "cwd", staticmethod(cwd))
    assert tools.trusted_which("unrar") == str(good)


@pytest.mark.skipif(os.name == "nt", reason="POSIX executables")
def test_a_path_entry_that_cannot_be_resolved_is_skipped(tmp_path, monkeypatch):
    broken = _exe(tmp_path / "broken", "unrar")
    good = _exe(tmp_path / "bin", "unrar")
    monkeypatch.setenv("PATH", os.pathsep.join([str(broken.parent), str(good.parent)]))
    real_resolve = Path.resolve

    def resolve(self, *args, **kwargs):
        if self.name == "broken":
            raise OSError("symlink loop")
        return real_resolve(self, *args, **kwargs)

    monkeypatch.setattr(tools.Path, "resolve", resolve)
    assert tools.trusted_which("unrar") == str(good)


# --------------------------------------------------------------- detectors/fuzzy_hash.py


@pytest.mark.parametrize("distance, confidence", [(10, 1.0), (50, 1.0), (100, 0.75),
                                                  (150, 0.5), (151, 0.0)])
def test_tlsh_distance_to_confidence(distance, confidence):
    assert fuzzy_hash._tlsh_confidence(distance, 150) == pytest.approx(confidence)


def test_a_missing_or_malformed_signature_db_gives_no_signatures(tmp_path):
    assert fuzzy_hash.FuzzyHasher(str(tmp_path / "none.json")).signatures == []
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert fuzzy_hash.FuzzyHasher(str(bad)).signatures == []
    mixed = tmp_path / "mixed.json"
    mixed.write_text(json.dumps({"signatures": [{"family": "x"}, "junk", 3]}))
    assert fuzzy_hash.FuzzyHasher(str(mixed)).signatures == [{"family": "x"}]


def test_an_unreadable_file_hashes_to_nothing(tmp_path):
    assert fuzzy_hash.FuzzyHasher().hash_file(str(tmp_path / "gone.bin")) == \
        {"tlsh": None, "ssdeep": None}


@pytest.mark.skipif(fuzzy_hash._ppdeep is None, reason="ppdeep not installed")
def test_an_ssdeep_signature_matches_the_same_content(tmp_path):
    data = random.Random(7).randbytes(16384)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(data)
    digest = fuzzy_hash.FuzzyHasher.hash_bytes(data)["ssdeep"]
    db = tmp_path / "sigs.json"
    db.write_text(json.dumps({"signatures": [
        {"family": "TestFamily", "ssdeep": digest, "note": "inert test bytes"}]}))
    result = fuzzy_hash.FuzzyHasher(str(db)).analyze_file(str(sample))
    assert result.matched and "TestFamily" in result.detail
    match = result.as_dict()["matches"][0]
    assert match["algorithm"] in ("ssdeep", "tlsh") and match["family"] == "TestFamily"
    assert any(m.algorithm == "ssdeep" and m.score == 100 for m in result.matches)


def test_without_fuzzy_libraries_the_layer_says_so(monkeypatch):
    monkeypatch.setattr(fuzzy_hash, "FUZZY_AVAILABLE", False)
    result = fuzzy_hash.FuzzyHasher().analyze_file("unused")
    assert not result.available and "python-tlsh" in result.detail

# ------------------------------------------------------------------ engine/config.py


@pytest.fixture
def problems(monkeypatch):
    found: list = []
    monkeypatch.setattr(config, "ENV_PROBLEMS", found)
    return found


@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_a_non_finite_number_setting_is_refused(monkeypatch, problems, value):
    monkeypatch.setenv("AEGIS_TEST_NUMBER", value)
    assert config._env_float("AEGIS_TEST_NUMBER", 3.0) == 3.0
    assert "not a finite number" in problems[0]


def test_a_fraction_for_a_whole_number_setting_is_refused(monkeypatch, problems):
    monkeypatch.setenv("AEGIS_TEST_NUMBER", "0.5")
    assert config._env_int("AEGIS_TEST_NUMBER", 4) == 4
    assert "would be read as 0" in problems[0]


def test_an_unreadable_dotenv_gives_no_values(tmp_path, monkeypatch):
    def unreadable(path):
        raise PermissionError(13, "denied", str(path))

    monkeypatch.setattr(config, "dotenv_values", unreadable)
    assert config._read_dotenv(tmp_path / ".env") == {}


def test_the_rules_folder_falls_back_when_the_package_cannot_be_found(tmp_path, monkeypatch):
    import importlib.util

    def find_spec(name):
        raise ValueError("no spec")

    monkeypatch.setattr(config, "SCRIPT_DIR", tmp_path)
    monkeypatch.setattr(importlib.util, "find_spec", find_spec)
    assert config._bundled_rules_dir() == tmp_path / "rules"


def test_init_runtime_sets_up_folders_and_logging_once(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(config, "_RUNTIME_READY", False)
    monkeypatch.setattr(config, "APP_DIR", tmp_path / "app")
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "app" / "data")
    monkeypatch.setattr(config, "LOG_FILE", tmp_path / "app" / "scanner.log")
    monkeypatch.setattr(config, "ENV_FILE", tmp_path / "no.env")
    monkeypatch.setattr(config.secret_store, "apply",
                        lambda cfg: calls.append("apply") or {"VIRUSTOTAL_API_KEY": "none"})
    root = logging.getLogger()
    before = list(root.handlers)
    level = root.level
    try:
        config.init_runtime(console=False)
        config.init_runtime(console=False)              # a second call does nothing
        assert (tmp_path / "app" / "data").is_dir() and calls == ["apply"]
        logging.getLogger("RansomwareScanner").info("hello")
        assert "Secrets -> VIRUSTOTAL_API_KEY:none" in (tmp_path / "app" / "scanner.log").read_text()
    finally:
        for h in [h for h in root.handlers if h not in before]:
            root.removeHandler(h)
            h.close()
        root.setLevel(level)
