"""CR-24: the measurement tools refuse bad input instead of reporting it as a result."""

import json
import math

import pytest

from tools import splits as S

H1, H2 = "a" * 64, "b" * 64


def test_cr24_families_from_a_three_column_file_without_header(tmp_path):
    f = tmp_path / "labels.csv"
    f.write_text(f"{H1},exe,LockBit\n{H2},dll,Conti\n")
    assert S.load_families(str(f)) == {H1: "LockBit", H2: "Conti"}


def test_cr24_families_from_a_sha256_family_file(tmp_path):
    f = tmp_path / "labels.csv"
    f.write_text(f"sha256,family\n{H1.upper()},LockBit\n{H2},Conti\n")
    assert S.load_families(str(f)) == {H1: "LockBit", H2: "Conti"}
    g = tmp_path / "labels2.csv"
    g.write_text(f"{H1},LockBit\n")
    assert S.load_families(str(g)) == {H1: "LockBit"}


def test_cr24_a_labels_file_with_no_usable_row_warns(tmp_path, capsys):
    f = tmp_path / "labels.csv"
    f.write_text("hash,name\nnot-a-hash,x\n")
    assert S.load_families(str(f)) == {}
    assert "no family label" in capsys.readouterr().err


def _expect_exit_2(fn, argv, capsys):
    with pytest.raises(SystemExit) as e:
        fn(argv)
    assert e.value.code == 2
    return capsys.readouterr().err


def test_cr24_evaluate_refuses_a_missing_folder_or_labels(tmp_path, capsys):
    from tools import evaluate as E
    ben = tmp_path / "benign"
    ben.mkdir()
    err = _expect_exit_2(E.main, ["--malicious", str(tmp_path / "nope"), "--benign", str(ben),
                                  "--out", str(tmp_path / "o")], capsys)
    assert "nope" in err
    err = _expect_exit_2(E.main, ["--benign", str(ben), "--labels", str(tmp_path / "l.csv"),
                                  "--out", str(tmp_path / "o")], capsys)
    assert "l.csv" in err
    assert not (tmp_path / "o" / "summary.md").exists()


def test_cr24_calibrate_refuses_missing_inputs(tmp_path, capsys):
    from tools import calibrate_weights as C
    ben = tmp_path / "benign"
    ben.mkdir()
    err = _expect_exit_2(C.main, ["--malicious", str(tmp_path / "nope"), "--benign", str(ben),
                                  "--out", str(tmp_path / "o")], capsys)
    assert "nope" in err
    err = _expect_exit_2(C.main, ["--features-in", str(tmp_path / "f.jsonl"),
                                  "--out", str(tmp_path / "o")], capsys)
    assert "f.jsonl" in err
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json\n")
    err = _expect_exit_2(C.main, ["--features-in", str(bad), "--out", str(tmp_path / "o")], capsys)
    assert "bad.jsonl" in err and "Traceback" not in err


def test_cr24_a_non_finite_coefficient_never_proposes_a_weight():
    from tools.calibrate_weights import to_points
    pts = to_points(-2.0, [float("nan"), float("inf"), 1.0])
    assert math.isnan(pts[0]) and math.isnan(pts[1])     # never 100
    assert 0.0 < pts[2] < 100.0


def test_cr24_calibrate_keeps_current_weight_for_a_nan_fit(monkeypatch):
    from tools import calibrate_weights as C
    rows = ([{"sha256": f"{i:064x}", "label": "malicious", "indicators": {"x": 30.0}}
             for i in range(30)]
            + [{"sha256": f"{i + 100:064x}", "label": "benign", "indicators": {}}
               for i in range(30)])
    monkeypatch.setattr(C, "fit_logistic", lambda X, y: (-1.0, [float("nan")]))
    res = C.calibrate(rows, min_support=1)
    row = next(t for t in res["indicators"] if t["indicator"] == "x")
    assert row["proposed"] == row["current"] == 30.0 and row["kept_current"]


def test_cr24_fuzzy_merge_of_a_non_json_file_is_a_clear_error(tmp_path, capsys):
    from tools import build_fuzzy_db as B
    samples = tmp_path / "s"
    samples.mkdir()
    merge = tmp_path / "old.json"
    merge.write_text("not json")
    assert B.main([str(samples), "--out", str(tmp_path / "db.json"), "--merge", str(merge)]) == 2
    err = capsys.readouterr().err
    assert "old.json" in err and "Traceback" not in err
    merge.write_text(json.dumps([1, 2]))
    assert B.main([str(samples), "--out", str(tmp_path / "db.json"), "--merge", str(merge)]) == 2
