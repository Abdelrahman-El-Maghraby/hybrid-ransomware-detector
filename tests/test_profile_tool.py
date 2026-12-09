"""I-B4: tools/profile_layers.py added a container layer's time (which includes
its members' layers) and the members' layer times again, so the per-layer
totals exceeded the wall time; its hrd-profile- work folder was never removed."""

import io
import zipfile
from pathlib import Path

from tests.helpers import make_pdf
from tools import profile_layers as P


def test_layer_totals_do_not_exceed_the_wall_time_and_the_folder_is_removed(tmp_path,
                                                                            monkeypatch):
    from types import SimpleNamespace
    work = tmp_path / "profile-work"
    monkeypatch.setattr(P, "tempfile", SimpleNamespace(            # the tool's folder only
        mkdtemp=lambda prefix="": (work.mkdir(), str(work))[1]))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(4):
            z.writestr(f"doc{i}.pdf", make_pdf(f"quarterly figures {i}"))
    archive = tmp_path / "bundle.zip"
    archive.write_bytes(buf.getvalue())
    ticks = iter(range(1_000_000))         # the tool's clock only: one "second" per read
    monkeypatch.setattr(P, "time", SimpleNamespace(perf_counter=lambda: float(next(ticks))))
    result = P.profile([str(archive)])
    assert result["rows"][0].get("verdict")
    assert sum(result["layers"].values()) <= result["seconds"]
    assert not Path(work).exists()


def test_short_layer_times_are_not_rounded_away(tmp_path, monkeypatch, capsys):
    """CR-5: times were rounded to 0.01 s, so on a small corpus most layers read
    0.00 s and the shares could not be compared. Each clock read here is 0.4 ms."""
    from types import SimpleNamespace
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "a.txt").write_text("hello world " * 50)
    ticks = iter(range(1_000_000))
    monkeypatch.setattr(P, "time", SimpleNamespace(
        perf_counter=lambda: next(ticks) * 0.0004))
    out = tmp_path / "p.json"
    assert P.main([str(folder), "--out", str(out)]) == 0
    import json
    res = json.loads(out.read_text())
    assert res["layers"] and all(v > 0 for v in res["layers"].values())
    assert res["seconds"] > 0
    printed = capsys.readouterr().out
    layer_lines = [ln for ln in printed.splitlines() if ln.startswith("  ") and "%" in ln]
    assert layer_lines and all("0.4 ms" in ln for ln in layer_lines), printed
    assert "0.00 s" not in printed
