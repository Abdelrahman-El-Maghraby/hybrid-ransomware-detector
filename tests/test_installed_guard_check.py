"""tools/installed_guard_check.py: the helpers the Windows installer job relies on.

The whole check runs in CI against the installed program (installers.yml)."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("installed_guard_check",
                                              ROOT / "tools" / "installed_guard_check.py")
assert spec is not None and spec.loader is not None
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def test_files_are_made_with_the_simulator_marker(tmp_path):
    originals = C.make_files(tmp_path, 6)
    assert (tmp_path / C.MARKER).is_file()
    assert len(originals) == 6
    assert all((tmp_path / n).read_bytes() == d for n, d in originals.items())
    assert C.overwritten(tmp_path, originals) == []


def test_overwritten_and_restored_files_are_told_apart(tmp_path):
    folder, dest = tmp_path / "docs", tmp_path / "restored" / "deep"
    folder.mkdir()
    dest.mkdir(parents=True)
    originals = C.make_files(folder, 3)
    a, b, c = sorted(originals)
    (folder / a).write_bytes(b"\x00" * 10)
    (folder / b).unlink()
    assert C.overwritten(folder, originals) == sorted([a, b])

    (dest / a).write_bytes(originals[a])
    assert C.restored_ok(dest.parent, [a], originals) == []
    problems = C.restored_ok(dest.parent, [a, b], originals)
    assert problems == [f"{b}: not restored"]
    (dest / b).write_bytes(b"wrong")
    assert C.restored_ok(dest.parent, [a, b], originals) == [
        f"{b}: restored with different content"]
    assert c not in C.overwritten(folder, originals)


def test_the_trip_line_names_the_stopped_process():
    line = ("2026-12-19 19:25:51,002 - core.runtime_guard - CRITICAL - RUNTIME PROTECTION: "
            "python.exe (pid 4242) wrote encrypted-looking files at ransomware speed: "
            "10 encrypted-looking file(s) in 10 s (15.9/s). Action: stopped python.exe (pid 4242)")
    m = C.TRIP.search(line)
    assert m and m.group(1) == "4242" and m.group(2).startswith("stopped")
    assert C.STARTED.search("Runtime protection started (etw source).").group(1) == "etw"
    assert C.BASELINE.findall("File recovery: baseline copied 91 file(s) (0 MB used).") == ["91"]


def test_a_missing_program_or_too_few_files_is_refused(tmp_path, capsys):
    assert C.main([str(tmp_path / "nope.exe")]) == 1
    assert "no program" in capsys.readouterr().out
    exe = tmp_path / "hrd-scanner.exe"
    exe.write_bytes(b"")
    assert C.main([str(exe), "--files", "5"]) == 1
    assert "at least 20" in capsys.readouterr().out
