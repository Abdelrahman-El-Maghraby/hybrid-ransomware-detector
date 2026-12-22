"""CR-23 and CR-39: .github/desktop/gui_tour.py must never photograph another program.

It grabbed the area of the screen where the app's window is. On macOS another window can
stand in front of it, so the pictures showed other applications (private file names, and
the pictures are CI evidence). CR-23 kept a picture only when most of it was in the app's
dark colours, and a dark window of another program passed that check (CR-39). The tour
now asks for the app's window itself, by its number; where that cannot be done it takes
pictures in CI only, whose screen holds nothing else."""

import importlib.util
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("gui_tour", ROOT / ".github/desktop/gui_tour.py")
tour = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tour)

WINDOW = SimpleNamespace(
    title=lambda: "Aegis Sentinel", update=lambda: None, winfo_width=lambda: 1180,
    winfo_height=lambda: 760, winfo_rootx=lambda: 40, winfo_rooty=lambda: 60)


@pytest.fixture
def screen(monkeypatch):
    """What was photographed: ("window", number) or ("area", box)."""
    taken = []

    def run(command, **_options):
        assert command[0] == "/usr/sbin/screencapture" and "-R" not in command
        taken.append(("window", command[command.index("-l") + 1]))
        Image.new("RGB", (20, 10)).save(command[-1])

    def grab(bbox=None):
        taken.append(("area", bbox))
        return Image.new("RGB", (20, 10))
    monkeypatch.setattr(tour.subprocess, "run", run)
    monkeypatch.setattr(tour.ImageGrab, "grab", grab)
    monkeypatch.setattr(tour, "pump", lambda *_args: None)
    monkeypatch.delenv("CI", raising=False)
    return taken


@pytest.mark.parametrize("ci", [False, True])
def test_on_a_mac_only_the_window_itself_is_photographed(screen, monkeypatch, ci):
    if ci:
        monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(tour.sys, "platform", "darwin")
    monkeypatch.setattr(tour, "mac_window_number", lambda title, width: 42)
    assert tour.grab_window(WINDOW).size == (20, 10)
    assert screen == [("window", "42")]


def test_on_a_mac_no_picture_when_the_window_is_not_found(screen, monkeypatch, tmp_path):
    monkeypatch.setattr(tour.sys, "platform", "darwin")
    monkeypatch.setattr(tour, "mac_window_number", lambda title, width: None)
    assert tour.grab_window(WINDOW) is None and screen == []


@pytest.mark.parametrize("platform", ["win32", "linux"])
def test_elsewhere_the_screen_is_photographed_in_ci_only(screen, monkeypatch, platform):
    monkeypatch.setattr(tour.sys, "platform", platform)
    assert tour.grab_window(WINDOW) is None and screen == []           # a person's computer
    monkeypatch.setenv("CI", "true")
    assert tour.grab_window(WINDOW).size == (20, 10)
    assert screen == [("area", (40, 60, 1220, 820))]


def test_nothing_is_saved_without_a_picture(screen, monkeypatch, tmp_path, capsys):
    window = SimpleNamespace(attributes=lambda *a: None, lift=lambda: None,
                             focus_force=lambda: None)
    monkeypatch.setattr(tour, "grab_window", lambda _window: None)
    assert tour.shot(window, tmp_path / "page.png") is False
    assert list(tmp_path.iterdir()) == [] and "could show another window" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS window numbers")
def test_the_windows_of_other_programs_are_never_matched():
    """This process has no window: whatever else is open, there is nothing to photograph."""
    assert tour.mac_window_number("no window has this title", 1180) is None


def test_the_tour_imports_nothing_from_the_app_until_it_runs():
    assert not hasattr(tour, "gui") and not hasattr(tour, "RS")


@pytest.mark.skipif(os.environ.get("RUN_GUI_TESTS") != "1",
                    reason="GUI tests are opt-in (RUN_GUI_TESTS=1 with a display)")
def test_the_tour_shows_every_page_and_removes_its_folder(tmp_path):
    before = set(Path(tempfile.gettempdir()).glob("aegis_gui_tour_*"))
    env = ROOT / ".env"                    # the app saves scan settings to .env (M28)
    env_before = env.read_bytes() if env.is_file() else None
    assert tour.main(tmp_path / "out") == 0
    assert set(Path(tempfile.gettempdir()).glob("aegis_gui_tour_*")) == before
    assert (env.read_bytes() if env.is_file() else None) == env_before
    if sys.platform == "darwin" or os.environ.get("CI"):
        assert len(list((tmp_path / "out").glob("*.png"))) >= 10       # nine pages and a result
