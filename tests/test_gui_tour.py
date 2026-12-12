"""CR-23: .github/desktop/gui_tour.py grabbed the screen area of the window, but on
macOS the window was not in front, so every screenshot showed another
application's window (private file names, uploaded as CI evidence). Each run also
left an aegis_gui_tour_* folder. A screenshot is now taken with the window in
front and kept only when it shows the app's own colours; the folder is removed."""

import importlib.util
import os
import tempfile
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("gui_tour", ROOT / ".github/desktop/gui_tour.py")
tour = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tour)


def _app_like(size=(400, 300)):
    image = Image.new("RGB", size, (0x0F, 0x12, 0x16))               # BG
    image.paste((0x15, 0x1A, 0x20), (100, 40, 380, 280))             # a panel
    image.paste((0xE3, 0xE7, 0xED), (120, 60, 300, 70))              # a line of text
    return image


def test_an_image_of_the_app_window_is_recognised():
    assert tour.shows_the_app(_app_like())


@pytest.mark.parametrize("colour", [(255, 255, 255), (236, 236, 236), (30, 90, 200)])
def test_an_image_of_another_window_is_refused(colour):
    other = Image.new("RGB", (400, 300), colour)
    other.paste((0x0F, 0x12, 0x16), (0, 0, 60, 300))                   # a dark strip only
    assert not tour.shows_the_app(other)


def test_the_tour_imports_nothing_from_the_app_until_it_runs():
    assert not hasattr(tour, "gui") and not hasattr(tour, "RS")


@pytest.mark.skipif(os.environ.get("RUN_GUI_TESTS") != "1",
                    reason="GUI tests are opt-in (RUN_GUI_TESTS=1 with a display)")
def test_the_tour_keeps_only_screenshots_of_its_window_and_removes_its_folder(tmp_path):
    before = set(Path(tempfile.gettempdir()).glob("aegis_gui_tour_*"))
    env = ROOT / ".env"                    # the app saves scan settings to .env (M28)
    env_before = env.read_bytes() if env.is_file() else None
    tour.main(tmp_path / "out")
    assert set(Path(tempfile.gettempdir()).glob("aegis_gui_tour_*")) == before
    assert (env.read_bytes() if env.is_file() else None) == env_before
    shots = sorted((tmp_path / "out").glob("*.png"))
    assert shots
    for path in shots:
        with Image.open(path) as image:
            assert tour.shows_the_app(image), path.name
