"""CR-40: which files a folder scan and the folder monitor look at.

They chose by extension only. A Windows shortcut, an Internet shortcut and a management
console, three types with YARA rules of their own, were not in the list, and a program
saved under another name (`update.dat`) was passed over. Files here are inert."""

import os
import stat
import types

import pytest

import RansomwareScanner as RS
from core.folder_watch import FolderMonitor
from engine import config, file_types
from engine.config import DEFAULT_EXTENSIONS, IMAGE_SCAN_EXTENSIONS, SUPPORTED_EXTENSIONS
from engine.file_types import content_extension, is_chosen
from tests.helpers import make_pe
from tests.test_scanner_integration import _config

SHORTCUT = b"\x4c\x00\x00\x00" + bytes.fromhex("0114020000000000c000000000000046") + bytes(56)
SCRIPT = b"#!/bin/sh\necho hello\n"
UNDER_ANOTHER_NAME = {
    "update.dat": (make_pe(), ".exe"),
    "photo_0001": (make_pe(), ".exe"),
    "worker.bin": (b"\x7fELF\x02\x01\x01" + bytes(57), ".elf"),
    "Invoice": (SHORTCUT, ".lnk"),
    "notes.old": (bytes.fromhex("E4525C7B8CD8A74DAEB15378D02996D3") + bytes(64), ".one"),
    "manual.bak": (b"ITSF" + bytes(92), ".chm"),
    "setup": (SCRIPT, ".sh"),
}
NOTHING_THAT_RUNS = {
    "data.bin": bytes(range(256)) * 4, "list.dat": b"MZ is only the start of this text",
    "empty.dat": b"", "letter": b"Dear customer, thank you.\n",
}


@pytest.fixture
def scanner(tmp_path):
    return RS.RansomwareScanner(_config(tmp_path, file_extensions=list(DEFAULT_EXTENSIONS)))


def _write(folder, files):
    for name, data in files.items():
        (folder / name).write_bytes(data)


def test_types_a_layer_or_a_rule_reads_are_offered():
    for ext in (".lnk", ".url", ".msc",                       # rules of their own
                ".dotx", ".pot", ".potx", ".pps", ".ppsx", ".xla", ".xlt", ".xltx",
                ".psm1", ".wsh", ".shtml", ".xhtml",          # the twelve left over from I-1
                ".com", ".pif", ".elf", ".sh", ".command"):
        assert ext in SUPPORTED_EXTENSIONS and ext in DEFAULT_EXTENSIONS, ext
    assert len(SUPPORTED_EXTENSIONS) == len(set(SUPPORTED_EXTENSIONS))


# --------------------------------------------------------- lists saved by an older version
SAVED_BY_4_7 = (".pdf .docx .doc .docm .dotm .xlsx .xlsm .xls .pptx .pptm .ppt .rtf .zip .7z .rar "
                ".iso .img .pkg .mpkg .dmg .eml .msg .html .htm .svg .js .jse .vbs .vbe .wsf .hta "
                ".ps1 .bat .cmd .one .chm .msi .xll .exe .dll .scr .cpl .sys").split()
SAVED_BY_4_9 = [*SAVED_BY_4_7, ".dot", ".xlsb", ".xltm", ".xlam", ".xlm", ".potm", ".ppam",
                ".ppsm", ".tar", ".tgz", ".gz"]


BEFORE_ACTIONS = [*SAVED_BY_4_9, *(
    ".dotx .pot .potx .pps .ppsx .xla .xlt .xltx .psm1 .wsh .shtml .xhtml .sh .command "
    ".lnk .url .msc .com .pif .elf .ppa .sldm").split()]
WITH_ACTIONS = [*BEFORE_ACTIONS, *(
    ".library-ms .settingcontent-ms .scf .iqy .csv .rdp .reg .sct .jnlp .appinstaller").split()]
WITH_TEXT = [*WITH_ACTIONS, ".txt"]
WITH_STREAMS = [*WITH_TEXT, *".xz .bz2 .txz .tbz .tbz2 .jar .msix .appx .msixbundle .appxbundle".split()]
WITH_LEGACY = [*WITH_STREAMS, ".cab", ".arj", ".ace"]


@pytest.mark.parametrize("saved", [SAVED_BY_4_7, SAVED_BY_4_9, BEFORE_ACTIONS, WITH_ACTIONS, WITH_TEXT,
                                   WITH_STREAMS, WITH_LEGACY])
def test_a_list_that_was_never_a_choice_gets_the_types_added_since(saved):
    """The window saved the whole list, also when nothing was unticked: after an update it
    looked like a choice, and the new types never reached an existing user."""
    assert config.current_extensions(saved) == DEFAULT_EXTENSIONS
    assert config.current_extensions(saved + IMAGE_SCAN_EXTENSIONS) == SUPPORTED_EXTENSIONS


@pytest.mark.parametrize("choice", [[".pdf", ".docx"], [e for e in SAVED_BY_4_9 if e != ".svg"],
                                    list(DEFAULT_EXTENSIONS), []])
def test_a_choice_stays_as_it_is(choice):
    assert config.current_extensions(choice) == choice


def test_a_type_added_later_is_noted_in_config():
    """If this fails after a new type: put the type in _ADDED_LATER, for the saved lists."""
    later = set(" ".join(config._ADDED_LATER).split())
    assert set(DEFAULT_EXTENSIONS) - later == set(SAVED_BY_4_7)


@pytest.mark.parametrize("name", UNDER_ANOTHER_NAME)
def test_content_shows_the_type_under_any_name(tmp_path, name):
    data, ext = UNDER_ANOTHER_NAME[name]
    _write(tmp_path, {name: data})
    assert content_extension(str(tmp_path / name)) == ext


@pytest.mark.parametrize("name", NOTHING_THAT_RUNS)
def test_other_content_stands_for_no_type(tmp_path, name):
    _write(tmp_path, {name: NOTHING_THAT_RUNS[name]})
    assert content_extension(str(tmp_path / name)) == ""


def test_a_folder_scan_takes_programs_under_other_names(tmp_path, scanner):
    folder = tmp_path / "scan"
    _write(folder, {n: d for n, (d, _) in UNDER_ANOTHER_NAME.items()})
    _write(folder, NOTHING_THAT_RUNS)
    found = {os.path.basename(p) for p in scanner._collect_target_files(str(folder))}
    assert found == set(UNDER_ANOTHER_NAME)


def test_only_the_chosen_types_are_taken(tmp_path):
    """A list that names no program type stays exactly that list."""
    s = RS.RansomwareScanner(_config(tmp_path, file_extensions=[".pdf"]))
    _write(tmp_path / "scan", {"a.pdf": b"%PDF-1.4\n", "update.dat": make_pe()})
    assert [os.path.basename(p) for p in s._collect_target_files(str(tmp_path / "scan"))] == ["a.pdf"]


@pytest.mark.parametrize("name", ["setup.exe.crdownload", "setup.exe.part", "Unconfirmed 7.opdownload"])
def test_a_download_still_running_is_left_alone(tmp_path, name):
    _write(tmp_path, {name: make_pe()})
    assert not is_chosen(str(tmp_path / name), tuple(DEFAULT_EXTENSIONS))


@pytest.mark.parametrize("fields", [{"st_file_attributes": 0x400000}, {"st_file_attributes": 0x1000},
                                    {"st_flags": 0x40000000}])
def test_a_file_kept_only_in_the_cloud_is_not_opened(tmp_path, monkeypatch, fields):
    """Reading the first bytes of a OneDrive or iCloud placeholder downloads the file."""
    path = tmp_path / "update.dat"
    path.write_bytes(make_pe())
    real = os.stat(path)
    monkeypatch.setattr(file_types.os, "stat", lambda _p: types.SimpleNamespace(
        st_mode=stat.S_IFREG, st_size=real.st_size, **fields))
    monkeypatch.setattr(file_types, "open_regular", lambda _p: pytest.fail("opened"))
    assert content_extension(str(path)) == ""


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX")
def test_a_fifo_is_never_opened(tmp_path):
    os.mkfifo(tmp_path / "update.dat")
    assert content_extension(str(tmp_path / "update.dat")) == ""


# ------------------------------------------------------------- the folder monitor
class _Clock:
    now = 0.0

    def __call__(self):
        return self.now


def _monitor(scanner, folder, **kw):
    clock = _Clock()
    return FolderMonitor(scanner, [str(folder)], clock=clock, **kw), clock


def test_the_monitor_takes_programs_under_other_names(tmp_path, scanner):
    folder = tmp_path / "scan"
    _write(folder, {n: d for n, (d, _) in UNDER_ANOTHER_NAME.items()})
    _write(folder, NOTHING_THAT_RUNS)
    monitor, clock = _monitor(scanner, folder)
    for path in folder.iterdir():
        monitor.note(str(path))
    clock.now = 10
    # the monitor keeps paths in the system's own form: lower case on Windows
    assert {os.path.basename(p) for p in monitor.due()} == {os.path.normcase(n) for n in UNDER_ANOTHER_NAME}
    assert monitor.status()["pending"] == 0


def test_the_monitor_opens_nothing_while_events_arrive(tmp_path, scanner, monkeypatch):
    """Not the file, and not the list of decoy files: a build in a watched folder makes
    thousands of events for names that are on no list."""
    _write(tmp_path / "scan", {"update.dat": make_pe()})
    monitor, _ = _monitor(scanner, tmp_path / "scan")
    monkeypatch.setattr(file_types, "open_regular", lambda _p: pytest.fail("opened"))
    monkeypatch.setattr(scanner.canaries, "paths", lambda: pytest.fail("decoy list read"))
    monitor.note(str(tmp_path / "scan" / "update.dat"))
    assert monitor.status()["pending"] == 1


def test_other_names_cannot_push_listed_files_out_of_the_queue(tmp_path, scanner):
    folder = tmp_path / "scan"
    _write(folder, {f"cache{i}.tmp": b"x" * 32 for i in range(30)})
    _write(folder, {f"invoice{i}.pdf": b"%PDF-1.4\n" for i in range(5)})
    monitor, clock = _monitor(scanner, folder, max_queue=10)
    for i in range(30):
        monitor.note(str(folder / f"cache{i}.tmp"))
    for i in range(5):
        monitor.note(str(folder / f"invoice{i}.pdf"))
    clock.now = 10
    assert {os.path.basename(p) for p in monitor.due()} == {f"invoice{i}.pdf" for i in range(5)}
