"""CR-54: the reader of Windows shortcuts. A shortcut names what it starts in up to five
places, and Windows opens files in which some of them are empty, broken or contradict each
other. tests/lnk_builder.py writes them; nothing here is started."""

import io
import random
import struct
import time

import pytest

from detectors.shortcut_file import MAGIC, MAX_NAMING, read_shortcut
from tests import lnk_builder as lnk
from tests.lnk_builder import made_by_windows, shortcut

APP = "C:\\Program Files\\App\\application.exe"


def read(data):
    return read_shortcut(io.BytesIO(data))


def test_all_parts_of_a_shortcut_as_windows_writes_it():
    parts = read(shortcut(APP, "/start \"C:\\My files\"", name="Starts it", relative="..\\App\\application.exe",
                          folder="C:\\Work", icon="C:\\icons\\a.ico", icon_variable="%ProgramFiles%\\App\\b.ico", show=7))
    assert [one.path for one in parts.lists] == [APP] and parts.lists[0].rooted
    assert parts.info == [APP] and parts.variable == [] and not parts.empty_variable
    assert (parts.name, parts.relative, parts.folder) == ("Starts it", "..\\App\\application.exe", "C:\\Work")
    assert parts.arguments == "/start \"C:\\My files\"" and parts.show == 7
    assert parts.icons == ["C:\\icons\\a.ico", "%ProgramFiles%\\App\\b.ico"]
    assert (parts.foreign, parts.behind, parts.broken) == (0, 0, False)


def test_a_target_with_a_variable_is_named_twice():
    parts = read(made_by_windows("%windir%\\system32\\cmd.exe", "/c dir"))
    assert parts.variable == ["%windir%\\system32\\cmd.exe"]
    assert parts.lists[0].path == "C:\\Windows\\system32\\cmd.exe"


@pytest.mark.parametrize("version", [0, 3, 7, 8, 9])          # Windows 95, XP, Vista, 7, 8.1 and later
def test_the_long_name_of_a_file_in_each_version_of_windows(version):
    listed = [lnk.root(), lnk.volume(), lnk.entry("Long folder", True, version, "LONGFO~1"),
              lnk.entry("application.exe", False, version, "APPLIC~1.EXE")]
    [one] = read(shortcut(listed=listed, info="")).lists
    assert one.path == ("C:\\Long folder\\application.exe" if version else "C:\\LONGFO~1\\APPLIC~1.EXE")


def test_names_outside_the_old_code_page():
    path = "C:\\\u0645\u0644\u0641\u0627\u062a\\\u0444\u0430\u0439\u043b.exe"
    parts = read(shortcut(path, "\u0627\u0628\u062f\u0623"))
    assert parts.lists[0].path == path and parts.arguments == "\u0627\u0628\u062f\u0623"
    assert read(shortcut(path, info="")).info == [] and read(shortcut()).lists == []


def test_link_info_in_both_forms_and_on_a_server():
    raw = lnk.link_info("C:\\\u0444\\a.exe", wide=True)
    head = bytearray(shortcut())
    head[20:24] = struct.pack("<I", lnk.INFO | lnk.UNICODE)
    assert "C:\\\u0444\\a.exe" in read(bytes(head[:0x4C]) + raw + b"\0\0\0\0").info
    assert read(shortcut("\\\\fileserver\\apps\\tool.exe")).info == ["\\\\fileserver\\apps\\tool.exe"]
    assert read(shortcut("\\\\fileserver\\apps\\tool.exe")).lists[0].path == "\\\\fileserver\\apps\\tool.exe"
    assert read(shortcut("\\\\fileserver")).lists[0].path == "\\\\fileserver"
    assert read(shortcut("D:\\", info="")).lists[0].path == "D:\\"
    assert read(shortcut(APP, flags=lnk.IGNORE_INFO)).info == []


def test_texts_of_one_byte_characters():
    parts = read(shortcut(APP, "/start", wide=False, name="B\u00fcro"))
    assert (parts.arguments, parts.name) == ("/start", "B\u00fcro")


@pytest.mark.parametrize("variable, expected, empty", [
    ("", [], True),
    (("%windir%\\system32\\cmd.exe", ""), ["%windir%\\system32\\cmd.exe"], False),
    (("", "%windir%\\system32\\cmd.exe"), ["%windir%\\system32\\cmd.exe"], False),
    (("a.exe", "b.exe"), ["b.exe", "a.exe"], False)])
def test_the_two_halves_of_a_path_with_variables(variable, expected, empty):
    parts = read(shortcut(APP, variable=variable))
    assert parts.variable == expected and parts.empty_variable is empty


def test_items_that_are_no_files():
    panel = [lnk.root(), b"\x2e\x00" + lnk.CONTROL_PANEL, lnk.control_panel_file("E:\\a.dll")]
    assert read(shortcut(listed=panel, info="")).lists[0].library == "E:\\a.dll"
    page = [lnk.root(lnk.INTERNET), lnk.address("https://www.example.com/a")]
    assert read(shortcut(listed=page, info="")).lists[0].address == "https://www.example.com/a"
    app = [lnk.root(lnk.APPLICATIONS), b"\0\0" + struct.pack("<H", 8) + b"APPS1SPS" + b"\0" * 60]
    [one] = read(shortcut(listed=app, info="")).lists
    assert (one.path, one.library, one.address) == ("", "", "")
    [odd] = read(shortcut(listed=[lnk.root(), b"\x99" * 30], info="")).lists
    assert odd.unknown


def test_a_target_below_the_folder_of_the_user():
    listed = [lnk.root(lnk.USER_FOLDER), lnk.entry_of_user_folder("AppData"), lnk.entry("Local", True), lnk.entry("a.exe")]
    assert read(shortcut(listed=listed, info="")).lists[0].path == "%USERPROFILE%\\AppData\\Local\\a.exe"
    assert read(shortcut(listed=[lnk.root(b"\x99" * 16), lnk.entry("a.exe")], info="")).lists[0].path == "a.exe"


@pytest.mark.parametrize("start, path", [
    ([lnk.root(lnk.DESKTOP)], "%USERPROFILE%\\Desktop\\a.txt"),                               # Windows 11
    ([lnk.root(), b"\x2e\x80" + lnk.DESKTOP], "%USERPROFILE%\\Desktop\\a.txt"),                # Server 2022
    ([lnk.root(lnk.USER_FOLDER), lnk.numbered_folder(lnk.LINKS)], "%USERPROFILE%\\Links\\a.txt"),
    ([lnk.root(lnk.USER_FOLDER), lnk.numbered_folder(b"\x99" * 16)], "%USERPROFILE%\\a.txt"),
])
def test_a_folder_of_the_user_that_has_a_number(start, path):
    assert read(shortcut(listed=[*start, lnk.entry("a.txt")], info="")).lists[0].path == path


@pytest.mark.parametrize("items, path, elsewhere", [
    ([lnk.server("nas"), lnk.share("\\\\nas\\docs"), lnk.entry("a.exe")], "\\\\nas\\docs\\a.exe", ""),
    ([lnk.server("nas"), lnk.share("docs"), lnk.entry("a.exe")], "\\\\nas\\docs\\a.exe", ""),              # Windows joins them
    ([lnk.server("nas@8080"), lnk.entry("a.exe")], "\\\\nas@8080\\a.exe", ""),
    ([lnk.server("nas"), lnk.share("\\\\other\\docs"), lnk.entry("a.exe")], "\\\\other\\docs\\a.exe", "\\\\nas\\a.exe"),
    ([lnk.share("\\\\nas\\docs"), lnk.entry("a.exe")], "\\\\nas\\docs\\a.exe", ""),
    ([lnk.server("nas")], "\\\\nas", ""),
])
def test_a_server_has_an_item_of_its_own(items, path, elsewhere):
    """Which of two servers Windows goes to depends on a few bytes at the end of an item, so both are named."""
    one = read(shortcut(listed=[b"\x1f\x58" + lnk.NETWORK, *items], info="")).lists[0]
    assert (one.path, one.elsewhere) == (path, elsewhere)


def test_a_server_without_a_name_is_not_read():
    item = lnk.server("nas").replace(bytes.fromhex("30f125b7ef47"), bytes(6))
    one = read(shortcut(listed=[lnk.root(lnk.NETWORK), item, lnk.share("docs"), lnk.entry("a.exe")], info="")).lists[0]
    assert (one.path, one.unknown) == ("", True)


def test_the_old_form_of_a_path_is_named_only_where_it_says_something_else():
    """Windows writes many paths twice, in the code page and in Unicode."""
    def info(wide, old):
        raw = bytearray(lnk.link_info(wide, wide=True))
        at = struct.unpack_from("<I", raw, 16)[0]
        raw[at:at + len(old)] = old
        head = bytearray(shortcut()[:0x4C])
        head[20:24] = struct.pack("<I", lnk.INFO | lnk.UNICODE)
        return read(bytes(head + raw) + b"\0" * 4).info

    arabic = "C:\\\u0645\u0644\u0641.exe"
    assert info(arabic, b"C:\\???.exe") == [arabic]
    assert info(arabic, arabic.encode("cp1256")) == [arabic]
    assert info(APP, APP.upper().encode()) == [APP]
    assert info(arabic, b"C:\\cmd.exe\0") == [arabic, "C:\\cmd.exe"]


def test_a_newer_list_in_a_block():
    newer = lnk.target_list(lnk.items("C:\\Windows\\System32\\cmd.exe"))[2:]
    parts = read(shortcut(APP, blocks=lnk.block(0xC, newer)))
    assert [one.path for one in parts.lists] == [APP, "C:\\Windows\\System32\\cmd.exe"]


# ------------------------------------------------------- what belongs to no part of a shortcut
def test_data_behind_the_end_is_measured_and_its_start_is_kept():
    parts = read(shortcut(APP, behind=b"\0" * 100 + b"PK\x03\x04" + b"x" * 5000))
    assert parts.behind == 5104 and parts.behind_start.startswith(b"PK\x03\x04") and len(parts.behind_start) == 4096
    parts = read(shortcut(APP, behind=b"\0" * 3_000_000))
    assert parts.behind == 3_000_000 and parts.behind_start == b""
    pushed_back = shortcut(APP, behind=b"\0" * 3_000_000 + b"data")
    parts = read(pushed_back)
    assert parts.behind_start == b"data" and pushed_back[parts.behind_at:] == b"data"


def test_blocks_that_windows_does_not_know():
    known = lnk.block(9, b"x" * 500) + lnk.block(3, b"y" * 0x58)            # properties, tracker
    assert read(shortcut(APP, blocks=known)).foreign == 0
    assert read(shortcut(APP, blocks=struct.pack("<II", 1008, 0xA00000FF) + b"z" * 1000)).foreign == 1008
    big = struct.pack("<II", 300_008, 0xA0000009) + b"z" * 300_000          # larger than Windows reads
    assert read(shortcut(APP, blocks=big)).foreign == 300_008


def test_data_where_a_block_would_start():
    """No end mark, and then four bytes that promise more than there is."""
    parts = read(shortcut(APP, end=b"", behind=b"\xff\xff\xff\x7f" + b"data" * 300))
    assert not parts.broken and parts.behind == 1204 and parts.behind_start.startswith(b"\xff\xff\xff\x7fdata")


# ------------------------------------------------------- broken files
def test_what_is_no_shortcut():
    whole = shortcut(APP)
    assert read(b"") is None and read(whole[:0x4B]) is None and read(b"MZ" + whole) is None
    assert read(whole[:4] + b"\0" * 16 + whole[20:]) is None                # another class number
    assert MAGIC == whole[:20]


def test_a_file_that_ends_early():
    whole = shortcut(APP, "/start", icon="C:\\a.ico", variable="%windir%\\a.exe")
    assert not read(whole[:-4]).broken                                      # only the end mark is missing
    parts = read(whole[:0x4C + 40])                                         # in the middle of the target list
    assert parts.broken and parts.lists == []
    cut = read(shortcut(APP, "/start")[:-8])                                # in the middle of the arguments
    assert cut.broken and cut.lists[0].path == APP and cut.arguments == ""


def test_too_many_blocks_with_a_target():
    paths = [f"C:\\a{n}.exe" for n in range(MAX_NAMING + 3)]
    parts = read(shortcut(blocks=b"".join(map(lnk.path_block, paths))))
    assert parts.broken and parts.variable == paths[:MAX_NAMING]
    assert read(shortcut(APP, blocks=lnk.block(3, b"") * 2000)).broken


def test_any_bytes_can_be_read():
    """A hostile file costs little time and never an exception."""
    rng = random.Random(54)
    whole = shortcut(APP, "/start", icon="C:\\a.ico", variable="%windir%\\a.exe",
                     listed=[lnk.root(), b"\x2e\x00" + lnk.CONTROL_PANEL, lnk.control_panel_file("E:\\a.dll"),
                             lnk.address("https://www.example.com/a")], behind=b"PK\x03\x04" * 50)
    started = time.monotonic()
    for _ in range(3000):
        data = bytearray(whole)
        for _ in range(rng.randrange(1, 12)):
            data[rng.randrange(20, len(data))] = rng.randrange(256)
        assert read(bytes(data[:rng.randrange(0x4C, len(data))])) is not None
    assert time.monotonic() - started < 30
