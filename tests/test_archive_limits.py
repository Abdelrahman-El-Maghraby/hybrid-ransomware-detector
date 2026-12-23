"""CR-57: an archive is no bomb because it is large.

More than 100 MB of content, or an archive inside when 500 members were listed, was a
"decompression bomb" (High) of which nothing was unpacked: 40 photos, and a program among them
was not even named. Now what fits is unpacked, programs first, and the rest is checked by
name. A bomb is what holds more than the limit AND far more than its own size, is nested
too deep, or is a program filled up so that scanners leave it out."""

import gzip
import random

import pytest

import detectors.container_extractor as ce
import RansomwareScanner as RS
from detectors.container_extractor import ContainerExtractor
from tests.archive_builder import KINDS, SEVEN, TGZ, ZIP, build
from tests.test_scanner_integration import _config, _indicators

MILLION = 1_000_000
PROGRAM = b"MZ" + bytes(62)


def noise(size, seed=1):
    """Content that cannot be compressed, as in photos."""
    return random.Random(seed).randbytes(size)


def scan(path, **limits):
    with ContainerExtractor(**limits).open(path) as res:
        assert res.total_uncompressed <= limits.get("max_total_bytes", 100 * 1024 * 1024)
        return res


def names(members):
    return [getattr(m, "name", m).split("!/", 1)[1] for m in members]


def unpacked(res):
    return names(m for m in res.members if m.extracted)


# ------------------------------------------------------------- large, and no bomb
@pytest.mark.parametrize("kind", KINDS)
def test_more_content_than_the_limit_is_no_bomb(tmp_path, kind):
    files = {f"photos/{n}.dat": noise(300_000, n) for n in range(6)}
    files = dict([*files.items()][:2] + [("start.js", b"var x;")] + [*files.items()][2:])
    res = scan(build(tmp_path / f"Holiday.{kind}", files), max_total_bytes=MILLION)
    assert not res.zip_bomb
    if kind != "iso":                               # listed the other way round
        assert unpacked(res) == ["photos/0.dat", "photos/1.dat", "start.js", "photos/2.dat"]
        assert names(res.names_only) == ["photos/3.dat", "photos/4.dat", "photos/5.dat"]
    assert "start.js" in unpacked(res) and len(unpacked(res)) == 4 and len(res.names_only) == 3
    assert res.skipped_members == 3 and "3 member(s) past the limits" in res.detail


@pytest.mark.parametrize("kind", [k for k in KINDS if k is not SEVEN])
def test_programs_are_unpacked_first_wherever_they_are(tmp_path, kind):
    files = {**{f"{n}.dat": noise(300_000, n) for n in range(6)}, "late.js": b"var x;"}
    res = scan(build(tmp_path / f"a.{kind}", files), max_total_bytes=MILLION)
    assert not res.zip_bomb and "late.js" in unpacked(res) and len(unpacked(res)) == 4


def test_a_program_far_inside_a_solid_archive_is_named(tmp_path):
    # to reach it everything before it has to be decompressed, however large that is
    pytest.importorskip("py7zr")
    files = {**{f"{n}.dat": noise(300_000, n) for n in range(6)}, "late.js": b"var x;"}
    res = scan(build(tmp_path / "a.7z", files), max_total_bytes=MILLION)
    assert not res.zip_bomb and unpacked(res) == ["0.dat", "1.dat", "2.dat"]
    assert names(res.executable_members) == ["late.js"]


def test_one_file_larger_than_the_limit_does_not_hide_the_others(tmp_path):
    # the member after it lies farther in the tar than a compressed one would be read
    files = {"video.mp4": noise(20 * MILLION), "late.js": b"var x;"}
    res = scan(build(tmp_path / "a.tar", files), max_total_bytes=MILLION)
    assert not res.zip_bomb and unpacked(res) == ["late.js"]
    assert names(res.names_only) == ["video.mp4"] and not res.unreadable_members


def test_an_archive_inside_does_not_use_up_the_room_of_its_neighbours(tmp_path):
    inner = build(tmp_path / "inner.zip", {"a.dat": noise(700_000)}).read_bytes()
    res = scan(build(tmp_path / "a.zip", {"backup.zip": inner, "invoice.exe": PROGRAM + noise(200_000)}),
               max_total_bytes=MILLION)
    assert not res.zip_bomb and unpacked(res) == ["backup.zip", "invoice.exe"]
    assert names(res.names_only) == ["backup.zip!/a.dat"]
    inner = build(tmp_path / "inner.zip", {f"{n}.txt": b"x" for n in range(3)}).read_bytes()
    res = scan(build(tmp_path / "b.zip", {"many.zip": inner, "a.js": b"1", "b.js": b"2", "c.js": b"3"}),
               max_members=4)
    assert unpacked(res) == ["many.zip", "a.js", "b.js", "c.js"] and res.skipped_members == 3


def test_archives_inside_past_the_member_limit_are_no_bomb(tmp_path):
    logs = {f"{n}.log.gz": gzip.compress(b"line %d" % n) for n in range(8)}
    res = scan(build(tmp_path / "logs.zip", logs), max_members=10)
    assert not res.zip_bomb and len(res.members) == 10 and res.skipped_members == 6


def test_a_tar_longer_than_the_list_limit_is_no_bomb(tmp_path, monkeypatch):
    monkeypatch.setattr(ce, "_TAR_LIST_LIMIT", 20)
    res = scan(build(tmp_path / "zones.tar.gz", {f"{n}.txt": b"x" for n in range(30)}), max_members=10)
    assert not res.zip_bomb and len(unpacked(res)) == 10 and res.skipped_members == 10
    assert "(rest of archive)" in names(res.members)


def test_a_compressed_tar_is_read_only_so_far(tmp_path, monkeypatch):
    monkeypatch.setattr(ce, "_TAR_LIST_LIMIT", 20)          # little for the headers in all
    files = {"first.js": b"var x;", "a.dat": noise(400_000), "late.js": b"var x;"}
    res = scan(build(tmp_path / "a.tar.gz", files), max_total_bytes=100_000)
    assert not res.zip_bomb and unpacked(res) == ["first.js"]
    assert names(res.names_only) == ["a.dat"]
    (rest,) = [m for m in res.members if not m.extracted]
    assert rest.name.endswith("(rest of archive)") and "limits" in rest.skipped_reason


def test_what_was_read_for_nothing_is_limited_for_the_whole_scan(tmp_path, monkeypatch):
    # each .gz is too large; without a common limit every one costs what is left again
    monkeypatch.setattr(ce, "_TAR_LIST_LIMIT", 1)
    log = gzip.compress(noise(40_000) + bytes(960_000))            # 24 times as large
    inner = {f"{n}.log.gz": log for n in range(20)}
    res = scan(build(tmp_path / "logs.zip", inner), max_total_bytes=MILLION)
    assert not res.zip_bomb and len(res.names_only) == 20 and res.skipped_members == 20
    assert MILLION < res.unrolled < 2.2 * MILLION


def test_a_file_that_shrinks_well_is_no_bomb_while_it_fits(tmp_path):
    # an empty disk image, a white picture, a long log
    files = {"zeros.dat": bytes(5 * MILLION), "blank.img": bytes(2 * MILLION)}
    res = scan(build(tmp_path / "a.zip", files))
    assert not res.zip_bomb and unpacked(res) == ["zeros.dat", "blank.img"]
    (tmp_path / "zeros.dat.gz").write_bytes(gzip.compress(files["zeros.dat"]))
    res = scan(tmp_path / "zeros.dat.gz")
    assert not res.zip_bomb and unpacked(res) == ["zeros.dat"]


def test_damaged_files_cost_no_more_than_the_limits_either(tmp_path, monkeypatch):
    # a .gz that breaks at its very end is decompressed for nothing, 500 times if one likes
    monkeypatch.setattr(ce, "_TAR_LIST_LIMIT", 10)
    broken = gzip.compress(bytes(900_000))[:-8] + bytes(8)
    res = scan(build(tmp_path / "a.zip", {f"{n}.gz": broken for n in range(20)}), max_total_bytes=MILLION)
    assert 2 * MILLION < res.unrolled < 3 * MILLION and res.unreadable_members and res.skipped_members


@pytest.mark.parametrize("inside", ["log.gz", "logs.zip", "logs.tar.gz"])
def test_a_small_file_that_shrinks_well_in_a_nearly_full_archive(tmp_path, inside):
    # 0.9 MB of photos and 0.2 MB of zeros: over the limit, and not far more than anything
    small = gzip.compress(bytes(200_000)) if inside == "log.gz" else \
        build(tmp_path / inside, {"a.log": bytes(200_000)}).read_bytes()
    assert len(small) < 2_000
    path = build(tmp_path / "Holiday.zip", {"1.dat": noise(900_000), inside: small})
    res = scan(path, max_total_bytes=MILLION)
    assert not res.zip_bomb and res.skipped_members == 1 and len(unpacked(res)) == 2


def test_a_gz_over_the_limit_is_no_bomb(tmp_path):
    (tmp_path / "noise.dat.gz").write_bytes(gzip.compress(noise(300_000)))
    res = scan(tmp_path / "noise.dat.gz", max_total_bytes=100_000)
    assert not res.zip_bomb and not res.members and names(res.names_only) == ["noise.dat"]


# -------------------------------------------------------------------- still a bomb
@pytest.mark.parametrize("kind", [ZIP, TGZ, SEVEN])
def test_far_more_than_its_own_size_is_a_bomb(tmp_path, kind):
    files = {"readme.txt": b"hi", "zeros.dat": bytes(3 * MILLION), "run.exe": PROGRAM}
    res = scan(build(tmp_path / f"a.{kind}", files), max_total_bytes=MILLION)
    assert res.zip_bomb and "Declared" in res.zip_bomb_reason and "ZIP BOMB" in res.detail
    assert not unpacked(res) and res.total_uncompressed == 0
    assert names(res.executable_members) == ["run.exe"]     # before: not a word about it


def test_a_bomb_inside_an_ordinary_archive(tmp_path):
    inner = build(tmp_path / "inner.zip", {"zeros.dat": bytes(3 * MILLION)}).read_bytes()
    res = scan(build(tmp_path / "a.zip", {"inner.zip": inner, "photo.dat": noise(500_000)}),
               max_total_bytes=MILLION)
    assert res.zip_bomb and unpacked(res) == ["inner.zip", "photo.dat"]


def test_the_file_that_was_sent_is_the_measure_for_what_is_nested(tmp_path):
    # the archive inside is as large as its content; the one around it is a thousandth
    inner = build(tmp_path / "inner.tar", {"zeros.dat": bytes(900_000)}).read_bytes()
    res = scan(build(tmp_path / "a.zip", {"inner.tar": inner}), max_total_bytes=MILLION)
    assert res.zip_bomb and unpacked(res) == ["inner.tar"]


def test_a_gz_bomb(tmp_path):
    (tmp_path / "zeros.dat.gz").write_bytes(gzip.compress(bytes(8 * MILLION)))
    res = scan(tmp_path / "zeros.dat.gz", max_total_bytes=4 * MILLION)
    assert res.zip_bomb and "expands" in res.zip_bomb_reason and not unpacked(res)


@pytest.mark.parametrize("name", ["zeros.dat.gz", "a.tar.gz"])
def test_a_bomb_is_measured_by_what_was_read_of_it(tmp_path, name):
    # with something large behind the zeros the whole file is no longer small
    tail = noise(MILLION)
    if name == "a.tar.gz":
        build(tmp_path / name, {**{f"{n}.dat": bytes(MILLION) for n in range(40)}, "tail.dat": tail})
    else:
        (tmp_path / name).write_bytes(gzip.compress(bytes(40 * MILLION) + tail))
    assert scan(tmp_path / name, max_total_bytes=(1 if name == "a.tar.gz" else 20) * MILLION).zip_bomb


@pytest.mark.parametrize("kind", [ZIP, SEVEN, "gz"])
def test_a_program_filled_up_with_zeros_is_a_bomb_and_a_program(tmp_path, kind):
    program = PROGRAM + bytes(3 * MILLION)
    path = tmp_path / ("setup.exe.gz" if kind == "gz" else f"a.{kind}")
    if kind == "gz":
        path.write_bytes(gzip.compress(program))
    else:
        build(path, {"setup.exe": program})
    res = scan(path)
    assert res.zip_bomb and "'setup.exe' expands" in res.zip_bomb_reason and not unpacked(res)
    assert names(res.executable_members) == ["setup.exe"]


# ------------------------------------------------------------- through the scanner
def test_a_large_archive_of_ordinary_files_is_not_called_dangerous(tmp_path):
    # (the learned model gives noise a few points)
    scanner = RS.RansomwareScanner(_config(tmp_path, archive_max_total_mb=1, ml_enabled=False))
    path = build(tmp_path / "scan" / "Holiday.zip", {f"{n}.dat": noise(300_000, n) for n in range(6)})
    r = scanner.scan_file(str(path))
    assert (r["verdict"], r["risk_score"]) == ("Low", 10) and _indicators(r) == {"archive_partially_scanned"}
    assert r["scan_status"] == "partial"
    assert ["3 member(s) over the limits: names checked, content not unpacked"] == [
        g["reason"] for g in r["incomplete_reasons"] if g["layer"] == "archive"]


def test_a_bomb_with_a_program_shows_both(tmp_path):
    scanner = RS.RansomwareScanner(_config(tmp_path, archive_max_total_mb=1))
    path = build(tmp_path / "scan" / "a.zip", {"zeros.dat": bytes(3 * MILLION), "run.exe": PROGRAM})
    r = scanner.scan_file(str(path))
    assert {"archive_zip_bomb", "archive_executable"} <= _indicators(r) and r["verdict"] == "Critical"
