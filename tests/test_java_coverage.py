"""Independent class coverage using generated, inert JVM records. No Java tool is required."""
import io
import zipfile

import pytest

from detectors.container_extractor import ContainerExtractor
from tests.test_java_class import PROCESS, sample


def jar(path, records, compressed=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compressed) as out:
        out.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: demo.Example\r\n\r\n")
        out.writestr("demo/Example.class", sample())
        for name, raw in records:
            out.writestr(name, raw)
    return path


def classes(count):
    return [(f"lib/Part{i}.class", sample(name=f"lib/Part{i}")) for i in range(count)]


def test_an_independent_budget_reads_classes_beyond_normal_extraction(tmp_path):
    tail = sample(PROCESS, name="other/Last", body=bytes.fromhex("b6000db1"))
    items = classes(520) + [("other/Last.class", tail)]
    p = jar(tmp_path / "large.jar", items)
    with ContainerExtractor(max_members=3).open(p) as r:
        assert len(r.members) == 3 and len(r.names_only) == 520
        assert r.skipped_members == 0           # CR-104: none of them is a file that nobody looked into
        assert r.java["checked"] == 522
        assert r.java["class_complete"] and r.java["limited"] and not r.java["simple"]
        assert r.java["class_bytes"] == len(sample()) + sum(len(data) for _, data in items)
        assert r.java["class_count"] == 522
        assert "process" in r.java["calls"]
        assert r.unrolled >= sum(len(data) for _, data in items[1:])


def test_failure_past_the_general_limit_is_not_measured_as_complete(tmp_path):
    p = jar(tmp_path / "tail.jar", classes(3) + [("other/Last.class", sample()[:-1])])
    with ContainerExtractor(max_members=2).open(p) as r:
        assert r.java["unreadable"] == 1
        assert not r.java["class_complete"] and not r.java["simple"]
        assert r.java["checked"] == 4 and r.executable_members


@pytest.mark.parametrize("bad", [
    ("demo/Example.class", sample()),
    ("demo/Other.class", sample()),
    ("demo/Truncated.class", b"truncated"),
    ("demo/Missing.class", b""),
], ids=["duplicate", "wrong declared name", "invalid magic", "empty"])
def test_damage_and_ambiguous_identities_are_not_safety_evidence(tmp_path, bad):
    p = jar(tmp_path / "bad.jar", [bad])
    with ContainerExtractor().open(p) as r:
        assert r.executable_members and not r.java["simple"]
        assert not r.java["class_complete"] and r.java["stop"]


def test_unsupported_compression_does_not_get_a_second_decompressor(tmp_path):
    p = jar(tmp_path / "mixed.jar", [])
    with zipfile.ZipFile(p, "a", compression=zipfile.ZIP_BZIP2) as out:
        out.writestr(*classes(1)[0])
    with ContainerExtractor(max_members=2).open(p) as r:
        assert r.java["checked"] == 1
        assert not r.java["class_complete"] and r.java["limited"]


def test_no_java_preview_bypasses_the_archive_expansion_limit(tmp_path):
    p = jar(tmp_path / "filled.jar", [("filler.class", bytes(2 << 20))])
    with ContainerExtractor(max_total_bytes=100000).open(p) as r:
        assert r.zip_bomb and not r.java.get("checked") and not r.java.get("simple")


def test_names_that_differ_in_capital_letters_are_two_classes(tmp_path):
    """Java looks for the exact name. Eight of 1,002 ordinary packages have such names (CR-122)."""
    p = jar(tmp_path / "letters.jar", [("DEMO/EXAMPLE.class", sample(name="DEMO/EXAMPLE"))])
    with ContainerExtractor().open(p) as r:
        assert r.java["class_complete"] and r.java["checked"] == r.java["class_count"] == 2
        assert not r.java["simple"]


def test_class_reads_use_the_parent_budget(tmp_path):
    p = jar(tmp_path / "small.jar", classes(13))
    with ContainerExtractor(max_members=2, max_total_bytes=600).open(p) as r:
        assert not r.java["class_complete"] and r.java["limited"]
        # One was unpacked and costs nothing more (CR-122: other members cannot use the budget up).
        assert 0 < r.java["class_bytes"] <= 600 + len(sample())
        assert not r.java["simple"] and r.executable_members


@pytest.mark.parametrize(("limit", "reason"), [
    ({"classes": 3}, "class count"), ({"seconds": 0}, "time"),
    ({"memory": 500}, "memory"), ({"bytes": 76}, "bytes"),
    ({"entries": 2}, "directory"),
])
def test_explicit_class_budgets_return_structured_partial_evidence(limit, reason):
    from detectors.java_analysis import Limits, read_archive

    data = io.BytesIO()
    jar(data, classes(8))
    with zipfile.ZipFile(data) as z:
        report = read_archive(z, {"demo/Example.class"}, limits=Limits(**limit))
    assert not report["class_complete"] and not report["simple"] and report["limited"]
    assert reason in report["stop"]


def test_independent_read_cannot_hide_other_archive_findings(tmp_path):
    p = jar(tmp_path / "unsafe.jar", [("../outside.class", sample())])
    with ContainerExtractor().open(p) as r:
        assert r.zip_slip and not r.java.get("simple") and not r.java.get("class_complete")


def test_limits_are_checked_during_the_read_and_damage_does_not_abort_other_classes(tmp_path):
    from detectors.java_analysis import Limits, read_archive

    items = classes(25) + [("damaged.class", sample()[:-1]), *classes(1)]
    items[-1] = ("lib/Last.class", sample(PROCESS, name="lib/Last"))
    p = jar(tmp_path / "damaged.jar", items)
    clock = iter(range(1000))
    with zipfile.ZipFile(p) as z:
        partial = read_archive(z, {"demo/Example.class"}, limits=Limits(seconds=9), clock=lambda: next(clock))
        assert 0 <= partial["checked"] < len(items) and "time" in partial["stop"]
        report = read_archive(z, {"demo/Example.class"})
    assert not report["class_complete"] and report["unreadable"] == 1
    assert "process" in report["references"]


def test_parent_refusal_happens_before_reading_the_member(monkeypatch):
    from detectors.java_analysis import read_archive

    data = io.BytesIO()
    jar(data, classes(2))
    touched = []
    with zipfile.ZipFile(data) as archive:
        real_open = archive.open

        def monitor(item):
            touched.append(item.filename)
            return real_open(item)

        monkeypatch.setattr(archive, "open", monitor)
        result = read_archive(archive, {"demo/Example.class"}, allowance=len(sample()))
    assert touched == ["demo/Example.class"]
    assert result["additional_bytes"] == result["class_bytes"] == len(sample())
    assert result["limited"] and not result["simple"]


def test_bad_crc_in_a_late_class_keeps_the_partial_result(tmp_path):
    p = jar(tmp_path / "corrupt.jar", classes(3), compressed=zipfile.ZIP_STORED)
    last = classes(3)[-1][1]
    data = p.read_bytes()
    at = data.index(last) + len(last) - 1
    p.write_bytes(data[:at] + bytes([data[at] ^ 1]) + data[at + 1:])
    with ContainerExtractor(max_members=2).open(p) as r:
        assert r.java["unreadable"] == 1 and r.java["checked"] == 3
        assert r.java["limited"] and not r.java["class_complete"] and not r.java["simple"]


def test_a_class_count_limit_cannot_be_bypassed_by_late_padding(tmp_path):
    from detectors.java_analysis import Limits, read_archive

    records = classes(12)
    p = jar(tmp_path / "padded.jar", records)
    with zipfile.ZipFile(p) as z:
        small = read_archive(z, {"demo/Example.class"}, limits=Limits(classes=12))
        large = read_archive(z, {"demo/Example.class"}, limits=Limits(classes=20))
    assert small["checked"] == 12 and small["limited"] and not small["simple"]
    assert large["checked"] == 13 and large["class_complete"] and not large["simple"]


def test_a_record_that_packs_tightly_does_not_end_the_reading(tmp_path):
    """It did until CR-122, and so switched off what the other classes showed. The byte limits hold for it."""
    p = jar(tmp_path / "ratio.jar", [("extra.class", bytes(256 << 10)), ("extra2.class", bytes(20 << 20))])
    with ContainerExtractor(max_members=2).open(p) as r:
        assert r.java["stop"] == "unreadable class" and r.java["unreadable"] == 2
        assert r.java["limited"] and r.java["additional_bytes"] == 256 << 10
        assert r.java["checked"] == r.java["class_count"] - 2
