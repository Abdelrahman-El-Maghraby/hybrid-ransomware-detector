"""A connected data path, an uncertain path, and nested or unreadable code are distinct."""
import io
import zipfile

import pytest

from detectors.java_analysis import Limits, read_archive
from tests.java_chains import KINDS, chain
from tests.java_records import ROOT, ROUTES


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("route", ROUTES)
def test_linked_cases_preserve_the_difference_between_possible_and_known(kind, route):
    with zipfile.ZipFile(io.BytesIO(chain(kind, route))) as z:
        if route == "padded":
            small = read_archive(z, {ROOT + ".class"}, limits=Limits(classes=32))
            assert not small["class_complete"] and small["limited"] and not small["simple"]
        if route == "nested":
            with zipfile.ZipFile(io.BytesIO(z.read("lib/other.jar"))) as inside:
                result = read_archive(inside, {ROOT + ".class"})
        else:
            result = read_archive(z, {ROOT + ".class"})
    assert result["class_complete"] and result["graph_complete"] and result["values_complete"]
    assert not result["simple"]
    item = next(f for f in result["flows"] if f["kind"] == kind)
    assert item["level"] == ("possible" if route == "reflection" else "reachable")


def test_default_count_budget_prevents_a_discount_after_padding():
    sample = chain("persistence", "padded", count=Limits().classes)
    with zipfile.ZipFile(io.BytesIO(sample)) as archive:
        result = read_archive(archive, {ROOT + ".class"})
    assert not result["class_complete"] and result["limited"] and not result["simple"]
    assert result["stop"] == "class count limit"
