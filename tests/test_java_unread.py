"""CR-122. Code that can start a program or load code, and is built so that it cannot be read, is a finding itself.

One method with thousands of branches, or a class of 17 MiB, otherwise hides what it does. No ordinary package that
was measured has such code. The records are symbolic, name a reserved host and are never given to a Java runtime.
"""
import functools
import itertools

import pytest

import RansomwareScanner as RS
from detectors import java_analysis, java_class, java_graph, java_reach, java_values
from detectors.java_analysis import Limits
from tests.java_records import Record
from tests.test_java_library import scan
from tests.test_java_reach import acting, copied, found, jar, jump, rows, started, used, zeros
from tests.test_java_remote_code import address, places
from tests.test_scanner_integration import _config

UNREAD = {"java_unread_code": 35}
BRANCHES = 12000


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("java-unread")))


def heavy():
    """200 variables, then branches that are never taken and that a reader has to follow all the same."""
    code = b"".join(b"\x01\x3a" + bytes([n]) for n in range(20, 220))
    return code + b"".join(b"\x03" + jump(154, min(32000, 4 * (BRANCHES - n) - 1)) for n in range(BRANCHES))


def one(name="mod/Part", body=None):
    r = Record(name)
    r.method("go", heavy() + (body(r) if body else b""))
    return r


def start_in_plain_view():
    r = Record("mod/Start")
    r.method("go", started(r))
    return [one(body=copied), r]


FORMS = {
    "the start": lambda: [one(body=lambda r: used(r, places(r, address(r))))],
    "the download": start_in_plain_view,
    "a class over the size limit": lambda: [acting(prepare=zeros(java_class.MAX_CLASS_BYTES))],
}


def check(result, points, wanted=UNREAD):
    assert points == wanted
    assert result["scan_status"] == "partial"
    assert [r["layer"] for r in result["incomplete_reasons"] if "Java code" in r["reason"]] == ["archive"]


@pytest.mark.parametrize("form", FORMS)
def test_code_that_cannot_be_read_is_a_finding(scanner, tmp_path, form):
    result, points = scan(scanner, tmp_path / "mod.jar", jar(rows(*FORMS[form]())))
    check(result, points)
    detail = next(c["detail"] for c in result["score_breakdown"]["contributions"] if c["points"])
    assert "could not be read" in detail and "start programs" in detail


@pytest.mark.parametrize("error", [java_reach.Stopped("call edge limit"), KeyError("odd")], ids=["limit", "error"])
def test_a_search_that_did_not_begin_does_not_pass_for_a_clean_one(scanner, tmp_path, monkeypatch, error):
    def fail(*_):
        raise error

    monkeypatch.setattr(java_reach.Search, "_role", fail)
    r = Record("mod/Start")
    r.method("go", started(r))
    check(*scan(scanner, tmp_path / "mod.jar", jar(rows(r))))


def test_a_method_that_needs_too_much_memory_ends_alone():
    kinds, report = found(jar(rows(one(body=started), acting("mod/Later"))), Limits(memory=48 << 20))
    assert kinds == {"downloaded code loading": "possible"} and report["unread"] == 1


@pytest.mark.parametrize("part", [java_graph.CallGraph, java_values.Program])
def test_an_unexpected_error_is_reported_and_takes_nothing_away(scanner, tmp_path, monkeypatch, part):
    def fail(*_):
        raise KeyError("odd")

    monkeypatch.setattr(part, "report", fail)
    check(*scan(scanner, tmp_path / "mod.jar", jar(rows(acting()))), wanted={"java_connected_actions": 35})


def test_such_code_that_starts_nothing_is_no_finding(scanner, tmp_path):
    result, points = scan(scanner, tmp_path / "mod.jar", jar(rows(one(), one("mod/Other", copied))))
    assert points == {} and result["scan_status"] != "partial"


def test_a_slow_computer_is_no_reason_for_points(scanner, tmp_path, monkeypatch):
    """The time limit says something about the computer: the scan is incomplete then, and that is all."""
    ticks = itertools.count()
    monkeypatch.setattr(java_analysis, "read_archive",
                        functools.partial(java_analysis.read_archive, clock=lambda: next(ticks) * 0.05))
    check(*scan(scanner, tmp_path / "mod.jar", jar(rows(*FORMS["the start"]()))), wanted={})


def test_points_for_a_program_are_not_given_twice(scanner, tmp_path):
    main = one("Main", started)
    main.main(b"")
    result, points = scan(scanner, tmp_path / "app.jar", jar([
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\nMain-Class: Main\n\n"), *rows(main)]))
    check(result, points, wanted={"archive_executable": 35})
