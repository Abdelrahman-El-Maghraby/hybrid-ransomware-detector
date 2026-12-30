"""Call edges in inert class descriptions. Static reachability is an overapproximation."""
import io
import zipfile

import pytest

from detectors.java_analysis import read_archive
from tests.java_records import EXEC, MAIN, OTHER, ROOT, Record, packed


def inspect(*records, main=ROOT):
    with zipfile.ZipFile(io.BytesIO(packed(*records, main=main))) as z:
        return read_archive(z, {main + ".class"} if main else set())


def invoked(c, report):
    return next(x for x in report["evidence"] if x["capability"] == c)


def test_symbol_only_invoked_and_reachable_are_three_different_levels():
    root = Record().main(b"")
    root.member(*EXEC)
    first = inspect(root)
    assert "process" in first["references"] and not first["calls"] and not first["reachable"]
    assert invoked("process", first)["level"] == "reference"
    root.method("unused", root.call(*EXEC))
    second = inspect(root)
    assert "process" in second["calls"] and "process" not in second["reachable"]
    assert invoked("process", second)["level"] == "instruction"
    assert not second["unresolved"]
    caller = Record()
    caller.main(caller.call(ROOT, "worker"))
    caller.method("worker", caller.call(*EXEC))
    third = inspect(caller)
    assert "process" in third["reachable"] and not third["unresolved"]
    edge = invoked("process", third)
    assert (edge["level"], edge["class"], edge["method"]) == ("reachable", "demo.Example", "worker")
    assert edge["target"] == "java.lang.Runtime.exec" and edge["offset"] == 0


@pytest.mark.parametrize("route", ["static", "interface", "override", "lambda", "thread", "initializer"])
def test_edges_from_each_kind_of_entry(route):
    root, helper, base = Record(), Record(OTHER), Record("lib/Base")
    if route == "interface":
        helper = Record(OTHER, interfaces=("lib/Base",))
        base.method("run", b"", flags=1)
        code = root.call("lib/Base", "run", op=185)
    elif route == "override":
        helper = Record(OTHER, parent="lib/Base")
        base.method("run", b"", flags=1)
        code = root.call("lib/Base", "run", op=182)
    elif route == "lambda":
        code = root.callback(OTHER, "run")
    elif route == "thread":
        helper = Record(OTHER, parent="java/lang/Thread")
        code = root.call("java/lang/Thread", "start", op=182)
    elif route == "initializer":
        code = b""
        helper.method("<clinit>", helper.call(OTHER, "run"), flags=8)
    else:
        code = root.call(OTHER, "run")
    helper.method("run", helper.call(*EXEC), flags=1 if route in ("interface", "override", "thread") else 9)
    result = inspect(root.main(code), helper, base)
    assert invoked("process", result)["class"] == "logic.Worker"
    assert "process" in result["reachable"] and not result["unresolved"]
    assert result["routes"][route] > 0


def test_a_same_named_method_on_an_unrelated_class_is_not_an_override():
    root, helper, base = Record(), Record(OTHER), Record("lib/Base")
    base.method("work", b"", flags=1)
    helper.method("work", helper.call(*EXEC), flags=1)
    report = inspect(root.main(root.call("lib/Base", "work", op=182)), helper, base)
    assert "process" in report["calls"] and "process" not in report["reachable"]
    assert not report["unresolved"]


@pytest.mark.parametrize("opaque", [("external/Absent", "compute"), ("java/lang/reflect/Method", "invoke")])
def test_unknown_dispatch_is_not_proof_of_dead_code(opaque):
    root, other = Record(), Record(OTHER)
    other.method("hidden", other.call(*EXEC))
    report = inspect(root.main(root.call(*opaque)), other)
    assert report["unresolved"] and not report["simple"]
    assert "process" in report["reachable"] and invoked("process", report)["level"] == "possible"


def test_cycle_in_method_calls_does_not_recurse_or_duplicate():
    root, other = Record(), Record(OTHER)
    root.main(root.call(OTHER, "entry"))
    other.method("entry", other.call(ROOT, "main", MAIN) + other.call(*EXEC))
    report = inspect(root, other)
    assert report["reachable_methods"] == 2 and "process" in report["reachable"]


def test_opaque_bootstrap_is_uncertain_instead_of_a_trusted_lambda():
    root, helper = Record(), Record(OTHER)
    code = root.callback(OTHER, "run")
    root.attrs.clear()
    helper.method("run", helper.call(*EXEC))
    view = inspect(root.main(code), helper)
    assert view["unresolved"] and "process" in view["reachable"]
    assert invoked("process", view)["level"] == "possible"


def test_undispatched_library_calls_are_possible_when_no_root_is_known():
    other = Record(OTHER)
    other.method("work", other.call(*EXEC))
    result = inspect(other, main=None)
    assert result["unresolved"] and "process" in result["reachable"]
    assert invoked("process", result)["level"] == "possible"


def test_a_versioned_class_cannot_replace_an_earlier_invocation():
    root = Record()
    earlier = Record(OTHER)
    earlier.method("work", earlier.call(*EXEC))
    replacement = Record(OTHER)
    replacement.method("work", b"")
    jar = packed(root.main(root.call(OTHER, "work")), earlier,
                 extras={"META-INF/versions/11/logic/Worker.class": replacement.raw()})
    with zipfile.ZipFile(io.BytesIO(jar)) as z:
        report = read_archive(z, {ROOT + ".class"})
    assert report["unresolved"] and "process" in report["reachable"] and not report["simple"]


def test_an_inherited_implementation_is_a_known_edge():
    root, child, base = Record(), Record(OTHER, parent="lib/Base"), Record("lib/Base")
    base.method("work", base.call(*EXEC), flags=1)
    report = inspect(root.main(root.call(OTHER, "work", op=182)), child, base)
    assert not report["unresolved"] and invoked("process", report)["level"] == "reachable"


def test_a_thread_subclass_inherits_start():
    root, child = Record(), Record(OTHER, parent="java/lang/Thread")
    child.method("run", child.call(*EXEC), flags=1)
    report = inspect(root.main(root.call(OTHER, "start", op=182)), child)
    assert invoked("process", report)["level"] == "reachable"


def test_thread_submission_considers_callable_and_runnable():
    root, child = Record(), Record(OTHER, interfaces=("java/util/concurrent/Callable",))
    child.method("call", child.call(*EXEC), desc="()Ljava/lang/Object;", flags=1)
    report = inspect(root.main(root.call("java/util/concurrent/ExecutorService", "submit", op=185)), child)
    assert invoked("process", report)["level"] == "reachable"


def test_fanout_has_a_work_limit_even_if_the_clock_does_not_advance():
    from detectors.java_analysis import Limits
    root = Record()
    items = [Record(f"impl/Job{i}", interfaces=("lib/Base",)) for i in range(16)]
    for job in items:
        job.method("work", job.call(*EXEC), flags=1)
    root.main(root.call("lib/Base", "work", op=185) * 20)
    with zipfile.ZipFile(io.BytesIO(packed(root, *items))) as z:
        result = read_archive(z, {ROOT + ".class"}, limits=Limits(edges=120), clock=lambda: 0)
    assert result["limited"] and not result["simple"] and "edge" in result["stop"]
    assert result["class_complete"] and not result["graph_complete"]


def test_unavailable_method_body_leaves_other_code_possible():
    root, helper = Record(), Record(OTHER)
    root.main(root.call(OTHER, "native"))
    helper.method("native", b"", flags=0x109)
    helper.method("hidden", helper.call(*EXEC))
    result = inspect(root, helper)
    assert result["unresolved"] and invoked("process", result)["level"] == "possible"


def test_records_cannot_overrun_temporary_space_before_graph_indexing():
    from detectors.java_analysis import Limits

    root = Record()
    site = root.call(*EXEC)
    root.main(site * 3000)
    with zipfile.ZipFile(io.BytesIO(packed(root))) as z:
        result = read_archive(z, {ROOT + ".class"}, limits=Limits(memory=540000))
    assert not result["simple"] and "memory" in result["stop"]
    assert not result["graph_complete"]


def test_method_count_and_call_sites_are_limited_during_decode():
    from detectors import java_class
    root = Record()
    site = root.call(*EXEC)
    root.main(site * 1000)
    charges = []
    index = java_class.ClassCode(reserve=charges.append)
    java_class.inspect_class(root.raw(), details=index)
    assert len(charges) >= 1001
    assert sum(charges) >= 160000


def test_unknown_dynamic_dispatch_keeps_a_visible_origin():
    root = Record()
    root.main(root.callback(OTHER, "broken"))
    root.attrs.clear()
    result = inspect(root)
    assert result["unresolved"]
    example = invoked("dynamic dispatch", result)
    assert example["method"] == "main" and example["class"] == "demo.Example"
    assert example["level"] == "reachable"


def test_the_report_keeps_a_bounded_witness_for_a_missing_target():
    root = Record()
    root.main(root.call("external/Tasks", "delegate"))
    graph = inspect(root)
    assert graph["unresolved"]
    origin = graph["unknown_sites"][0]
    assert origin["class"] == "demo.Example" and origin["method"] == "main"
    assert origin["target"] == "external.Tasks.delegate" and origin["offset"] == 0
    assert origin["reason"] == "missing implementation"


def test_unknown_site_examples_have_a_limit_and_prefer_the_effect():
    root = Record()
    many = b"".join(root.call(f"lib/Missing{i}", "other") for i in range(30))
    report = inspect(root.main(many + root.call("java/lang/reflect/Method", "invoke")))
    assert 0 < len(report["unknown_sites"]) <= 8
    assert any(x["reason"] == "reflection" for x in report["unknown_sites"])


def test_reported_identifiers_do_not_insert_control_characters():
    root = Record()
    report = inspect(root.main(root.call("lib/Other\nName", "bad\tname")))
    target = report["unknown_sites"][0]["target"]
    assert target.isprintable() and "\n" not in target and "\t" not in target


def test_start_override_does_not_disappear_behind_thread_delivery():
    root, job = Record(), Record(OTHER, parent="java/lang/Thread")
    job.method("start", job.call(*EXEC), flags=1)
    job.method("run", b"", flags=1)
    result = inspect(root.main(root.call(OTHER, "start", op=182)), job)
    assert invoked("process", result)["level"] == "reachable"


def test_interface_can_be_implemented_by_a_method_from_another_parent():
    root = Record()
    base = Record("lib/Parent")
    base.method("run", base.call(*EXEC), flags=1)
    child = Record(OTHER, parent="lib/Parent", interfaces=("lib/Job",))
    result = inspect(root.main(root.call("lib/Job", "run", op=185)), child, base)
    assert invoked("process", result)["level"] == "reachable"
