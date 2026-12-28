"""Recover bounded argument facts without revealing raw source strings in a report."""
import io
import json
import zipfile

import pytest

from detectors.java_analysis import read_archive
from tests.java_records import EXEC, OTHER, ROOT, TEXT, VALUE, Record, packed

RETURN = f"({TEXT}){VALUE}"
REFLECT = ("java/lang/Class", "forName")
NATIVE = ("java/lang/System", "loadLibrary")


def review(root, *others):
    with zipfile.ZipFile(io.BytesIO(packed(root, *others))) as jar:
        return read_archive(jar, {ROOT + ".class"})


def action(report, kind):
    return next(x for x in report["actions"] if x["kind"] == kind)


@pytest.mark.parametrize(("member", "literal", "kind", "shown"), [
    (EXEC, "demo-viewer sample", "process", "demo-viewer"),
    (REFLECT, "demo.Tutorial", "reflection", "demo.Tutorial"),
    (NATIVE, "example", "native", "example"),
    (EXEC, r'"C:\Illustration Folder\demo.exe" /show', "process", "demo.exe"),
])
def test_constant_program_and_type_arguments(member, literal, kind, shown):
    rec = Record()
    rec.main(rec.string(literal) + rec.call(*member, RETURN) + b"\x57")
    fact = action(review(rec), kind)
    assert fact["resolved"] and fact["value"] == shown
    assert fact["class"] == "demo.Example" and fact["method"] == "main"
    assert fact["level"] == "reachable"


def test_network_constructor_and_member_call_are_linked_without_exposing_private_parts():
    rec = Record()
    name = "java/net/URL"
    code = b"\xbb" + rec.cls(name) + b"\x59"
    code += rec.string("https://dummy:omit-this@host.invalid:9443/private?ignored=remove")
    code += rec.call(name, "<init>", f"({TEXT})V", 183)
    code += rec.call(name, "openStream", "()Ljava/io/InputStream;", 182) + b"\x57"
    report = review(rec.main(code))
    fact = action(report, "download")
    assert fact["resolved"] and fact["value"] == "https://host.invalid:9443"
    assert all(x not in json.dumps(report) for x in ("omit-this", "/private", "ignored=remove"))


def test_process_builder_array_and_local_alias():
    rec = Record()
    pb = "java/lang/ProcessBuilder"
    code = b"\xbb" + rec.cls(pb) + b"\x59\x05\xbd" + rec.cls("java/lang/String")
    code += b"\x59\x03" + rec.string("preview-tool") + b"\x53"
    code += b"\x59\x04" + rec.string("private-argument") + b"\x53"
    code += rec.call(pb, "<init>", "([Ljava/lang/String;)V", 183)
    code += b"\x4c\x2b" + rec.call(pb, "start", "()Ljava/lang/Process;", 182) + b"\x57"
    report = review(rec.main(code))
    assert action(report, "process")["value"] == "preview-tool"
    assert "private-argument" not in json.dumps(report)


def test_constant_pieces_and_temporary_locals():
    rec = Record()
    code = rec.string("sample.") + rec.string("Page")
    code += rec.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182)
    code += b"\x4c\x2b" + rec.call(*REFLECT, RETURN) + b"\x57"
    assert action(review(rec.main(code)), "reflection")["value"] == "sample.Page"


def test_string_builder_tracks_the_same_object_across_appends():
    rec = Record()
    sb = "java/lang/StringBuilder"
    code = b"\xbb" + rec.cls(sb) + b"\x59" + rec.call(sb, "<init>", op=183)
    for part in ("sample.", "Panel"):
        code += rec.string(part) + rec.call(sb, "append", f"({TEXT})L{sb};", 182)
    code += rec.call(sb, "toString", f"(){TEXT}", 182) + rec.call(*REFLECT, RETURN) + b"\x57"
    assert action(review(rec.main(code)), "reflection")["value"] == "sample.Panel"


def test_a_single_constant_passed_to_another_class():
    root, other = Record(), Record(OTHER)
    root.main(root.string("sample.Handler") + root.call(OTHER, "choose", f"({TEXT})V"))
    other.method("choose", b"\x2a" + other.call(*REFLECT, RETURN) + b"\x57", f"({TEXT})V")
    fact = action(review(root, other), "reflection")
    assert fact["class"] == "logic.Worker" and fact["value"] == "sample.Handler"


def test_opaque_inputs_and_branches_are_not_constants():
    simple = Record()
    from_arg = b"\x2a\x03\x32" + simple.call(*REFLECT, RETURN) + b"\x57"
    assert not action(review(simple.main(from_arg)), "reflection")["resolved"]
    branch = Record()
    code = b"\x03\x99\x00\x09" + branch.string("one") + b"\xa7\x00\x06" + branch.string("two")
    code += branch.call(*REFLECT, RETURN) + b"\x57"
    assert not action(review(branch.main(code)), "reflection")["resolved"]


def test_an_unrecognized_return_value_is_not_a_constant_and_does_not_crash():
    root = Record()
    code = root.call("external/Chooser", "which", f"(){TEXT}")
    code += root.call(*EXEC, RETURN) + b"\x57"
    result = review(root.main(code))
    assert not action(result, "process")["resolved"] and result["unresolved"]


def test_a_constant_return_from_an_internal_helper():
    root, child = Record(), Record(OTHER)
    child.method("name", child.string("demo.Example") + b"\xb0", f"(){TEXT}")
    code = root.call(OTHER, "name", f"(){TEXT}") + root.call(*REFLECT, RETURN) + b"\x57"
    assert action(review(root.main(code), child), "reflection")["value"] == "demo.Example"


def test_one_constant_cannot_explain_a_second_unknown_site():
    root = Record()
    code = root.string("demo.SomeClass") + root.call(*REFLECT, RETURN) + b"\x57"
    code += b"\x2a\x03\x32" + root.call(*REFLECT, RETURN) + b"\x57"
    facts = [a for a in review(root.main(code))["actions"] if a["kind"] == "reflection"]
    assert {a["resolved"] for a in facts} == {True, False}


def test_compiler_concatenation_recipe_binds_its_operands():
    from tests.java_records import sized, u2

    rec = Record()
    target = rec.member("java/lang/invoke/StringConcatFactory", "makeConcatWithConstants")
    handle = rec.entry(15, b"\x06" + target)
    recipe = rec.entry(8, rec.text("demo.\x01"))
    rec.attrs.append(rec.text("BootstrapMethods") + sized(u2(1) + handle + u2(1) + recipe))
    pair = rec.entry(12, rec.text("makeConcatWithConstants") + rec.text(f"({TEXT}){TEXT}"))
    code = rec.string("Book") + b"\xba" + rec.entry(18, u2(0) + pair) + b"\0\0"
    code += rec.call(*REFLECT, RETURN) + b"\x57"
    assert action(review(rec.main(code)), "reflection")["value"] == "demo.Book"


def test_local_values_do_not_hide_a_runtime_argument_in_the_same_method():
    rec = Record()
    code = rec.string("sample") + b"\x2a\x03\x32"
    code += rec.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182)
    code += rec.call(*REFLECT, RETURN) + b"\x57"
    assert not action(review(rec.main(code)), "reflection")["resolved"]


def test_multiple_callers_cannot_establish_a_unique_argument():
    rec, helper = Record(), Record(OTHER)
    choose = rec.call(OTHER, "read", f"({TEXT})V")
    rec.main(rec.string("demo.Page") + choose + b"\x2a\x03\x32" + choose)
    helper.method("read", b"\x2a" + helper.call(*REFLECT, RETURN) + b"\x57", f"({TEXT})V")
    assert not action(review(rec, helper), "reflection")["resolved"]


@pytest.mark.parametrize("value", ["x" * 2048, "line\u000anext", "", "demo Page"],
                         ids=["length", "control", "empty", "space"])
def test_invalid_or_oversize_class_names_do_not_reach_the_report(value):
    root = Record()
    root.main(root.string(value) + root.call(*REFLECT, RETURN) + b"\x57")
    assert not action(review(root), "reflection")["resolved"]


def test_value_work_is_limited_under_a_frozen_clock():
    from detectors.java_analysis import Limits
    root = Record()
    root.main((root.string("example") + root.call(*REFLECT, RETURN) + b"\x57") * 30)
    with zipfile.ZipFile(io.BytesIO(packed(root))) as z:
        report = read_archive(z, {ROOT + ".class"}, limits=Limits(steps=5), clock=lambda: 0)
    assert report["stop"] == "value step limit" and report["limited"] and not report["simple"]
    assert report["class_complete"] and report["graph_complete"] and not report["values_complete"]


def test_repeated_arguments_use_bounded_report_space_and_keep_unknowns_visible():
    rec = Record()
    call = rec.call(*REFLECT, RETURN) + b"\x57"
    rec.main((rec.string("demo.SomeClass") + call) * 50 + b"\x2a\x03\x32" + call)
    report = review(rec)
    assert len(report["actions"]) <= 32
    assert report["arguments"]["reflection"] == {"constant": 50, "unknown": 1}
    assert not all(row["resolved"] for row in report["actions"])


def test_a_name_that_escapes_to_an_unknown_method_cannot_be_reused_as_known():
    rec = Record()
    pb = "java/lang/ProcessBuilder"
    code = b"\xbb" + rec.cls(pb) + b"\x59\x04\xbd" + rec.cls("java/lang/String")
    code += b"\x59\x03" + rec.string("preview-tool") + b"\x53"
    code += rec.call(pb, "<init>", "([Ljava/lang/String;)V", 183)
    code += b"\x59" + rec.call("external/Selector", "configure", f"({VALUE})V")
    code += rec.call(pb, "start", f"(){VALUE}", 182) + b"\x57"
    assert not action(review(rec.main(code)), "process")["resolved"]


def test_class_literals_and_loader_arguments_are_distinct_from_a_runtime_class_name():
    rec = Record()
    code = b"\x01" + rec.string("demo.Feature")
    code += rec.call("java/lang/ClassLoader", "loadClass", RETURN, 182) + b"\x57"
    assert action(review(rec.main(code)), "code loading")["value"] == "demo.Feature"


def test_a_zero_length_descriptor_on_a_call_keeps_the_opaque_action():
    rec = Record()
    report = review(rec.main(rec.string("demo.Page") + rec.call(*REFLECT, "")))
    assert not action(report, "reflection")["resolved"] and not report["simple"]


def test_method_arguments_still_identify_the_executable_after_a_redirect():
    rec = Record()
    pb = "java/lang/ProcessBuilder"
    code = b"\xbb" + rec.cls(pb) + b"\x59\x04\xbd" + rec.cls("java/lang/String")
    code += b"\x59\x03" + rec.string("viewer") + b"\x53"
    code += rec.call(pb, "<init>", "([Ljava/lang/String;)V", 183)
    code += b"\x04" + rec.call(pb, "redirectErrorStream", f"(Z)L{pb};", 182)
    code += rec.call(pb, "start", f"(){VALUE}", 182) + b"\x57"
    assert action(review(rec.main(code)), "process")["value"] == "viewer"


def test_process_builder_command_copy_and_the_current_list_are_distinct():
    rec = Record()
    pb = "java/lang/ProcessBuilder"
    code = b"\xbb" + rec.cls(pb) + b"\x59" + rec.string("reader")
    code += rec.call("java/util/List", "of", f"({VALUE})Ljava/util/List;")
    code += rec.call(pb, "<init>", "(Ljava/util/List;)V", 183)
    code += rec.call(pb, "start", f"(){VALUE}", 182) + b"\x57"
    assert action(review(rec.main(code)), "process")["value"] == "reader"


def test_runtime_command_arguments_do_not_turn_a_known_program_into_a_resolved_action():
    rec = Record()
    code = b"\x05\xbd" + rec.cls("java/lang/String")
    code += b"\x59\x03" + rec.string("viewer") + b"\x53"
    code += b"\x59\x04\x2a\x03\x32\x53"
    code += rec.call(*EXEC, f"([Ljava/lang/String;){VALUE}") + b"\x57"
    fact = action(review(rec.main(code)), "process")
    assert fact["value"] == "viewer" and not fact["resolved"]


def test_dynamic_input_is_not_resolved_from_an_unused_constant_on_the_stack():
    rec = Record()
    code = rec.string("viewer") + b"\x2a\x03\x32" + rec.call(*EXEC, RETURN) + b"\x57"
    fact = action(review(rec.main(code)), "process")
    assert fact["value"] is None and not fact["resolved"]


def test_an_empty_program_or_nonconstant_class_name_does_not_become_a_program():
    rec = Record()
    code = rec.string("") + rec.call(*EXEC, RETURN) + b"\x57"
    fact = action(review(rec.main(code)), "process")
    assert fact["value"] is None and not fact["resolved"]
