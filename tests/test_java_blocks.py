"""Control-flow joins in symbolic, non-executable JVM records."""
import pytest

from tests.java_records import OTHER, TEXT, Record, sized, u2
from tests.test_java_arguments import REFLECT, RETURN, action, review


def lookup(rec):
    return rec.call(*REFLECT, RETURN) + b"\x57"


def branch(rec, yes, no):
    # The two paths have the same stack depth. Both are possible.
    return b"\x2a\xc6" + u2(6 + len(yes)) + yes + b"\xa7" + u2(3 + len(no)) + no


def test_a_constant_reaching_the_use_from_both_paths_is_resolved():
    rec = Record()
    code = branch(rec, rec.string("demo.Type"), rec.string("demo.Type")) + lookup(rec)
    assert action(review(rec.main(code)), "reflection")["value"] == "demo.Type"


@pytest.mark.parametrize("other", ["different", "argument", "missing"])
def test_an_alternative_path_does_not_inherit_a_known_value(other):
    rec = Record()
    right = {"different": rec.string("demo.Other"), "argument": b"\x2a\x03\x32", "missing": b""}[other]
    code = branch(rec, rec.string("demo.Type"), right) + lookup(rec)
    assert not action(review(rec.main(code)), "reflection")["resolved"]


def test_constant_assigned_after_an_unknown_branch_is_visible():
    rec = Record()
    code = branch(rec, b"\x00", b"\x00") + rec.string("demo.Guide") + lookup(rec)
    assert action(review(rec.main(code)), "reflection")["value"] == "demo.Guide"


def test_local_aliases_agree_across_two_incoming_edges():
    rec = Record()
    left = rec.string("demo.Player") + b"\x4c"
    right = rec.string("demo.Player") + b"\x4c"
    code = branch(rec, left, right) + b"\x2b" + lookup(rec)
    assert action(review(rec.main(code)), "reflection")["value"] == "demo.Player"


def test_backward_edge_keeps_input_unknown_instead_of_freezing_the_first_value():
    rec = Record()
    code = rec.string("demo.First") + b"\x4c\x2b" + lookup(rec)
    code += b"\x2a\x03\x32\x4c\xa7\xff\xf7"
    assert not action(review(rec.main(code)), "reflection")["resolved"]


def test_a_catch_handler_does_not_hide_a_constant_at_the_start_of_the_protected_code():
    rec = Record()
    code = rec.string("demo.Page") + lookup(rec) + b"\xb1\x57\xb1"
    handler = u2(0) + u2(7) + u2(8) + u2(0)
    body = u2(0) + u2(1) + sized(code) + u2(1) + handler + u2(0)
    attr = rec.text("Code") + sized(body)
    rec.methods.append(u2(9) + rec.text("main") + rec.text(f"([{TEXT})V") + u2(1) + attr)
    assert action(review(rec), "reflection")["value"] == "demo.Page"


@pytest.mark.parametrize("jump", [b"\x00\x04", b"\x7f\xff"])
def test_noninstruction_targets_are_never_evidence_for_a_constant(jump):
    rec = Record()
    code = b"\x2a\xc6" + jump + rec.string("demo.Page") + lookup(rec)
    report = review(rec.main(code))
    assert not action(report, "reflection")["resolved"] and not report["simple"]


def test_a_case_after_an_opaque_computation_is_still_an_instruction():
    rec = Record()
    code = rec.call(OTHER, "select", "()J") + b"\x58" + rec.string("demo.Selection") + lookup(rec)
    report = review(rec.main(code))
    assert action(report, "reflection")["value"] == "demo.Selection"
    assert report["unresolved"]


def test_a_helper_in_a_condition_is_not_assumed_to_have_only_one_caller():
    rec, child = Record(), Record(OTHER)
    call = rec.call(OTHER, "lookup", f"({TEXT})V")
    code = branch(rec, rec.string("demo.Page") + call, b"\x2a\x03\x32" + call)
    child.method("lookup", b"\x2a" + lookup(child), f"({TEXT})V")
    assert not action(review(rec.main(code), child), "reflection")["resolved"]


def test_an_invalid_branch_is_an_incomplete_read_even_if_all_class_headers_were_present():
    rec = Record()
    code = b"\x2a\xc6\x00\x05" + rec.string("demo.Page") + lookup(rec)
    report = review(rec.main(code))
    assert report["limited"] and not report["values_complete"]
    assert report["stop"] == "invalid control flow" and "reflection" in report["calls"]


@pytest.mark.parametrize("op", [170, 171])
@pytest.mark.parametrize("agree", [True, False])
def test_switch_checks_default_and_nondefault_entries(op, agree):
    rec = Record()
    # Both formats have one target and the same size in this example.
    header = b"\x03" + bytes([op]) + b"\0\0" + (20 - 1).to_bytes(4, "big")
    header += bytes(8) if op == 170 else bytes.fromhex("0000000100000000")
    header += (26 - 1).to_bytes(4, "big")
    code = header + rec.string("demo.Form") + b"\xa7\0\x06"
    code += rec.string("demo.Form" if agree else "demo.Page") + lookup(rec)
    fact = action(review(rec.main(code)), "reflection")
    assert fact["value"] == ("demo.Form" if agree else None)


def test_a_repeated_reuse_of_the_same_branch_join_is_bounded():
    rec = Record()
    code = branch(rec, b"\x00", b"\x00") * 400 + rec.string("demo.After") + lookup(rec)
    report = review(rec.main(code))
    assert action(report, "reflection")["value"] == "demo.After"


def test_a_missing_value_cannot_be_substituted_by_an_empty_builder():
    rec = Record()
    code = rec.string("demo.") + b"\x2a\x03\x32"
    code += rec.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182) + lookup(rec)
    assert not action(review(rec.main(code)), "reflection")["resolved"]


@pytest.mark.parametrize("wide", [False, True])
def test_return_address_subroutines_preserve_later_site_evidence(wide):
    rec = Record()
    after = rec.string("demo.Next") + lookup(rec) + b"\xb1"
    target = len(after) + (5 if wide else 3)
    call = b"\xc9" + target.to_bytes(4, "big") if wide else b"\xa8" + u2(target)
    end = b"\xc4\xa9\x00\x01" if wide else b"\xa9\x01"
    result = review(rec.main(call + after + b"\x4c" + end))
    assert result["values_complete"] and not result["stop"]
    assert action(result, "reflection")["value"] == "demo.Next"


def test_return_address_never_promises_an_unchanged_caller_local():
    rec = Record()
    after = b"\x2c" + lookup(rec) + b"\xb1"
    start = rec.string("demo.Before") + b"\x4d\xa8" + u2(3 + len(after))
    subroutine = b"\x4c\x2a\x03\x32\x4d\xa9\x01"
    result = review(rec.main(start + after + subroutine))
    assert result["values_complete"] and not action(result, "reflection")["resolved"]


def test_invalid_subroutine_address_remains_incomplete():
    rec = Record()
    result = review(rec.main(b"\xa8\x00\x02" + rec.string("demo.Next") + lookup(rec)))
    assert not result["values_complete"] and result["limited"]
