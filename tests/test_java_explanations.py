"""Keep Java evidence and uncertainty separate in the normal scanner reports."""
import json

import pytest

import RansomwareScanner as RS
from detectors.java_class import capabilities
from engine.report import _archive
from tests.java_chains import KINDS, chain
from tests.java_records import EXEC, OTHER, Record, packed
from tests.test_java_arguments import RETURN
from tests.test_java_class import sample
from tests.test_scanner_integration import _config


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("java-reports")))


def inspect(scanner, tmp_path, data):
    p = tmp_path / "sample.jar"
    p.write_bytes(data)
    result = scanner.scan_file(str(p))
    details = result["scan_results"]["archive"]
    report = "\n".join(_archive(result["scan_results"]))
    lines = details["java"]["explanations"]
    assert lines and all(line in report for line in lines)
    assert json.loads(json.dumps(details["java"]))["explanations"] == lines
    contributions = result["score_breakdown"]["contributions"]
    reason = next(c["detail"] for c in contributions if c["indicator"] in (
        "archive_executable", "archive_java_launcher"))
    return result["risk_score"], lines, reason


@pytest.mark.parametrize("kind", KINDS)
def test_linked_path_names_its_call_without_claiming_execution(scanner, tmp_path, kind):
    points, lines, reason = inspect(scanner, tmp_path, chain(kind, "helper"))
    assert points == 35
    assert "Dangerous behaviour found in code" in reason and "logic.Worker.part" in reason
    assert "java." in reason and any("logic.Worker.part" in s for s in lines)
    assert "was run" not in reason and "did run" not in reason
    assert "<empty>" not in reason and "https://" not in reason


def test_unknown_program_name_is_visible_and_no_arguments_leak(scanner, tmp_path):
    rec = Record()
    raw = packed(rec.main(b"\x2a\x03\x32" + rec.call(*EXEC, RETURN) + b"\x57"))
    points, lines, reason = inspect(scanner, tmp_path, raw)
    assert points == 35 and "Can start programs" in reason
    assert "demo.Example.main" in reason and "java.lang.Runtime.exec" in reason
    assert "unknown" in reason.lower() and "Dangerous behaviour" not in " ".join(lines)


def test_confirmed_target_is_named_without_private_arguments(scanner, tmp_path):
    rec = Record()
    rec.main(rec.string("preview --label do-not-report") + rec.call(*EXEC, RETURN) + b"\x57")
    points, lines, detail = inspect(scanner, tmp_path, packed(rec))
    assert points == 35 and "preview" in detail and "do-not-report" not in " ".join(lines) + detail


@pytest.mark.parametrize("invoke", [False, True])
def test_references_and_unreached_instructions_do_not_claim_a_launch(scanner, tmp_path, invoke):
    root = Record().main(b"")
    if invoke:
        root.method("unused", root.call(*EXEC))
    else:
        root.member(*EXEC)
    points, lines, detail = inspect(scanner, tmp_path, packed(root))
    assert points == 35 and "java.lang.Runtime.exec" in detail
    assert ("no path" if invoke else "reference only") in detail.lower()
    assert "Can start programs" not in detail and "Dangerous behaviour" not in " ".join(lines)


def test_unresolved_dynamic_path_is_neither_safe_nor_a_confirmed_chain(scanner, tmp_path):
    points, lines, detail = inspect(scanner, tmp_path, chain(KINDS[0], "reflection"))
    assert points == 35 and "possible" in detail.lower() and "Dangerous behaviour" not in detail
    assert "java.lang.reflect.Method.invoke" in " ".join(lines)
    assert "logic.Worker.part" in detail


def test_truncated_record_and_archive_omissions_are_separate(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner.container_extractor, "max_members", 2)
    root = Record().main(b"")
    data = packed(root, extras={"data/Other.class": b"invalid", "notes.txt": b"inert"})
    points, lines, detail = inspect(scanner, tmp_path, data)
    text = " ".join(lines)
    assert points == 45 and "could not be read completely" in text.lower()
    assert "unreadable class" in text.lower() and "data.Other" in text
    assert "2 members" in text and "safe" not in detail.lower()


def test_full_class_pass_and_limited_general_pass_are_distinct(scanner, tmp_path, monkeypatch):
    root = Record()
    body = root.string("preview") + root.call(*EXEC, RETURN) + b"\x57"
    monkeypatch.setattr(scanner, "archive_scan_members", 1)
    points, lines, reason = inspect(scanner, tmp_path, packed(root.main(body), Record(OTHER)))
    assert points == 35 and "Can start programs" in reason
    assert any("2 of 2 classes" in line for line in lines) and any("2 members" in line for line in lines)


def test_simple_launch_is_still_visible(scanner, tmp_path):
    rec = Record()
    rec.raw = lambda: sample(output="welcome")
    points, lines, reason = inspect(scanner, tmp_path, packed(rec))
    assert points == 10 and "demo.Example.main" in reason
    assert "Dangerous behaviour" not in " ".join(lines)


@pytest.mark.parametrize("owner,method,actual,mistaken", [
    ("java/net/DatagramSocket", "send", "network send", "download"),
    ("java/io/RandomAccessFile", "readFully", "file access", "file output"),
    ("java/io/FileOutputStream", "close", "file access", "file output"),
    ("java/lang/reflect/Method", "getName", "type inspection", "reflection"),
    ("java/lang/reflect/InvocationTargetException", "getTargetException", "type inspection", "reflection"),
])
def test_auxiliary_calls_are_not_mistaken_for_the_action(owner, method, actual, mistaken):
    effects = capabilities(owner, method)
    assert actual in effects and mistaken not in effects


def test_legacy_non_java_archive_report_is_unchanged():
    assert _archive({"archive": {"detail": "two members"}}) == ["  [Archive]   two members"]


def test_entry_point_and_program_control_are_distinct(scanner, tmp_path):
    rec = Record()
    helper = Record(OTHER)
    helper.method("copy", helper.call(*EXEC))
    body = rec.call("external/Missing", "choose")
    points, lines, detail = inspect(scanner, tmp_path, packed(rec.main(body), helper))
    assert points == 35
    assert "declared entry" in detail.lower() and "demo.Example.main" in detail
    assert "possible" in detail.lower() and "java.lang.Runtime.exec" in detail
    assert "external.Missing.choose" in " ".join(lines)
    assert "Dangerous behaviour" not in detail


def test_program_without_declared_entry_not_attributed_to_a_java_call(scanner, tmp_path):
    rec = Record()
    rec.method("getInfo", rec.call("java/lang/reflect/Method", "invoke"))
    data = packed(rec, main="", extras={"script.js": b"/* symbolic */"})
    points, lines, detail = inspect(scanner, tmp_path, data)
    assert points >= 35 and "program or script" in detail.lower()
    assert "no declared" in detail.lower() and "possible" in " ".join(lines).lower()
    assert "java.lang.reflect.Method.invoke" in " ".join(lines)


def test_direct_reflective_invocation_precedes_metadata_at_equal_reachability(scanner, tmp_path):
    rec = Record()
    body = rec.call("java/lang/Class", "forName") + rec.call("java/lang/reflect/Method", "invoke")
    points, lines, reason = inspect(scanner, tmp_path, packed(rec.main(body)))
    assert points == 35 and "java.lang.reflect.Method.invoke" in reason
    assert "Dangerous behaviour" not in " ".join(lines)


def test_connection_origin_is_defanged_and_only_its_origin_is_shown(scanner, tmp_path):
    from tests.java_records import TEXT

    rec = Record()
    cls = "java/net/URL"
    body = b"\xbb" + rec.cls(cls) + b"\x59" + rec.string("https://demo.invalid:8123/omit?unused=omit")
    body += rec.call(cls, "<init>", f"({TEXT})V", 183)
    body += rec.call(cls, "openStream", "()Ljava/io/InputStream;", 182) + b"\x57"
    points, lines, reason = inspect(scanner, tmp_path, packed(rec.main(body)))
    assert points == 35 and "hxxps://demo[.]invalid:8123" in reason
    assert "omit" not in " ".join(lines) and "https://" not in reason


def test_unknown_resource_path_identifies_read_write_and_use(scanner, tmp_path):
    from tests.test_java_paths import load, output, stream, transfer

    rec = Record()
    body = stream(rec, False) + output(rec) + transfer(rec) + load(rec)
    points, lines, detail = inspect(scanner, tmp_path, packed(rec.main(body), extras={"asset.inert": b"none"}))
    assert points == 35 and "Possible" in detail and "unknown" in detail
    assert "Dangerous behaviour" not in " ".join(lines)
    for call in ("getResourceAsStream", "FileOutputStream.write", "System.load"):
        assert call in " ".join(lines)


@pytest.mark.parametrize("owner,method", [
    ("java/lang/reflect/Array", "newInstance"),
    ("java/lang/invoke/MethodHandles", "lookup"),
])
def test_allocation_and_lookup_are_not_indirect_invocation(owner, method):
    assert "reflection" not in capabilities(owner, method)


def test_bounded_worker_snapshot_keeps_uncertainty(scanner, tmp_path, monkeypatch):
    events = []
    monkeypatch.setattr(scanner, "member_listener", lambda *args: events.append(args))
    rec = Record()
    rec.raw = lambda: sample()
    points, _, _ = inspect(scanner, tmp_path, packed(rec))
    early = next(data for event, key, data in events if event == "container" and key == "archive")
    assert points == 10 and not early.simple_java_launcher
    assert "pending" in early.reasons["java"] and "only returns" not in early.reasons["java"]


@pytest.mark.parametrize("owner,method", [
    ("java/lang/reflect/Modifier", "isStatic"),
    ("java/lang/reflect/Modifier", "isPublic"),
    ("java/lang/invoke/MethodHandles$Lookup", "lookupClass"),
    ("java/lang/invoke/MethodHandles$Lookup", "lookupModes"),
])
def test_metadata_queries_do_not_choose_a_method_to_call(owner, method):
    assert capabilities(owner, method) == {"type inspection"}


def test_metadata_cannot_cover_a_runtime_method_choice(scanner, tmp_path):
    rec = Record()
    owner = "java/lang/invoke/MethodHandles$Lookup"
    body = rec.call("java/lang/invoke/MethodHandles", "lookup") + rec.call(owner, "lookupClass")
    body += rec.call(owner, "findVirtual") + rec.call("java/lang/invoke/MethodHandle", "invokeExact")
    score, lines, reason = inspect(scanner, tmp_path, packed(rec.main(body)))
    assert score == 35 and "MethodHandle.invokeExact" in reason and "Dangerous behaviour" not in " ".join(lines)


@pytest.mark.parametrize("query", ["isDefault", "isAccessible", "getParameterCount", "isAnnotationPresent"])
def test_method_property_query_is_not_invocation(query):
    assert capabilities("java/lang/reflect/Method", query) == {"type inspection"}


def test_possible_launch_remains_visible_among_reachable_capabilities(scanner, tmp_path):
    rec = Record()
    helper = Record(OTHER)
    helper.method("copy", helper.call(*EXEC))
    calls = (("java/lang/Class", "forName"), ("javax/crypto/Cipher", "doFinal"),
             ("java/io/FileOutputStream", "write"), ("java/net/URL", "openStream"),
             ("java/lang/ClassLoader", "loadClass"), ("java/nio/file/Files", "walk"))
    body = b"".join(rec.call(*target) for target in calls)
    points, lines, _ = inspect(scanner, tmp_path, packed(rec.main(body), helper))
    assert points == 35
    assert any("Possible" in line and "start programs" in line and "java.lang.Runtime.exec" in line
               for line in lines)
    assert "Dangerous behaviour" not in " ".join(lines)


def test_member_started_but_incomplete_is_distinct_from_an_unread_class():
    from detectors.java_report import explain

    archive = {"skipped_members": 0, "deep_scanned": 2, "member_count": 2,
               "member_results": [{"scan_status": "complete"}, {"scan_status": "partial"}]}
    lines = explain({"class_count": 1, "checked": 1}, archive, False)
    assert any("1 incomplete member scan" in s and "1 of 1 classes inspected" in s for s in lines)
    assert "Java code could not" not in " ".join(lines)
