"""Inert, deliberately non-loadable JVM records. No files, network or processes are used."""
import io
import json
import zipfile

import pytest

from detectors.java_analysis import read_archive
from tests.java_records import CIPHER, EXEC, LOAD, MOVE, OTHER, TEXT, URL, VALUE, WALK, WRITE, Record, packed
from tests.test_java_arguments import review

ONE = f"({VALUE}){VALUE}"
TWO = f"({VALUE}{VALUE}){VALUE}"
POP = b"\x57"
COPY = ("java/nio/file/Files", "copy")
TEMP = ("java/nio/file/Files", "createTempFile")
INPUT = ("java/nio/file/Files", "readAllBytes")
RESOURCE = ("java/lang/Class", "getResourceAsStream")
LIB = ("java/lang/System", "load")
NETWORK = "download and launch"
DECRYPT = "decoded code loading"
WALKED = "bulk encryption"
SHELL = "hidden shell"
STARTUP = "persistence"
BUNDLED = "embedded launch"


def location(rec, name="one.inert"):
    return rec.string(name) + rec.call("java/nio/file/Path", "of", f"({TEXT}){VALUE}")


def source(rec):
    return rec.string("https://example.invalid/unused") + rec.call(*URL, ONE)


def fact(report, kind):
    return next(f for f in report["flows"] if f["kind"] == kind)


def levels(report):
    """Every connection with its level. java_reach adds those that it calls possible: it knows no order of events
    and takes the more telling value where branches meet, so that a harmless one hides nothing."""
    return {f["kind"]: f["level"] for f in report["flows"]}


def test_same_file_is_written_and_started_and_the_source_is_named():
    rec = Record()
    code = source(rec) + location(rec) + rec.call(*COPY, TWO) + POP
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code))
    chain = fact(result, NETWORK)
    assert chain["class"] == "demo.Example" and chain["target"] == "java.lang.Runtime.exec"
    assert chain["level"] == "reachable" and chain["source"]["target"] == "java.net.URL.openStream"
    assert chain["via"]["target"] == "java.nio.file.Files.copy"
    assert "one.inert" not in json.dumps(chain)


@pytest.mark.parametrize("variant", ["other path", "other bytes", "other order", "overwritten", "different branch"])
def test_unrelated_sources_or_actions_do_not_make_a_proven_chain(variant):
    rec = Record()
    write = source(rec) + location(rec) + rec.call(*COPY, TWO) + POP
    start = rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    if variant == "other path":
        start = rec.string("two.inert") + rec.call(*EXEC, ONE) + POP
    if variant == "other bytes":
        write = source(rec) + POP + rec.string("different") + location(rec) + rec.call(*COPY, TWO) + POP
    if variant == "overwritten":
        write += location(rec) + rec.string("different") + rec.call(*WRITE, TWO) + POP
    if variant == "other order":
        write, start = start, write
    if variant == "different branch":
        from tests.test_java_blocks import branch

        write, start = branch(rec, write, start), b""
    result = review(rec.main(write + start))
    assert NETWORK in result["references"]
    assert levels(result) == ({} if variant.startswith("other ") and variant != "other order" else {NETWORK: "possible"})


def test_file_identity_is_retained_across_locals_and_helpers():
    rec, child = Record(), Record(OTHER)
    code = rec.call(*TEMP, f"(){VALUE}") + b"\x4c" + source(rec) + b"\x2b"
    code += rec.call(OTHER, "save", f"({VALUE}{VALUE})V")
    code += b"\x2b" + rec.call("java/nio/file/Path", "toString", f"(){TEXT}", 185)
    code += rec.call(*EXEC, ONE) + POP
    child.method("save", b"\x2a\x2b" + child.call(*COPY, TWO) + POP, f"({VALUE}{VALUE})V")
    chain = fact(review(rec.main(code), child), NETWORK)
    assert chain["via"]["class"] == "logic.Worker" and chain["method"] == "main"


@pytest.mark.parametrize("same", [True, False])
def test_two_different_temp_files_are_not_one_output(same):
    rec = Record()
    fresh = rec.call(*TEMP, f"(){VALUE}")
    code = fresh + b"\x4c" + source(rec) + b"\x2b" + rec.call(*COPY, TWO) + POP
    code += (b"\x2b" if same else fresh) + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code))
    assert (NETWORK in {f["kind"] for f in result["flows"]}) is same


def cipher(rec, mode):
    owner = "javax/crypto/Cipher"
    return (rec.call(owner, "getInstance", f"(){VALUE}") + b"\x59" + bytes([mode + 3])
            + rec.call(owner, "init", "(I)V", 182))


@pytest.mark.parametrize("mode,linked,confirm", [(2, True, True), (1, True, False), (2, False, False)])
def test_cipher_output_reaches_the_loader(mode, linked, confirm):
    rec = Record()
    code = cipher(rec, mode) + rec.string("inert") + rec.call(*CIPHER, ONE, 182)
    if not linked:
        code += POP + rec.string("unrelated")
    result = review(rec.main(code + rec.call(*LOAD, ONE) + POP))
    assert (DECRYPT in {f["kind"] for f in result["flows"]}) is confirm


def test_a_decoder_alone_is_not_a_code_loader():
    rec = Record()
    code = rec.string("empty") + rec.call("java/util/Base64$Decoder", "decode", ONE) + POP
    assert not review(rec.main(code))["flows"]


@pytest.mark.parametrize("end,same", [("move", True), ("delete", True), ("delete", False)])
def test_collection_output_and_change_refer_to_the_same_item(end, same):
    rec = Record()
    code = location(rec) + rec.call(*WALK, ONE)
    code += rec.call("java/util/Iterator", "next", f"(){VALUE}", 185) + b"\x4c"
    code += location(rec, "out.inert") + cipher(rec, 1)
    code += b"\x2b" + rec.call(*INPUT, ONE) + rec.call(*CIPHER, ONE, 182) + rec.call(*WRITE, TWO) + POP
    last = b"\x2b" if same else location(rec, "other.inert")
    last += (location(rec, "next.inert") + rec.call(*MOVE, TWO) if end == "move"
             else rec.call("java/nio/file/Files", "delete", ONE))
    result = review(rec.main(code + last + POP))
    assert (WALKED in {f["kind"] for f in result["flows"]}) is same


@pytest.mark.parametrize("command,found", [
    ("powershell -EncodedCommand <empty>", True),
    ("pwsh -WindowStyle Hidden <empty>", True),
    ("preview -WindowStyle Hidden", False),
    ("powershell -Version", False),
])
def test_shell_and_concealment_option_are_both_required(command, found):
    rec = Record()
    code = rec.string(command) + rec.call(*EXEC, ONE) + POP
    report = review(rec.main(code))
    assert (SHELL in {f["kind"] for f in report["flows"]}) is found
    assert "<empty>" not in json.dumps(report)


@pytest.mark.parametrize("same", [True, False])
def test_startup_location_must_be_the_written_path(same):
    rec = Record()
    code = location(rec, "inert:/autostart/demo.inert")
    if not same:
        code += POP + location(rec)
    report = review(rec.main(code + rec.string("placeholder") + rec.call(*WRITE, TWO) + POP))
    assert (STARTUP in {f["kind"] for f in report["flows"]}) is same


@pytest.mark.parametrize("target", [EXEC, LIB])
def test_packaged_stream_is_copied_and_its_file_used(target):
    rec = Record()
    code = rec.string("/asset.inert") + rec.call(*RESOURCE, ONE)
    code += location(rec) + rec.call(*COPY, TWO) + POP + rec.string("one.inert")
    code += rec.call(*target, ONE) + POP
    rec.main(code)
    with zipfile.ZipFile(io.BytesIO(packed(rec, extras={"asset.inert": b"empty"}))) as z:
        report = read_archive(z, {rec.name + ".class"})
    chain = fact(report, BUNDLED)
    assert chain["source"]["target"].endswith("getResourceAsStream")


def test_a_method_that_nobody_calls_makes_only_a_possible_chain():
    root, child = Record(), Record(OTHER)
    root.main(source(root) + location(root) + root.call(*COPY, TWO) + POP)
    child.method("unused", child.string("one.inert") + child.call(*EXEC, ONE) + POP)
    result = review(root, child)
    assert NETWORK in result["references"] and levels(result) == {NETWORK: "possible"}


def test_a_classpath_resource_outside_the_archive_is_not_a_proven_embedded_launch():
    rec = Record()
    code = rec.string("/asset.inert") + rec.call(*RESOURCE, ONE)
    code += location(rec) + rec.call(*COPY, TWO) + POP + rec.string("one.inert")
    report = review(rec.main(code + rec.call(*EXEC, ONE) + POP))
    assert BUNDLED not in {f["kind"] for f in report["flows"]}


def test_decode_and_load_must_share_the_byte_sequence():
    rec = Record()
    code = rec.string("empty") + rec.call("java/util/Base64$Decoder", "decode", ONE)
    code += rec.call(*LOAD, ONE) + POP
    chain = fact(review(rec.main(code)), DECRYPT)
    assert chain["source"]["target"].endswith(".decode")


def test_stream_output_and_an_aliased_process_command():
    rec = Record()
    sink = "java/io/FileOutputStream"
    code = b"\xbb" + rec.cls(sink) + b"\x59" + rec.string("demo.inert")
    code += rec.call(sink, "<init>", f"({TEXT})V", 183) + b"\x4c\x2b"
    code += source(rec) + rec.call("java/io/InputStream", "readAllBytes", f"(){VALUE}", 182)
    code += rec.call(sink, "write", f"({VALUE})V", 182)
    code += rec.string("demo.inert") + rec.call(*EXEC, ONE) + POP
    assert fact(review(rec.main(code)), NETWORK)["via"]["target"] == "java.io.FileOutputStream.write"


def test_client_sends_are_not_proof_of_received_content():
    rec = Record()
    code = rec.string("dummy") + rec.call("java/net/DatagramSocket", "send", ONE)
    code += location(rec) + rec.call(*COPY, TWO) + POP
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    assert not review(rec.main(code))["flows"]


@pytest.mark.parametrize("address,network", [
    ("file:/example.inert", False), ("https://host.invalid/empty", True),
    ("jar:file:/demo.inert!/content", False), ("unknown", False),
])
def test_url_stream_is_not_always_a_network_source(address, network):
    rec = Record()
    code = rec.string(address) + rec.call(*URL, ONE)
    code += location(rec) + rec.call(*COPY, TWO) + POP
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code))
    assert (NETWORK in {f["kind"] for f in result["flows"]}) is network


@pytest.mark.parametrize("overwrite", [True, False])
def test_renaming_a_file_transfers_or_replaces_the_origin(overwrite):
    rec = Record()
    code = source(rec) + location(rec) + rec.call(*COPY, TWO) + POP
    first, last = ("new.inert", "one.inert") if overwrite else ("one.inert", "new.inert")
    code += location(rec, first) + location(rec, last) + rec.call(*MOVE, TWO) + POP
    code += rec.string(last) + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code))
    assert levels(result) == {NETWORK: "possible" if overwrite else "reachable"}


def test_a_launcher_string_built_from_opaque_input_does_not_prove_a_transfer():
    rec = Record()
    code = source(rec) + location(rec) + rec.call(*COPY, TWO) + POP
    code += b"\x2a\x03\x32" + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code))
    assert result["arguments"]["process"]["unknown"] == 1
    assert not result["flows"]


def test_constructor_name_is_not_the_code_passed_to_a_loader():
    rec = Record()
    code = rec.string("empty") + rec.call("java/util/Base64$Decoder", "decode", ONE)
    code += rec.string("other bytes") + rec.call(*LOAD, f"({TEXT}[B){VALUE}") + POP
    result = review(rec.main(code))
    assert not result["flows"]


def test_resolved_url_connection_can_be_read_in_a_different_method():
    rec, child = Record(), Record(OTHER)
    child.method("source", source(child) + b"\xb0", f"(){VALUE}")
    code = rec.call(OTHER, "source", f"(){VALUE}")
    code += location(rec) + rec.call(*COPY, TWO) + POP
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    assert fact(review(rec.main(code), child), NETWORK)["source"]["class"] == "logic.Worker"


def test_an_embedded_resource_can_reach_a_reader_and_script_engine():
    rec = Record()
    reader = "java/io/InputStreamReader"
    code = b"\xbb" + rec.cls(reader) + b"\x59"
    code += rec.string("/asset.inert") + rec.call(*RESOURCE, ONE)
    code += rec.call(reader, "<init>", f"({VALUE})V", 183)
    code += rec.call("javax/script/ScriptEngine", "eval", ONE) + POP
    rec.main(code)
    with zipfile.ZipFile(io.BytesIO(packed(rec, extras={"asset.inert": b"empty"}))) as z:
        report = read_archive(z, {rec.name + ".class"})
    assert fact(report, BUNDLED)["target"] == "javax.script.ScriptEngine.eval"


def test_plain_resource_extraction_is_not_launch():
    rec = Record()
    code = rec.string("/asset.inert") + rec.call(*RESOURCE, ONE)
    code += location(rec) + rec.call(*COPY, TWO) + POP
    code += rec.string("second.inert") + rec.call(*LIB, ONE) + POP
    rec.main(code)
    with zipfile.ZipFile(io.BytesIO(packed(rec, extras={"asset.inert": b"empty"}))) as z:
        report = read_archive(z, {rec.name + ".class"})
    assert not report["flows"]


def test_copied_bytes_retained_as_a_disguise_do_not_hide_a_later_launch():
    rec = Record()
    code = source(rec) + location(rec) + rec.call(*COPY, TWO) + POP
    code += (location(rec, "second.inert") + rec.string("extra") + rec.call(*WRITE, TWO) + POP) * 3
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    assert fact(review(rec.main(code)), NETWORK)["target"].endswith(".exec")


@pytest.mark.parametrize("interface", [True, False])
def test_unique_package_implementation_can_receive_the_source(interface):
    rec = Record()
    helper = (Record(OTHER, interfaces=("demo/Port",)) if interface
              else Record(OTHER, parent="demo/Port"))
    helper.method("save", b"\x2b\x2c" + helper.call(*COPY, TWO) + POP, f"({VALUE}{VALUE})V", flags=1)
    code = b"\x01" + source(rec) + location(rec)
    code += rec.call("demo/Port", "save", f"({VALUE}{VALUE})V", 185 if interface else 182)
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code), helper)
    assert fact(result, NETWORK)["via"]["class"] == "logic.Worker"


def test_conflicting_implementations_do_not_confirm_an_unconditional_link():
    rec = Record()
    helper = Record(OTHER, interfaces=("demo/Port",))
    other = Record("demo/Other", interfaces=("demo/Port",))
    helper.method("save", b"\x2b\x2c" + helper.call(*COPY, TWO) + POP, f"({VALUE}{VALUE})V", flags=1)
    other.method("save", b"", f"({VALUE}{VALUE})V", flags=1)
    code = b"\x01" + source(rec) + location(rec)
    code += rec.call("demo/Port", "save", f"({VALUE}{VALUE})V", 185)
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    result = review(rec.main(code), helper, other)
    assert "process" in result["reachable"] and not result["flows"]


@pytest.mark.parametrize("size", [8, 1024])
def test_a_byte_buffer_passed_to_an_unknown_writer_cannot_confirm_the_original_contents(size):
    rec = Record()
    code = b"\x11" + size.to_bytes(2, "big") + b"\xbc\x08\x4c"
    code += source(rec) + b"\x2b" + rec.call("java/io/InputStream", "read", "([B)I", 182) + POP
    code += b"\x2b" + rec.call("external/Processor", "replace", "([B)V")
    code += location(rec) + b"\x2b" + rec.call(*WRITE, TWO) + POP
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    report = review(rec.main(code))
    assert report["unresolved"] and levels(report) == {NETWORK: "possible"}


def test_malformed_network_origin_never_proves_download():
    rec = Record()
    code = rec.string("https://[") + rec.call(*URL, ONE)
    code += location(rec) + rec.call(*COPY, TWO) + POP
    code += rec.string("one.inert") + rec.call(*EXEC, ONE) + POP
    assert not review(rec.main(code))["flows"]


def test_a_decoded_array_can_change_before_the_loader_reads_it():
    rec = Record()
    code = rec.string("empty") + rec.call("java/util/Base64$Decoder", "decode", ONE)
    code += b"\x59" + rec.call("external/Processor", "replace", "([B)V")
    result = review(rec.main(code + rec.call(*LOAD, ONE) + POP))
    assert result["unresolved"] and levels(result) == {DECRYPT: "possible"}


@pytest.mark.parametrize("budget", [{"steps": 4000}, {"memory": 2 << 20}])
def test_repeated_calls_with_unchanged_inputs_fit_the_same_bounded_walk(budget):
    from detectors.java_analysis import Limits

    rec = Record()
    rec.method("leaf", bytes(40) + rec.string("demo.inert") + b"\xb0", f"(){TEXT}")
    rec.method("middle", (rec.call(rec.name, "leaf", f"(){TEXT}") + POP) * 12)
    rec.main(rec.call(rec.name, "middle") * 28 + rec.string("demo.inert") + rec.call(*EXEC, ONE) + POP)
    with zipfile.ZipFile(io.BytesIO(packed(rec))) as z:
        report = read_archive(z, {rec.name + ".class"}, limits=Limits(**budget))
    assert report["values_complete"], report["stop"]
    assert report["actions"][0]["value"] == "demo.inert"


def test_inputs_are_not_shared_across_different_calls_to_one_helper():
    rec = Record()
    desc = f"({TEXT})V"
    rec.method("lookup", b"\x2a" + rec.call(*EXEC, ONE) + POP, desc)
    same = rec.string("first.inert") + rec.call(rec.name, "lookup", desc)
    other = rec.string("other.inert") + rec.call(rec.name, "lookup", desc)
    result = review(rec.main(same * 10 + other))
    assert result["arguments"]["process"] == {"constant": 0, "unknown": 1}


def test_repeating_a_call_after_a_file_write_reconsiders_the_file():
    rec = Record()
    rec.method("inspect", rec.string("demo.inert") + rec.call(*EXEC, ONE) + POP)
    visit = rec.call(rec.name, "inspect")
    copy = source(rec) + rec.string("demo.inert") + rec.call(*COPY, TWO) + POP
    result = review(rec.main(visit + visit + copy + visit))
    assert result["flows"][0]["kind"] == NETWORK


def test_recursive_helper_reuse_respects_the_recursion_boundary():
    from detectors.java_analysis import Limits

    rec = Record()
    nested = rec.call(rec.name, "revisit")
    rec.method("revisit", nested + bytes(60) + rec.string("demo.inert") + rec.call(*EXEC, ONE) + POP)
    rec.main(nested * 32 + rec.string("other.inert") + rec.call(*EXEC, ONE) + POP)
    with zipfile.ZipFile(io.BytesIO(packed(rec))) as z:
        report = read_archive(z, {rec.name + ".class"}, limits=Limits(steps=2000))
    assert report["values_complete"], report["stop"]
    assert report["actions"][0]["value"] == "demo.inert"


def test_reuse_only_instruction_layout_when_arguments_change():
    from detectors.java_analysis import Limits

    rec = Record()
    desc = f"({TEXT})V"
    rec.method("lookup", bytes(100) + b"\x2a" + rec.call(*EXEC, ONE) + POP, desc)
    calls = [rec.string(f"item{i}.inert") + rec.call(rec.name, "lookup", desc) for i in range(20)]
    rec.main(b"".join(calls) + rec.string("first.inert") + rec.call(*EXEC, ONE) + POP)
    with zipfile.ZipFile(io.BytesIO(packed(rec))) as z:
        # One third is kept for the search of java_reach, and what costs more than 2,000 is begun twice.
        report = read_archive(z, {rec.name + ".class"}, limits=Limits(steps=8000))
    assert report["values_complete"], report["stop"]
    assert report["arguments"]["process"] == {"constant": 1, "unknown": 1}


def test_finished_frames_do_not_accumulate_when_each_call_gets_a_fresh_object():
    from detectors.java_analysis import Limits

    rec = Record()
    rec.method("consume", rec.call("external/Description", "observe"), f"({VALUE})V")
    new = b"\xbb" + rec.cls("external/Description") + rec.call(rec.name, "consume", f"({VALUE})V")
    rec.main(new * 300 + rec.string("last.inert") + rec.call(*EXEC, ONE) + POP)
    with zipfile.ZipFile(io.BytesIO(packed(rec))) as z:
        report = read_archive(z, {rec.name + ".class"}, limits=Limits(memory=2 << 20))
    assert report["values_complete"], report["stop"]
    assert report["actions"][0]["value"] == "last.inert"


def test_identical_calls_from_unrelated_parents_share_their_work():
    from detectors.java_analysis import Limits

    rec = Record()
    rec.method("leaf", bytes(220) + b"\x01\xb0", f"(){TEXT}")
    calls = []
    for i in range(20):
        name = f"parent{i}"
        rec.method(name, rec.call(rec.name, "leaf", f"(){TEXT}") + POP)
        calls.append(rec.call(rec.name, name))
    rec.main(b"".join(calls) + rec.string("unrelated.inert") + rec.call(*EXEC, ONE) + POP)
    with zipfile.ZipFile(io.BytesIO(packed(rec))) as z:
        report = read_archive(z, {rec.name + ".class"}, limits=Limits(steps=2000))
    assert report["values_complete"], report["stop"]


def test_recursion_guard_matters_when_the_same_helper_can_call_back_into_an_ancestor():
    rec = Record()
    desc = f"(){TEXT}"
    inner = rec.call(rec.name, "inner", desc)
    first = rec.call(rec.name, "first", desc)
    other = rec.call(rec.name, "other", desc)
    rec.method("inner", first + b"\xb0", desc)
    rec.method("first", inner + POP + rec.string("observed.inert") + b"\xb0", desc)
    rec.method("other", inner + b"\xb0", desc)
    rec.main(first + POP + other + rec.call(*EXEC, ONE) + POP)
    report = review(rec)
    assert report["actions"][0]["value"] == "observed.inert"
