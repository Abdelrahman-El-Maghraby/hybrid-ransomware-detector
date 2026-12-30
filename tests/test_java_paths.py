"""Possible JVM resource paths in loops and helpers. All records are deliberately non-loadable."""
import io
import zipfile

import pytest

from detectors.java_analysis import read_archive
from tests.java_records import OTHER, ROOT, VALUE, Record, packed, u2
from tests.test_java_blocks import branch

_GET = ("java/lang/Class", "getResourceAsStream")
_SINK = "java/io/FileOutputStream"
_TEMP = ("java/io/File", "createTempFile")
_LOAD = ("java/lang/System", "load")
_ONE = f"({VALUE}){VALUE}"


def inspect(*records):
    data = packed(*records, extras={"asset.inert": b"empty"})
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return read_archive(z, {ROOT + ".class"})


def stream(rec, fixed=True):
    name = rec.string("/asset.inert") if fixed else b"\x2a\x03\x32"
    return name + rec.call(*_GET, _ONE) + b"\x4c"


def output(rec):
    tmp = rec.call(*_TEMP, f"(){VALUE}") + b"\x4d"
    return (tmp + b"\xbb" + rec.cls(_SINK) + b"\x59\x2c"
            + rec.call(_SINK, "<init>", f"({VALUE})V", 183) + b"\x4e")


def transfer(rec, same=True):
    setup = b"\x11\x04\x00\xbc\x08\x3a\x04"
    read = b"\x2b\x19\x04" + rec.call("java/io/InputStream", "read", "([B)I", 182) + b"\x36\x05\x15\x05"
    write = b"\x2d" + (b"\x19\x04" if same else b"\x01") + b"\x03\x15\x05"
    write += rec.call(_SINK, "write", "([BII)V", 182)
    body = read + b"\x9b" + u2(len(write) + 6) + write
    return setup + body + b"\xa7" + (-len(body)).to_bytes(2, "big", signed=True)


def load(rec, same=True):
    file = b"\x2c" if same else rec.call(*_TEMP, f"(){VALUE}")
    return (file + rec.call("java/io/File", "getAbsolutePath", f"(){VALUE}", 182)
            + rec.call(*_LOAD, f"({VALUE})V"))


@pytest.mark.parametrize("fixed", [True, False])
def test_a_path_through_a_copy_loop_is_possible_and_never_a_claim_of_execution(fixed):
    rec = Record()
    result = inspect(rec.main(stream(rec, fixed) + output(rec) + transfer(rec) + load(rec)))
    path = result["resource_paths"][0]
    assert path["source"]["target"].endswith(".getResourceAsStream")
    assert path["via"]["target"].endswith(".write")
    assert path["target"] == "java.lang.System.load"
    assert path["level"] == "possible" and path["member_identified"] is fixed
    assert not result["flows"] and not result["simple"]


@pytest.mark.parametrize("same_file,same_buffer", [(False, True), (True, False)])
def test_paths_do_not_connect_distinct_objects(same_file, same_buffer):
    rec = Record()
    code = stream(rec) + output(rec) + transfer(rec, same_buffer) + load(rec, same_file)
    result = inspect(rec.main(code))
    assert not result["resource_paths"] and not result["flows"]


def test_a_file_returned_from_a_different_class_can_be_loaded():
    rec, helper = Record(), Record(OTHER)
    helper.method("prepare", stream(helper) + output(helper) + transfer(helper) + b"\x2c\xb0", f"(){VALUE}")
    rec.main(rec.call(OTHER, "prepare", f"(){VALUE}") + b"\x4d" + load(rec))
    path = inspect(rec, helper)["resource_paths"][0]
    assert path["source"]["class"] == "logic.Worker" and path["class"] == "demo.Example"


def test_exclusive_paths_do_not_turn_a_resource_read_into_a_launch():
    rec = Record()
    code = output(rec) + branch(rec, stream(rec) + transfer(rec), load(rec))
    result = inspect(rec.main(code))
    assert not result["resource_paths"] and not result["flows"]


def test_a_cyclic_graph_with_no_way_to_the_load_does_not_hang_or_make_a_path():
    rec = Record()
    code = stream(rec) + output(rec) + transfer(rec) + b"\xa7\x00\x00" + load(rec)
    result = inspect(rec.main(code))
    assert not result["resource_paths"] and not result["flows"]


def test_a_short_exception_path_cannot_replace_an_ordinary_path_with_caller_arguments():
    from tests.java_records import sized

    rec, helper = Record(), Record(OTHER)
    body = b"\x2a\x4c" + output(helper) + transfer(helper) + load(helper) + b"\xb1"
    normal = bytes(12) + body
    code = normal + b"\x57" + body
    table = u2(0) + u2(len(normal)) + u2(len(normal)) + u2(0)
    payload = u2(0) + u2(1) + sized(code) + u2(1) + table + u2(0)
    attr = helper.text("Code") + sized(payload)
    desc = f"({VALUE})V"
    helper.methods.append(u2(9) + helper.text("consume") + helper.text(desc) + u2(1) + attr)
    rec.main(stream(rec) + b"\x2b" + rec.call(OTHER, "consume", desc))
    result = inspect(rec, helper)
    path = result["resource_paths"][0]
    assert path["source"]["class"] == "demo.Example"
    assert path["class"] == "logic.Worker" and path["member_identified"]


@pytest.mark.parametrize("inspect_url", [True, False])
def test_resource_url_inspection_preserves_its_origin_but_unknown_calls_do_not(inspect_url):
    rec = Record()
    code = b"\x2a\x03\x32" + rec.call("java/lang/ClassLoader", "getResource", _ONE)
    observer = "java/net/URL" if inspect_url else "external/Unknown"
    code += b"\x59" + rec.call(observer, "toExternalForm", "()Ljava/lang/String;", 182) + b"\x57"
    code += rec.call("java/net/URL", "openStream", f"(){VALUE}", 182) + b"\x4c"
    result = inspect(rec.main(code + output(rec) + transfer(rec) + load(rec)))
    assert not result["flows"]
    assert bool(result["resource_paths"]) is inspect_url
    if inspect_url:
        path = result["resource_paths"][0]
        assert not path["member_identified"] and path["level"] == "possible"
        assert path["source"]["target"] == "java.lang.ClassLoader.getResource"
