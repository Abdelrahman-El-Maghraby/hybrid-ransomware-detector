"""CR-112. Code that a Java package takes from the network, and names of Java classes that it hides.

Infected plug-ins declare no start and save no file: the program that they extend calls them, and a class
loader reads the next stage straight from an address. The class records are symbolic, their operands do not
fit a real stack, the only host is reserved, and nothing is ever given to a Java runtime.
"""
import base64
import struct
from time import monotonic

import pytest

import RansomwareScanner as RS
from detectors import java_analysis, java_strings, java_values
from detectors.java_flow import Value
from detectors.java_limits import Budget, Limits
from tests.java_records import LOAD, TEXT, URL, VALUE, Record, packed
from tests.test_java_library import scan
from tests.test_scanner_integration import _config

ADDRESS = "https://example.invalid/part"
LOADER = "java/net/URLClassLoader"
_ONE = f"({VALUE}){VALUE}"
_BUILDER = "java/lang/StringBuilder"


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("remote")))


def number(n):
    return b"\x11" + struct.pack(">h", n)


def new(r, owner, *args, desc):
    return b"\xbb" + r.cls(owner) + b"\x59" + b"".join(args) + r.call(owner, "<init>", desc, 183)


def objects(r, *items, of="java/lang/Object"):
    stored = b"".join(b"\x59" + number(i) + item + b"\x53" for i, item in enumerate(items))
    return number(len(items)) + b"\xbd" + r.cls(of) + stored


def address(r, text=ADDRESS):
    return new(r, "java/net/URL", r.string(text), desc=f"({TEXT})V")


def places(r, *items):
    return objects(r, *(items or [address(r)]), of="java/net/URL")


def from_bytes(r, text):
    stored = b"".join(b"\x59" + number(i) + number(c) + b"\x54" for i, c in enumerate(text.encode()))
    return new(r, "java/lang/String", number(len(text)) + b"\xbc\x08" + stored, desc="([B)V")


def wide_bytes(r, text):
    """Java keeps the last eight bits of a number that goes into an array of bytes."""
    stored = b"".join(b"\x59" + number(i) + number(c - 256) + b"\x54" for i, c in enumerate(text.encode()))
    return new(r, "java/lang/String", number(len(text)) + b"\xbc\x08" + stored, desc="([B)V")


def other_separators(r, text):
    turn = r.call("java/lang/String", "replace", f"(CC){TEXT}", 182)
    return from_bytes(r, text.replace(".", "/")) + number(47) + number(46) + turn


def from_characters(r, text):
    stored = b"".join(b"\x59" + number(i) + number(ord(c)) + b"\x55" for i, c in enumerate(text))
    return number(len(text)) + b"\xbc\x05" + stored + r.call("java/lang/String", "valueOf", f"([C){TEXT}")


def _built(r, parts):
    append = r.call(_BUILDER, "append", f"(C)L{_BUILDER};", 182)
    return new(r, _BUILDER, desc="()V") + b"".join(p + append for p in parts) + r.call(_BUILDER, "toString", f"(){TEXT}", 182)


def _joined(r, *texts):
    append = r.call(_BUILDER, "append", f"({TEXT})L{_BUILDER};", 182)
    return new(r, _BUILDER, desc="()V") + b"".join(r.string(t) + append for t in texts) + r.call(
        _BUILDER, "toString", f"(){TEXT}", 182)


def one_by_one(r, text):
    return _built(r, [number(ord(c)) for c in text])


def mixed(r, text):
    return _built(r, [number(ord(c) ^ 77) + number(77) + b"\x82\x92" for c in text])


def shifted(r, text):
    return _built(r, [number(ord(c) + 900) + number(900) + b"\x64\x92" for c in text])


def coded(r, text):
    decoder = r.call("java/util/Base64", "getDecoder", "()Ljava/util/Base64$Decoder;")
    decode = r.call("java/util/Base64$Decoder", "decode", f"({TEXT})[B", 182)
    return new(r, "java/lang/String", decoder + r.string(base64.b64encode(text.encode()).decode()) + decode, desc="([B)V")


def backwards(r, text):
    turn = r.call(_BUILDER, "reverse", f"()L{_BUILDER};", 182) + r.call(_BUILDER, "toString", f"(){TEXT}", 182)
    return new(r, _BUILDER, r.string(text[::-1]), desc=f"({TEXT})V") + turn


def filled(r, text):
    fill = r.string("#") + r.string("") + r.call(
        "java/lang/String", "replace", f"(Ljava/lang/CharSequence;Ljava/lang/CharSequence;){TEXT}", 182)
    return r.string("#".join(text)) + fill


def cut(r, text):
    return _joined(r, text[:-4], "", text[-4:])


def added(r, text):
    return r.string(text[:-4]) + r.string(text[-4:]) + r.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182)


def inside(r, text):
    return r.string(f"ab{text}cd") + number(2) + number(len(text) + 2) + r.call(
        "java/lang/String", "substring", f"(II){TEXT}", 182)


HIDDEN = (from_bytes, wide_bytes, other_separators, from_characters, one_by_one, mixed, shifted, coded,
          backwards, filled, cut, added, inside)


def asked(r, name):
    return name + r.call("java/lang/Class", "forName", f"({TEXT})Ljava/lang/Class;")


def reflected(r, name, *args):
    """The class `name`, its constructor, and a call with an array of arguments."""
    constructor = r.call("java/lang/Class", "getConstructor", "([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;", 182)
    make = r.call("java/lang/reflect/Constructor", "newInstance", f"([{VALUE}){VALUE}", 182)
    return asked(r, name) + objects(r, r.string("type"), of="java/lang/Class") + constructor + objects(r, *args) + make


def member(r, owner, name, named=True):
    """The method `name` of a class that is asked for by name, or that the code holds as a constant."""
    find = r.call("java/lang/Class", "getDeclaredMethod", f"({TEXT}[Ljava/lang/Class;)Ljava/lang/reflect/Method;", 182)
    known = asked(r, r.string(owner)) if named else b"\x13" + r.cls(owner)
    return known + name + objects(r, r.string("type"), of="java/lang/Class") + find


def invoked(r, method, *args, on=b"\x01"):
    return method + on + objects(r, *args) + r.call(
        "java/lang/reflect/Method", "invoke", f"({VALUE}[{VALUE}){VALUE}", 182)


def stream(r, place=None):
    return (place or address(r)) + r.call(*URL, "()Ljava/io/InputStream;", 182)


def read(r, source):
    return source + r.call("java/io/InputStream", "readAllBytes", "()[B", 182)


def line(r):
    """A line of text that the package reads from the network."""
    reader = new(r, "java/io/InputStreamReader", stream(r), desc=f"({VALUE})V")
    return new(r, "java/io/BufferedReader", reader, desc=f"({VALUE})V") + r.call(
        "java/io/BufferedReader", "readLine", f"(){TEXT}", 182)


def scanned(r):
    end = r.call("java/util/Scanner", "useDelimiter", f"({TEXT})Ljava/util/Scanner;", 182)
    return (new(r, "java/util/Scanner", stream(r), desc=f"({VALUE})V") + r.string("end") + end
            + r.call("java/util/Scanner", "next", f"(){TEXT}", 182))


def fetched(r):
    """The address of the next stage is itself text from the network, in Base64."""
    decoder = r.call("java/util/Base64", "getDecoder", "()Ljava/util/Base64$Decoder;")
    decode = r.call("java/util/Base64$Decoder", "decode", f"({TEXT})[B", 182)
    text = new(r, "java/lang/String", decoder + line(r) + decode, desc="([B)V")
    return new(r, "java/net/URL", text, desc=f"({TEXT})V")


def longer(r):
    """The address of a host, and a path that the network names."""
    path = scanned(r) + r.call("java/lang/String", "trim", f"(){TEXT}", 182)
    joined = r.string("https://example.invalid/") + path + r.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182)
    return joined + r.call("java/net/URI", "create", f"({TEXT})Ljava/net/URI;") + r.call(
        "java/net/URI", "toURL", "()Ljava/net/URL;", 182)


def downloaded(r):
    """A download that the package saves as part.inert, and the path of that file."""
    path = r.string("part.inert") + r.call("java/nio/file/Path", "of", f"({TEXT})Ljava/nio/file/Path;")
    copy = r.call("java/nio/file/Files", "copy", f"({VALUE}{VALUE}){VALUE}")
    return stream(r) + path + copy + b"\x57", path


def loaded(r):
    save, path = downloaded(r)
    as_url = (path + r.call("java/nio/file/Path", "toUri", "()Ljava/net/URI;", 185)
              + r.call("java/net/URI", "toURL", "()Ljava/net/URL;", 182))
    return save + new(r, LOADER, places(r, as_url), desc="([Ljava/net/URL;)V")


def started(r):
    save, _ = downloaded(r)
    return save + invoked(r, member(r, "java.lang.Runtime", r.string("exec")), r.string("part.inert"))


def started_with_words(r):
    save, _ = downloaded(r)
    words = objects(r, r.string("part.inert"), r.string("-x"), of="java/lang/String")
    return save + b"\x01" + words + r.call("java/lang/Runtime", "exec", f"([{TEXT})Ljava/lang/Process;", 182)


REMOTE = {
    "bytes to a class": lambda r: read(r, stream(r)) + r.call(*LOAD, _ONE),
    "a script": lambda r: b"\x01" + new(r, "java/io/InputStreamReader", stream(r), desc=f"({VALUE})V") + r.call(
        "javax/script/ScriptEngine", "eval", f"(Ljava/io/Reader;){VALUE}", 185),
    "from an address that the network names": lambda r: new(r, LOADER, places(r, fetched(r)), desc="([Ljava/net/URL;)V"),
    "bytes from a path that the network names": lambda r: read(r, stream(r, longer(r))) + r.call(*LOAD, _ONE),
    "an address spelled in bytes": lambda r: new(r, LOADER, places(r, new(
        r, "java/net/URL", from_bytes(r, ADDRESS + "/of" * 20), desc=f"({TEXT})V")), desc="([Ljava/net/URL;)V"),
    "a port that nobody knows": lambda r: new(r, LOADER, places(r, new(
        r, "java/net/URL", r.string("http"), r.string("example.invalid"), r.call("demo/Other", "port", "()I"),
        r.string("/part"), desc=f"({TEXT}{TEXT}I{TEXT})V")), desc="([Ljava/net/URL;)V"),
    "a loader for an address": lambda r: new(r, LOADER, places(r), desc="([Ljava/net/URL;)V"),
    "behind a local place": lambda r: new(r, LOADER, places(r, address(r, "file:/part.jar"), address(r)), desc="([Ljava/net/URL;)V"),
    "with a parent": lambda r: new(r, LOADER, places(r), b"\x01", desc="([Ljava/net/URL;Ljava/lang/ClassLoader;)V"),
    "made by a method": lambda r: places(r) + r.call(LOADER, "newInstance", f"([Ljava/net/URL;)L{LOADER};"),
    "an address in four parts": lambda r: new(r, LOADER, places(r, new(
        r, "java/net/URL", r.string("http"), r.string("example.invalid"), number(8080), r.string("/part"),
        desc=f"({TEXT}{TEXT}I{TEXT})V")), desc="([Ljava/net/URL;)V"),
    "an address in three parts": lambda r: new(r, LOADER, places(r, new(
        r, "java/net/URL", r.string("ftp"), r.string("example.invalid"), r.string("/part"),
        desc=f"({TEXT}{TEXT}{TEXT})V")), desc="([Ljava/net/URL;)V"),
    "by the name of the loader": lambda r: reflected(r, r.string("java.net.URLClassLoader"), places(r)),
    "by the name of its method": lambda r: invoked(
        r, member(r, "java.net.URLClassLoader", r.string("newInstance")), places(r)),
    "bytes by the method of a class that the code names": lambda r: invoked(r, member(
        r, "java/lang/ClassLoader", r.string("defineClass"), named=False), read(r, stream(r))),
    "bytes by the name of the stream": lambda r: read(r, invoked(
        r, member(r, "java.net.URL", r.string("openStream")), on=address(r))) + r.call(*LOAD, _ONE),
    "bytes by the name of the method": lambda r: invoked(
        r, member(r, "java.lang.ClassLoader", r.string("defineClass")), r.string("Part"), read(r, stream(r)), r.string("0")),
}


def flows(make, name="<clinit>"):
    record = Record("demo/Plugin")
    record.method(name, make(record) + b"\x57", flags=8)
    return packed(record, main="")


def kinds(result):
    return {flow["kind"]: flow["level"] for flow in result["scan_results"]["archive"]["java"]["flows"]}


@pytest.mark.parametrize("shape", REMOTE)
def test_code_that_a_loader_takes_from_the_network(scanner, tmp_path, shape):
    result, points = scan(scanner, tmp_path / "plugin.jar", flows(REMOTE[shape]))
    assert kinds(result) == {"downloaded code loading": "reachable"} and points == {"java_connected_actions": 35}
    assert "class loader" in result["score_breakdown"]["contributions"][0]["detail"]


@pytest.mark.parametrize("make", [loaded, started, started_with_words])
def test_a_saved_file_that_a_loader_reads_or_a_call_by_name_starts(scanner, tmp_path, make):
    assert kinds(scan(scanner, tmp_path / "plugin.jar", flows(make))[0]) == {"download and launch": "reachable"}


@pytest.mark.parametrize("hide", HIDDEN, ids=lambda f: f.__name__)
@pytest.mark.parametrize("name", ["java.net.URLClassLoader", "java.lang.Runtime"])
def test_a_hidden_name_of_a_java_class(scanner, tmp_path, hide, name):
    result, points = scan(scanner, tmp_path / "plugin.jar", flows(lambda r: asked(r, hide(r, name))))
    assert kinds(result) == {"hidden Java name": "reachable"} and points == {"java_connected_actions": 35}


def test_the_parts_of_a_text_that_the_compiler_leaves_to_java():
    def made(template, *args, fixed=()):
        value = java_values._concat(java_values.Recipe("", template, fixed), [Value(a) for a in args], Budget(Limits(), monotonic))
        return value.text, value.hidden
    assert made("java.lang.Run\x01", "time") == ("java.lang.Runtime", True)
    assert made("java.lang.Run\x01time", "") == ("java.lang.Runtime", True)
    assert made("java.lang.Run\x02", fixed=("time",)) == ("java.lang.Runtime", True)
    assert made("java.time.\x01", "LocalDate") == ("java.time.LocalDate", False)
    assert made("java.lang.\x01", None) == (None, False)
    assert made("\x01\x01", "a" * 512, ".b" * 256) == ("a" * 512 + ".b" * 256, False)
    assert made("\x01\x01", "a" * 512, ".b" * 257) == (None, False)


def test_a_part_of_a_text_ends_where_java_ends():
    def part(*numbers):
        target = ("java/lang/String", "substring", "(I)" if len(numbers) == 1 else "(II)")
        value = java_strings.text_call(target, Value("abcdef"), [Value(number=n) for n in numbers], Budget(Limits(), monotonic))
        return value and value.text
    assert [part(2), part(2, 4), part(-2), part(1, -1), part(None)] == ["cdef", "cd", None, None, None]


def test_a_method_of_the_package_that_makes_a_hidden_name(scanner, tmp_path):
    """The second call takes the result of the first one."""
    record = Record("demo/Plugin")
    record.method("name", from_bytes(record, "java.lang.Runtime") + b"\xb0", desc=f"(){TEXT}")
    ask = record.call("demo/Plugin", "name", f"(){TEXT}")
    record.method("<clinit>", ask + b"\x57" + asked(record, ask) + b"\x57", flags=8)
    assert kinds(scan(scanner, tmp_path / "plugin.jar", packed(record, main=""))[0]) == {"hidden Java name": "reachable"}


@pytest.mark.parametrize("op, given, result", [
    (96, (2 ** 31 - 1, 1), -2 ** 31), (100, (5, 7), -2), (104, (65536, 65536), 0), (126, (12, 10), 8), (128, (12, 10), 14),
    (130, (12, 10), 6), (120, (1, 33), 2), (122, (-8, 1), -4), (124, (-8, 28), 15), (116, (-2 ** 31,), -2 ** 31),
    (145, (200,), -56), (146, (-1,), 65535), (147, (40000,), -25536), (96, (None, 1), None), (145, (None,), None)])
def test_numbers_are_as_wide_as_java_keeps_them(op, given, result):
    assert java_strings.calculate(op, [Value(number=n) for n in given]).number == result


@pytest.mark.parametrize("named", [True, False])
def test_a_hidden_name_of_a_method_of_java(scanner, tmp_path, named):
    result, points = scan(scanner, tmp_path / "plugin.jar", flows(
        lambda r: member(r, "java.lang.Runtime" if named else "java/lang/Runtime", from_bytes(r, "exec"), named)))
    assert kinds(result) == {"hidden Java name": "reachable"} and points == {"java_connected_actions": 35}


def test_the_first_stage_of_an_infected_plug_in(scanner, tmp_path):
    """fractureiser (2023): every name is an array of bytes, the loader is made by reflection."""
    def make(r):
        parts = [from_bytes(r, "http"), from_bytes(r, "example.invalid"), number(8080), from_bytes(r, "/part")]
        place = new(r, "java/net/URL", *parts, desc=f"({TEXT}{TEXT}I{TEXT})V")
        return reflected(r, from_bytes(r, "java.net.URLClassLoader"), places(r, place))
    result, points = scan(scanner, tmp_path / "plugin.jar", flows(make))
    assert kinds(result) == {"downloaded code loading": "reachable", "hidden Java name": "reachable"}
    assert points == {"java_connected_actions": 35}


def test_a_method_that_calls_itself_by_reflection(scanner, tmp_path):
    """No compiler writes this. A reader that follows it never comes to an end."""
    def make(r):
        method = member(r, "java.lang.reflect.Method", r.string("invoke"))
        return method + b"\x59\x59" + r.call("java/lang/reflect/Method", "invoke", f"({VALUE}[{VALUE}){VALUE}", 182)
    result, points = scan(scanner, tmp_path / "plugin.jar", flows(make))
    java = result["scan_results"]["archive"]["java"]
    assert java["flows"] == [] and points == {} and java["class_complete"] and java["values_complete"]


@pytest.mark.parametrize("make", [
    lambda r: asked(r, r.string("java.net.URLClassLoader")),
    lambda r: new(r, LOADER, places(r, address(r, "file:/part.jar")), desc="([Ljava/net/URL;)V"),
    lambda r: new(r, LOADER, number(1) + b"\xbd" + r.cls("java/net/URL"), desc="([Ljava/net/URL;)V"),
    lambda r: reflected(r, r.string("demo.Part"), places(r)),
    lambda r: asked(r, from_bytes(r, "demo.Part")),
    lambda r: asked(r, r.string("java/lang/Runtime") + number(47) + number(46)
                    + r.call("java/lang/String", "replace", f"(CC){TEXT}", 182)),
    lambda r: member(r, "java.lang.Runtime", r.string("exec")),
    lambda r: invoked(r, member(r, "java.lang.Runtime", r.string("exec")), r.string("part.inert")),
    lambda r: member(r, "demo.Part", from_bytes(r, "exec")),
    lambda r: asked(r, _joined(r, "java.lang.", "Runtime")),
    lambda r: from_bytes(r, "java.lang.Runtime"),
    lambda r: asked(r, new(r, "java/lang/String", number(18) + b"\xbc\x08" + b"".join(
        b"\x59" + number(i) + (r.call("demo/Other", "letter", "()I") if c == "?" else number(ord(c))) + b"\x54"
        for i, c in enumerate("java.lang.?Runtime")), desc="([B)V")),
    stream,
], ids=["a plain name", "a local file", "an unknown place", "another class", "a hidden name of its own",
        "another separator", "a plain name of a method", "a program of its own", "a hidden method of its own",
        "a package and a name", "a text that nobody uses", "a text with an unknown part",
        "only a download"])
def test_what_an_ordinary_package_does(make):
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(flows(make))) as z:
        assert java_analysis.read_archive(z, set())["flows"] == []
