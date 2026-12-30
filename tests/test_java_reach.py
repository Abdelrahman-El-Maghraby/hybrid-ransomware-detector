"""CR-122. Filler, an odd form of a class, ordinary lines between the steps and steps that lie in different classes.

None of them may hide what a Java package does. The class records are symbolic: the only host is reserved, the
files named in them do not exist, and nothing is ever given to a Java runtime.
"""
import io
import struct
import warnings
import zipfile

import pytest

import RansomwareScanner as RS
from detectors.java_analysis import Limits, read_archive
from tests.java_records import TEXT, Record, sized, u2
from tests.test_java_library import scan
from tests.test_java_remote_code import ADDRESS, LOADER, address, from_bytes, new, number, objects, places
from tests.test_scanner_integration import _config

CLASS = "Ljava/lang/Class;"
STREAM = "Ljava/io/InputStream;"
SINK = "java/io/FileOutputStream"
PATH = "Ljava/nio/file/Path;"
FILE = "java/io/File"
PLACES = "[Ljava/net/URL;"
ENCODED = "aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGFydA=="               # ADDRESS
REMOTE = {"downloaded code loading": "possible"}
STARTED = {"download and launch": "possible"}
POP, POP2 = b"\x57", b"\x58"


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("java-reach")))


def jar(rows):
    out = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        warnings.simplefilter("ignore")                            # two members of one name
        for name, body in rows:
            z.writestr(name, body)
    return out.getvalue()


def rows(*records):
    return [(f"{r.name}.class", r.raw()) for r in records]


def found(raw, limits=None):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        report = read_archive(z, set(), limits=limits or Limits())
    return {f["kind"]: f["level"] for f in report.get("flows", ())}, report


def kinds(*records):
    return found(jar(rows(*records)))[0]


def jump(op, distance):
    return bytes([op]) + struct.pack(">h", distance)


# A class that loads code from an address
def used(r, *items, desc="([Ljava/net/URL;)V"):
    """new URLClassLoader(items).loadClass(null)"""
    return (new(r, LOADER, *items, desc=desc) + b"\x01"
            + r.call("java/lang/ClassLoader", "loadClass", f"({TEXT}){CLASS}", 182) + POP)


def acting(name="mod/Part", text=ADDRESS, before=b"", prepare=None):
    r = Record(name)
    if prepare:
        prepare(r)
    r.method("load", before + used(r, places(r, address(r, text))))
    return r


def zeros(size):
    return lambda r: r.attrs.append(r.text("Junk") + sized(b"\0" * size))


def constants(count):
    return lambda r: [r.entry(1, u2(0)) for _ in range(count)]


def long_letters(r):
    r.entry(1, u2(2) + b"\xc1\x81")                                # one letter in two bytes, legal up to version 47


def filler(count, name="a/Filler"):
    """Methods that name a way to start a program and are as long as a method can be."""
    r = Record(name)
    for i in range(count):
        r.method(f"m{i}", b"\x01" + r.call("java/lang/Runtime", "exec", f"({TEXT})Ljava/lang/Process;", 182) + POP
                 + b"\0" * 65000)
    return r


def _old(raw):
    return raw[:6] + u2(47) + raw[8:]


LONG = "m/" + "b" * 1100
QUIET = Record("mod/Part")
FORMS = {
    "packs tightly": lambda: rows(acting(prepare=zeros(60_000))),
    "3 MB": lambda: rows(acting(prepare=zeros(3 << 20))),
    "a long name": lambda: rows(acting(LONG)),
    "33,000 constants": lambda: rows(acting(prepare=constants(33_000))),
    "60,000 constants": lambda: rows(acting(prepare=constants(60_000))),
    "letters in more bytes": lambda: [("mod/Part.class", _old(acting(prepare=long_letters).raw()))],
    "a long address": lambda: rows(acting(text=ADDRESS + "?" + "a" * 9000)),
    "a long method": lambda: rows(acting(before=b"\0" * 65_000)),
    "the second of one name": lambda: rows(QUIET, acting()),
    "the first of one name": lambda: rows(acting(), QUIET),
    "another one in small letters": lambda: rows(Record("mod/part"), acting()),
    "the wrong folder": lambda: [("other/Part.class", acting().raw())],
    "long methods beside it": lambda: rows(filler(20), acting()),
    "damaged classes beside it": lambda: [("a.class", b"\xca\xfe\xba\xbe"), ("b.class", QUIET.raw()[:-3])] + rows(acting()),
}


@pytest.mark.parametrize("form", FORMS)
def test_an_odd_class_or_filler_does_not_hide_what_the_package_does(scanner, tmp_path, form):
    result, points = scan(scanner, tmp_path / "plugin.jar", jar(FORMS[form]()))
    assert points["java_connected_actions"] == 35 and result["risk_score"] >= 35


# The steps lie in different methods and classes
def _loader(name="mod/C"):
    r = Record(name)
    r.method("go", used(r, b"\x2a"), f"({PLACES})V")
    return r


def chain(length=3):
    first = Record("mod/A")
    first.method("go", places(first) + first.call("mod/B0", "go", f"({PLACES})V"))
    middle = []
    for i in range(length):
        r = Record(f"mod/B{i}")
        r.method("go", b"\x2a" + r.call(f"mod/B{i + 1}" if i + 1 < length else "mod/C", "go", f"({PLACES})V"), f"({PLACES})V")
        middle.append(r)
    return [first, *middle, _loader()]


def second_caller():
    a, b = Record("mod/A"), Record("mod/B")
    a.method("go", places(a) + a.call("mod/C", "go", f"({PLACES})V"))
    b.method("go", b"\x01" + b.call("mod/C", "go", f"({PLACES})V"))
    return [a, b, _loader()]


def given_back():
    a, c = Record("mod/A"), Record("mod/C")
    a.method("place", a.string(ADDRESS) + b"\xb0", f"(){TEXT}")
    c.method("go", used(c, places(c, new(c, "java/net/URL", c.call("mod/A", "place", f"(){TEXT}"), desc=f"({TEXT})V"))))
    return [a, c]


def _place(r, owner="mod/Part"):
    return r.entry(9, r.cls(owner) + r.entry(12, r.text("place") + r.text(TEXT)))


def _made(r, item):
    return used(r, places(r, new(r, "java/net/URL", item, desc=f"({TEXT})V")))


def shared_field(first):
    r = Record("mod/Part")
    at = _place(r)
    steps = [lambda: r.method("set", r.string(ADDRESS) + b"\xb3" + at),
             lambda: r.method("load", _made(r, b"\xb2" + at))]
    for step in steps if first == "set" else reversed(steps):
        step()
    return [r]


def own_field():
    """The constructor sets it, another method reads it."""
    r = Record("mod/Part")
    at = _place(r)
    r.method("<init>", b"\x2a" + r.string(ADDRESS) + b"\xb5" + at, flags=1)
    r.method("load", _made(r, b"\x2a\xb4" + at), flags=1)
    return [r]


def field_of_the_base():
    base, r = Record("mod/Base"), Record("mod/Part", parent="mod/Base")
    base.method("<init>", b"\x2a" + base.string(ADDRESS) + b"\xb5" + _place(base, "mod/Base"), flags=1)
    r.method("load", _made(r, b"\x2a\xb4" + _place(r)), flags=1)
    return [base, r]


def on_an_object():
    a, c = Record("mod/A"), Record("mod/C")
    a.method("go", b"\xbb" + a.cls("mod/C") + places(a) + a.call("mod/C", "go", f"({PLACES})V", 182))
    c.method("go", used(c, b"\x2b"), f"({PLACES})V", flags=1)
    return [a, c]


def through_an_interface():
    a = Record("mod/A")
    a.method("go", b"\x01" + places(a) + a.call("mod/I", "go", f"({PLACES})V", 185))
    c = Record("mod/C", interfaces=("mod/I",))
    c.method("go", used(c, b"\x2b"), f"({PLACES})V", flags=1)
    return [a, Record("mod/I"), c]


SPLIT = {
    "a chain of classes": chain, "a second caller": second_caller, "given back": given_back,
    "a field": lambda: shared_field("set"), "a field that is read first": lambda: shared_field("read"),
    "a field of the object": own_field, "a field of the base": field_of_the_base,
    "a method of an object": on_an_object, "through an interface": through_an_interface,
}


@pytest.mark.parametrize("form", SPLIT)
def test_steps_in_different_methods_are_connected(form):
    assert kinds(*SPLIT[form]()) == REMOTE


def test_a_package_with_more_classes_than_are_read_shows_what_was_read(scanner, tmp_path):
    crowd = [(f"a/N{i}.class", Record(f"a/N{i}").raw()) for i in range(4200)]
    result, points = scan(scanner, tmp_path / "plugin.jar", jar([*crowd, *rows(*chain())]))
    assert points["java_connected_actions"] == 35 and result["scan_status"] == "partial"


# Forms of a download, and of a start
def opened(r):
    return address(r) + r.call("java/net/URL", "openStream", f"(){STREAM}", 182)


def target(r, name="part.bin"):
    return r.string(name) + objects(r, of="java/lang/String") + r.call("java/nio/file/Paths", "get", f"({TEXT}[{TEXT}){PATH}")


def sink(r, name="part.bin"):
    return new(r, SINK, r.string(name), desc=f"({TEXT})V")


def started(r, name="part.bin"):
    return (r.call("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;") + r.string(name)
            + r.call("java/lang/Runtime", "exec", f"({TEXT})Ljava/lang/Process;", 182) + POP)


def copied(r):
    return (opened(r) + target(r) + objects(r, of="java/nio/file/CopyOption")
            + r.call("java/nio/file/Files", "copy", f"({STREAM}{PATH}[Ljava/nio/file/CopyOption;)J") + POP2)


def transferred(r):
    return opened(r) + sink(r) + r.call("java/io/InputStream", "transferTo", "(Ljava/io/OutputStream;)J", 182) + POP2


def all_bytes(r):
    return (target(r) + opened(r) + r.call("java/io/InputStream", "readAllBytes", "()[B", 182)
            + objects(r, of="java/nio/file/OpenOption")
            + r.call("java/nio/file/Files", "write", f"({PATH}[B[Ljava/nio/file/OpenOption;){PATH}") + POP)


def with_a_buffer(r):
    start = opened(r) + b"\x4c" + sink(r) + b"\x4d" + number(1024) + b"\xbc\x08\x4e"
    read = b"\x2b\x2d" + r.call("java/io/InputStream", "read", "([B)I", 182) + b"\x59\x36\x04"
    write = b"\x2c\x2d\x03\x15\x04" + r.call("java/io/OutputStream", "write", "([BII)V", 182)
    return start + read + jump(155, 3 + len(write) + 3) + write + jump(167, -len(read) - 3 - len(write))


def byte_by_byte(r):
    start = opened(r) + b"\x4c" + sink(r) + b"\x4d"
    read = b"\x2b" + r.call("java/io/InputStream", "read", "()I", 182) + b"\x59\x3e"
    write = b"\x2c\x1d" + r.call("java/io/OutputStream", "write", "(I)V", 182)
    return start + read + jump(155, 3 + len(write) + 3) + write + jump(167, -len(read) - 3 - len(write))


def by_channel(r):
    channel = "Ljava/nio/channels/ReadableByteChannel;"
    return (sink(r) + r.call(SINK, "getChannel", "()Ljava/nio/channels/FileChannel;", 182) + opened(r)
            + r.call("java/nio/channels/Channels", "newChannel", f"({STREAM}){channel}") + b"\x09\x0a"
            + r.call("java/nio/channels/FileChannel", "transferFrom", f"({channel}JJ)J", 182) + POP2)


def by_library(r):
    return (address(r) + new(r, FILE, r.string("part.bin"), desc=f"({TEXT})V")
            + r.call("org/apache/commons/io/FileUtils", "copyURLToFile", "(Ljava/net/URL;Ljava/io/File;)V"))


def by_client(r):
    http, make = "java/net/http/HttpRequest", "java/net/http/HttpRequest$Builder"
    body = "java/net/http/HttpResponse$BodyHandler"
    request = (r.string(ADDRESS) + r.call("java/net/URI", "create", f"({TEXT})Ljava/net/URI;")
               + r.call(http, "newBuilder", f"(Ljava/net/URI;)L{make};") + r.call(make, "build", f"()L{http};", 185))
    return (r.call("java/net/http/HttpClient", "newHttpClient", "()Ljava/net/http/HttpClient;") + request + target(r)
            + r.call(body + "s", "ofFile", f"({PATH})L{body};")
            + r.call("java/net/http/HttpClient", "send", f"(L{http};L{body};)Ljava/net/http/HttpResponse;", 182) + POP)


def connected(r):
    link = "java/net/URLConnection"
    return (address(r) + r.call("java/net/URL", "openConnection", f"()L{link};", 182) + b"\x4c\x2b"
            + r.string("User-Agent") + r.string("part") + r.call(link, "setRequestProperty", f"({TEXT}{TEXT})V", 182)
            + b"\x2b" + r.call(link, "getInputStream", f"(){STREAM}", 182) + target(r)
            + objects(r, of="java/nio/file/CopyOption")
            + r.call("java/nio/file/Files", "copy", f"({STREAM}{PATH}[Ljava/nio/file/CopyOption;)J") + POP2)


DOWNLOADS = (copied, transferred, all_bytes, with_a_buffer, byte_by_byte, by_channel, by_library, by_client, connected)


def as_java(r):
    words = objects(r, r.string("java"), r.string("-jar"), r.string("part.bin"), of="java/lang/String")
    builder = "java/lang/ProcessBuilder"
    return new(r, builder, words, desc=f"([{TEXT})V") + r.call(builder, "start", "()Ljava/lang/Process;", 182) + POP


def as_text(r):
    return started(r, "java -jar /tmp/part.bin")


def by_desktop(r):
    return (r.call("java/awt/Desktop", "getDesktop", "()Ljava/awt/Desktop;")
            + new(r, FILE, r.string("part.bin"), desc=f"({TEXT})V")
            + r.call("java/awt/Desktop", "open", "(Ljava/io/File;)V", 182))


def as_library(r):
    return r.string("part.bin") + r.call("java/lang/System", "load", f"({TEXT})V")


def by_loader(r):
    file = new(r, FILE, r.string("part.bin"), desc=f"({TEXT})V")
    link = file + r.call(FILE, "toURI", "()Ljava/net/URI;", 182) + r.call("java/net/URI", "toURL", "()Ljava/net/URL;", 182)
    return used(r, places(r, link))


STARTS = (started, as_java, as_text, by_desktop, as_library, by_loader)


@pytest.mark.parametrize("start", STARTS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("download", DOWNLOADS, ids=lambda f: f.__name__)
def test_a_file_from_the_network_that_is_started(download, start):
    r = Record("mod/Part")
    r.method("load", download(r) + start(r), slots=6)
    assert set(kinds(r)) == set(STARTED)


@pytest.mark.parametrize("download", DOWNLOADS, ids=lambda f: f.__name__)
def test_one_class_saves_the_file_and_another_one_starts_it(download):
    first, last = Record("mod/A"), Record("mod/B")
    first.method("save", download(first), slots=6)
    last.method("start", started(last))
    assert kinds(first, last) == kinds(last, first) == STARTED


# Ordinary lines between the two steps
def _flag(r):
    return r.entry(9, r.cls("mod/Part") + r.entry(12, r.text("done") + r.text("I")))


def _asked(r):
    return r.call("java/lang/System", "currentTimeMillis", "()J") + b"\x88"


BETWEEN = {
    "a pause": lambda r: b"\x0a" + r.call("java/lang/Thread", "sleep", "(J)V"),
    "a field is written": lambda r: b"\x04\xb3" + _flag(r),
    "a counter": lambda r: b"\x03\x36\x05\x84\x05\x01",
    "a question about a type": lambda r: r.string("x") + b"\xc1" + r.cls("java/lang/String") + POP,
    "a condition": lambda r: _asked(r) + jump(153, 4) + b"\0",
    "a loop": lambda r: b"\x03\x36\x05\x84\x05\x01\x15\x05" + number(9) + jump(161, -8),
    "a choice of many": lambda r: _asked(r) + b"\x04\x7e" + POP,
    "a line on the screen": lambda r: (b"\xb2" + r.entry(9, r.cls("java/lang/System") + r.entry(
        12, r.text("out") + r.text("Ljava/io/PrintStream;"))) + r.string("ready")
        + r.call("java/io/PrintStream", "println", f"({TEXT})V", 182)),
    "a way that is never taken": lambda r: b"\x03" + jump(153, 4 + len(overwritten(r))) + overwritten(r) + b"\0",
}


def overwritten(r):
    return (target(r) + r.string("nothing") + objects(r, of="java/nio/file/OpenOption")
            + r.call("java/nio/file/Files", "writeString", f"({PATH}Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;){PATH}")
            + POP)


@pytest.mark.parametrize("line", BETWEEN)
def test_ordinary_lines_between_the_steps_do_not_part_them(line):
    r = Record("mod/Part")
    r.method("load", copied(r) + BETWEEN[line](r) + started(r), slots=6)
    assert set(kinds(r)) == set(STARTED)


def test_a_step_inside_a_handler():
    r = Record("mod/Part")
    first = copied(r)
    code = first + b"\xb1" + POP + started(r) + b"\xb1"
    handler = u2(0) + u2(len(first)) + u2(len(first) + 1) + u2(0)
    body = u2(4) + u2(6) + sized(code) + u2(1) + handler + u2(0)
    r.methods.append(u2(9) + r.text("load") + r.text("()V") + u2(1) + r.text("Code") + sized(body))
    assert kinds(r) == STARTED


# An address, or code, that is not written down plainly
def _decoded(r):
    decoder = "java/util/Base64$Decoder"
    raw = (r.call("java/util/Base64", "getDecoder", f"()L{decoder};") + r.string(ENCODED)
           + r.call(decoder, "decode", f"({TEXT})[B", 182))
    return new(r, "java/lang/String", raw, desc="([B)V")


def _joined(r):
    build = "java/lang/StringBuilder"
    text = f"({TEXT})L{build};"
    return (new(r, build, desc="()V") + r.string("https://example.invalid/") + r.call(build, "append", text, 182)
            + r.string("user.name") + r.call("java/lang/System", "getProperty", f"({TEXT}){TEXT}")
            + r.call(build, "append", text, 182) + r.call(build, "toString", f"(){TEXT}", 182))


@pytest.mark.parametrize("text", [_decoded, _joined, lambda r: from_bytes(r, ADDRESS)], ids=["decoded", "joined", "bytes"])
def test_an_address_that_is_made_at_run_time(text):
    r = Record("mod/Part")
    r.method("load", _made(r, text(r)))
    assert "downloaded code loading" in kinds(r)


def _defining(name="mod/Loader", parent="java/lang/ClassLoader"):
    """A class loader of its own. The compiler writes the inherited call under the name of this class."""
    r = Record(name, parent=parent)
    r.method("make", b"\x2a\x01\x2b\x03\x2b\xbe" + r.call(name, "defineClass", f"({TEXT}[BII){CLASS}", 182) + b"\xb0",
             f"([B){CLASS}", flags=1)
    return r


def test_code_that_another_computer_sends():
    r = Record("mod/Part")
    r.method("load", _talks(r, "example.invalid"))
    assert kinds(r, _defining()) == REMOTE


@pytest.mark.parametrize("parent", ["java/lang/ClassLoader", "java/security/SecureClassLoader", LOADER])
def test_a_class_loader_of_the_package(parent):
    r = Record("mod/Part")
    r.method("load", b"\x01" + opened(r) + r.call("java/io/InputStream", "readAllBytes", "()[B", 182)
             + r.call("mod/Loader", "make", f"([B){CLASS}", 182) + POP)
    assert kinds(r, _defining(parent=parent)) == REMOTE


def test_a_loader_that_adds_an_address_later():
    r = Record("mod/Loader", parent=LOADER)
    r.method("more", b"\x2a" + address(r) + r.call("mod/Loader", "addURL", "(Ljava/net/URL;)V", 182), flags=1)
    assert set(kinds(r)) == set(REMOTE)


def test_a_command_that_comes_from_the_network():
    r = Record("mod/Part")
    reader = new(r, "java/util/Scanner", opened(r), desc=f"({STREAM})V")
    line = reader + r.call("java/util/Scanner", "nextLine", f"(){TEXT}", 182)
    r.method("load", r.call("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;") + line
             + r.call("java/lang/Runtime", "exec", f"({TEXT})Ljava/lang/Process;", 182) + POP)
    assert set(kinds(r)) == {"remote command"}


def test_a_name_that_is_taken_out_of_a_list():
    r = Record("mod/Part")
    names = objects(r, from_bytes(r, "java.lang.String"), from_bytes(r, "java.lang.Runtime"), of="java/lang/String")
    r.method("load", names + b"\x04\x32" + r.call("java/lang/Class", "forName", f"({TEXT}){CLASS}") + POP)
    assert set(kinds(r)) == {"hidden Java name"}


def _talks(r, host="localhost"):
    link = new(r, "java/net/Socket", r.string(host), number(5037), desc=f"({TEXT}I)V")
    return (link + r.call("java/net/Socket", "getInputStream", f"(){STREAM}", 182)
            + r.call("java/io/InputStream", "readAllBytes", "()[B", 182) + b"\x4c\x01\x2b"
            + r.call("mod/Loader", "make", f"([B){CLASS}", 182) + POP)


# What ordinary programs do
ORDINARY = {
    "a download that is only saved": copied,
    "a download, and the start of another program": lambda r: copied(r) + started(r, "git --version"),
    "the program is started before the file is known": lambda r: started(r, "other.bin") + copied(r),
    "a page in the browser": lambda r: (
        r.call("java/awt/Desktop", "getDesktop", "()Ljava/awt/Desktop;") + r.string(ADDRESS)
        + r.call("java/net/URI", "create", f"({TEXT})Ljava/net/URI;")
        + r.call("java/awt/Desktop", "browse", "(Ljava/net/URI;)V", 182)),
    "a page opened by a program": lambda r: started(r, "open " + ADDRESS),
    "a part of the same program": _talks,
    "code of the package itself": lambda r: used(r, places(r, (
        b"\x13" + r.cls("mod/Part") + r.string("/lib/part.jar")
        + r.call("java/lang/Class", "getResource", f"({TEXT})Ljava/net/URL;", 182)))),
    "code from a folder": lambda r: used(r, places(r, address(r, "file:/opt/part.jar"))),
}


@pytest.mark.parametrize("form", ORDINARY)
def test_what_ordinary_programs_do_is_not_reported(form):
    r = Record("mod/Part")
    r.method("load", ORDINARY[form](r), slots=6)
    assert kinds(r, _defining()) == {}


# From Java 9 on a class under META-INF/versions/N is taken instead of the one of the same name outside of it.
VERSIONS = "META-INF/versions/{}/{}.class"
SEVERAL = ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n")


def quiet(r):
    """A class of the same name whose methods of the same names do nothing."""
    copy = Record(r.name)
    copy.method("go", b"", f"({PLACES})V")
    copy.method("go", b"")
    copy.method("place", b"\x01\xb0", f"(){TEXT}")
    return copy.raw()


@pytest.mark.parametrize("parts", [chain, second_caller, given_back])
def test_quiet_copies_for_other_versions_of_java(parts):
    real = parts()
    root = [(f"{r.name}.class", quiet(r)) for r in real]
    assert found(jar([SEVERAL, *root]))[0] == {}
    assert found(jar([SEVERAL, *root, *((VERSIONS.format(9, r.name), r.raw()) for r in real)]))[0] == REMOTE
    # each class acts in another version, and is quiet in all the others
    mixed = [(VERSIONS.format(n, r.name), r.raw() if n == 9 + at else quiet(r))
             for at, r in enumerate(real) for n in range(9, 26)]
    assert found(jar([SEVERAL, *root, *mixed]))[0] == REMOTE


# Java opens a package under any name
def test_a_package_that_is_not_named_jar(scanner, tmp_path):
    assert scan(scanner, tmp_path / "mod.zip", jar(rows(*chain())))[1] == {"java_connected_actions": 35}


@pytest.mark.parametrize("before", [b"", b"\x89PNG\r\n\x1a\n" + b"\0" * 90], ids=["alone", "behind a picture"])
@pytest.mark.parametrize("outer", ["mod.jar", "mod.zip"])
@pytest.mark.parametrize("inner", ["assets/data.bin", "assets/more.zip", "logo.png", "LICENSE"])
def test_a_package_inside_under_another_name_is_a_program(scanner, tmp_path, outer, inner, before):
    clean = Record("mod/Part")
    clean.method("load", b"")
    result, points = scan(scanner, tmp_path / outer, jar([*rows(clean), (inner, before + jar(rows(*chain())))]))
    assert points["archive_executable"] == 35
    detail = next(c["detail"] for c in result["score_breakdown"]["contributions"] if c["indicator"] == "archive_executable")
    assert inner in detail


def test_an_archive_without_code_inside_a_package_is_no_program(scanner, tmp_path):
    clean = Record("mod/Part")
    clean.method("load", b"")
    assert scan(scanner, tmp_path / "mod.jar", jar([*rows(clean), ("a.zip", jar([("a.txt", b"text")]))]))[1] == {}


def test_a_finding_of_the_search_says_that_it_is_possible(scanner, tmp_path):
    result, points = scan(scanner, tmp_path / "plugin.jar", jar(rows(*chain())))
    assert points == {"java_connected_actions": 35} and result["verdict"] == "Medium"
    assert "possible" in result["score_breakdown"]["contributions"][0]["detail"].casefold()
