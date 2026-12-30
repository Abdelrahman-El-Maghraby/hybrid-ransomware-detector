"""CR-103 to CR-105. What counts in a Java package that nobody can start by opening it.

The class records name platform methods only: dummy descriptors and no usable operand stack, so nothing here can run.
"""
import gzip
import io
import zipfile
from email.message import EmailMessage

import pytest

import RansomwareScanner as RS
from detectors.java_library import power
from tests.helpers import make_pe
from tests.java_chains import KINDS, chain
from tests.java_records import CIPHER, EXEC, MOVE, PREF, TEXT, VALUE, WALK, WRITE, Record, packed
from tests.test_java_launch import UNREAD, jar, manifest
from tests.test_scanner_integration import _config

_ONE = f"({VALUE}){VALUE}"
PLAIN = ("java/lang/String", "valueOf")
TOOL = b"echo ready\n"


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("java-library")))


def library(files, *members, name="demo/Example", main=""):
    record = Record(name)
    code = record.string("part") + b"".join(record.call(*m, _ONE) for m in members or [PLAIN]) + b"\x57"
    record.method("value", code, f"({TEXT})V")
    return packed(record, extras=files, main=main)


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, raw in files.items():
            z.writestr(name, raw)
    return out.getvalue()


def scan(scanner, path, raw):
    path.write_bytes(raw)
    result = scanner.scan_file(str(path))
    return result, {c["indicator"]: c["points"] for c in result["score_breakdown"]["contributions"]}


@pytest.mark.parametrize("ending", [".js", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".command"])
def test_a_script_in_a_library_that_cannot_start_it(scanner, tmp_path, ending):
    result, points = scan(scanner, tmp_path / "library.jar", library({"tools/start" + ending: TOOL}))
    assert points == {"archive_java_library": 10}
    assert result["verdict"] == "Low"
    detail = result["score_breakdown"]["contributions"][0]["detail"]
    assert "opening it starts nothing, and none of its 1 class(es) names a way to start a program" in detail


def test_the_files_of_a_web_page_need_no_class(scanner, tmp_path):
    result, points = scan(scanner, tmp_path / "web.jar", zipped({"META-INF/resources/site/tool.js": b"var a = 1;"}))
    assert points == {"archive_java_library": 10}
    assert "it holds no class" in result["score_breakdown"]["contributions"][0]["detail"]
    copy = zipped({"META-INF/resources/tool.js.gz": gzip.compress(b"var a = 1;")})
    assert scan(scanner, tmp_path / "copy.jar", copy)[1] == {"archive_java_library": 10}
    assert scan(scanner, tmp_path / "folder.jar", zipped({"tools/start.bat": TOOL}))[1] == {"archive_executable": 35}


@pytest.mark.parametrize("name, expected", [
    ("site/page.html.js", {"archive_java_library": 10}),
    ("site/export.csv.ps1", {"archive_java_library": 10}),
    ("page.html.js", {"archive_double_extension": 60, "archive_executable": 35}),
    ("site/invoice.pdf.js", {"archive_double_extension": 60, "archive_executable": 35}),
])
def test_two_endings_of_a_developer_are_no_lure(scanner, tmp_path, name, expected):
    assert scan(scanner, tmp_path / "library.jar", library({name: TOOL}))[1] == expected


@pytest.mark.parametrize("member", [
    EXEC, ("java/lang/ProcessBuilder", "start"), ("java/awt/Desktop", "open"),
    ("java/lang/System", "load"), ("java/lang/Runtime", "loadLibrary"), ("java/lang/foreign/Linker", "nativeLinker"),
    ("demo/Loader", "defineClass"), ("java/net/URLClassLoader", "<init>"), ("java/lang/ClassLoader", "<init>"),
    ("java/lang/reflect/Method", "invoke"), ("java/lang/reflect/Constructor", "newInstance"),
    ("java/lang/invoke/MethodHandle", "invokeExact"), ("java/lang/invoke/MethodHandles$Lookup", "findStatic"),
    ("javax/script/ScriptEngine", "eval"), ("javax/tools/JavaCompiler", "getTask"),
    ("java/lang/instrument/Instrumentation", "addTransformer"), ("java/io/ObjectInputStream", "<init>"),
    ("java/beans/XMLDecoder", "readObject"), ("javax/naming/InitialContext", "lookup"),
    ("javax/management/MBeanServer", "createMBean"), ("java/awt/Robot", "keyPress"),
    ("sun/misc/Unsafe", "allocateInstance"), ("com/sun/jna/Native", "load")], ids="/".join)
def test_one_way_to_run_code_keeps_the_points(scanner, tmp_path, member):
    assert power(*member)
    raw = library({"tools/start.sh": TOOL}, PLAIN, member)
    assert scan(scanner, tmp_path / "library.jar", raw)[1] == {"archive_executable": 35}


@pytest.mark.parametrize("member", [
    PLAIN, ("java/awt/Desktop", "isDesktopSupported"), ("java/lang/Runtime", "availableProcessors"),
    ("java/lang/invoke/MethodHandles$Lookup", "lookupClass"), ("java/rmi/server/UnicastRemoteObject", "exportObject"),
    ("javax/naming/NamingException", "getMessage"), ("com/sun/net/httpserver/HttpServer", "create"),
    ("other/library/Tool", "exec")], ids="/".join)
def test_what_only_looks_like_one(member):
    assert not power(*member)


def _damaged(raw, member=b"demo/Example.class"):
    """One byte of its content is another one, so its checksum no longer fits."""
    at = raw.index(member) + len(member) + 40
    return raw[:at] + bytes([raw[at] ^ 0xFF]) + raw[at + 1:]


def _unknown_method(raw, member=b"data/list.txt"):
    """The two headers of a member name a method that nobody can unpack."""
    local, listed = raw.index(member), raw.rindex(member)
    for at in (local - 22, listed - 36):
        assert raw[at:at + 2] == b"\x08\x00"
        raw = raw[:at] + b"\x61\x00" + raw[at + 2:]
    return raw


NOTES = {"tools/start.sh": TOOL, "data/list.txt": bytes(range(256))}
KEPT = {
    "a script beside the folders": library({"start.sh": TOOL}),
    "a script with a dot for its folder": library({"./start.sh": TOOL}),
    "a script that only Windows starts": library({"tools/start.vbs": b"x = 1\r\n"}),
    "a program": library({"tools/start.dat": make_pe()}),
    "a native library": library({"native/tool.so": b"\x7fELF" + bytes(200)}),
    "all of an encryption": library({"tools/start.sh": TOOL}, WALK, CIPHER, WRITE, MOVE),
    "a startup entry": library({"tools/start.sh": TOOL}, PREF),
    "a package in the package": library({"tools/start.sh": TOOL, "lib/other.jar": library({})}),
    "classes in an archive in it": library({"tools/start.sh": TOOL, "lib/other.zip": library({}, EXEC)}),
    "a damaged file": _damaged(library(NOTES), b"data/list.txt"),
    "a file that cannot be read": _unknown_method(library(NOTES)),
    "a name that is read from right to left": library({"tools/a" + chr(0x202E) + "txt.sh": TOOL}),
    "a class that cannot be read": _damaged(library({"tools/start.sh": TOOL})),
    "a declared start": library({"tools/start.sh": TOOL}, main="demo/Example"),
    "a start that is not there": library({"tools/start.sh": TOOL}, main="demo/Other"),
    "a start in another file": zipped({"META-INF/MANIFEST.MF": manifest("Main-Class: demo.Other", "Class-Path: o.jar"),
                                       "tools/start.sh": TOOL}),
}


@pytest.mark.parametrize("name", KEPT)
def test_what_keeps_the_points_of_a_program(scanner, tmp_path, name):
    result, points = scan(scanner, tmp_path / "library.jar", KEPT[name])
    assert points["archive_executable"] == 35 and "archive_java_library" not in points
    assert result["risk_score"] >= 35


def test_a_script_with_its_own_finding(scanner, tmp_path):
    raw = library({"tools/start.ps1": b"Invoke-Expression $text\r\nStart-Process $text\r\n"})
    points = scan(scanner, tmp_path / "library.jar", raw)[1]
    assert points["archive_executable"] == 35 and len(points) == 2


def test_only_the_file_that_was_given_is_a_library(scanner, tmp_path):
    raw = library({"tools/start.sh": TOOL})
    assert scan(scanner, tmp_path / "same.zip", raw)[1] == {"archive_executable": 35}
    points = scan(scanner, tmp_path / "outer.zip", zipped({"library.jar": raw}))[1]
    assert points["archive_executable"] == 35 and "archive_java_library" not in points


def test_a_manifest_that_cannot_be_read(scanner, tmp_path):
    java = [scan(scanner, tmp_path / "library.jar", form)[0]["scan_results"]["archive"]["java"]
            for form in (zipped({"META-INF/MANIFEST.MF": manifest()}), UNREAD["nine manifests"])]
    assert [report["library"] for report in java] == [True, False]


def test_a_script_that_was_not_scanned(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "archive_scan_members", 1)
    raw = library({"tools/one.sh": TOOL, "tools/two.sh": TOOL + b"\n"})
    assert scan(scanner, tmp_path / "library.jar", raw)[1] == {"archive_executable": 35}


def test_more_programs_than_the_report_lists(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "archive_scan_members", 100)
    scripts = {f"site/{i}.js": b"var a = %d;" % i for i in range(49)}
    path = tmp_path / "library.jar"
    assert scan(scanner, path, library(scripts))[1] == {"archive_java_library": 10}
    more = {**scripts, "site/49.js": b"var a = 49;", "tools/start.vbs": b"' " + b"a long remark " * 9}
    assert scan(scanner, path, library(more))[1]["archive_executable"] == 35


@pytest.mark.parametrize("first", [("META-INF/MANIFEST.MF", manifest("Main-Class: demo.Example")), ("notes.txt", b"text")])
def test_a_second_list_of_files_is_no_library(scanner, tmp_path, first):
    """Java reads the last list. Another program can read the first one."""
    first = jar(first)
    points = scan(scanner, tmp_path / "library.jar", first + library({"tools/start.sh": TOOL}))[1]
    assert points["archive_executable"] == 35 and "archive_java_library" not in points


@pytest.mark.parametrize("levels", [1, 3])
def test_a_library_that_came_by_mail(scanner, tmp_path, monkeypatch, levels):
    monkeypatch.setattr(scanner, "max_nesting", levels)
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = "a@example.invalid", "b@example.invalid", "files"
    mail.set_content("see the file")
    mail.add_attachment(library({"tools/start.sh": TOOL}), maintype="application", subtype="java-archive", filename="library.jar")
    assert scan(scanner, tmp_path / "mail.eml", mail.as_bytes())[1]["mail_attachment:archive_executable"] == 35


def test_a_script_that_was_read_in_part(scanner, tmp_path, monkeypatch):
    """The end of the text that is searched for orders to an AI does not matter to it, the end of the script does."""
    long = library({"site/tool.js": b"var a = 1; // " + b" ".join(b"%d" % (i * i) for i in range(150000))})
    result, points = scan(scanner, tmp_path / "library.jar", long)
    member = next(m for m in result["scan_results"]["archive"]["member_results"] if m["name"].endswith(".js"))
    assert member["scan_status"] == "partial" and member["incomplete_layers"] == ["prompt-guard"]
    assert points == {"archive_java_library": 10}
    monkeypatch.setattr(scanner.script_analyzer, "max_read", 1000)
    assert scan(scanner, tmp_path / "again.jar", long)[1] == {"archive_executable": 35}


def test_nothing_is_taken_back_before_the_members_were_scanned(scanner, tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(scanner, "member_listener", lambda *event: seen.append(event), raising=False)
    assert scan(scanner, tmp_path / "library.jar", library({"tools/start.sh": TOOL}))[1] == {"archive_java_library": 10}
    early = next(signal for kind, key, signal in (e for e in seen if len(e) == 3) if kind == "container")
    assert early.executable_members and not early.java_library


def _without_manifest(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        return zipped({name: z.read(name) for name in z.namelist() if name != "META-INF/MANIFEST.MF"})


@pytest.mark.parametrize("route", ["direct", "split", "reflection", "helper", "initializer", "thread"])
@pytest.mark.parametrize("kind", KINDS)
def test_connected_actions_need_no_declared_start(scanner, tmp_path, kind, route):
    """A mod or a plug-in names no start: the program that it extends calls it."""
    result, points = scan(scanner, tmp_path / "plugin.jar", _without_manifest(chain(kind, route)))
    assert points == {"java_connected_actions": 35}
    assert result["verdict"] == "Medium"


def test_a_declared_start_with_connected_actions_counts_once(scanner, tmp_path):
    assert scan(scanner, tmp_path / "program.jar", chain("download and launch", "direct"))[1] == {"archive_executable": 35}


def test_the_class_that_java_starts_comes_before_other_files(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner.container_extractor, "max_members", 10)
    raw = library({f"data/{i}.txt": b"text" for i in range(30)}, main="demo.Example")
    archive = scan(scanner, tmp_path / "program.jar", raw)[0]["scan_results"]["archive"]
    assert "program.jar!/demo/Example.class" in [m["name"] for m in archive["members"]]
    assert archive["skipped_members"] == 22


def test_actions_that_are_not_connected_are_no_finding(scanner, tmp_path):
    result, points = scan(scanner, tmp_path / "library.jar", library({"data/list.txt": b"text"}, WALK, CIPHER, WRITE, MOVE, EXEC))
    assert points == {} and result["scan_results"]["archive"]["java"]["class_complete"]


def _large(classes, texts, damaged=False):
    files = {f"part/Step{i}.class": Record(f"part/Step{i}").raw() for i in range(classes)}
    if damaged:
        files["part/Step9.class"] = b"no class"
    return zipped({**files, **{f"data/{i}.txt": b"text %d" % i for i in range(texts)}})


@pytest.mark.parametrize("files, skipped", [((30, 5), 0), ((30, 10), 0), ((30, 13), 3), ((30, 5, True), 25)])
def test_classes_past_the_limits_were_read_as_well(scanner, tmp_path, monkeypatch, files, skipped):
    """CR-104. The class reader looks into every class. Files that nothing else looks into are unpacked first."""
    monkeypatch.setattr(scanner.container_extractor, "max_members", 10)
    result, points = scan(scanner, tmp_path / "library.jar", _large(*files))
    archive = result["scan_results"]["archive"]
    names = [m["name"] for m in archive["members"]]
    assert sum(name.endswith(".txt") for name in names) == min(files[1], 10) and len(names) == 10
    assert archive["skipped_members"] == skipped
    assert points == ({"archive_partially_scanned": 10} if skipped else {})
    assert result["scan_status"] == "partial" or not skipped
