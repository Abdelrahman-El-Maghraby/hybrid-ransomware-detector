"""CR-99. A JAR that names a class to be started is a program, however its class is stored.

Symbolic records only (tests/java_records.py). Nothing here is ever given to a Java runtime."""
import io
import zipfile

import pytest

import RansomwareScanner as RS
from detectors import container_extractor as ce
from tests.java_records import EXEC, VALUE, Record
from tests.test_scanner_integration import _config

MANIFEST = "META-INF/MANIFEST.MF"
START = "Main-Class: demo.Example"
ACCENT = f"d{chr(233)}o"
BROKEN = chr(0xFFFD)            # what Java makes of a byte that is no UTF-8


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("java-launch")))


def record(name="demo/Example"):
    """Its main method names the start of a program. The operands are missing, so it cannot run."""
    r = Record(name)
    return r.main(r.string("part") + r.call(*EXEC, f"({VALUE}){VALUE}")).raw()


def manifest(*lines):
    return ("\r\n".join(("Manifest-Version: 1.0", *lines)) + "\r\n\r\n").encode()


def jar(*files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, raw in files:
            z.writestr(zipfile.ZipInfo(name), raw)
    return out.getvalue()


def _no_utf8_flag(raw):
    """Java reads the names of a JAR as UTF-8 also without the flag."""
    data = bytearray(raw)
    for magic, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = data.find(magic)
        while at >= 0:
            data[at + flags + 1] &= ~8
            at = data.find(magic, at + 4)
    return bytes(data)


CLASS = ("demo/Example.class", record())
READ = {        # the reader finds the class that Java starts
    "as usual": jar((MANIFEST, manifest(START)), CLASS),
    "as a folder": jar((MANIFEST, manifest(START)), ("demo/Example.class/", record())),
    "for a version": jar((MANIFEST, manifest(START, "Multi-Release: true")),
                         ("META-INF/versions/9/demo/Example.class", record())),
    "for a version, as a folder": jar((MANIFEST, manifest(START, "Multi-Release: true")),
                                      ("META-INF/versions/11/demo/Example.class/", record())),
    "named twice, the last one is right": jar((MANIFEST, manifest("Main-Class: demo.Other", START)), CLASS),
    "named twice, the first one is right": jar((MANIFEST, manifest(START, "Main-Class: demo.Other")), CLASS),
    "an application with a window": jar((MANIFEST, manifest("Main-Class: demo.Other",
                                                            "JavaFX-Application-Class: demo.Example")), CLASS),
    "an agent that starts first": jar((MANIFEST, manifest("Main-Class: demo.Other",
                                                          "Launcher-Agent-Class: demo.Example")), CLASS),
    "the manifest in small letters": jar((MANIFEST.lower(), manifest(START)), CLASS),
    "the manifest as a folder": jar((MANIFEST + "/", manifest(START)), CLASS),
    "a harmless manifest in front": jar((MANIFEST.lower(), manifest()), (MANIFEST, manifest(START)), CLASS),
    "a harmless manifest behind": jar((MANIFEST, manifest(START)), CLASS, (MANIFEST.lower(), manifest())),
    "a window that is shown before the start": jar((MANIFEST, manifest(
        "Main-Class: demo.Other", "JavaFX-Preloader-Class: demo.Example")), CLASS),
    "blanks that Java takes away": jar((MANIFEST, manifest(START + "\1\x1f ")), CLASS),
    "a long main section": jar((MANIFEST, b"Manifest-Version: 1.0\r\n" + b"Entry: text\r\n" * 8000 + START.encode()), CLASS),
    "a letter that is no UTF-8": jar((MANIFEST, manifest(START).replace(b"Exa", b"\xff")),
                                     (f"demo/{BROKEN}mple.class", record().replace(b"Exa", BROKEN.encode()))),
    "no UTF-8 flag": _no_utf8_flag(jar((MANIFEST, manifest(f"Main-Class: {ACCENT}.Example")),
                                       (f"{ACCENT}/Example.class", record().replace(b"demo/", f"{ACCENT}/".encode())))),
}
UNREAD = {      # it cannot tell what Java starts, or where Java finds it
    "the class is not in the file": jar((MANIFEST, manifest(START, "Class-Path: other.jar")), ("a.txt", b"text")),
    "the class is somewhere on the network": jar(
        (MANIFEST, manifest(START, "Class-Path: file://host.invalid/share/a.jar")), ("a.txt", b"text")),
    "the class is where JavaFX looks for it": jar(
        (MANIFEST, manifest(START, "JavaFX-Class-Path: other.jar")), ("a.txt", b"text")),
    "the index names another file": jar((MANIFEST, manifest(START)), ("META-INF/INDEX.LIST", b"JarIndex-Version: 1.0\n\n"
                                                                     b"file://host.invalid/a.jar\ndemo\n")),
    "a main section of more than a megabyte": jar((MANIFEST, b"Manifest-Version: 1.0\r\n" + b"Entry: text\r\n" * 90_000
                                                   + START.encode()), CLASS),
    "nine manifests": jar(*((MANIFEST[:n].lower() + MANIFEST[n:], manifest()) for n in range(1, 9)),
                          (MANIFEST, manifest(START)), CLASS),
}


def _scan(scanner, path, raw):
    path.write_bytes(raw)
    result = scanner.scan_file(str(path))
    return result, {c["indicator"]: c["points"] for c in result["score_breakdown"]["contributions"]}


@pytest.mark.parametrize("form", [*READ, *UNREAD])
def test_a_named_start_is_a_program(scanner, tmp_path, form):
    result, points = _scan(scanner, tmp_path / "sample.jar", {**READ, **UNREAD}[form])
    assert points.get("archive_executable") == 35 and result["verdict"] == "Medium"
    java = result["scan_results"]["archive"]["java"]
    assert java["main_class"].startswith("d") if form in READ else java["explanations"]
    if form in READ:
        assert java["checked"] == java["class_count"] == 1 and "process" in java["references"]


@pytest.mark.parametrize("lines", [(), ("Main-Class:",), ("Premain-Class: demo.Example",),
                                   ("", "Name: demo/", "Main-Class: demo.Example")])
def test_a_library_is_not_started_by_opening_it(tmp_path, lines):
    path = tmp_path / "library.jar"
    path.write_bytes(jar((MANIFEST, manifest(*lines)), CLASS))
    with ce.ContainerExtractor().open(path) as view:
        assert not view.executable_members


def test_a_class_in_an_odd_place_belongs_to_the_package(scanner, tmp_path):
    """What it does is part of the explanation, also when only its name in the archive is odd."""
    root = Record("demo/Example")
    root.main(root.call("logic/Worker", "main", "([Ljava/lang/String;)V"))
    raw = jar((MANIFEST, manifest(START)), ("demo/Example.class", root.raw()), ("logic/Worker.class/", record("logic/Worker")))
    java = _scan(scanner, tmp_path / "sample.jar", raw)[0]["scan_results"]["archive"]["java"]
    assert java["checked"] == 2 and "process" in java["reachable"]


@pytest.mark.parametrize("ending", [".zip", ".csv", ".txt"])
def test_a_crowd_of_files_does_not_hide_the_start(scanner, tmp_path, monkeypatch, ending):
    monkeypatch.setattr(scanner.container_extractor, "max_members", 20)
    crowd = [(f"data/{n}{ending}", jar() if ending == ".zip" else b"text") for n in range(40)]
    result, points = _scan(scanner, tmp_path / "sample.jar", jar(*crowd, (MANIFEST, manifest(START)), CLASS))
    assert points == {"archive_executable": 35, "archive_partially_scanned": 10}
    assert "process" in result["scan_results"]["archive"]["java"]["references"]


def test_a_false_size_of_the_manifest_does_not_hide_the_start(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner.container_extractor, "max_members", 20)
    crowd = [(f"data/{n}.zip", b"text") for n in range(40)]
    data = bytearray(jar(*crowd, (MANIFEST, manifest(START)), CLASS))
    entry = data.rindex(b"PK\x01\x02", 0, data.rindex(MANIFEST.encode()))
    data[entry + 24:entry + 28] = b"\1\0\0\0"
    assert _scan(scanner, tmp_path / "sample.jar", bytes(data))[1]["archive_executable"] == 35


@pytest.mark.parametrize("form", ["the class is not in the file", "as a folder"])
def test_files_of_software_do_not_explain_a_start_that_cannot_be_read(scanner, tmp_path, form):
    words = b"This licence grants permission to use, copy and modify the software without warranty or liability."
    extras = [("LICENSE.txt", words), ("readme.txt", b"Read me"), ("plugins/a.dll", b"MZ" + bytes(200)),
              ("app.properties", b"a=b"), ("config.xml", b"<a/>")]
    raw = {**READ, **UNREAD}[form]
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        files = [(info.filename, z.read(info)) for info in z.infolist()]
    assert _scan(scanner, tmp_path / "sample.jar", jar(*files, *extras))[1].get("archive_executable") == 35
