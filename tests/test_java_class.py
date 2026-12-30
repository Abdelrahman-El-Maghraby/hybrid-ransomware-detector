"""CR-88. Inert class records only. No runtime, compiler, executable or network."""

import struct
import zipfile

import pytest

import RansomwareScanner as RS
from tests.test_scanner_integration import _config


def _short(n):
    return struct.pack(">H", n)


def _size(data):
    return struct.pack(">I", len(data)) + data


def sample(*references, name="demo/Example", words=(), body=b"\xb1", extra=b"", flags=9, output=None, compiled=False, constructor=None):
    """Only a return instruction by default. Method references are never called."""
    pool = []

    def entry(tag, data):
        pool.append(bytes([tag]) + data)
        return _short(len(pool))

    def utf8(text):
        data = text.encode("utf-8")
        return entry(1, _short(len(data)) + data)

    def cls(text):
        return entry(7, utf8(text))

    this, parent = cls(name), cls("java/lang/Object")
    main, desc, code = utf8("main"), utf8("([Ljava/lang/String;)V"), utf8("Code")
    for owner, method in references:
        entry(10, cls(owner) + entry(12, utf8(method) + utf8("()V")))
    for text in words:
        entry(8, utf8(text))
    stack = 0
    if output is not None:
        # getstatic, ldc, invokevirtual, return. The only possible operation is console output.
        stream = entry(9, cls("java/lang/System") + entry(12, utf8("out") + utf8("Ljava/io/PrintStream;")))
        literal = entry(8, utf8(output))
        show = entry(10, cls("java/io/PrintStream") + entry(12, utf8("println") + utf8("(Ljava/lang/String;)V")))
        body = b"\xb2" + stream + b"\x12" + literal[1:] + b"\xb6" + show + b"\xb1"
        stack = 2
    prefix = tail = debug = b""
    if compiled:
        # Standard constructor plus line and source information, as in a compiled source file.
        init, no_args = utf8("<init>"), utf8("()V")
        index = entry(10, parent + entry(12, init + no_args))
        create = b"\x2a\xb7" + index + b"\xb1" if constructor is None else constructor
        debug = utf8("LineNumberTable") + _size(_short(1) + _short(0) + _short(1))
        tail = utf8("SourceFile") + _size(utf8("Example.java"))
        code_attr = _short(1) + _short(1) + _size(create) + _short(0) + _short(1) + debug
        prefix = _short(1) + init + no_args + _short(1) + code + _size(code_attr)
    if extra:
        pool.append(extra)
    data = _short(stack) + _short(1) + _size(body) + _short(0) + _short(int(compiled)) + debug
    method = _short(flags) + main + desc + _short(1) + code + _size(data)
    return (bytes.fromhex("cafebabe00000034") + _short(1 + len(pool)) + b"".join(pool)
            + _short(33) + this + parent + _short(0) + _short(0) + _short(1 + int(compiled)) + prefix + method + _short(int(compiled)) + tail)


# Each adds evidence to the same control, without instructions to perform these actions.
PROCESS = ("java/lang/ProcessBuilder", "start")
DOWNLOAD = ("java/net/URL", "openStream")
DEFINE = ("java/lang/ClassLoader", "defineClass")
CIPHER = ("javax/crypto/Cipher", "doFinal")
WALK = ("java/nio/file/Files", "walk")
WRITE = ("java/nio/file/Files", "write")
REFERENCES = [
    ((PROCESS,), "process"),
    ((("java/lang/Runtime", "exec"),), "process"),
    ((DOWNLOAD, PROCESS), "download and launch"),
    ((DEFINE, CIPHER), "decoded code loading"),
    ((DEFINE, ("java/util/Base64$Decoder", "decode")), "decoded code loading"),
    ((WALK, CIPHER, WRITE), "bulk encryption"),
    ((("java/util/prefs/Preferences", "put"),), "persistence"),
    ((("javax/script/ScriptEngine", "eval"),), "script"),
    ((("java/lang/System", "loadLibrary"),), "native"),
    ((("java/lang/reflect/Method", "invoke"),), "reflection"),
    ((("java/lang/invoke/MethodHandles$Lookup", "findVirtual"),), "reflection"),
    ((("java/lang/Class", "forName"),), "reflection"),
    ((("java/net/URLClassLoader", "<init>"),), "code loading"),
]


def read(raw):
    from detectors.java_class import inspect_class
    return inspect_class(raw)


def test_read_a_class_not_a_string_search():
    info = read(sample())
    assert info.name == "demo/Example" and info.main and info.passive
    assert not info.references
    words = read(sample(words=("java/lang/Runtime", "exec", "java/lang/ProcessBuilder", "start")))
    assert "process" not in words.references
    assert not words.passive  # unexplained data
    assert not read(sample(flags=1)).main


@pytest.mark.parametrize(("methods", "expected"), REFERENCES)
def test_symbolic_references_are_evidence_not_execution(methods, expected):
    info = read(sample(*methods))
    assert expected in info.references and not info.passive


def test_unknown_call_obscure_names_or_unrecognised_instructions_prevent_a_discount():
    assert not read(sample(("demo/Other", "print"))).passive
    assert not read(sample(name="a/a")).passive
    assert not read(sample(body=b"\x00\xb1")).passive


def test_every_truncation_and_unknown_constant_stops_inspection():
    data = sample(PROCESS, DOWNLOAD)
    for n in range(len(data)):
        with pytest.raises(ValueError):
            read(data[:n])
    for changed in (b"x" + data[1:], data + b"x", sample(extra=b"\x02"), sample(extra=b"\x07\0\0"),
                    sample(extra=b"\x0a\xff\xff\0\x01"), sample(extra=b"\x05" + bytes(8)),
                    sample(extra=b"\x01\xff\xff")):
        with pytest.raises(ValueError):
            read(changed)


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("jars")))


def scan(scanner, tmp_path, raw, *, extras=None, main="demo.Example", attributes=b""):
    p = tmp_path / "review.jar"
    header = b"Manifest-Version: 1.0\r\nMain-Class: " + main.encode() + b"\r\n" + attributes + b"\r\n"
    with zipfile.ZipFile(p, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", header)
        archive.writestr(main.replace(".", "/") + ".class", raw)
        for name, data in (extras or {}).items():
            archive.writestr(name, data)
    return scanner.scan_file(str(p))


@pytest.mark.parametrize("output", [None, "ordinary report"])
def test_fully_understood_launcher_is_still_visible(scanner, tmp_path, output):
    r = scan(scanner, tmp_path, sample(output=output))
    assert 0 < r["risk_score"] < 25
    assert [c["indicator"] for c in r["score_breakdown"]["contributions"]] == ["archive_java_launcher"]
    assert r["scan_results"]["archive"]["executable_members"]


@pytest.mark.parametrize(("methods", "expected"), REFERENCES)
def test_copying_the_control_cannot_silence_references(scanner, tmp_path, methods, expected):
    r = scan(scanner, tmp_path, sample(*methods))
    assert r["risk_score"] >= 35
    assert expected in r["scan_results"]["archive"]["java"]["references"]


@pytest.mark.parametrize("other", [
    {"data/Helper.class": sample(PROCESS, name="data/Helper")},
    {"data/Helper.class": b"incomplete"},
    {"data/Helper.class": sample(name="data/Helper")},
    {"data/report.ps1": b"# inert"},
    {"native/data": b"MZ" + bytes(80)},
    {"META-INF/versions/11/demo/Example.class": sample(PROCESS)},
    {"META-INF/other.xml": b"<library/>", "folder/license.txt": b"All rights reserved. No warranty."},
])
def test_copying_an_ordinary_launcher_cannot_explain_another_member(scanner, tmp_path, other):
    assert scan(scanner, tmp_path, sample(), extras=other)["risk_score"] >= 35


def test_ambiguous_or_incomplete_class_and_extra_manifest_attributes_still_count(scanner, tmp_path):
    for raw in (sample()[:-1], sample(body=b"\x00\xb1"), sample(name="demo/Other"), sample(flags=1)):
        assert scan(scanner, tmp_path, raw)["risk_score"] >= 35
    assert scan(scanner, tmp_path, sample(name="a/a"), main="a.a")["risk_score"] >= 35
    for line in (b"Class-Path: extra.jar\r\n", b"Main-Class: data.Helper\r\n", b"Launcher-Agent-Class: data.Agent\r\n"):
        assert scan(scanner, tmp_path, sample(), attributes=line)["risk_score"] >= 35


def test_a_member_scan_limit_is_never_evidence_of_safety(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "archive_scan_members", 1)
    r = scan(scanner, tmp_path, sample())
    assert r["risk_score"] >= 35 and r["scan_results"]["archive"]["not_scanned_budget"] == 1


def test_console_output_does_not_neutralise_other_calls(scanner, tmp_path):
    assert scan(scanner, tmp_path, sample(PROCESS, output="ordinary report"))["risk_score"] >= 35
    assert scan(scanner, tmp_path, sample(output="x" * 4096))["risk_score"] >= 35


def test_references_can_be_split_between_classes(scanner, tmp_path):
    r = scan(scanner, tmp_path, sample(DOWNLOAD), extras={"another/Example.class":
             sample(PROCESS, name="another/Example")})
    assert r["risk_score"] >= 35
    evidence = r["scan_results"]["archive"]["java"]
    assert evidence["checked"] == 2 and "download and launch" in evidence["references"]


def test_fake_or_truncated_data_does_not_consume_unbounded_work():
    for raw in (b"", b"\xca\xfe\xba\xbe" + bytes(4) + b"\xff\xff", sample() + bytes(3 * 1024 * 1024)):
        with pytest.raises(ValueError):
            read(raw)


def test_compiler_constructor_and_line_info_are_decoded(scanner, tmp_path):
    ordinary = sample(compiled=True, output="hello")
    assert read(ordinary).passive
    assert 0 < scan(scanner, tmp_path, ordinary)["risk_score"] < 25
    for change in (dict(constructor=b"\xb1"), dict(constructor=b"\x00\xb1")):
        assert scan(scanner, tmp_path, sample(compiled=True, **change))["risk_score"] >= 35


def test_symbolic_and_instruction_evidence_stay_separate():
    assert not read(sample(PROCESS)).calls
    # A symbolic reference with no implementation, in a non-runnable test record.
    call = bytes.fromhex("b6000db1")
    assert "process" in read(sample(PROCESS, body=call)).calls
    # An operand containing an invocation byte is not itself an instruction.
    assert not read(sample(PROCESS, body=bytes.fromhex("11b6000db1"))).calls
    for invalid in (b"\xb6", b"\xb6\xff\xff", b"\xc4", b"\xaa", b"\xab", b"\xff"):
        with pytest.raises(ValueError):
            read(sample(body=invalid))


@pytest.mark.parametrize("code", [
    "c4150000b1", "c48400000001b1", "aa00000000000000000000000000000000000000b1",
    "ab00000000000000000000010000000000000000b1"
])
def test_switch_and_wide_operands_do_not_hide_subsequent_calls(code):
    assert "process" in read(sample(PROCESS, body=bytes.fromhex(code[:-2] + "b6000db1"))).calls


@pytest.mark.parametrize("prefix", [b"preface", b"PK", b"\x7fELF" + bytes(32)])
def test_a_jar_with_additional_unchecked_bytes_still_counts(scanner, tmp_path, prefix):
    scan(scanner, tmp_path, sample())
    path = tmp_path / "review.jar"
    data = path.read_bytes()
    for altered in (prefix + data, data + prefix):
        path.write_bytes(altered)
        assert scanner.scan_file(str(path))["risk_score"] >= 35


def test_an_unreadable_or_over_budget_class_is_reported(scanner, tmp_path, monkeypatch):
    from detectors import java_class
    for raw in (sample()[:-1], sample() + bytes(10), sample(extra=b"\x07\x00\x00")):
        r = scan(scanner, tmp_path, raw)
        assert r["risk_score"] >= 35 and r["scan_results"]["archive"]["java"]["unreadable"] == 1
    monkeypatch.setattr(java_class, "MAX_PACKAGE_BYTES", len(sample()) - 1)
    r = scan(scanner, tmp_path, sample())
    assert r["risk_score"] >= 35 and r["scan_results"]["archive"]["java"]["limited"]


def test_any_extraction_limit_remains_visible(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner.container_extractor, "max_members", 2)
    r = scan(scanner, tmp_path, sample(), extras={"one.txt": "extra"})
    assert r["risk_score"] >= 45
    assert r["scan_results"]["archive"]["java"]["limited"]


def test_an_archive_comment_or_empty_extra_record_does_not_qualify(scanner, tmp_path):
    r = scan(scanner, tmp_path, sample(), extras={"unrelated/": ""})
    assert r["risk_score"] >= 35
    scan(scanner, tmp_path, sample())
    p = tmp_path / "review.jar"
    with zipfile.ZipFile(p, "a") as archive:
        archive.comment = b"unreviewed"
    assert scanner.scan_file(str(p))["risk_score"] >= 35


def test_minimal_deflated_class_with_console_output(scanner, tmp_path):
    path = tmp_path / "simple.jar"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("sample/Launcher.class", sample(name="sample/Launcher", output="hello", compiled=True))
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: sample.Launcher\n\n")
    assert 0 < scanner.scan_file(str(path))["risk_score"] < 25


def test_entry_class_is_not_trusted_before_the_archive_scan_finishes(scanner, tmp_path, monkeypatch):
    events = []
    monkeypatch.setattr(scanner, "member_listener", lambda *data: events.append(data), raising=False)
    r = scan(scanner, tmp_path, sample())
    assert r["risk_score"] == 10
    early = [signal for event, kind, signal in events if (event, kind) == ("container", "archive")]
    assert len(early) == 1 and early[0].executable_members and not early[0].simple_java_launcher


def test_unscanned_members_do_not_qualify_at_a_depth_limit(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "max_nesting", 0)
    r = scan(scanner, tmp_path, sample())
    assert r["risk_score"] >= 35
    review = r["scan_results"]["archive"]["java"]
    assert review["limited"] and not review["simple"]


def test_startup_write_and_missing_call_evidence_are_distinct():
    a = read(sample(WRITE, words=("Software/Example/CurrentVersion/Run",)))
    assert "persistence" in a.references and not a.calls
    native = read(sample(("java/lang/System", "load"), body=bytes.fromhex("b8000db1")))
    script = read(sample(("javax/script/ScriptEngine", "eval"), body=bytes.fromhex("b9000d0100b1")))
    assert native.calls == {"native"} and script.calls == {"script"}


@pytest.mark.parametrize("extra", [
    b"\x01\0\x01\xff", b"\x01\0\x01\0", b"\x01\0\x04" + "\U00010000".encode()], ids=["no text", "zero", "four bytes"])
def test_a_text_that_java_would_not_write_bars_the_discount(extra):
    """It ended the reading before, so that such a text switched every finding of the class off (CR-122)."""
    assert read(sample()).passive
    assert not read(sample(extra=extra)).passive
    assert "process" in read(sample(PROCESS, extra=extra)).references
