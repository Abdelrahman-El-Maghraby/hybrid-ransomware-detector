"""CR-56: a program in an archive. Ordinary software comes with the files that belong to it: a licence,
settings, code. An attack is most often the program alone, or a program among somebody's documents."""

import gzip
import hashlib
import io
import struct
import tarfile
import zipfile
from email.message import EmailMessage

import pytest

import RansomwareScanner as RS
from aegis_gui.findings import CLEAN, findings
from detectors.software_package import MAX_READ
from tests.helpers import make_pe
from tests.java_records import EXEC, Record
from tests.lnk_builder import shortcut
from tests.test_hidden_members import disk, rar, seven
from tests.test_scanner_integration import _config

PROGRAM = make_pe()
LICENCE = (b"Example Licence\r\n\r\nPermission is granted to use this program. It is provided as it is,\r\n"
           b"without warranty of any kind. The authors are not liable for damages.\r\n")
XML, INI, JSON, PDF = b"<a/>\n", b"[Main]\r\nLanguage=en\r\n", b"{\"name\": \"example\"}\n", b"%PDF-1.4\n%%EOF\n"
FILM = b"\0\0\0\x14ftypqt  " + bytes(8)
SCRIPT = b"document.title = 'Hello';\n"
PAGE = b"<html><head><title>a</title></head><body><script src=\"js/script.js\"></script></body></html>"
EDITOR = {"editor.exe": PROGRAM, "license.txt": LICENCE, "readme.txt": b"Start editor.exe.\r\n", "plugins/a.dll": PROGRAM}
SIDE_LOADED = {"Meeting.exe": PROGRAM, "wwlib.dll": PROGRAM}

SOFTWARE = {
    "a licence beside it": EDITOR,
    "a licence above it": {"tool/bin/tool.exe": PROGRAM, "tool/COPYING": LICENCE},
    "a licence in a folder below": {"tool.exe": PROGRAM, "docs/licenses/LICENSE.zlib": LICENCE},
    "a licence with the name of a part": {"app/app.exe": PROGRAM, "app/LICENSES.chromium.html": LICENCE},
    "terms": {"procexp.exe": PROGRAM, "Eula.txt": LICENCE},
    "notices": {"driver/driver.exe": PROGRAM, "driver/THIRD_PARTY_NOTICES.driver": LICENCE},
    "two programs with a licence each": {"t/one/one.exe": PROGRAM, "t/one/LICENSE": LICENCE,
                                         "t/two/two.exe": PROGRAM, "t/two/LICENSE": LICENCE},
    "settings, a manual and code": {"cpu.exe": PROGRAM, "cpu.ini": INI, "cpu_readme.txt": b"a", "cpu.cs": b"class A { }"},
    "a project": {"hw/Program.cs": b"class A { }", "hw/hw.sln": b"a", "hw/hw.csproj": XML, "hw/bin/hw.exe": PROGRAM},
    "a printer": {"Setup.exe": PROGRAM, "x64/p.inf": INI, "x64/p.cat": b"0", "x64/p.sys": PROGRAM, "setup.ini": INI},
    "an application of a Mac": {"X.app/Contents/Info.plist": XML, "X.app/Contents/MacOS/X": b"\xcf\xfa\xed\xfe" + bytes(99),
                                "X.app/Contents/Resources/X.icns": b"icns", "X.app/Contents/Resources/en.lproj/a.strings": b"a"},
    "scripts of a project": {"p-main/LICENSE": LICENCE, "p-main/gradlew.bat": b"@echo off\r\n", "p-main/src/A.java": b"class A { }"},
    "a shortcut of its own": {"App.lnk": shortcut("D:\\x\\App\\App.exe", relative=".\\App\\App.exe"), "App/App.exe": PROGRAM},
    "a help file of its own": {"tool64.exe": PROGRAM, "tool.chm": b"ITSF", "readme.txt": b"a"},
    "a console of its own": {**EDITOR, "editor.com": PROGRAM},
    "a page and its script": {"index.html": PAGE, "js/script.js": SCRIPT},
    "a page with a style": {"site/index.html": b"<html></html>", "site/a.css": b"b{}", "site/a.js": SCRIPT},
    "a page that a Mac packed": {"a/index.html": PAGE, "a/js/script.js": SCRIPT, "__MACOSX/a/js/._script.js": b"\0\5\x16\7",
                                 "__MACOSX/a/._index.html": b"\0\5\x16\7"},
    "a page with folders of its own": {"index.html": b"<html></html>", "css/a.css": b"b{}", "lang/it.js": SCRIPT},
    "a Node project": {"package.json": JSON, "index.js": b"module.exports = 1;\n"},
    "a part of a Node project": {"package/package.json": JSON, "package/README.md": b"a", "package/a.node": b"\xcf\xfa\xed\xfe" + bytes(99)},
    "an extension of a browser": {"manifest.json": JSON, "background.js": SCRIPT, "icon.png": b"\x89PNG"},
}
ALONE = {
    "a program alone": {"Invoice.exe": PROGRAM},
    "a script alone": {"Invoice.js": SCRIPT},
    "a password": {"Setup.exe": PROGRAM, "password.txt": b"1234"},
    "a manual": {"Setup.exe": PROGRAM, "readme.txt": b"Run it."},
    "a key named licence": {"Setup.exe": PROGRAM, "License.txt": b"Key: AAAA-BBBB-CCCC-DDDD"},
    "a contract named licence": {"Setup.exe": PROGRAM, "Business License.pdf": b"%PDF-1.4\n" + LICENCE + b"%%EOF\n"},
    "documents": {"Offer.pdf": PDF, "List.csv": b"a;b", "Letter.odt": b"PK", "Contract.exe": PROGRAM},
    "photos and films": {"D/1.jpg": b"\xff\xd8\xff\xe0", "D/2.heic": FILM, "D/3.mov": FILM, "D/4.mkv": FILM, "D/5.exe": PROGRAM},
    "a manual and settings": {"Setup.exe": PROGRAM, "readme.md": b"Run it.", "install.txt": b"a", "a.ini": INI},
    "a planted library": SIDE_LOADED,
    "a planted library with data": {**SIDE_LOADED, "a.dat": b"a", "b.bin": b"b", "c.tmp": b"c", "d.x7q": b"d", "thumbs": b"e"},
    "a planted library with data and settings": {**SIDE_LOADED, "a.dat": b"a", "a.ini": INI},
    "another folder has the licence": {"docs/tool/LICENSE": LICENCE, "Invoice/Invoice.exe": PROGRAM},
    "a page that does not know the script": {"Invoice.html": b"<html></html>", "Invoice.js": SCRIPT},
    "a shortcut with another name": {"Invoice.lnk": shortcut("D:\\x\\data\\setup.exe", relative=".\\data\\setup.exe"),
                                     "data/setup.exe": PROGRAM},
    "a program beside a page": {"index.html": PAGE, "a.css": b"b{}", "js/script.js": SCRIPT, "Player.exe": PROGRAM},
}
# What nobody needs in a package counts there as well.
ODD = {name: {**EDITOR, name: data} for name, data in {
    "Photo.scr": PROGRAM, "Photo.pif": PROGRAM, "a.com": PROGRAM, "a.cpl": PROGRAM, "a.xll": PROGRAM,
    "a.hta": b"<html></html>", "a.wsf": b"<job/>", "a.jse": b"a", "a.vbe": b"a", "a.scf": b"[Shell]\r\n",
    "a.vhd": b"a", "a.vhdx": b"a", "a.iso": b"a", "a.img": b"a", "a.one": b"a", "Invoice.pdf.exe": PROGRAM}.items()}


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    folder = tmp_path_factory.mktemp("software")
    scanner = RS.RansomwareScanner(_config(folder))

    def run(path, data=None):
        if data is not None:
            path.write_bytes(data)
        return scanner.scan_file(str(path))
    return run


def points(result):
    return {c["indicator"]: c["points"] for c in result["score_breakdown"]["contributions"]}


@pytest.mark.parametrize("files", SOFTWARE.values(), ids=SOFTWARE)
def test_software_with_its_files_is_no_finding(scan, tmp_path, files):
    result = scan(tmp_path / "tool.zip", zipped(files))
    assert (result["verdict"], points(result)) == ("Clean", {})
    archive = result["scan_results"]["archive"]
    assert not archive["executable_members"] and archive["packaged_programs"]
    assert "with the files that belong to" in archive["detail"]
    assert not any(member["archive_flags"] for member in archive["member_results"])


@pytest.mark.parametrize("files", ALONE.values(), ids=ALONE)
def test_a_program_without_such_files_counts(scan, tmp_path, files):
    result = scan(tmp_path / "tool.zip", zipped(files))
    assert points(result)["archive_executable"] == 35 and result["verdict"] == "Medium"


@pytest.mark.parametrize("name", ODD)
def test_what_nobody_needs_in_a_package_counts(scan, tmp_path, name):
    result = scan(tmp_path / "tool.zip", zipped(ODD[name]))
    assert points(result)["archive_executable"] == 35
    assert result["scan_results"]["archive"]["executable_members"] == ["tool.zip!/" + name]


@pytest.mark.parametrize("make", [rar, seven, disk], ids=["rar", "7z", "iso"])
def test_other_kinds_of_archives(scan, tmp_path, make):
    make(tmp_path / f"tool.{make.__name__}", EDITOR)
    name = {"rar": "tool.rar", "seven": "tool.7z", "disk": "tool.iso"}[make.__name__]
    (tmp_path / f"tool.{make.__name__}").rename(tmp_path / name)
    assert scan(tmp_path / name)["verdict"] == "Clean"


def test_a_compressed_tar(scan, tmp_path):
    with tarfile.open(tmp_path / "tool.tar.gz", "w:gz") as t:
        for name, data in {"tool-1.0/bin/tool": b"\xcf\xfa\xed\xfe" + bytes(99), "tool-1.0/LICENSE": LICENCE}.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            t.addfile(entry, io.BytesIO(data))
    assert scan(tmp_path / "tool.tar.gz")["verdict"] == "Clean"


def test_the_names_past_the_member_limit_are_evidence_too(scan, tmp_path):
    """Scripts are unpacked first, so that package.json is only a name in a large project."""
    project = {f"package/lib/{n}.js": b"1;\n" for n in range(520)}
    result = scan(tmp_path / "a.zip", zipped({**project, "package/package.json": JSON}))
    assert points(result) == {"archive_partially_scanned": 10}
    result = scan(tmp_path / "b.zip", zipped(project))
    assert points(result) == {"archive_executable": 35, "archive_partially_scanned": 10}


def test_each_archive_answers_for_itself(scan, tmp_path):
    """The licence outside says nothing about the program in the archive inside."""
    result = scan(tmp_path / "a.zip", zipped({"LICENSE": LICENCE, "a.md": b"a", "Invoice.zip": zipped(ALONE["a program alone"])}))
    assert result["scan_results"]["archive"]["executable_members"] == ["a.zip!/Invoice.zip!/Invoice.exe"]
    result = scan(tmp_path / "b.zip", zipped({"tool.zip": zipped(EDITOR)}))
    assert result["verdict"] == "Clean"


def test_software_that_comes_by_mail_counts(scan, tmp_path):
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = "a@example.com", "b@example.com", "Files"
    mail.set_content("See the file.")
    mail.add_attachment(zipped(EDITOR), maintype="application", subtype="zip", filename="tool.zip")
    result = scan(tmp_path / "a.eml", mail.as_bytes())
    assert points(result) == {"mail_attachment:archive_executable": 35}


def test_what_a_file_of_the_package_does_still_counts(scan, tmp_path):
    script = b"@echo off\r\nvssadmin delete shadows /all /quiet\r\n"
    assert scan(tmp_path / "tool.zip", zipped({**EDITOR, "clean.bat": script}))["verdict"] == "Critical"


def test_the_licence_is_read_not_only_named(scan, tmp_path):
    late = {**ALONE["a program alone"], "LICENSE": b" " * MAX_READ + LICENCE}
    assert "archive_executable" in points(scan(tmp_path / "a.zip", zipped(late)))
    wide = {**ALONE["a program alone"], "LICENSE.txt": b"\xff\xfe" + LICENCE.decode().encode("utf-16-le")}
    assert scan(tmp_path / "b.zip", zipped(wide))["verdict"] == "Clean"


def test_a_compressed_script_among_others_of_a_web_application(scan, tmp_path):
    folder = tmp_path / "assets"
    folder.mkdir()
    for n in range(4):
        (folder / f"part{n}.js.gz").write_bytes(gzip.compress(SCRIPT))
    assert scan(folder / "part0.js.gz")["verdict"] == "Clean"
    (folder / "part3.js.gz").unlink()                       # two others are no application
    assert points(scan(folder / "part0.js.gz")) == {"archive_executable": 35}
    (folder / "part3.js.gz").write_bytes(gzip.compress(SCRIPT))
    (folder / "Invoice.vbs.gz").write_bytes(gzip.compress(b"' nothing"))
    assert points(scan(folder / "Invoice.vbs.gz")) == {"archive_executable": 35}


def test_the_window_says_what_it_is(scan, tmp_path):
    [shown] = [f for f in findings(scan(tmp_path / "tool.zip", zipped(EDITOR))) if f.check == "Files inside archives"]
    assert shown.state == CLEAN and "2 program/script file(s) with the files that belong to software" in shown.text


def _bundle():
    # Synthetic bytes with one page, one load command and no machine code.
    info = b"<plist><dict><key>CFBundleExecutable</key><string>Editor</string></dict></plist>"
    resources = b"<plist><dict><key>files</key><dict/></dict></plist>"
    page = bytearray(4096)
    struct.pack_into("<8I", page, 0, 0xfeedfacf, 0, 0, 2, 1, 16, 0, 0)
    struct.pack_into("<4I", page, 32, 0x1d, 16, len(page), 20 + 44 + 128)
    directory = struct.pack(">9I4BI", 0xfade0c02, 44 + 128, 0x20001, 0, 44 + 96, 0, 3, 1,
                            len(page), 32, 2, 0, 12, 0)
    hashes = hashlib.sha256(resources).digest() + bytes(32) + hashlib.sha256(info).digest()
    blob = struct.pack(">5I", 0xfade0cc0, 20 + 44 + 128, 1, 0, 20)
    program = bytes(page) + blob + directory + hashes + hashlib.sha256(page).digest()
    return {"Editor.app/Contents/MacOS/Editor": program, "Editor.app/Contents/Info.plist": info,
            "Editor.app/Contents/_CodeSignature/CodeResources": resources}


def test_bundle_evidence_only_explains_its_own_executable(scan, tmp_path):
    result = scan(tmp_path / "app.zip", zipped({**_bundle(), "Invoice.exe": PROGRAM}))
    assert result["scan_results"]["archive"]["executable_members"] == ["app.zip!/Invoice.exe"]


@pytest.mark.parametrize("entry", ["MacOS/Editor", "Info.plist", "_CodeSignature/CodeResources"])
def test_bundle_evidence_must_match_the_bytes(scan, tmp_path, entry):
    files = _bundle()
    key = "Editor.app/Contents/" + entry
    files[key] = files[key][:64] + b"X" + files[key][65:]
    assert "archive_executable" in points(scan(tmp_path / "changed.zip", zipped(files)))


def test_extracted_empty_installation_placeholders_cannot_start(scan, tmp_path):
    items = {"Tool.pkg": b"", "remove.tool": b"", "install.ps1": b"", "real.exe": PROGRAM}
    result = scan(tmp_path / "fixtures.zip", zipped(items))
    assert result["scan_results"]["archive"]["executable_members"] == ["fixtures.zip!/real.exe"]


def test_node_module_import_and_export_only_explain_the_module(scan, tmp_path):
    items = {"lib.js": b"'use strict'; const lib = require('stream'); function start(x) { return lib; } module.exports = start;",
             "standalone.js": SCRIPT}
    result = scan(tmp_path / "module.zip", zipped(items))
    assert result["scan_results"]["archive"]["executable_members"] == ["module.zip!/standalone.js"]


def test_conflicting_names_do_not_inherit_package_evidence(scan, tmp_path):
    items = {"util.js": b"const fs = require('fs'); module.exports = fs;", "UTIL.js": SCRIPT,
             "stub.ps1": b"", "STUB.ps1": b"# different file"}
    result = scan(tmp_path / "ambiguous.zip", zipped(items))
    assert "archive_executable" in points(result)


def test_node_module_still_scores_its_actions(scan, tmp_path):
    data = b"const fs = require('fs'); module.exports = fs; 'Invoke-WebRequest $uri | iex';"
    result = scan(tmp_path / "tool.zip", zipped({"lib.js": data}))
    assert result["risk_score"] >= 50


@pytest.mark.parametrize("prefix", [
    b"// const a = require('b');\n// module.exports = a;\n",
    b"/* const a = require('b'); module.exports = a; */\n",
    b"var description = \"const a = require('b'); module.exports = a;\";\n",
    b"const a = require('b'); module.exports = a;\n",
    b"'use strict'; const a = require('b'); function f() { return a; } module.exports = f;\n",
], ids=["line-comments", "block-comment", "string", "markers", "extra-top-level-code"])
@pytest.mark.parametrize("body", [b"var other = 1;", b"var other = String.fromCharCode(65);"])
def test_unrelated_script_code_is_not_a_module(scan, tmp_path, prefix, body):
    result = scan(tmp_path / "only.zip", zipped({"utility.js": prefix + body}))
    assert "archive_executable" in points(result)


@pytest.mark.parametrize("metadata", [b"", XML, b" ", b"<plist><dict/></plist>"])
def test_empty_or_placeholder_bundle_metadata_explains_nothing(scan, tmp_path, metadata):
    files = {"Demo.app/Contents/MacOS/Demo": b"\xcf\xfa\xed\xfe" + bytes(200),
             "Demo.app/Contents/Info.plist": metadata,
             "Demo.app/Contents/_CodeSignature/CodeResources": metadata}
    assert "archive_executable" in points(scan(tmp_path / "bundle.zip", zipped(files)))


@pytest.mark.parametrize("filler", [b"", b" ", b"# completion", b"complete -c util\n"])
def test_companion_filenames_do_not_explain_a_powershell_program(scan, tmp_path, filler):
    files = {"util.ps1": b"$count = 1\r\n"}
    files.update({f"util.{shell}-completion": filler for shell in ("bash", "fish", "zsh")})
    assert "archive_executable" in points(scan(tmp_path / "script.zip", zipped(files)))


def test_jar_entry_point_is_still_visible_among_software_files(scan, tmp_path):
    items = {"META-INF/MANIFEST.MF": b"Main-Class: org.Demo\r\n",
             "org/Demo.class": b"\xca\xfe\xba\xbe" + bytes(64), "LICENSE": LICENCE,
             "org/x.xml": XML, "org/x.ini": INI, "org/x.json": JSON}
    result = scan(tmp_path / "tool.jar", zipped(items))
    assert points(result)["archive_executable"] == 35


def _starter():
    """CR-103: a Java library without any way to run code gets 10 points for the scripts in it instead of 35.
    The tests below ask which scripts count at all, so their packages hold a class that could start one."""
    record = Record("demo/Starter")
    record.method("value", record.call(*EXEC))
    return record.raw()


def _web_copies(script=SCRIPT):
    page = b'<html><head><link rel="stylesheet" href="a.css"></head><body><script src="app.js"></script></body></html>'
    assets = {"page.html": page, "a.css": b"p {color: red}", "app.js": script}
    return {**assets, **{k + ".gz": gzip.compress(v) for k, v in assets.items()}, "demo/Starter.class": _starter()}


def test_byte_identical_web_copies_remain_visible_and_scanned(scan, tmp_path):
    result = scan(tmp_path / "site.jar", zipped(_web_copies()))
    view = result["scan_results"]["archive"]
    assert points(result)["archive_executable"] == 35
    assert len(view["packaged_programs"]) == len(view["executable_members"]) == 1
    assert len(view["member_results"]) == 7


@pytest.mark.parametrize("change", [
    {"app.js.gz": gzip.compress(SCRIPT + b"window.name = 'different';")},
    {"app.js.gz": gzip.compress(SCRIPT + bytes(MAX_READ) + b"other"), "app.js": SCRIPT + bytes(MAX_READ)},
    {"app.js": b""}, {"APP.JS": SCRIPT}, {"APP.js.gz": gzip.compress(SCRIPT)},
    {"page.html": b""}, {"a.css": b""}, {"page.html.gz": gzip.compress(b"placeholder")},
    {"a.css.gz": gzip.compress(b"different")},
    {"other.js": SCRIPT, "other.js.gz": gzip.compress(SCRIPT)},
    {"other.cmd.gz": gzip.compress(b"rem empty")},
    {"sub/app.js.gz": gzip.compress(SCRIPT)},
    {"app.js.gz": zipped({"app.js": SCRIPT})},
    {"page.html": b'<!-- <script src="app.js"></script> -->',
     "page.html.gz": gzip.compress(b'<!-- <script src="app.js"></script> -->')},
], ids=["different", "tail", "empty", "ambiguous", "ambiguous-copy", "empty-page", "empty-style",
        "page-mismatch", "style-mismatch", "unrelated", "other-type", "other-directory", "renamed-zip", "comment"])
def test_ambiguous_compressed_programs_still_count(scan, tmp_path, change):
    result = scan(tmp_path / "app.jar", zipped({**_web_copies(), **change}))
    assert points(result)["archive_executable"] == 35


def test_duplicated_scripts_keep_independent_behaviour(scan, tmp_path):
    script = SCRIPT + b"var example = 'Invoke-WebRequest $uri | iex';"
    result = scan(tmp_path / "site.jar", zipped(_web_copies(script)))
    assert any(k.startswith("archive_member:") and v >= 50 for k, v in points(result).items())


@pytest.mark.parametrize("mapping", [
    b'{"version":3,"file":"chunk.js","sources":["view.ts"],"mappings":"AAAA"}',
    b'{"version":3,"file":"other.js","sources":["view.ts"],"mappings":"AAAA"}',
    b'{"version":3,"file":"chunk.js","sources":[],"mappings":""}',
    b'invalid',
])
def test_web_source_map_is_not_a_trust_signal(scan, tmp_path, mapping):
    chunk = b"window.title = document.title;\n//# sourceMappingURL=chunk.js.map\n"
    files = {**_web_copies(), "chunk.js": chunk, "chunk.js.gz": gzip.compress(chunk), "chunk.js.map": mapping}
    assert points(scan(tmp_path / "chunks.jar", zipped(files)))["archive_executable"] == 35


def test_web_copy_still_counts_when_the_scan_budget_was_exhausted(tmp_path):
    scanner = RS.RansomwareScanner(_config(tmp_path))
    scanner.archive_scan_members = 1
    p = tmp_path / "large.jar"
    p.write_bytes(zipped(_web_copies()))
    assert points(scanner.scan_file(str(p)))["archive_executable"] == 35


def test_a_script_without_browser_context_is_still_evidence(scan, tmp_path):
    result = scan(tmp_path / "site.jar", zipped(_web_copies(b"var a = 1;")))
    assert points(result)["archive_executable"] == 35


def test_a_page_comment_cannot_register_a_compressed_copy(scan, tmp_path):
    page = b'<link rel="stylesheet" href="a.css"><!-- <script src="app.js"></script> -->'
    items = {**_web_copies(), "page.html": page, "page.html.gz": gzip.compress(page)}
    assert points(scan(tmp_path / "site.jar", zipped(items)))["archive_executable"] == 35


@pytest.mark.parametrize("padding", [MAX_READ - 3, MAX_READ + 100])
def test_script_references_and_differences_across_chunks(scan, tmp_path, padding):
    script = b" " * padding + SCRIPT
    result = scan(tmp_path / "large.jar", zipped(_web_copies(script)))
    assert points(result)["archive_executable"] == 35
    changed = {**_web_copies(script), "app.js.gz": gzip.compress(script[:-1] + b";")}
    assert points(scan(tmp_path / "changed.jar", zipped(changed)))["archive_executable"] == 35


def test_web_copies_with_behaviour_retain_the_program_finding(scan, tmp_path):
    data = SCRIPT + b"var example = 'Invoke-WebRequest $uri | iex';"
    result = scan(tmp_path / "notes.jar", zipped(_web_copies(data)))
    assert points(result)["archive_executable"] == 35


@pytest.mark.parametrize("content", [b"// document.title\nvar a = 1;", b"var text = 'window.name';"])
def test_text_mention_only_does_not_explain_a_compressed_script(scan, tmp_path, content):
    assert points(scan(tmp_path / "mentions.jar", zipped(_web_copies(content))))["archive_executable"] == 35


@pytest.mark.parametrize("resource", [
    {"assets/task.sh": b"#!/bin/sh\necho 'inventory'\n"},
    {"assets/setup.ps1": b"Write-Output 'inventory'\n"},
    {"js/main.js": b"const m = require('path'); module.exports = m.basename;\n"},
    {"lib/other.so": b"\x7fELF" + bytes(40)},
    {"bin/entry": b"\x7fELF" + bytes(40)},
    {"lib/runtime.dylib": b"\xcf\xfa\xed\xfe" + bytes(40)},
    {"lib/native.dll": b"MZ" + bytes(64)},
    {"bin/program.exe": b"MZ" + bytes(64)},
    _web_copies(b"window.name = 'ordinary';\nvar unrelated = 1;"),
], ids=["shell", "powershell", "module", "shared-object", "elf", "dylib", "dll", "program", "paired-web"])
def test_packaging_metadata_cannot_attest_to_program_safety(scan, tmp_path, resource):
    contents = {"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
                "META-INF/maven/pom.xml": XML, "org/Example.class": b"\xca\xfe\xba\xbe" + bytes(36)}
    result = scan(tmp_path / "lib.jar", zipped({**contents, **resource}))
    assert points(result)["archive_executable"] == 35


def test_script_link_fields_and_a_command_in_an_identical_package(scan, tmp_path):
    info = b'const card = {tool:"curl",guide:"https://example.invalid/info"};'
    a = scan(tmp_path / "one.jar", zipped({"client.js": info}))
    b = scan(tmp_path / "two.jar", zipped({"client.js": info + b'var cmd = "curl https://example.invalid/info";'}))
    assert points(a) == {"archive_executable": 35}
    assert b["risk_score"] >= 55
    assert points(b)["archive_member:script_behaviour"] == 20


@pytest.mark.parametrize(("member", "data"), [
    ("folder/runner.cmd", b'@echo off\r\nif defined TOOL "%TOOL%" %*\r\n'),
    ("folder/program", b"\xcf\xfa\xed\xfe" + bytes(8) + b"\x02" + bytes(98)),
], ids=["argument forwarding", "extensionless Mach-O"])
def test_a_module_and_project_file_do_not_explain_an_independent_tar_launcher(scan, tmp_path, member, data):
    path = tmp_path / "example.tar.gz"
    files = {"folder/package.json": JSON, "folder/library.mjs": b"export const value = 3;", member: data}
    with tarfile.open(path, "w:gz") as archive:
        for name, raw in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(raw)
            archive.addfile(entry, io.BytesIO(raw))
    assert points(scan(path))["archive_executable"] == 35


def test_a_display_script_and_hex_lines_do_not_settle_a_limited_scan(scan, tmp_path):
    sources = {f"lib/Other{n}.class": b"unreadable" for n in range(501)}
    sources.update({"type/template.html.js": b"function view(x) { return x; } register(view);",
                    "type/list.html.js": b"\n".join([b"0123456789abcdef" * 2] * 4)})
    r = scan(tmp_path / "views.jar", zipped(sources))
    assert len(r["scan_results"]["archive"]["double_extension_members"]) == 2
    assert points(r) == {"archive_executable": 35, "archive_partially_scanned": 10,
                         "archive_double_extension": 60}
    assert r["risk_score"] == 100 and r["scan_status"] == "partial"


@pytest.mark.parametrize("companions", [
    {"manifest.json": JSON, "help.md": b"header"},
    {"config/tsconfig.json": JSON, "app.css": b"body{}"},
    {"package.json": JSON, "composer.json": JSON},
])
@pytest.mark.parametrize("program", ["start.exe", "install.ps1", "action.cmd"])
def test_a_single_project_marker_does_not_also_supply_a_settings_file(scan, tmp_path, companions, program):
    files = {program: PROGRAM if program.endswith(".exe") else b"echo Hello", **companions}
    assert points(scan(tmp_path / "project.zip", zipped(files)))["archive_executable"] == 35


@pytest.mark.parametrize(("member", "data"), [
    ("job.bat", b'@echo off\r\n"%TOOL%" %*\r\n'),
    ("job.CMD", '"%TOOL%" "%~1"'.encode("utf-16")),
    ("helper", b"\xce\xfa\xed\xfe" + bytes(8) + b"\x02" + bytes(48)),
    ("addon.node", b"\xcf\xfa\xed\xfe" + bytes(8) + b"\x02" + bytes(48)),
], ids=["bat", "cmd", "32-bit", "64-bit"])
def test_generic_project_files_do_not_explain_independent_launchers(scan, tmp_path, member, data):
    files = {member: data, "package.json": JSON, "a.js": SCRIPT, "lib.mjs": b"export const n = 3;",
             "README.md": b"notes", "x.ini": INI, "LICENSE": LICENCE}
    assert points(scan(tmp_path / "project.zip", zipped(files)))["archive_executable"] == 35


def test_a_long_command_file_cannot_hide_its_arguments_beyond_the_package_read(scan, tmp_path):
    files = {"start.cmd": b"rem note\r\n" * (MAX_READ // 8) + b'"%TOOL%" %*', "LICENSE": LICENCE}
    assert points(scan(tmp_path / "project.zip", zipped(files)))["archive_executable"] == 35


def test_a_separate_json_file_and_two_other_kinds_still_count(scan, tmp_path):
    files = {"package.json": JSON, "settings.json": JSON, "lib.mjs": b"export const n = 1;",
             "script.cmd": b"@echo hello"}
    assert points(scan(tmp_path / "project.zip", zipped(files))) == {}


@pytest.mark.parametrize("batch", [
    b'@echo off\r\nrem Tool.exe %*\r\necho Done\r\n',
    b'echo https://example.invalid/guide%20one\r\n',
    b'echo The parameter was %1\r\n',
])
def test_display_and_remark_lines_alone_are_not_argument_forwarders(scan, tmp_path, batch):
    files = {"readme.cmd": batch, "LICENSE": LICENCE}
    assert points(scan(tmp_path / "display.zip", zipped(files))) == {}


@pytest.mark.parametrize("batch", [
    b'echo Done & "%TOOL%" %*',
    b'rem Message\r\n"%TOOL%" %1',
    b'echo OK | "%TOOL%" %~f1',
    b'echo OK\r\n"%TOOL%" %2',
])
def test_remarks_and_display_text_cannot_hide_argument_forwarding(scan, tmp_path, batch):
    files = {"program.cmd": batch, "LICENSE": LICENCE}
    assert points(scan(tmp_path / "display.zip", zipped(files)))["archive_executable"] == 35


@pytest.mark.parametrize("data", [PROGRAM, b"\x7fELF" + bytes(12) + b"\x02\x00" + bytes(96)], ids=["PE", "ELF"])
def test_a_developer_resource_suffix_does_not_hide_a_native_program(scan, tmp_path, data):
    files = {"manifest.json": JSON, "guide.md": b"title", "lib.node": data}
    assert points(scan(tmp_path / "resources.zip", zipped(files)))["archive_executable"] == 35
