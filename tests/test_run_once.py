"""CR-72. Registry data and inert placeholders, never imported or launched."""

import io
import zipfile

import pytest

import RansomwareScanner as RS
from detectors.script_analysis import ScriptAnalyzer
from tests.test_scanner_integration import _config
from tests.test_windows_actions import _expand, _startup

LOCAL = r"%windir%\temp\SetupExample.exe /finish"
SCORE = "script_behaviour"


def _quoted(command):
    return '"' + command.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _hex1(command):
    return _expand(command).replace("hex(2):", "hex(1):")


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("one-time")
    scanner = RS.RansomwareScanner(_config(tmp, isolate_scans=False, qr_scan_enabled=False))

    def run(text, members=None):
        path = tmp / "scan" / "example.reg"
        data = text.encode("utf-16")
        if members is not None:
            path = path.with_suffix(".zip")
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("settings/entry.reg", data)
                for key, value in members.items():
                    z.writestr(key, value)
            data = out.getvalue()
        path.write_bytes(data)
        r = scanner.scan_file(str(path))
        assert not r["scan_results"].get("layer_errors")
        return r
    return run


@pytest.mark.parametrize("encode", [_quoted, _hex1, _expand])
@pytest.mark.parametrize("command", [LOCAL, r'"C:\Program Files\Example Tools\Finish.exe" /end',
                                      r"C:\Apps\Tool.exe", "Editor.exe /finish"])
def test_one_local_program_keeps_its_reason_below_medium(scan, command, encode):
    r = scan(_startup(encode(command)))
    assert 0 < r["risk_score"] < 25
    contribution = next(c for c in r["score_breakdown"]["contributions"] if c["indicator"] == SCORE)
    assert "runonce" in contribution["detail"].lower()


@pytest.mark.parametrize("encode", [_quoted, _hex1, _expand])
def test_permanent_startup_never_gets_the_reduction(scan, encode):
    assert scan(_startup(encode(LOCAL), key="Run"))["risk_score"] >= 25


@pytest.mark.parametrize("encode", [_quoted, _hex1, _expand])
@pytest.mark.parametrize("target,minimum", [
    (r'"C:\Windows\System32\CmD.ExE" /c REM example', 60),
    (r'"%SystemRoot%\System32\WiNdowsPowerShell\v1.0\PoWeRsHeLl.EXE" -help', 60),
    (r"%CoMsPeC% /c REM example", 25),
    (r"C:\Tools\PwSh.exe -help", 60),
    (r"C:\Windows\System32\wScRiPt.exe dummy", 60),
    (r'"C:\Windows\System32\CScript.exe" placeholder', 60),
    (r"MsHtA.exe placeholder", 60),
    (r"C:\Windows\System32\rUnDlL32.exe dummy", 60),
    (r"regsvr32.exe dummy", 60),
    (r'"C:\Windows\System32\msiexec.exe" /?', 60),
    (r"C:\Windows\System32\forfiles.exe /?", 60),
    (r"C:\Tools\pythonw.exe placeholder", 25),
    (r"C:\Tools\powershell_ise.exe placeholder", 25),
    (r"C:\Windows\System32\reg.exe placeholder", 25),
    (r"\\server.invalid\share\setup.exe", 60),
    (r'"\\server.invalid@SSL\DavWWWRoot\share\setup.exe" /quiet', 25),
    (r"file://server.invalid/updates/Setup.exe", 60),
    (r"https://server.invalid/updates/Setup.exe", 60),
    (r'C:\Tools\setup.exe "\\server.invalid\share\data"', 25),
    (r'%APPDATA%\Acme\tool.exe -q', 25),
    (r'"%LocalAppData%\A B\tool.exe"', 25),
    (r"%USERPROFILE%\Downloads\tool.exe", 25),
    (r"C:\Users\Public\A.exe", 25),
    (r"C:\Users\Test\AppData\Roaming\A.exe", 25),
    (r"%ProgramData%\sample\Demo.exe", 25),
    (r"C:\PrOgRaMdAtA\Demo.exe", 25),
    (r"%PUBLIC%\Demo.exe", 25),
    (r"%TEMP%\Demo.exe", 25),
    (r"C:/Downloads/Demo.exe", 25),
])
def test_high_risk_targets_never_lose_their_score(scan, target, minimum, encode):
    assert scan(_startup(encode(target)))["risk_score"] >= minimum


@pytest.mark.parametrize("second,minimum", [
    (_startup(_quoted("Tool.exe"), key="Run"), 25),
    (_startup(_quoted(r"%APPDATA%\other.exe")), 25),
    (_startup(_expand("cmd.exe /c REM example")), 60),
    (_startup(_expand(r"\\server.invalid\share\other.exe")), 60),
    (_startup(_quoted("another.exe")), 25),
])
@pytest.mark.parametrize("reverse", [False, True])
def test_a_second_entry_in_either_order_does_not_reduce_the_score(scan, second, minimum, reverse):
    first = _startup(_expand(LOCAL))
    assert scan(second + first if reverse else first + second)["risk_score"] >= minimum


def test_archive_uses_member_names_not_just_the_location_in_the_registry(scan):
    text = _startup(_expand(LOCAL))
    r = scan(text, {"placeholder.txt": b"readme"})
    assert 35 < r["risk_score"] < 50
    assert any(c["indicator"] == "archive_member:script_behaviour"
               for c in r["score_breakdown"]["contributions"])


@pytest.mark.parametrize("name", ["SetupExample.exe", "directory/SETUPEXAMPLE.Exe", "other/setupexample.exe. "])
@pytest.mark.parametrize("encode", [_quoted, _hex1, _expand])
def test_a_matching_program_keeps_the_full_score_even_in_another_directory(scan, name, encode):
    text = _startup(encode(LOCAL))
    r = scan(text, {name: b"MZ" + bytes(512)})
    assert r["risk_score"] >= 60
    reg = next(m for m in r["scan_results"]["archive"]["member_results"] if m["name"].endswith(".reg"))
    assert reg["risk_score"] >= 25


def test_sibling_context_cannot_leak_across_scans(scan):
    text = _startup(_expand(LOCAL))
    assert scan(text, {"SetupExample.exe": b"placeholder"})["risk_score"] >= 60
    assert 0 < scan(text)["risk_score"] < 25


def test_the_end_of_a_truncated_file_might_have_other_entries():
    start = _startup(_quoted(LOCAL)).encode()
    data = start + _startup(_quoted("another.exe"), key="Run").encode()
    r = ScriptAnalyzer(max_read=len(start)).analyze_file("example.reg", data)
    assert r.truncated
    assert "persistence" in r.categories


@pytest.mark.parametrize("command", [
    r"C:\Other\..\Apps\tool.exe", r"relative\tool.exe", r"X:tool.exe",
    r"%UNKNOWN%\tool.exe", r"%HOMEDRIVE%\Users\example\tool.exe",
    r"C:\Users\Other\Desktop\tool.exe", r"C:\PROGRA~3\Example\tool.exe",
    r"C:\Other\tool.exe https://host.invalid/a", r"C:\Other\tool.exe %CoMsPeC%",
    r"C:\Other\tool.exe another.exe", r"C:\Other\tool.exe /x:example.ps1",
    r"C:\Other\tool.exe /name //host.invalid/share/data", r"C:\Apps\tool.exe /x %TEMP%",
    r"C:\Other\javaw.exe example", r"C:\Other\msbuild.exe example",
    r"C:\Other\wsl.exe example", r"C:\Other\rEGedit.EXE example",
    r"C:\Other\mShTa.exe example", r"C:\Other\wmic.exe example",
    r"C:\Other\pcalua.exe example", r"C:\Other\conhost.exe example",
    r"C:\Other\py.exe example", r"C:\Other\node.exe example",
    r"C:\Other\msdt.exe example", r"C:\Other\rEgAsm.exe example",
    r"C:\Other\schtasks.exe example", r"C:\Other\winrs.exe example",
    r"C:\Other\TScON.exe example", r"C:\Other\runas.exe example",
])
def test_other_launchers_and_ambiguous_values_cannot_qualify(scan, command):
    assert scan(_startup(_quoted(command)))["risk_score"] >= 25


@pytest.mark.parametrize("key", ["RunOnceEx", r"Policies\Explorer\Run"])
def test_other_keys_are_not_one_time_starts(scan, key):
    assert scan(_startup(_expand(LOCAL), key=key))["risk_score"] >= 25


@pytest.mark.parametrize("target,minimum", [(LOCAL, 25), ("cmd.exe /c REM example", 60)])
@pytest.mark.parametrize("reverse", [False, True])
def test_broken_data_does_not_hide_other_entries_or_look_complete(scan, target, minimum, reverse):
    first = _startup(_quoted(target))
    broken = _startup("hex(1):gg,ff")
    result = scan(broken + first if reverse else first + broken)
    assert result["risk_score"] >= minimum
    assert result["scan_status"] == "partial"


def test_incomplete_listing_and_outer_archives_are_conservative():
    from detectors.windows_actions import archive_programs
    text = _startup(_quoted(LOCAL)).encode()
    reader = ScriptAnalyzer()

    def categories():
        return reader.analyze_file("example.reg", text).categories
    with archive_programs([], complete=False):
        assert "persistence" in categories()
        with archive_programs(["other.exe"], complete=True):
            assert "persistence" in categories()
    with archive_programs(["outer!/SetupExample.exe"], complete=True):
        with archive_programs(["inner!/Example.reg"], complete=True):
            assert "persistence" in categories()
    assert "one_time_start" in categories()


@pytest.mark.parametrize("target", [
    r"C:\Other\starter.exe helper.dll",
    r"C:\Other\starter.exe /open helper.msi",
    r"C:\Other\starter.exe /open helper.msc",
    r"C:\Other\starter.exe /open helper.jar",
    r"C:\Other\starter.exe /open helper.py",
    r"C:\Other\starter.exe /open helper.sct",
    r"C:\Other\starter.exe /open helper.wsh",
    r"C:\Other\starter.exe /open helper.cpl",
    r"C:\Other\starter.exe /open helper.inf",
    r"C:\Other\starter.exe /open helper.url",
    r"C:\Other\starter.exe /open helper.reg",
    r"C:\Other\mshta.exe /open helper.hta",
    r"C:\Other\msxsl.exe /open helper.xsl",
])
def test_local_target_with_a_second_code_reference_is_not_a_lone_program(scan, target):
    assert scan(_startup(_quoted(target)))["risk_score"] >= 25
