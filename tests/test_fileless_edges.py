"""Edges of the fileless check (core/fileless.py) on every platform.

The Windows memory walk runs against a fake kernel32, the macOS `ps` reads
against a recorder, and the memory scanner against a fake yara module, so
these paths are checked on the Linux coverage job. No process is started or
inspected besides this test's own, and every "command" is a plain string."""

import base64
import ctypes
import logging
import subprocess
import sys
import types

import pytest

from core import fileless as F


# ------------------------------------------------------------------ command lines
def test_decode_powershell_rejects_what_is_not_utf16_base64():
    assert F.decode_powershell("a") == ""                          # not base64 at all
    assert F.decode_powershell(base64.b64encode(b"abc").decode()) == ""   # odd UTF-16 length
    text = base64.b64encode("Get-Date".encode("utf-16-le")).decode().rstrip("=")
    assert F.decode_powershell(text) == "Get-Date"                 # padding restored


@pytest.mark.parametrize("cmd", ['""', "   ", ""])
def test_a_command_line_without_a_program_is_not_judged(cmd):
    assert F.classify_command(cmd) is None


def test_program_name_from_an_unclosed_quote():
    """With no closing quote, the rest of the line is the program, as Windows reads it."""
    assert F._program('"C:\\Tools\\PowerShell.exe') == "powershell"
    assert F._program('"C:\\Program Files\\x.exe" -a') == "x"


# ------------------------------------------------------------------ process facts
def test_memfd_exe_is_linux_only_and_quiet_for_a_gone_process(monkeypatch):
    monkeypatch.setattr(F.sys, "platform", "darwin")
    assert F.memfd_exe(1) == ""
    monkeypatch.setattr(F.sys, "platform", "linux")

    def gone(path):
        raise FileNotFoundError(path)
    monkeypatch.setattr(F.os, "readlink", gone)
    assert F.memfd_exe(999999) == ""
    monkeypatch.setattr(F.os, "readlink", lambda path: "/memfd:payload (deleted)")
    assert F.memfd_exe(5) == "/memfd:payload (deleted)"
    monkeypatch.setattr(F.os, "readlink", lambda path: "/usr/bin/python3")
    assert F.memfd_exe(5) == ""


def test_regions_without_marks_give_no_finding():
    assert F.Regions(checked=True).finding(1, "a") is None
    many = F.Regions(unbacked_exec=10, samples=[f"r{i}" for i in range(10)])
    low = many.finding(7, "a")
    assert low.severity == F.LOW and "r7" in low.detail and "r8" not in low.detail


def test_parse_maps_skips_short_lines_and_special_mappings():
    maps = "\n".join([
        "garbage",
        "7f00-7f01 r-x",                                       # too few fields
        "7f00-7f01 rx 00000000 00:00 0",                       # malformed permissions
        "7f00-7f01 r-xp 00000000 00:00 0 [vdso]",
        "7f00-7f01 r-xp 00000000 08:01 12 /usr/lib/libc.so.6",
        "7f10-7f11 rwxp 00000000 08:01 13 /usr/lib/jit.so",    # backed but RWX
        "7f20-7f21 r-xp 00000000 08:01 14 /tmp/x.so (deleted)",
    ])
    r = F.parse_maps(maps)
    assert (r.unbacked_exec, r.rwx, r.checked) == (1, 1, True)
    assert r.samples == ["7f10-7f11 rwxp /usr/lib/jit.so", "7f20-7f21 r-xp /tmp/x.so (deleted)"]


class FakeKernel32:
    """VirtualQueryEx over a list of (base, size, state, protect, type) regions."""

    def __init__(self, regions, handle=0x99):
        self.regions = regions
        self.handle = handle
        self.closed = []
        self.OpenProcess = self._open
        self.VirtualQueryEx = self._query
        self.CloseHandle = self._close

    class _Fn:
        def __init__(self, fn):
            self.fn = fn

        def __call__(self, *args):
            return self.fn(*args)

    def __setattr__(self, name, value):
        if name in ("OpenProcess", "VirtualQueryEx", "CloseHandle"):
            value = FakeKernel32._Fn(value)
        object.__setattr__(self, name, value)

    def _open(self, access, inherit, pid):
        assert access == 0x0400
        return self.handle

    def _query(self, h, addr, mbi_ref, size):
        address = addr.value or 0
        for base, length, state, protect, kind in self.regions:
            if base == address:
                mbi = mbi_ref._obj
                mbi.BaseAddress, mbi.RegionSize = base, length
                mbi.State, mbi.Protect, mbi.Type = state, protect, kind
                return ctypes.sizeof(mbi)
        return 0

    def _close(self, h):
        self.closed.append(h)


def _windows(monkeypatch, k32):
    monkeypatch.setattr(F.sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: k32, raising=False)


def test_windows_regions_count_private_and_writable_code(monkeypatch):
    k32 = FakeKernel32([
        (0x0, 0x1000, F.MEM_COMMIT, F.PAGE_EXECUTE_READ, F.MEM_IMAGE),           # a DLL: fine
        (0x1000, 0x1000, F.MEM_COMMIT, F.PAGE_EXECUTE_READWRITE, F.MEM_PRIVATE),  # shellcode
        (0x2000, 0x2000, F.MEM_COMMIT, F.PAGE_EXECUTE_WRITECOPY, F.MEM_MAPPED),   # RWX mapped
        (0x4000, 0x1000, 0x2000, F.PAGE_EXECUTE_READ, F.MEM_PRIVATE),             # reserved
        (0x5000, 0x1000, F.MEM_COMMIT, 0x04, F.MEM_PRIVATE),                      # data only
    ])
    _windows(monkeypatch, k32)
    r = F.exec_regions(1234)
    assert (r.unbacked_exec, r.rwx, r.checked) == (1, 2, True)
    assert r.samples == ["0x1000+0x1000 prot=0x40 type=private",
                         "0x2000+0x2000 prot=0x80 type=mapped"]
    assert k32.closed == [0x99]


def test_windows_regions_stop_at_a_zero_sized_region(monkeypatch):
    k32 = FakeKernel32([(0x0, 0, F.MEM_COMMIT, F.PAGE_EXECUTE_READ, F.MEM_PRIVATE)])
    _windows(monkeypatch, k32)
    r = F.exec_regions(1)
    assert r.checked and r.unbacked_exec == 0


def test_windows_regions_of_a_closed_process_are_unchecked(monkeypatch):
    _windows(monkeypatch, FakeKernel32([], handle=0))
    assert not F.exec_regions(1).checked
    monkeypatch.delattr(ctypes, "WinDLL")                    # no Windows API at all
    assert F.exec_regions(1) == F.Regions()


def test_exec_regions_elsewhere(monkeypatch):
    monkeypatch.setattr(F.sys, "platform", "darwin")
    assert F.exec_regions(1) == F.Regions()
    monkeypatch.setattr(F.sys, "platform", "linux")
    assert F.exec_regions(2 ** 22 + 12345) == F.Regions()    # no such pid


def test_command_line_on_linux_for_a_gone_process(monkeypatch):
    monkeypatch.setattr(F.sys, "platform", "linux")
    assert F.command_line(2 ** 22 + 12345) == ""


def test_command_line_on_windows_uses_the_etw_reader(monkeypatch):
    from core import runtime_etw
    monkeypatch.setattr(F.sys, "platform", "win32")
    monkeypatch.setattr(runtime_etw, "command_line", lambda pid: "x" * (F.MAX_CMDLINE + 10))
    assert F.command_line(4) == "x" * F.MAX_CMDLINE


class Ps:
    def __init__(self, stdout="", error=None):
        self.stdout, self.error = stdout, error
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if self.error:
            raise self.error
        return subprocess.CompletedProcess(cmd, 0, stdout=self.stdout, stderr="")


@pytest.fixture
def darwin(monkeypatch):
    import core.containment
    monkeypatch.setattr(F.sys, "platform", "darwin")
    monkeypatch.setattr(core.containment, "trusted_which", lambda name: f"/bin/{name}")


def test_command_line_on_macos_asks_ps(monkeypatch, darwin):
    ps = Ps("  /usr/bin/python3 -c pass  \n")
    monkeypatch.setattr(F.subprocess, "run", ps)
    assert F.command_line(321) == "/usr/bin/python3 -c pass"
    assert ps.calls == [["/bin/ps", "-ww", "-o", "args=", "-p", "321"]]
    monkeypatch.setattr(F.subprocess, "run", Ps(error=subprocess.TimeoutExpired("ps", 5)))
    assert F.command_line(321) == ""


def test_bulk_command_lines_on_macos(monkeypatch, darwin):
    ps = Ps("  PID ARGS\n    1 /sbin/launchd\n  412 /usr/bin/python3 -c pass\n  413\n")
    monkeypatch.setattr(F.subprocess, "run", ps)
    assert F.bulk_command_lines() == {1: "/sbin/launchd", 412: "/usr/bin/python3 -c pass",
                                      413: ""}
    assert ps.calls == [["/bin/ps", "-A", "-ww", "-o", "pid=,args="]]
    monkeypatch.setattr(F.subprocess, "run", Ps(error=OSError("no ps")))
    assert F.bulk_command_lines() is None


def test_bulk_command_lines_only_on_macos(monkeypatch):
    monkeypatch.setattr(F.sys, "platform", "linux")
    assert F.bulk_command_lines() is None


# ------------------------------------------------------------------ the memory scanner
class Match:
    def __init__(self, rule, **meta):
        self.rule, self.meta = rule, meta


def _yara(monkeypatch, compile_=None, matches=None, error=None):
    mod = types.ModuleType("yara")
    calls = []

    class Rules:
        def match(self, pid, timeout):
            calls.append((pid, timeout))
            if error:
                raise error
            return matches or []

    def default_compile(filepaths):
        calls.append(sorted(filepaths))
        return Rules()

    mod.compile = compile_ or default_compile
    monkeypatch.setitem(sys.modules, "yara", mod)
    return calls


def test_memory_scanner_without_yara(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "yara", None)            # import fails
    s = F.MemoryScanner(tmp_path)
    assert not s.available and s.error == "yara-python is not installed"
    assert s.scan(1) == []


def test_memory_scanner_needs_rules(monkeypatch, tmp_path):
    _yara(monkeypatch)
    s = F.MemoryScanner(tmp_path)
    assert not s.available and s.error == f"no memory rules in {tmp_path}"


def test_memory_scanner_reports_rules_that_do_not_compile(monkeypatch, tmp_path):
    (tmp_path / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")

    def broken(filepaths):
        raise SyntaxError("line 1: syntax error")
    _yara(monkeypatch, compile_=broken)
    s = F.MemoryScanner(tmp_path)
    assert not s.available and s.error == "memory rules did not compile: line 1: syntax error"


def test_memory_scanner_turns_matches_into_findings(monkeypatch, tmp_path):
    (tmp_path / "b.yar").write_text("rule b { condition: true }", encoding="utf-8")
    (tmp_path / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")
    calls = _yara(monkeypatch, matches=[
        Match("Shellcode", severity="HIGH", description="d" * 300),
        Match("Odd", severity="critical"),                     # unknown: medium
        Match("Plain")])
    s = F.MemoryScanner(tmp_path, timeout=3)
    assert s.available and calls == [["a.yar", "b.yar"]]
    found = s.scan(42, "x.exe")
    assert [(f.pid, f.process, f.severity, f.reason) for f in found] == [
        (42, "x.exe", F.HIGH, "memory matches YARA rule Shellcode"),
        (42, "x.exe", F.MEDIUM, "memory matches YARA rule Odd"),
        (42, "x.exe", F.MEDIUM, "memory matches YARA rule Plain")]
    assert len(found[0].detail) == 200 and calls[-1] == (42, 3)


def test_memory_scanner_skips_a_process_it_cannot_read(monkeypatch, tmp_path):
    (tmp_path / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")
    _yara(monkeypatch, error=PermissionError("could not attach"))
    assert F.MemoryScanner(tmp_path).scan(42) == []


# ------------------------------------------------------------------ inspection
def test_inspect_adds_memfd_regions_and_the_memory_scan(monkeypatch):
    monkeypatch.setattr(F, "memfd_exe", lambda pid: "/memfd:x")
    monkeypatch.setattr(F, "exec_regions", lambda pid: F.Regions(rwx=1, samples=["r"]))

    class Scanner:
        def scan(self, pid, process):
            return [F.Finding(pid, process, F.HIGH, "memory matches YARA rule X")]

    found = F.inspect(9, "p", cmdline="notepad.exe", scanner=Scanner())
    assert [(f.severity, f.reason) for f in found] == [
        (F.HIGH, "runs a program from memory (memfd)"),
        (F.LOW, "executable memory without a file"),
        (F.HIGH, "memory matches YARA rule X")]


def test_inspect_reads_the_command_line_when_none_is_given(monkeypatch):
    monkeypatch.setattr(F, "command_line", lambda pid: "notepad.exe")
    monkeypatch.setattr(F, "memfd_exe", lambda pid: "")
    assert F.inspect(9) == []


# ------------------------------------------------------------------ the watcher
def test_a_full_deep_queue_drops_new_requests(monkeypatch):
    monkeypatch.setattr(F, "MAX_INSPECT_QUEUE", 2)
    w = F.FilelessWatcher(lambda e: None, table=dict, own_pid=1)
    for pid in (10, 11, 12, 1):
        w.inspect_later(pid)
    assert w._later.qsize() == 2


def test_deep_requests_for_gone_or_done_processes_are_skipped(monkeypatch):
    calls = []

    def inspector(pid, name, scanner=None, deep=False, cmdline=None):
        calls.append((pid, deep))
        if deep and pid == 21:
            raise RuntimeError("gone mid-check")
        return []

    monkeypatch.setattr(F, "bulk_command_lines", lambda: {20: "a"})
    table = {20: (1, "a"), 21: (1, "b")}
    w = F.FilelessWatcher(lambda e: None, table=lambda: dict(table), own_pid=1,
                          inspector=inspector)
    w.poll_once()
    calls.clear()
    w.inspect_later(99)                                      # not running
    w.inspect_later(21)                                      # its check fails
    w._later.put_nowait(21)                                  # asked twice: once only
    w.poll_once()
    assert calls == [(21, True)]


def test_the_watcher_thread_keeps_polling_after_an_error(caplog):
    polls = []

    def table():
        polls.append(1)
        if len(polls) == 1:
            raise OSError("no process list")
        return {}

    w = F.FilelessWatcher(lambda e: None, interval=0.1, table=table, own_pid=1)
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        w.start()
        w.start()                                            # already running
        assert F.wait_for(lambda: len(polls) >= 2, 5)
        w.stop()
    assert "Fileless check failed" in caplog.text
    assert w._thread is None


def test_watcher_from_config_drops_an_unusable_scanner(monkeypatch, caplog):
    class NoRules:
        available, error = False, "no memory rules in x"

    monkeypatch.setattr(F, "MemoryScanner", NoRules)
    with caplog.at_level(logging.INFO, logger="RansomwareScanner"):
        w = F.watcher_from_config({}, print)
    assert w is not None and w.scanner is None and w.interval == F.POLL_SECONDS
    assert "without memory scanning (no memory rules in x)" in caplog.text


def test_coverage_lists_what_each_platform_supports(monkeypatch):
    monkeypatch.setattr(F.sys, "platform", "win32")
    assert F.coverage() == {"command_lines": True, "memfd": False, "regions": True,
                            "memory_yara": True}
    monkeypatch.setattr(F.sys, "platform", "darwin")
    monkeypatch.setattr(F.os, "geteuid", lambda: 501, raising=False)
    assert F.coverage()["memory_yara"] is False


def test_wait_for_gives_up_after_the_time():
    assert F.wait_for(lambda: False, 0.1) is False


@pytest.mark.parametrize(("error", "category"), [
    (PermissionError, "permission denied"), (ProcessLookupError, "process ended"),
    (TimeoutError, "timeout"), (RuntimeError, "scan error"),
])
def test_memory_read_failure_is_visible_and_does_not_fabricate_a_hit(
        monkeypatch, tmp_path, caplog, error, category):
    (tmp_path / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")
    _yara(monkeypatch, error=error("private diagnostic"))
    scanner = F.MemoryScanner(tmp_path)
    with caplog.at_level(logging.WARNING, logger=F.logger.name):
        assert scanner.scan(42, "private name") == []
    assert "Memory scan of pid 42" in caplog.text and category in caplog.text
    assert "incomplete" in caplog.text and "private" not in caplog.text
    assert scanner.available and scanner.completed == 0 and scanner.failures == {category: 1}


def test_memory_failure_log_is_bounded_without_hiding_other_categories(
        monkeypatch, tmp_path, caplog):
    (tmp_path / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")
    _yara(monkeypatch)
    scanner = F.MemoryScanner(tmp_path)
    now = 5
    monkeypatch.setattr(F, "time", types.SimpleNamespace(monotonic=lambda: now))

    def fail(pid, timeout):
        if pid <= 200:
            raise PermissionError
        if pid == 201:
            raise TimeoutError
        return [Match("Marker", severity="high")] if pid == 202 else []

    scanner._rules.match = fail
    with caplog.at_level(logging.WARNING, logger=F.logger.name):
        for pid in range(101, 202):
            assert scanner.scan(pid) == []
        assert len(caplog.messages) == 2
        now += 61
        assert scanner.scan(180) == []
        assert len(caplog.messages) == 3 and "101" in caplog.messages[-1]
        assert scanner.scan(202)[0].severity == F.HIGH
        assert scanner.scan(203) == []
    assert scanner.completed == 2 and scanner.failures == {"permission denied": 101, "timeout": 1}
    scanner.failures.clear()
    assert len(scanner.failures) == 2


def test_memory_scanning_unavailable_is_visible_and_does_not_leak_diagnostics(
        monkeypatch, tmp_path, caplog):
    (tmp_path / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")

    def broken(filepaths):
        raise SyntaxError("private diagnostic")
    _yara(monkeypatch, compile_=broken)
    scanner = F.MemoryScanner(tmp_path)
    monkeypatch.setattr(F, "MemoryScanner", lambda: scanner)
    with caplog.at_level(logging.WARNING, logger=F.logger.name):
        assert F.watcher_from_config({"runtime_fileless_yara": False}, print).scanner is None
        assert not caplog.messages
        assert F.watcher_from_config({}, print).scanner is None
        assert "without memory scanning" in caplog.text and "compile" in caplog.text
        assert scanner.scan(42) == []
    assert scanner.failures == {"unavailable": 1}
    assert "private" not in caplog.text
