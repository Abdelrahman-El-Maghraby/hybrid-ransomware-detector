"""The Windows service plumbing (core/winservice.py) with a fake Service Control Manager.

tests/test_tamper_service.py installs the real service on a Windows runner.
These tests run on every platform: advapi32, kernel32 and winreg are replaced
by fakes that answer like the real calls, so the install, update, removal and
security-descriptor paths, their error messages and the service main loop are
checked on the Linux coverage job too. Nothing here talks to a real Service
Control Manager or registry."""

import ctypes
import logging
import subprocess
import sys
import types

import pytest

from core import winservice as W


class Fn:
    """A fake DLL export: records its calls and returns the next queued result.
    `effect` runs with the call's arguments first (to fill out-parameters)."""

    def __init__(self, *results, effect=None):
        self.results = list(results) or [1]
        self.effect = effect
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        if self.effect is not None:
            self.effect(*args)
        return self.results.pop(0) if len(self.results) > 1 else self.results[0]


class Lib:
    def __init__(self, **fns):
        self.__dict__.update(fns)


class Call:
    """A plain function as a DLL export (one that accepts argtypes and restype)."""

    def __init__(self, fn):
        self.fn = fn

    def __call__(self, *args):
        return self.fn(*args)


class Windows:
    """Fakes for ctypes' Windows-only parts, with a settable last error."""

    def __init__(self, monkeypatch, advapi):
        self.error = 0
        self.local_free = Fn(0)
        monkeypatch.setattr(W.sys, "platform", "win32")
        monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: advapi,
                            raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: self.error, raising=False)
        monkeypatch.setattr(ctypes, "FormatError", lambda code: f"message {code}\r\n",
                            raising=False)
        monkeypatch.setattr(ctypes, "windll",
                            Lib(kernel32=Lib(LocalFree=self.local_free)), raising=False)
        monkeypatch.setattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)


def _out(ref):
    return ref._obj


def _set_sd(text, revision, sd_ref, size_ref):
    _out(sd_ref).value = 0x5D


def _scm(**over):
    """An advapi32 fake where every call succeeds unless `over` says otherwise."""
    fns = dict(OpenSCManagerW=Fn(0x10), CreateServiceW=Fn(0x20), OpenServiceW=Fn(0x20),
               ChangeServiceConfigW=Fn(1), ChangeServiceConfig2W=Fn(1),
               ConvertStringSecurityDescriptorToSecurityDescriptorW=Fn(1, effect=_set_sd),
               SetServiceObjectSecurity=Fn(1), StartServiceW=Fn(1), ControlService=Fn(1),
               DeleteService=Fn(1), CloseServiceHandle=Fn(1), QueryServiceStatus=Fn(1),
               QueryServiceObjectSecurity=Fn(1),
               ConvertSecurityDescriptorToStringSecurityDescriptorW=Fn(1))
    fns.update(over)
    return Lib(**fns)


class FakeWinreg(types.ModuleType):
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_MULTI_SZ = 0x80000002, 0x2, 7

    def __init__(self, has_value=True):
        super().__init__("winreg")
        self.has_value = has_value
        self.calls = []

    def CreateKeyEx(self, root, path, reserved, access):
        self.calls.append(("open", root, path, access))
        return "key"

    def SetValueEx(self, key, name, reserved, kind, value):
        self.calls.append(("set", name, kind, value))

    def DeleteValue(self, key, name):
        self.calls.append(("delete", name))
        if not self.has_value:
            raise FileNotFoundError(name)

    def CloseKey(self, key):
        self.calls.append(("close", key))


@pytest.fixture
def outside_venv(monkeypatch):
    monkeypatch.setattr(sys, "base_prefix", sys.prefix)


@pytest.fixture
def winreg(monkeypatch):
    reg = FakeWinreg()
    monkeypatch.setitem(sys.modules, "winreg", reg)
    return reg


COMMAND = ["C:\\Program Files\\Aegis\\aegis.exe", "--service-run"]


# ------------------------------------------------------------------ install
def test_install_creates_configures_and_starts_the_service(monkeypatch, outside_venv, winreg):
    api = _scm()
    win = Windows(monkeypatch, api)
    ok, detail = W.install(COMMAND, {"B": "2", "A": "1"})
    binpath = '"C:\\Program Files\\Aegis\\aegis.exe" --service-run'
    assert (ok, detail) == (True, f"service {W.SERVICE_NAME} ({binpath})")
    (create,) = api.CreateServiceW.calls
    assert create[1:8] == (W.SERVICE_NAME, W.SERVICE_DISPLAY, W.SERVICE_ALL_ACCESS,
                           W.SERVICE_WIN32_OWN_PROCESS, W.SERVICE_AUTO_START,
                           W.SERVICE_ERROR_NORMAL, binpath)
    # description, restart on failure (1 s, 1 s, 5 s, reset after a day), also on a clean exit
    desc, fa, flag = [(c[1], _out(c[2])) for c in api.ChangeServiceConfig2W.calls]
    assert desc[0] == W.SERVICE_CONFIG_DESCRIPTION and desc[1].lpDescription == \
        W.SERVICE_DESCRIPTION
    assert fa[0] == W.SERVICE_CONFIG_FAILURE_ACTIONS and fa[1].dwResetPeriod == 86400
    assert [(fa[1].lpsaActions[i].Type, fa[1].lpsaActions[i].Delay)
            for i in range(fa[1].cActions)] == [(W.SC_ACTION_RESTART, 1000),
                                                 (W.SC_ACTION_RESTART, 1000),
                                                 (W.SC_ACTION_RESTART, 5000)]
    assert flag[0] == W.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG and \
        flag[1].fFailureActionsOnNonCrashFailures
    # only SYSTEM and Administrators may stop or change it; the descriptor is freed
    (convert,) = api.ConvertStringSecurityDescriptorToSecurityDescriptorW.calls
    assert convert[0] == W.SERVICE_SDDL and W.risky_aces(convert[0]) == []
    (secure,) = api.SetServiceObjectSecurity.calls
    assert secure[:2] == (0x20, W.DACL_SECURITY_INFORMATION)
    assert len(win.local_free.calls) == 1
    assert winreg.calls == [
        ("open", winreg.HKEY_LOCAL_MACHINE,
         f"SYSTEM\\CurrentControlSet\\Services\\{W.SERVICE_NAME}", winreg.KEY_SET_VALUE),
        ("set", "Environment", winreg.REG_MULTI_SZ, ["A=1", "B=2"]), ("close", "key")]
    assert api.StartServiceW.calls == [(0x20, 0, None)]
    assert [c[0] for c in api.CloseServiceHandle.calls] == [0x20, 0x10]


def test_install_updates_a_service_that_already_exists(monkeypatch, outside_venv, winreg):
    api = _scm(CreateServiceW=Fn(0), StartServiceW=Fn(0))
    win = Windows(monkeypatch, api)
    win.error = W.ERROR_SERVICE_EXISTS

    def start(*args):
        win.error = W.ERROR_SERVICE_ALREADY_RUNNING       # a running service is fine
    api.StartServiceW.effect = start
    ok, _detail = W.install(COMMAND, {})
    assert ok
    (change,) = api.ChangeServiceConfigW.calls
    assert change[1:3] == (W.SERVICE_WIN32_OWN_PROCESS, W.SERVICE_AUTO_START)
    assert change[3] == 0xFFFFFFFF and change[-1] == W.SERVICE_DISPLAY
    assert ("delete", "Environment") in winreg.calls     # no settings: the old ones go


def test_install_without_settings_tolerates_no_old_environment(monkeypatch, outside_venv):
    reg = FakeWinreg(has_value=False)
    monkeypatch.setitem(sys.modules, "winreg", reg)
    Windows(monkeypatch, _scm())
    assert W.install(COMMAND, {})[0]
    assert reg.calls[-1] == ("close", "key")


def test_install_refuses_a_virtual_environment(monkeypatch):
    monkeypatch.setattr(sys, "base_prefix", sys.prefix + "-base")
    monkeypatch.delattr(sys, "frozen", raising=False)
    ok, detail = W.install(COMMAND, {})
    assert not ok and "virtual environment" in detail


@pytest.mark.parametrize("over, error, expect", [
    ({"OpenSCManagerW": Fn(0)}, 5, "OpenSCManagerW failed: message 5 (5)"),
    ({"CreateServiceW": Fn(0)}, 1072, "CreateServiceW failed: message 1072 (1072)"),
    ({"CreateServiceW": Fn(0), "OpenServiceW": Fn(0)}, W.ERROR_SERVICE_EXISTS,
     "OpenServiceW failed"),
    ({"CreateServiceW": Fn(0), "ChangeServiceConfigW": Fn(0)}, W.ERROR_SERVICE_EXISTS,
     "ChangeServiceConfigW failed"),
    ({"ChangeServiceConfig2W": Fn(0)}, 5, "ChangeServiceConfig2W(description) failed"),
    ({"ChangeServiceConfig2W": Fn(1, 0)}, 5, "ChangeServiceConfig2W(failure actions) failed"),
    ({"ChangeServiceConfig2W": Fn(1, 1, 0)}, 5,
     "ChangeServiceConfig2W(failure actions flag) failed"),
    ({"ConvertStringSecurityDescriptorToSecurityDescriptorW": Fn(0)}, 1336,
     "ConvertStringSecurityDescriptorToSecurityDescriptorW failed"),
    ({"SetServiceObjectSecurity": Fn(0)}, 5, "SetServiceObjectSecurity failed"),
    ({"StartServiceW": Fn(0)}, 1053, "StartServiceW failed: message 1053 (1053)"),
])
def test_install_names_the_call_that_failed(monkeypatch, outside_venv, winreg, over, error,
                                            expect):
    api = _scm(**over)
    win = Windows(monkeypatch, api)
    win.error = error
    ok, detail = W.install(COMMAND, {})
    assert not ok and detail.startswith(expect)
    # the manager handle is closed whenever it was opened
    closed = [c[0] for c in api.CloseServiceHandle.calls]
    assert closed.count(0x10) == (0 if "OpenSCManagerW" in over else 1)
    if "SetServiceObjectSecurity" in over:
        assert len(win.local_free.calls) == 1             # freed on failure too


# ------------------------------------------------------------------ remove
def test_remove_stops_and_deletes_the_service(monkeypatch):
    api = _scm()
    Windows(monkeypatch, api)
    assert W.remove() == (True, f"removed service {W.SERVICE_NAME}")
    (control,) = api.ControlService.calls
    assert control[:2] == (0x20, W.SERVICE_CONTROL_STOP)
    assert api.DeleteService.calls == [(0x20,)]
    assert [c[0] for c in api.CloseServiceHandle.calls] == [0x20, 0x10]


@pytest.mark.parametrize("over, error, expect", [
    ({"OpenSCManagerW": Fn(0)}, 5, (False, "OpenSCManagerW failed: message 5 (5)")),
    ({"OpenServiceW": Fn(0)}, W.ERROR_SERVICE_DOES_NOT_EXIST, (True, "not installed")),
    ({"OpenServiceW": Fn(0)}, 5, (False, "OpenServiceW failed: message 5 (5)")),
    ({"DeleteService": Fn(0)}, 1072, (False, "DeleteService failed: message 1072 (1072)")),
])
def test_remove_reports_each_outcome(monkeypatch, over, error, expect):
    api = _scm(**over)
    win = Windows(monkeypatch, api)
    win.error = error
    assert W.remove() == expect


def test_api_is_windows_only(monkeypatch):
    monkeypatch.setattr(W.sys, "platform", "linux")
    with pytest.raises(OSError, match="Windows only"):
        W.remove()


# ------------------------------------------------------------------ the installed descriptor
def _sddl_api(text, needed=256, query=(1,), convert=(1,)):
    def size(svc, info, buf, length, needed_ref):
        _out(needed_ref).value = needed

    def to_string(buf, revision, info, text_ref, size_ref):
        _out(text_ref).value = text

    return _scm(QueryServiceObjectSecurity=Fn(*query, effect=size),
                ConvertSecurityDescriptorToStringSecurityDescriptorW=Fn(*convert,
                                                                        effect=to_string))


@pytest.mark.parametrize("needed, size", [(256, 256), (0, 4096)])
def test_service_sddl_reads_the_dacl(monkeypatch, needed, size):
    api = _sddl_api(W.SERVICE_SDDL, needed=needed)
    win = Windows(monkeypatch, api)
    assert W.service_sddl("Other") == W.SERVICE_SDDL
    assert api.OpenServiceW.calls[0][1:] == ("Other", 0x20000)          # READ_CONTROL only
    first, second = api.QueryServiceObjectSecurity.calls
    assert first[2:4] == (None, 0) and second[3] == size
    assert len(win.local_free.calls) == 1
    assert [c[0] for c in api.CloseServiceHandle.calls] == [0x20, 0x10]


@pytest.mark.parametrize("api_over, expect", [
    ({"OpenSCManagerW": Fn(0)}, "OpenSCManagerW failed"),
    ({"OpenServiceW": Fn(0)}, "OpenServiceW failed"),
    ({"query": (1, 0)}, "QueryServiceObjectSecurity failed"),
    ({"convert": (0,)}, "ConvertSecurityDescriptorToStringSecurityDescriptorW failed"),
])
def test_service_sddl_raises_with_the_failed_call(monkeypatch, api_over, expect):
    kw = {k: api_over.pop(k) for k in ("query", "convert") if k in api_over}
    api = _sddl_api("D:", **kw)
    api.__dict__.update(api_over)
    win = Windows(monkeypatch, api)
    win.error = 5
    with pytest.raises(OSError, match=expect):
        W.service_sddl()


def test_risky_aces_finds_rights_to_stop_or_change():
    sddl = ("D:(A;;CCLCSWLORC;;;IU)(A;;CCLCSWRPLORC;;;AU)(A;;0x10;;;BU)(D;;RPWP;;;WD)"
            "(A;;GA;;;BA)(A;;RP)")
    assert W.risky_aces(sddl) == ["A;;CCLCSWRPLORC;;;AU", "A;;0x10;;;BU"]
    assert W.risky_aces(sddl, trustees=("BA",)) == ["A;;GA;;;BA"]


# ------------------------------------------------------------------ running as a service
class Dispatcher:
    """StartServiceCtrlDispatcherW, RegisterServiceCtrlHandlerExW and
    SetServiceStatus, recording every status the service reports."""

    def __init__(self, connect=True):
        self.connect = connect
        self.handler = None
        self.statuses = []

    def lib(self):
        return Lib(StartServiceCtrlDispatcherW=Call(self.dispatch),
                   RegisterServiceCtrlHandlerExW=Call(self.register),
                   SetServiceStatus=Call(self.set_status))

    def dispatch(self, table):
        if not self.connect:
            return 0
        assert table[0].name == W.SERVICE_NAME and table[1].name is None
        table[0].proc(1, None)                    # the SCM calls ServiceMain
        return 1

    def register(self, name, handler, context):
        assert name == W.SERVICE_NAME
        self.handler = handler
        return 0x77

    def set_status(self, handle, status_ref):
        st = _out(status_ref)
        assert handle == 0x77 and st.dwServiceType == W.SERVICE_WIN32_OWN_PROCESS
        self.statuses.append((st.dwCurrentState, st.dwControlsAccepted, st.dwWin32ExitCode,
                              st.dwCheckPoint))
        return 1


class Supervisor:
    def __init__(self, dispatcher, control):
        self.dispatcher, self.control = dispatcher, control
        self.orderly_stop_reason = ""
        self.stopped = False
        self.answers = []

    def run(self):
        h = self.dispatcher.handler
        self.answers = [h(W.SERVICE_CONTROL_INTERROGATE, 0, None, None),
                        h(0x2, 0, None, None),                       # pause: not offered
                        h(self.control, 0, None, None)]

    def stop(self):
        self.stopped = True


@pytest.mark.parametrize("control, reason", [(W.SERVICE_CONTROL_STOP, "service_manager_stop"),
                                             (W.SERVICE_CONTROL_SHUTDOWN, "system_shutdown")])
def test_the_service_runs_the_supervisor_until_asked_to_stop(monkeypatch, control, reason):
    d = Dispatcher()
    Windows(monkeypatch, d.lib())
    made = []

    def make():
        made.append(Supervisor(d, control))
        return made[0]

    assert W.run_as_service(make) is True
    (sup,) = made
    assert sup.answers == [0, 120, 0]                    # 120: ERROR_CALL_NOT_IMPLEMENTED
    assert sup.stopped and sup.orderly_stop_reason == reason
    accept = W.SERVICE_ACCEPT_STOP | W.SERVICE_ACCEPT_SHUTDOWN
    assert d.statuses == [(W.SERVICE_START_PENDING, 0, 0, 1),
                          (W.SERVICE_RUNNING, accept, 0, 0),
                          (W.SERVICE_STOP_PENDING, 0, 0, 1),
                          (W.SERVICE_STOPPED, 0, 0, 0)]


def test_a_stop_before_the_supervisor_exists_is_still_answered(monkeypatch):
    d = Dispatcher()
    Windows(monkeypatch, d.lib())

    def make():
        assert d.handler(W.SERVICE_CONTROL_STOP, 0, None, None) == 0
        raise RuntimeError("could not start the worker")

    W.run_as_service(make)
    assert [s[0] for s in d.statuses] == [W.SERVICE_START_PENDING, W.SERVICE_STOP_PENDING,
                                          W.SERVICE_STOPPED]


def test_a_failing_supervisor_reports_a_service_error(monkeypatch, caplog):
    d = Dispatcher()
    Windows(monkeypatch, d.lib())

    def make():
        raise RuntimeError("no state folder")

    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        assert W.run_as_service(make) is True
    assert d.statuses[-1] == (W.SERVICE_STOPPED, 0, 1066, 0)     # the SCM restarts it
    assert "The protection service failed: no state folder" in caplog.text


def test_a_console_start_is_not_a_service(monkeypatch):
    d = Dispatcher(connect=False)
    win = Windows(monkeypatch, d.lib())
    win.error = W.ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
    assert W.run_as_service(lambda: None) is False
    win.error = 5
    with pytest.raises(OSError, match="StartServiceCtrlDispatcherW failed: message 5"):
        W.run_as_service(lambda: None)


# ------------------------------------------------------------------ small helpers
@pytest.mark.parametrize("stdout, pid", [
    ("SERVICE_NAME: AegisSentinel\n        STATE : 4 RUNNING\n        PID                : 4321\n",
     4321),
    ("        PID                : none\n", 0),
    ("[SC] EnumQueryServicesStatus:OpenService FAILED 1060\n", 0),
])
def test_service_pid_reads_sc_queryex(monkeypatch, stdout, pid):
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    assert W.service_pid() == pid
    assert seen == [["sc", "queryex", W.SERVICE_NAME]]


def test_env_lines_and_command_line():
    assert W.env_lines({"B": "x y", "A": "1"}) == ["A=1", "B=x y"]
    assert W.command_line(["C:\\a b\\p.exe", "--x"]) == '"C:\\a b\\p.exe" --x'
