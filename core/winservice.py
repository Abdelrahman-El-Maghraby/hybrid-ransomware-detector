"""Windows service plumbing for tamper protection, with ctypes only (no pywin32).

* install(): CreateServiceW (LocalSystem, automatic start), failure actions
  (restart after 1 s, 1 s, 5 s; also when the process exits without a crash
  report), a security descriptor that gives only SYSTEM and Administrators the
  rights to stop, pause, change or delete the service (everyone else may only
  query it), the settings as the service's Environment registry value, then
  StartServiceW.
* run_as_service(): StartServiceCtrlDispatcherW and a ServiceMain that runs
  the supervisor (core/tamper.py) until the Service Control Manager asks it to
  stop. Started from a console instead, it returns False and the caller runs
  the supervisor directly.

Windows only; every function here is a no-op error elsewhere.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
from ctypes import wintypes
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("RansomwareScanner")

SERVICE_NAME = "AegisSentinel"
SERVICE_DISPLAY = "Aegis Sentinel protection service"
SERVICE_DESCRIPTION = ("Runtime ransomware protection. Restarts itself when stopped; only "
                       "administrators can stop or remove it.")

# SDDL: SYSTEM and Administrators full control; interactive, service and
# authenticated users may only query config/status, enumerate dependents,
# interrogate and read the descriptor (CC LC SW LO RC). No RP/WP/DT/DC/SD/WD/WO.
SERVICE_SDDL = ("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"
                "(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
                "(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)(A;;CCLCSWLORC;;;AU)")

SC_MANAGER_CONNECT = 0x0001
SC_MANAGER_CREATE_SERVICE = 0x0002
SERVICE_ALL_ACCESS = 0xF01FF
SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_AUTO_START = 0x2
SERVICE_ERROR_NORMAL = 0x1
SERVICE_CONFIG_DESCRIPTION = 1
SERVICE_CONFIG_FAILURE_ACTIONS = 2
SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = 4
SC_ACTION_RESTART = 1
DACL_SECURITY_INFORMATION = 0x4
SERVICE_CONTROL_STOP = 0x1
SERVICE_CONTROL_INTERROGATE = 0x4
SERVICE_CONTROL_SHUTDOWN = 0x5
SERVICE_ACCEPT_STOP = 0x1
SERVICE_ACCEPT_SHUTDOWN = 0x4
SERVICE_STOPPED = 0x1
SERVICE_START_PENDING = 0x2
SERVICE_STOP_PENDING = 0x3
SERVICE_RUNNING = 0x4
ERROR_SERVICE_EXISTS = 1073
ERROR_SERVICE_DOES_NOT_EXIST = 1060
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063
ERROR_SERVICE_ALREADY_RUNNING = 1056
DELETE = 0x10000

# Rights letters in an SDDL ace that let a holder stop, change or delete the service.
DANGEROUS_RIGHTS = ("RP", "WP", "DT", "DC", "SD", "WD", "WO", "GA", "GW")


class SC_ACTION(ctypes.Structure):
    _fields_ = [("Type", wintypes.DWORD), ("Delay", wintypes.DWORD)]


class SERVICE_FAILURE_ACTIONSW(ctypes.Structure):
    _fields_ = [("dwResetPeriod", wintypes.DWORD), ("lpRebootMsg", wintypes.LPWSTR),
                ("lpCommand", wintypes.LPWSTR), ("cActions", wintypes.DWORD),
                ("lpsaActions", ctypes.POINTER(SC_ACTION))]


class SERVICE_FAILURE_ACTIONS_FLAG(ctypes.Structure):
    _fields_ = [("fFailureActionsOnNonCrashFailures", wintypes.BOOL)]


class SERVICE_DESCRIPTIONW(ctypes.Structure):
    _fields_ = [("lpDescription", wintypes.LPWSTR)]


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [("dwServiceType", wintypes.DWORD), ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD), ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD),
                ("dwCheckPoint", wintypes.DWORD), ("dwWaitHint", wintypes.DWORD)]


def _api() -> Any:
    if sys.platform != "win32":
        raise OSError("Windows only")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    H = wintypes.HANDLE
    advapi.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi.OpenSCManagerW.restype = H
    advapi.CreateServiceW.argtypes = [H, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                      wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                      wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID,
                                      wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR]
    advapi.CreateServiceW.restype = H
    advapi.OpenServiceW.argtypes = [H, wintypes.LPCWSTR, wintypes.DWORD]
    advapi.OpenServiceW.restype = H
    advapi.ChangeServiceConfigW.argtypes = [H, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID,
                                            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                            wintypes.LPCWSTR]
    advapi.ChangeServiceConfigW.restype = wintypes.BOOL
    advapi.ChangeServiceConfig2W.argtypes = [H, wintypes.DWORD, wintypes.LPVOID]
    advapi.ChangeServiceConfig2W.restype = wintypes.BOOL
    advapi.StartServiceW.argtypes = [H, wintypes.DWORD, wintypes.LPVOID]
    advapi.StartServiceW.restype = wintypes.BOOL
    advapi.ControlService.argtypes = [H, wintypes.DWORD, ctypes.POINTER(SERVICE_STATUS)]
    advapi.ControlService.restype = wintypes.BOOL
    advapi.QueryServiceStatus.argtypes = [H, ctypes.POINTER(SERVICE_STATUS)]
    advapi.QueryServiceStatus.restype = wintypes.BOOL
    advapi.DeleteService.argtypes = [H]
    advapi.DeleteService.restype = wintypes.BOOL
    advapi.CloseServiceHandle.argtypes = [H]
    advapi.CloseServiceHandle.restype = wintypes.BOOL
    advapi.SetServiceObjectSecurity.argtypes = [H, wintypes.DWORD, wintypes.LPVOID]
    advapi.SetServiceObjectSecurity.restype = wintypes.BOOL
    advapi.QueryServiceObjectSecurity.argtypes = [H, wintypes.DWORD, wintypes.LPVOID,
                                                  wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.QueryServiceObjectSecurity.restype = wintypes.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.ULONG)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.ULONG)]
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    return advapi


def _error(what: str) -> str:
    code = ctypes.get_last_error()  # type: ignore[attr-defined]
    return f"{what} failed: {ctypes.FormatError(code).strip()} ({code})"  # type: ignore[attr-defined]


def command_line(command: Sequence[str]) -> str:
    import subprocess  # nosec B404
    return subprocess.list2cmdline(list(command))


def _set_environment(env: Mapping[str, str]) -> None:
    import importlib
    winreg: Any = importlib.import_module("winreg")
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE,
                             rf"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}", 0,
                             winreg.KEY_SET_VALUE)
    try:
        if env:
            winreg.SetValueEx(key, "Environment", 0, winreg.REG_MULTI_SZ,
                              [f"{k}={v}" for k, v in sorted(env.items())])
        else:
            try:
                winreg.DeleteValue(key, "Environment")
            except FileNotFoundError:
                pass
    finally:
        winreg.CloseKey(key)


def _configure(api: Any, svc: Any) -> Optional[str]:
    desc = SERVICE_DESCRIPTIONW(SERVICE_DESCRIPTION)
    if not api.ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, ctypes.byref(desc)):
        return _error("ChangeServiceConfig2W(description)")
    actions = (SC_ACTION * 3)(SC_ACTION(SC_ACTION_RESTART, 1000),
                              SC_ACTION(SC_ACTION_RESTART, 1000),
                              SC_ACTION(SC_ACTION_RESTART, 5000))
    fa = SERVICE_FAILURE_ACTIONSW(86400, None, None, 3, actions)
    if not api.ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, ctypes.byref(fa)):
        return _error("ChangeServiceConfig2W(failure actions)")
    flag = SERVICE_FAILURE_ACTIONS_FLAG(True)
    if not api.ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, ctypes.byref(flag)):
        return _error("ChangeServiceConfig2W(failure actions flag)")
    sd = wintypes.LPVOID()
    if not api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            SERVICE_SDDL, 1, ctypes.byref(sd), None):
        return _error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    try:
        if not api.SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd):
            return _error("SetServiceObjectSecurity")
    finally:
        ctypes.windll.kernel32.LocalFree(sd)  # type: ignore[attr-defined]
    return None


def install(command: Sequence[str], env: Mapping[str, str]) -> Tuple[bool, str]:
    if sys.prefix != getattr(sys, "base_prefix", sys.prefix) and not getattr(sys, "frozen", False):
        return False, ("a virtual environment's python.exe is a launcher that starts another "
                       "process, which the Service Control Manager cannot run as a service; "
                       "install from the packaged program or a Python outside a venv")
    api = _api()
    binpath = command_line(command)
    scm = api.OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)
    if not scm:
        return False, _error("OpenSCManagerW")
    try:
        svc = api.CreateServiceW(scm, SERVICE_NAME, SERVICE_DISPLAY, SERVICE_ALL_ACCESS,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                 SERVICE_ERROR_NORMAL, binpath, None, None, None, None, None)
        if not svc:
            if ctypes.get_last_error() != ERROR_SERVICE_EXISTS:  # type: ignore[attr-defined]
                return False, _error("CreateServiceW")
            svc = api.OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS)
            if not svc:
                return False, _error("OpenServiceW")
            nochange = 0xFFFFFFFF
            if not api.ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                            nochange, binpath, None, None, None, None, None,
                                            SERVICE_DISPLAY):
                api.CloseServiceHandle(svc)
                return False, _error("ChangeServiceConfigW")
        try:
            problem = _configure(api, svc)
            if problem:
                return False, problem
            _set_environment(env)
            if not api.StartServiceW(svc, 0, None) and \
                    ctypes.get_last_error() != ERROR_SERVICE_ALREADY_RUNNING:  # type: ignore[attr-defined]
                return False, _error("StartServiceW")
        finally:
            api.CloseServiceHandle(svc)
    finally:
        api.CloseServiceHandle(scm)
    return True, f"service {SERVICE_NAME} ({binpath})"


def remove() -> Tuple[bool, str]:
    api = _api()
    scm = api.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        return False, _error("OpenSCManagerW")
    try:
        svc = api.OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS)
        if not svc:
            if ctypes.get_last_error() == ERROR_SERVICE_DOES_NOT_EXIST:  # type: ignore[attr-defined]
                return True, "not installed"
            return False, _error("OpenServiceW")
        try:
            status = SERVICE_STATUS()
            api.ControlService(svc, SERVICE_CONTROL_STOP, ctypes.byref(status))
            if not api.DeleteService(svc):
                return False, _error("DeleteService")
        finally:
            api.CloseServiceHandle(svc)
    finally:
        api.CloseServiceHandle(scm)
    return True, f"removed service {SERVICE_NAME}"


def service_sddl(name: str = SERVICE_NAME) -> str:
    """The installed service's DACL as SDDL (for checks and tests)."""
    api = _api()
    scm = api.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        raise OSError(_error("OpenSCManagerW"))
    try:
        svc = api.OpenServiceW(scm, name, 0x20000)        # READ_CONTROL
        if not svc:
            raise OSError(_error("OpenServiceW"))
        try:
            needed = wintypes.DWORD()
            api.QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, None, 0,
                                           ctypes.byref(needed))
            buf = ctypes.create_string_buffer(needed.value or 4096)
            if not api.QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, buf,
                                                  len(buf), ctypes.byref(needed)):
                raise OSError(_error("QueryServiceObjectSecurity"))
            text = wintypes.LPWSTR()
            if not api.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    buf, 1, DACL_SECURITY_INFORMATION, ctypes.byref(text), None):
                raise OSError(_error("ConvertSecurityDescriptorToStringSecurityDescriptorW"))
            try:
                return str(text.value)
            finally:
                ctypes.windll.kernel32.LocalFree(text)  # type: ignore[attr-defined]
        finally:
            api.CloseServiceHandle(svc)
    finally:
        api.CloseServiceHandle(scm)


def risky_aces(sddl: str, trustees: Sequence[str] = ("IU", "AU", "SU", "WD", "BU")) -> List[str]:
    """The aces in `sddl` that give one of `trustees` a right to stop, change or
    delete the service (empty = only SYSTEM and Administrators can)."""
    import re
    out = []
    for ace in re.findall(r"\(([^)]*)\)", sddl):
        parts = ace.split(";")
        if len(parts) < 6 or parts[0] != "A" or parts[5] not in trustees:
            continue
        rights = parts[2]
        pairs = [rights[i:i + 2] for i in range(0, len(rights), 2)]
        if any(p in DANGEROUS_RIGHTS for p in pairs) or rights.startswith("0x"):
            out.append(ace)
    return out


# ------------------------------------------------------------------ running as a service
_KEEP: List[Any] = []        # ctypes callbacks must outlive the dispatcher


def run_as_service(make_supervisor: Callable[[], Any]) -> bool:
    """Hand this process to the Service Control Manager. Returns False when the
    process was not started by the SCM (a console run); True after the service
    stopped."""
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    MAIN = ctypes.WINFUNCTYPE(None, wintypes.DWORD,  # type: ignore[attr-defined]
                              ctypes.POINTER(wintypes.LPWSTR))
    HANDLER = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD,  # type: ignore[attr-defined]
                                 wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID)

    class TABLE(ctypes.Structure):
        _fields_ = [("name", wintypes.LPWSTR), ("proc", MAIN)]

    advapi.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER, wintypes.LPVOID]
    advapi.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
    advapi.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
    advapi.SetServiceStatus.restype = wintypes.BOOL
    advapi.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(TABLE)]
    advapi.StartServiceCtrlDispatcherW.restype = wintypes.BOOL

    state: Dict[str, Any] = {"handle": None, "supervisor": None, "status": SERVICE_STATUS()}

    def report(current: int, accepted: int = 0, wait: int = 0, exit_code: int = 0) -> None:
        st = state["status"]
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS
        st.dwCurrentState = current
        st.dwControlsAccepted = accepted
        st.dwWin32ExitCode = exit_code
        st.dwWaitHint = wait
        st.dwCheckPoint = 0 if current in (SERVICE_RUNNING, SERVICE_STOPPED) else \
            st.dwCheckPoint + 1
        if state["handle"]:
            advapi.SetServiceStatus(state["handle"], ctypes.byref(st))

    def handler(control: int, event_type: int, data: Any, context: Any) -> int:
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            report(SERVICE_STOP_PENDING, wait=30000)
            sup = state["supervisor"]
            if sup is not None:
                sup.orderly_stop_reason = ("service_manager_stop" if control == SERVICE_CONTROL_STOP
                                           else "system_shutdown")
                sup.stop()
            return 0
        if control == SERVICE_CONTROL_INTERROGATE:
            return 0
        return 120                               # ERROR_CALL_NOT_IMPLEMENTED

    def main(argc: int, argv: Any) -> None:
        state["handle"] = advapi.RegisterServiceCtrlHandlerExW(SERVICE_NAME, handler_cb, None)
        report(SERVICE_START_PENDING, wait=10000)
        try:
            state["supervisor"] = make_supervisor()
            report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
            state["supervisor"].run()
            report(SERVICE_STOPPED)
        except Exception as e:                # a failure exit makes the SCM restart it
            logger.error("The protection service failed: %s", e)
            report(SERVICE_STOPPED, exit_code=1066)   # ERROR_SERVICE_SPECIFIC_ERROR

    handler_cb = HANDLER(handler)
    main_cb = MAIN(main)
    table = (TABLE * 2)(TABLE(SERVICE_NAME, main_cb), TABLE(None, MAIN()))
    _KEEP.extend([handler_cb, main_cb, table])
    if advapi.StartServiceCtrlDispatcherW(table):
        return True
    if ctypes.get_last_error() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT:  # type: ignore[attr-defined]
        return False
    raise OSError(_error("StartServiceCtrlDispatcherW"))


def service_pid(name: str = SERVICE_NAME) -> int:
    """The running service's process id (0 when stopped), via sc.exe queryex."""
    import subprocess  # nosec B404
    out = subprocess.run(["sc", "queryex", name], capture_output=True,  # nosec B603 B607
                         text=True).stdout
    for line in out.splitlines():
        if line.strip().upper().startswith("PID"):
            try:
                return int(line.split(":")[1].strip())
            except (IndexError, ValueError):
                return 0
    return 0


def env_lines(env: Mapping[str, str]) -> List[str]:
    return [f"{k}={v}" for k, v in sorted(env.items())]


_ = os  # keep the import for type checkers on non-Windows runs
