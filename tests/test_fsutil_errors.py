"""A1 (part 5.7): open_regular() closes its descriptor when the check after
open() fails, and re-raises the error, so a failed read never leaks a handle.
CR-49: other programs can rename and delete a file while it is read here."""

import os
import sys
import types

import pytest

from engine import fsutil


@pytest.mark.parametrize("close_fails", [False, True])
def test_open_regular_closes_the_descriptor_when_the_check_fails(tmp_path, monkeypatch,
                                                                 close_fails):
    target = tmp_path / "a.txt"
    target.write_text("inert", encoding="utf-8")
    closed = []

    def is_regular(_mode):
        raise OSError("type check failed")

    def close(fd):
        closed.append(fd)
        os.close(fd)
        if close_fails:
            raise OSError("close failed")         # ignored: the first error is raised

    class Os:                                      # this module's os only, not the global one
        def __getattr__(self, name):
            return getattr(os, name)
    local_os = Os()
    local_os.close = close
    monkeypatch.setattr(fsutil, "os", local_os)
    monkeypatch.setattr(fsutil, "stat", types.SimpleNamespace(S_ISREG=is_regular))
    with pytest.raises(OSError, match="type check failed"):
        fsutil.open_regular(str(target))
    assert len(closed) == 1


def test_a_file_can_be_renamed_and_deleted_while_it_is_read(tmp_path):
    """Programs save into a new file and give it the final name afterwards. On Windows that failed
    while the new file was open here."""
    new, final = tmp_path / "report.tmp", tmp_path / "report.docx"
    new.write_bytes(b"the new version")
    with fsutil.open_regular(str(new)) as fh:
        os.replace(new, final)
        assert fh.read() == b"the new version"
        os.unlink(final)
    assert not final.exists()


def test_a_missing_file_is_named_in_the_error(tmp_path):
    missing = str(tmp_path / "missing.txt")
    with pytest.raises(FileNotFoundError) as error:
        fsutil.open_shared(missing)
    assert error.value.filename == missing


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handles")
def test_no_handle_is_left_open_when_there_is_no_descriptor_for_it(tmp_path, monkeypatch):
    import ctypes
    target, k32, number = tmp_path / "a.txt", ctypes.WinDLL("kernel32"), ctypes.c_uint32()
    target.write_text("inert", encoding="utf-8")
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

    def handles():
        assert k32.GetProcessHandleCount(k32.GetCurrentProcess(), ctypes.byref(number))
        return number.value

    def refuse(*_args):
        raise OSError(24, "Too many open files")
    monkeypatch.setattr(fsutil.msvcrt, "open_osfhandle", refuse)
    before = handles()
    for _ in range(50):
        with pytest.raises(OSError, match="Too many open files"):
            fsutil.open_shared(str(target))
    assert handles() < before + 25
