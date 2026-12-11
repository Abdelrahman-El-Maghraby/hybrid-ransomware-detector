"""A1 (part 5.7): open_regular() closes its descriptor when the check after
open() fails, and re-raises the error, so a failed read never leaks a handle."""

import os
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
