"""The packaged Windows GUI is a windowed program: sys.stdout and sys.stderr are None.
olevba enables colorclass at import on Windows, which flushes both streams, so the
macro layer used to be silently off in hrd-scanner-gui.exe (found by the
desktop-platforms workflow, 2026-12-07). The import now gets stand-in streams."""

import sys
import types

from detectors import macro_analysis


def _fake_olevba(monkeypatch, seen):
    module = types.ModuleType("oletools.olevba")

    class VBA_Parser:
        pass

    def body():
        sys.stdout.flush()          # what colorclass.Windows.enable() does on Windows
        sys.stderr.flush()
        seen.append((sys.stdout, sys.stderr))
        module.VBA_Parser = VBA_Parser

    package = types.ModuleType("oletools")
    package.__path__ = []
    monkeypatch.setitem(sys.modules, "oletools", package)

    class Finder:
        @staticmethod
        def find_spec(name, path=None, target=None):
            if name != "oletools.olevba":
                return None
            from importlib.machinery import ModuleSpec

            class Loader:
                @staticmethod
                def create_module(spec):
                    return module

                @staticmethod
                def exec_module(mod):
                    body()
            return ModuleSpec(name, Loader())

    monkeypatch.delitem(sys.modules, "oletools.olevba", raising=False)
    monkeypatch.setattr(sys, "meta_path", [Finder(), *sys.meta_path])
    return VBA_Parser


def test_olevba_imports_in_a_windowed_program(monkeypatch):
    seen = []
    expected = _fake_olevba(monkeypatch, seen)
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    assert macro_analysis._import_vba_parser() is expected
    assert seen and all(s is not None for s in seen[0])
    assert sys.stdout is None and sys.stderr is None      # put back as they were


def test_streams_that_exist_are_left_alone(monkeypatch):
    seen = []
    expected = _fake_olevba(monkeypatch, seen)
    out, err = sys.stdout, sys.stderr
    assert macro_analysis._import_vba_parser() is expected
    assert seen[0] == (out, err) and (sys.stdout, sys.stderr) == (out, err)


def test_a_failing_import_reports_the_layer_absent(monkeypatch):
    monkeypatch.setitem(sys.modules, "oletools.olevba", None)   # import raises ImportError
    monkeypatch.setattr(sys, "stderr", None)
    assert macro_analysis._import_vba_parser() is None
    assert sys.stderr is None
