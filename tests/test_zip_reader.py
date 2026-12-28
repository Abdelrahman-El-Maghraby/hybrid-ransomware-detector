"""CR-98. A ZIP file whose two halves disagree, or that is damaged, hides nothing from a scan. The
odd forms are in `tests/zip_forms.py`; inert samples only."""


import pytest

import RansomwareScanner as RS
from tests.helpers import make_pe
from tests.java_patterns import pattern
from tests.test_office_types import MACRO, _remote_template
from tests.test_scanner_integration import _config
from tests.vba_builder import office_file
from tests.zip_forms import BUILT, FORMS, harmless


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    return RS.RansomwareScanner(_config(tmp_path_factory.mktemp("zip-reader")))


def _scan(scanner, path, raw):
    path.write_bytes(raw)
    result = scanner.scan_file(str(path))
    return {c["indicator"] for c in result["score_breakdown"]["contributions"]}, result


def _template(tmp_path):
    _remote_template(tmp_path / "ordinary.docx")
    return (tmp_path / "ordinary.docx").read_bytes()


SAMPLES = {
    "program.zip": ("archive_executable", lambda tmp_path: harmless("invoice.exe", make_pe())),
    "launcher.jar": ("archive_executable", lambda tmp_path: pattern("received program")),
    "macro.docm": ("macro_exec_primitive", lambda tmp_path: office_file(MACRO, "word")),
    "macro.xlsm": ("macro_exec_primitive", lambda tmp_path: office_file(MACRO)),
    "template.docx": ("external_relationship", _template),
}


# ----------------------------------------------------------------------- what a scan says
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("name", SAMPLES)
def test_an_odd_form_takes_nothing_away(scanner, tmp_path, name, form):
    sign, make = SAMPLES[name]
    raw = make(tmp_path)
    assert sign in _scan(scanner, tmp_path / name, raw)[0]
    signs, result = _scan(scanner, tmp_path / name, FORMS[form](raw))
    assert sign in signs, (result["risk_score"], sorted(signs), result["incomplete_reasons"])


@pytest.mark.parametrize("ending", [".zip", ".jar"])
@pytest.mark.parametrize("where", BUILT)
def test_a_program_that_one_half_does_not_show_is_seen(scanner, tmp_path, where, ending):
    signs, result = _scan(scanner, tmp_path / f"papers{ending}", BUILT[where])
    members = [m["name"] for m in result["scan_results"]["archive"]["members"]]
    assert any(name.rstrip("/").endswith("invoice.exe") for name in members), members
    assert "archive_executable" in signs
