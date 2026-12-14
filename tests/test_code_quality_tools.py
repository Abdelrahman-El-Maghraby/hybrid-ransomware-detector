"""Code-quality tooling: the mypy --strict ratchet, the SBOM CVE scan and the
PE/RAR/OLE fuzz targets. Nothing here reaches the network."""

import ast
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "fuzz"))

import mypy_strict_ratchet as ratchet  # noqa: E402
import sbom_scan  # noqa: E402

MYPY_OUT = """\
engine/pipeline.py:10: error: Function is missing a type annotation  [no-untyped-def]
engine/pipeline.py:12:5: error: Missing type arguments for generic type "dict"  [type-arg]
aegis_gui/app.py:3: error: Call to untyped function "x" in typed context  [no-untyped-call]
RansomwareScanner.py:7: error: Function is missing a return type annotation  [no-untyped-def]
engine/pipeline.py:13: note: Use "-> None" if function does not return a value
Found 4 errors in 3 files (checked 100 source files)
"""


def test_ratchet_counts_errors_per_package_and_code():
    packages, codes = ratchet.count(MYPY_OUT.splitlines())
    assert packages == {"RansomwareScanner.py": 1, "aegis_gui": 1, "engine": 2}
    assert codes == {"no-untyped-def": 2, "type-arg": 1, "no-untyped-call": 1}


def test_ratchet_fails_only_when_a_package_gets_worse():
    worse, better = ratchet.compare({"engine": 3, "core": 1, "api": 0},
                                    {"engine": 2, "core": 4, "api": 0})
    assert worse == ["engine: 2 -> 3 (+1)"] and better == ["core: 4 -> 1 (-3)"]
    worse, _ = ratchet.compare({"new_pkg": 1}, {})
    assert worse == ["new_pkg: 0 -> 1 (+1)"]


def test_ratchet_baseline_names_its_mypy_version_and_adds_up():
    base = json.loads((ROOT / "tools" / "mypy_strict_baseline.json").read_text())
    assert base["mypy"] and sum(base["packages"].values()) == base["total"]


DPKG = "libssl3\t3.0.15-1~deb12u1\topenssl\t3.0.15-1~deb12u1\nbash\t5.2.15-2+b7\tbash\t5.2.15-2\n\n"
RELEASE = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'


def test_debian_sbom_keys_packages_by_source_for_osv():
    bom = sbom_scan.deb_sbom(DPKG.splitlines(), sbom_scan.os_release(RELEASE))
    assert bom["bomFormat"] == "CycloneDX" and len(bom["components"]) == 2
    queries = sbom_scan.queries_from_sbom(bom)
    assert sbom_scan.Query("Debian:12", "openssl", "3.0.15-1~deb12u1") in queries
    assert queries[sbom_scan.Query("Debian:12", "bash", "5.2.15-2")] == ["bash@5.2.15-2+b7"]


def test_pypi_components_come_from_their_purl():
    bom = {"components": [{"name": "Jinja2", "version": "3.1.2", "purl": "pkg:pypi/jinja2@3.1.2"},
                          {"name": "x", "version": "1", "purl": "pkg:npm/x@1"},
                          {"name": "nopurl", "version": "1"}]}
    assert list(sbom_scan.queries_from_sbom(bom)) == [sbom_scan.Query("PyPI", "jinja2", "3.1.2")]


class FakeOsv:
    def __init__(self):
        self.calls = []

    def __call__(self, url, body):
        self.calls.append(url)
        if url.endswith("/querybatch"):
            out = []
            for q in body["queries"]:
                name = q["package"]["name"]
                out.append({"vulns": [{"id": "GHSA-fix"}]} if name == "jinja2" else
                           {"vulns": [{"id": "CVE-2099-1"}]} if name == "openssl" else {})
            return {"results": out}
        if url.endswith("/GHSA-fix"):
            return {"id": "GHSA-fix", "summary": "sandbox escape",
                    "affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"},
                                  "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.1.3"}]}]}]}
        return {"id": "CVE-2099-1", "summary": "low",
                "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
                              "ranges": [{"events": [{"introduced": "0"}]}]}]}


def _bom(tmp_path):
    deb = tmp_path / "deb.cdx.json"
    deb.write_text(json.dumps(sbom_scan.deb_sbom(DPKG.splitlines(), sbom_scan.os_release(RELEASE))))
    py = tmp_path / "py.cdx.json"
    py.write_text(json.dumps({"components": [{"name": "jinja2", "version": "3.1.2",
                                              "purl": "pkg:pypi/jinja2@3.1.2"}]}))
    return [str(deb), str(py)]


def test_scan_fails_on_a_fixable_vulnerability_and_reports_the_rest(tmp_path):
    fake = FakeOsv()
    report = tmp_path / "r.md"
    assert sbom_scan.main(["scan", *_bom(tmp_path), "--report", str(report)], fetch=fake) == 1
    text = report.read_text()
    assert "3 package versions looked up; 2 known vulnerabilities, 1 with a fixed version" in text
    assert "| PyPI | jinja2 | 3.1.2 | GHSA-fix | 3.1.3 |" in text and "not fixed" in text
    assert sum(u.endswith("/querybatch") for u in fake.calls) == 1


@pytest.mark.parametrize("policy,code", [("none", 0), ("any", 1), ("fixable", 1)])
def test_scan_policies(tmp_path, policy, code):
    assert sbom_scan.main(["scan", *_bom(tmp_path), "--fail-on", policy], fetch=FakeOsv()) == code


def test_scan_refuses_a_short_or_paged_answer():
    q = {sbom_scan.Query("PyPI", "a", "1"): ["a@1"]}
    with pytest.raises(RuntimeError):
        sbom_scan.scan(q, lambda url, body: {"results": []})
    with pytest.raises(RuntimeError):
        sbom_scan.scan(q, lambda url, body: {"results": [{"next_page_token": "x"}]})


def test_pe_rar_ole_fuzz_targets_and_seed_kinds_line_up():
    tree = ast.parse((ROOT / "fuzz" / "fuzz_pe_rar_ole.py").read_text())
    targets = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                   and getattr(n.targets[0], "id", "") == "TARGETS")
    names = [elt.elts[0].value for elt in targets.elts]
    seed = ast.parse((ROOT / "fuzz" / "seed_corpus.py").read_text())
    kinds = next(ast.literal_eval(n.value) for n in seed.body if isinstance(n, ast.Assign)
                 and getattr(n.targets[0], "id", "") == "PE_RAR_OLE_KINDS")
    assert len(names) == len(kinds)
    for name, kind in zip(names, kinds):
        ext = name.rsplit(".", 1)[-1]
        assert {"exe": "pe", "dll": "pe", "rar": "rar"}.get(ext, f"ole_{ext}") == kind


def test_pe_rar_ole_seeds_parse_cleanly(tmp_path):
    from seed_corpus import PE_RAR_OLE_KINDS, pe_rar_ole_seeds

    from detectors.pe_analysis import PeAnalyzer
    seeds = pe_rar_ole_seeds(tmp_path)
    assert set(PE_RAR_OLE_KINDS) == set(seeds)
    assert PeAnalyzer().analyze_bytes(seeds["pe"]).is_pe
    assert seeds["rar"].startswith(b"Rar!") and seeds["ole_doc"].startswith(b"\xd0\xcf\x11\xe0")
