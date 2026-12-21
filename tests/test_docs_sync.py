"""README.md, docs/PROJECT_MAP.md and .env.example keep up with the code: rule
counts, the documentation map, the module list, the command-line options and the
settings. All five had fallen behind without anything failing (found 2026-12-21)."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

import RansomwareScanner as RS
from tests.e2e_support import SETTING_NAMES

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
NUMBER_WORDS = "zero one two three four five six seven eight nine ten eleven twelve".split()


def _readme_section(title: str) -> str:
    found = re.search(rf"^## [^\n]*{re.escape(title)}\n(.*?)(?=^## )", README, re.M | re.S)
    assert found, f"README.md has no section {title!r}"
    return found.group(1)


@pytest.mark.parametrize("page", ["README.md", "docs/PROJECT_MAP.md"])
def test_the_yara_rule_counts_are_current(page):
    text = (ROOT / page).read_text(encoding="utf-8")
    # rules/*.yar only: rules/memory/ is for process memory, never used on files.
    files = sorted((ROOT / "rules").glob("*.yar"))
    kinds = [kind for path in files
             for kind in re.findall(r"^(private\s+)?rule\s+\w+", path.read_text(encoding="utf-8"), re.M)]
    private = sum(1 for kind in kinds if kind)
    public = len(kinds) - private
    assert public >= 30, "the rule count itself looks wrong"

    assert set(re.findall(r"(\d+) public\b", text)) == {str(public)}, f"{page}: public rules"
    assert set(re.findall(r"(\d+) private helpers?", text)) == {str(private)}, f"{page}: private rules"
    assert re.search(rf"\b{NUMBER_WORDS[len(files)]} (?:YARA rule )?files\b", text), f"{page}: rule files"


def test_every_page_in_docs_is_in_the_documentation_map():
    listed = set(re.findall(r"\]\(docs/([\w.]+\.md)\)", _readme_section("Documentation map")))
    missing = sorted(p.name for p in (ROOT / "docs").glob("*.md") if p.name not in listed)
    assert not missing, f"link these pages in README.md, 'Documentation map': {missing}"


@pytest.mark.parametrize("package", ["engine", "detectors", "core", "api", "tools", "aegis_gui"])
def test_every_module_is_in_the_project_structure(package):
    block = _readme_section("Project structure")
    modules = sorted(p.stem for p in (ROOT / package).glob("*.py") if p.name != "__init__.py")
    assert modules
    if package == "aegis_gui":       # one line that names the modules without ".py"
        line = next(ln for ln in block.splitlines() if "aegis_gui/" in ln).split("#", 1)[1]
        missing = [m for m in modules if not re.search(rf"\b{m}\b", line)]
    else:
        missing = [m for m in modules if not re.search(rf"(?<![\w-]){m}\.py\b", block)]
    assert not missing, f"add these {package} modules to README.md, 'Project structure': {missing}"


def test_every_visible_option_is_in_the_readme():
    # --allow-downgrade is refused since 4.7; docs/RULE_PACKS.md says so.
    options = {opt for action in RS._build_parser()._actions if action.help != argparse.SUPPRESS
               for opt in action.option_strings if opt.startswith("--")}
    missing = sorted(opt for opt in options - {"--help", "--allow-downgrade"}
                     if not re.search(rf"{opt}(?![\w-])", README))
    assert not missing, f"describe these options in README.md: {missing}"


def test_every_setting_is_in_the_example_file():
    """The end-to-end tests also clear the settings listed there, so one that is
    missing reaches them from the developer's shell."""
    source = (ROOT / "engine" / "config.py").read_text(encoding="utf-8")
    read = set(re.findall(r"""_(?:getenv|env_\w+)\(\s*["']([A-Z][A-Z0-9_]+)["']""", source))
    assert len(read) > 100, "engine/config.py reads its settings in another way now"
    missing = sorted(read - set(SETTING_NAMES))
    assert not missing, f"add these settings to .env.example: {missing}"
