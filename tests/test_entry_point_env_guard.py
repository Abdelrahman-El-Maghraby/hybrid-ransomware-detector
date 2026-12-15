"""Every test that starts an entry point in a child process is skipped in a
checkout with a `.env` (tests/e2e_support.py, `needs_no_env_file`).

Entry points read the `.env` next to the code and their first run may rewrite
it (secrets moved to the keyring), so such a test could change a developer's
real settings or see them. This check finds the tests that start
`RansomwareScanner.py`, `api.server` or `api.intel` and fails when one has
neither the mark nor a module-level `pytestmark` with it."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent
ENTRY_POINTS = ('"RansomwareScanner.py"', "SCANNER", '"api.server"', '"api.intel"')
SHARED_HELPERS = ("run_cli(",)          # tests/e2e_support.py


def _marked(node: ast.AST) -> bool:
    return "needs_no_env_file" in ast.unparse(node)


def unguarded() -> List[str]:
    found = []
    for path in sorted(ROOT.glob("test_*.py")):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        module_marked = any(isinstance(n, ast.Assign) and _marked(n) and
                            any(getattr(t, "id", "") == "pytestmark" for t in n.targets)
                            for n in tree.body)
        if module_marked:
            continue
        def starts(body: str) -> bool:
            return "subprocess." in body and any(e in body for e in ENTRY_POINTS)

        helpers = tuple(f"{n.name}(" for n in tree.body
                        if isinstance(n, ast.FunctionDef) and not n.name.startswith("test_")
                        and starts(ast.get_source_segment(src, n) or ""))
        for node in tree.body:
            if not (isinstance(node, ast.FunctionDef) and node.name.startswith("test_")):
                continue
            body = ast.get_source_segment(src, node) or ""
            if not (starts(body) or any(h in body for h in helpers + SHARED_HELPERS)):
                continue
            if not any(_marked(d) for d in node.decorator_list):
                found.append(f"{path.name}::{node.name}")
    return found


def test_entry_point_tests_skip_in_a_checkout_with_a_dotenv():
    assert unguarded() == []
