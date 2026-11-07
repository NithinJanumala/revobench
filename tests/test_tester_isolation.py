"""Guards the black-box rule: tester/ must not reach into the lab app or its instrumentation."""

import ast
from pathlib import Path

TESTER = Path(__file__).parent.parent / "tester"
FORBIDDEN_MODULES = {"lab_app", "sqlite3", "experiments"}
FORBIDDEN_STRINGS = ("delivered_to", "/test-state")


def test_tester_is_black_box():
    files = sorted(TESTER.rglob("*.py"))  # recurse into subpackages (e.g. tester/adapters/)
    assert len(files) >= 10, f"expected to scan the whole tester package, found {len(files)}"
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                names = []
            for name in names:
                assert name.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {name}"
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for bad in FORBIDDEN_STRINGS:
                    assert bad not in node.value, f"{path.name} uses {bad!r}"
