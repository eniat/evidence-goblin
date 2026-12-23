"""Compares a Goblin's source with its title list, for when a new version comes out. Prints each
title in the source that the list does not have, and each one built from a variable, which has to
be read by hand. Reads the source only; none of it is run.

    python tests/fixtures/check_titles.py <ProbeGoblin>/probegoblin probegoblin
    python tests/fixtures/check_titles.py <PortGoblin>/portgoblin portgoblin
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
NOT_CHECKS = {"output", "compare.py"}  # reports and comparisons, which raise nothing


def patterns(node: ast.expr | None) -> list[str]:
    """Regexes for the titles an expression can give; empty when it is only a variable."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [re.escape(node.value)]
    if isinstance(node, ast.IfExp):
        return patterns(node.body) + patterns(node.orelse)
    if isinstance(node, ast.JoinedStr):
        parts = [re.escape(v.value) if isinstance(v, ast.Constant) else ".+" for v in node.values]
        return ["".join(parts)] if any(p != ".+" for p in parts) else []
    return []


def title_of(call: ast.Call) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == "title":
            return keyword.value
    if ast.unparse(call.func) == "finding" and len(call.args) > 3:
        return call.args[2]  # PortGoblin: finding(prefix, check, title, status, ...)
    return None


def main() -> None:
    root, tool = Path(sys.argv[1]), sys.argv[2]
    known = [r["title"] for r in json.loads((HERE / f"{tool}_015_titles.json").read_text())]
    for path in sorted(root.rglob("*.py")):
        if NOT_CHECKS & set(path.relative_to(root).parts):
            continue
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            title = title_of(call) if isinstance(call, ast.Call) else None
            if title is None or ast.unparse(call.func).endswith("Table"):
                continue
            place = f"{path.relative_to(root)}:{call.lineno}"
            found = patterns(title)
            if not found:
                print(f"by hand  {place}  {ast.unparse(title)}")
            for pattern in found:
                if not any(re.fullmatch(pattern, name) for name in known):
                    print(f"NEW      {place}  {ast.unparse(title)}")


if __name__ == "__main__":
    main()
