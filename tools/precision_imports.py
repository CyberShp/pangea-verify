"""Read Python import statements, without importing or executing any project.
Only an already-read file in the granted snapshot can extend the anchor set.
"""
import ast
import json
import sys
from pathlib import Path


def statements(source):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return []
    links = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                links.append([node.lineno, 0, alias.name, []])
        elif isinstance(node, ast.ImportFrom):
            links.append([node.lineno, node.level, node.module or "", [n.name for n in node.names if n.name != "*"]])
        # Literal importlib calls can be checked without evaluating expressions.
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            fn = node.func
            if ((isinstance(fn, ast.Name) and fn.id == "__import__") or
                    (isinstance(fn, ast.Attribute) and fn.attr == "import_module"
                     and isinstance(fn.value, ast.Name) and fn.value.id == "importlib")):
                module = node.args[0].value
                if isinstance(module, str) and all(k.isidentifier() for k in module.split(".")):
                    links.append([node.lineno, 0, module, []])
    return links


if __name__ == "__main__":
    request = json.load(sys.stdin)
    base = Path(request["root"]).resolve(strict=True)
    answer = {}
    for name in request["files"]:
        item = base / name
        if item.resolve(strict=True) != item or not item.is_relative_to(base) or not item.is_file():
            raise ValueError("not a snapshot file")
        if item.stat().st_size > 4 * 1024 * 1024:
            raise ValueError("import witness too large")
        answer[name] = statements(item.read_bytes())
    json.dump(answer, sys.stdout)

