"""Static scan of agent-generated analysis code, before it runs.

The scanner is the first wall in front of run_code: it parses the code
with ast and rejects anything outside a small allow-list. The sandbox audit
hook is the second, independent wall at run time — a bug here cannot
escape the jail, and a bug there cannot get past this scan unnoticed.

Allow-list: only these modules may be imported, and only these builtins
may be called for anything risky. open() is allowed only for jail-relative
string-literal paths (no absolute paths, no "..").
"""

from __future__ import annotations

import ast

ALLOWED_MODULES = {
    "csv", "json", "math", "statistics", "collections", "datetime", "re",
    "io", "itertools", "functools", "operator", "string", "textwrap",
    "decimal", "fractions", "random", "hashlib",
}

# Calls that are never allowed in generated code.
BANNED_CALLS = {
    "eval", "exec", "compile", "__import__", "input", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr",
    "open",  # handled separately: allowed only for jail-relative literals
}

# Attribute access that is never allowed (dunder escape hatches).
BANNED_ATTRS = {"__class__", "__bases__", "__subclasses__", "__import__",
                "__globals__", "__code__", "__dict__", "__builtins__"}


def _is_jail_relative(node: ast.AST) -> bool:
    """True when node is a string literal naming a jail-relative path."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        p = node.value
        return bool(p) and not p.startswith(("/", "\\", "~")) and ".." not in p.split("/")
    return False


class _Scanner(ast.NodeVisitor):
    def __init__(self):
        self.violations: list[str] = []

    def _violation(self, node, message):
        line = getattr(node, "lineno", "?")
        self.violations.append(f"line {line}: {message}")

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            top = alias.name.split(".")[0]
            if top not in ALLOWED_MODULES:
                self._violation(node, f"import of '{alias.name}' is not allowed")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        top = (node.module or "").split(".")[0]
        if top not in ALLOWED_MODULES:
            self._violation(node, f"import from '{node.module}' is not allowed")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        func = node.func
        name = None
        if isinstance(func, ast.Name):
            name = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
            if func.attr in BANNED_ATTRS or func.attr.startswith("__"):
                self._violation(node, f"attribute '{func.attr}' is not allowed")
        if name in BANNED_CALLS:
            if name == "open":
                if not node.args or not _is_jail_relative(node.args[0]):
                    self._violation(
                        node, "open() is allowed only for a jail-relative string-literal path")
            else:
                self._violation(node, f"call to '{name}' is not allowed")
        # Visit arguments only, not the function itself: the callee name
        # was checked above, and a bare `open` / `eval` passed as a value
        # must be caught by visit_Name instead of slipping through as a
        # call's function expression. A computed callee (e.g. a lambda)
        # is still visited, so its body cannot hide a banned call.
        if not isinstance(func, (ast.Name, ast.Attribute)):
            self.visit(func)
        for arg in node.args:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw)

    def visit_Attribute(self, node: ast.Attribute):
        if node.attr in BANNED_ATTRS or node.attr.startswith("__") \
                or node.attr in BANNED_CALLS:
            self._violation(node, f"attribute '{node.attr}' is not allowed")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        if node.id in {"eval", "exec", "compile", "__import__", "input",
                       "breakpoint", "globals", "locals", "vars", "getattr",
                       "setattr", "delattr", "open", "__builtins__"}:
            # Bare references (e.g. passing open as a value) are also out.
            # The callee of a legitimate open() call is checked in
            # visit_Call and never reaches this visitor.
            self._violation(node, f"reference to '{node.id}' is not allowed")
        self.generic_visit(node)


def scan(source: str) -> tuple[bool, list[str]]:
    """Scan generated code. Returns (clean, violations)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, [f"syntax error: {exc}"]
    scanner = _Scanner()
    scanner.visit(tree)
    return (not scanner.violations), scanner.violations
