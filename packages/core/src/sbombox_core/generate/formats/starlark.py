"""Bazel's language, as far as the lists of third-party code in it need: read as data, never run.

A ``repositories.bzl`` seldom has an address written out. It is put together
from variables, some of them from a ``.requirements`` file beside the build, in
functions and in loops over a list of platforms.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES
from sbombox_core.generate.python import _read_text

__all__ = ["calls", "requirements"]

_MAX_STEPS = 20_000
_MAX_TURNS = 200


class _Unknown(Exception):
    """A value that only a build could tell."""


def requirements(path: Path) -> dict[str, str]:
    """``NAME=value`` lines of a ``.requirements`` file beside ``path`` or above it; a comment after a commit is kept as ``NAME#``."""
    here = path.parent
    for _ in range(8):
        file = here / ".requirements"
        if file.is_file():
            found: dict[str, str] = {}
            for line in (_read_text(file, MAX_MANIFEST_BYTES) or "").splitlines():
                if m := re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)=([^\s#]*)\s*(?:#\s*(.*))?$", line):
                    found[m[1]] = m[2].strip("\"'")
                    if m[3]:
                        found[f"{m[1]}#"] = m[3].strip()
            return found
        if (here / ".git").exists() or here.parent == here:
            break
        here = here.parent
    return {}


def calls(text: str, wanted: Callable[[str], bool], shared: dict[str, str]) -> list[tuple[str, dict[str, Any]]] | None:
    """Every call of a function that is ``wanted``, with its named arguments; ``None`` when the file cannot be read.

    ``shared`` has the values of settings that are looked up by name, as in ``KONG_VAR["OPENSSL"]``.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    reader = _Reader(wanted, shared)
    try:
        reader.block(tree.body, reader.values)
    except RecursionError:
        return None
    return reader.found


class _Reader:
    def __init__(self, wanted: Callable[[str], bool], shared: dict[str, str]) -> None:
        self._wanted = wanted
        self._shared = shared
        self._steps = 0
        self.values: dict[str, Any] = {}
        self.found: list[tuple[str, dict[str, Any]]] = []

    def block(self, body: list[ast.stmt], values: dict[str, Any]) -> None:
        for statement in body:
            self._steps += 1
            if self._steps > _MAX_STEPS:
                return
            if isinstance(statement, ast.Assign):
                self._calls(statement.value, values)
                for target in statement.targets:
                    self._assign(target, statement.value, values)
            elif isinstance(statement, ast.FunctionDef):
                inside = dict(values)
                arguments = statement.args
                for argument, default in zip(reversed(arguments.args), reversed(arguments.defaults), strict=False):
                    inside[argument.arg] = self._maybe(default, values)
                self.block(statement.body, inside)
            elif isinstance(statement, ast.For):
                turns = self._maybe(statement.iter, values)
                for item in list(turns)[:_MAX_TURNS] if isinstance(turns, list | tuple | dict) else []:
                    self._bind(statement.target, item, values)
                    self.block(statement.body, values)
            elif isinstance(statement, ast.If):
                self.block(statement.body, values)
                self.block(statement.orelse, values)
            elif isinstance(statement, ast.Expr | ast.Return) and statement.value is not None:
                self._calls(statement.value, values)

    def _assign(self, target: ast.expr, value: ast.expr, values: dict[str, Any]) -> None:
        self._bind(target, self._maybe(value, values), values)

    def _bind(self, target: ast.expr, value: Any, values: dict[str, Any]) -> None:
        if isinstance(target, ast.Name):
            values[target.id] = value
        elif isinstance(target, ast.Tuple | ast.List) and isinstance(value, list | tuple) and len(value) == len(target.elts):
            for part, item in zip(target.elts, value, strict=True):
                self._bind(part, item, values)

    def _calls(self, node: ast.expr, values: dict[str, Any]) -> None:
        for call in self._each_call(node):
            name = _name(call.func)
            if name == "maybe" and call.args:
                name = _name(call.args[0])
            if name is None or not self._wanted(name):
                continue
            given: dict[str, Any] = {}
            for keyword in call.keywords:
                value = self._maybe(keyword.value, values)
                if keyword.arg is None:
                    given.update({k: v for k, v in value.items() if isinstance(k, str)} if isinstance(value, dict) else {})
                elif value is not None:
                    given[keyword.arg] = value
                    if (setting := self._setting(keyword.value)) and (said := self._shared.get(f"{setting}#")):
                        given[f"{keyword.arg}#"] = said
            self.found.append((name, given))

    @staticmethod
    def _each_call(node: ast.expr) -> Iterator[ast.Call]:
        for part in ast.walk(node):
            if isinstance(part, ast.Call):
                yield part

    @staticmethod
    def _setting(node: ast.expr) -> str | None:
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            return node.slice.value
        return None

    def _maybe(self, node: ast.expr, values: dict[str, Any]) -> Any:
        try:
            return self._value(node, values)
        except (_Unknown, TypeError, ValueError, KeyError, IndexError, AttributeError, OverflowError):
            return None

    def _value(self, node: ast.expr, values: dict[str, Any]) -> Any:
        self._steps += 1
        if self._steps > _MAX_STEPS * 20:
            raise _Unknown
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if values.get(node.id) is None:
                raise _Unknown
            return values[node.id]
        if isinstance(node, ast.List | ast.Tuple):
            # An address that cannot be told leaves the others.
            return [v for e in node.elts if (v := self._maybe(e, values)) is not None]
        if isinstance(node, ast.Dict):
            return {
                self._value(k, values): self._maybe(v, values) for k, v in zip(node.keys, node.values, strict=True) if k is not None
            }
        if isinstance(node, ast.BinOp):
            left, right = self._value(node.left, values), self._value(node.right, values)
            if isinstance(node.op, ast.Add) and type(left) is type(right) and isinstance(left, str | list):
                return left + right
            if isinstance(node.op, ast.Mod) and isinstance(left, str):
                return left % (tuple(right) if isinstance(right, list) else right)
            raise _Unknown
        if isinstance(node, ast.Subscript):
            setting = self._setting(node)
            try:
                return self._value(node.value, values)[self._value(node.slice, values)]
            except (_Unknown, KeyError, TypeError):
                if setting is not None and setting in self._shared:
                    return self._shared[setting]
                raise
        if isinstance(node, ast.IfExp):
            return self._value(node.body, values)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            holder = self._value(node.func.value, values)
            arguments = [self._value(a, values) for a in node.args]
            named = {k.arg: self._value(k.value, values) for k in node.keywords if k.arg}
            if isinstance(holder, str):
                if node.func.attr == "format":
                    return re.sub(r"\{(\w*)\}", _filler(arguments, named), holder)
                if node.func.attr in ("replace", "lstrip", "rstrip", "strip", "lower", "upper", "removeprefix", "removesuffix"):
                    return getattr(holder, node.func.attr)(*arguments)
                if node.func.attr in ("split", "join"):
                    return getattr(holder, node.func.attr)(*arguments)
            if isinstance(holder, dict) and node.func.attr in ("keys", "values", "items", "get"):
                found = getattr(holder, node.func.attr)(*arguments)
                return found if node.func.attr == "get" else [list(x) if isinstance(x, tuple) else x for x in found]
        if isinstance(node, ast.Call) and _name(node.func) in ("dict", "struct"):
            return {k.arg: self._maybe(k.value, values) for k in node.keywords if k.arg}
        if isinstance(node, ast.Attribute):
            holder = self._value(node.value, values)
            if isinstance(holder, dict):
                return holder[node.attr]
        raise _Unknown


def _name(node: ast.expr) -> str | None:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None


def _filler(arguments: list[Any], named: dict[str, Any]) -> Callable[[re.Match[str]], str]:
    left = iter(arguments)

    def fill(m: re.Match[str]) -> str:
        if not m[1]:
            return str(next(left, m[0]))
        if m[1].isdecimal():
            return str(arguments[int(m[1])]) if int(m[1]) < len(arguments) else m[0]
        return str(named.get(m[1], m[0]))

    return fill
