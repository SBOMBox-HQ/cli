"""Reads the YAML that package managers write, many times faster than a full YAML parser.

A lockfile can have a hundred thousand lines, which takes ``ruamel.yaml`` several
seconds. Tools write them in a small part of YAML: mappings and lists by
indentation, ``{...}`` and ``[...]`` on one line, plain and quoted text.
:func:`load_plain` reads that part to the same values, and gives up on anything
else (anchors, tags, text over several lines, a key twice), which is then for the
full parser to read or refuse.
"""

from __future__ import annotations

import functools
import re
from typing import Any

__all__ = ["load_plain"]

#: Text that is nothing but text in YAML: a word, a version with two dots, a path.
_TEXT = re.compile(r"(?:[A-Za-z_/^$(][^\x00-\x1f\x7f-\x9f]*|\d+\.\d+\.\d[\w.+-]*)")
#: Words that YAML gives another meaning, now or in version 1.1.
_WORDS = frozenset("true false null yes no on off y n".split())
_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "t": "\t", "r": "\r", "0": "\0"}
_DOUBLE = re.compile(r'"((?:[^"\\]|\\["\\/ntr0])*)"')
_SINGLE = re.compile(r"'((?:[^']|'')*)'")
_PLAIN_KEY = re.compile(r"((?:[^\s:#'\"\[\]{},&*!|>%@`?-]|[?:-](?=\S))(?:[^:#]|:(?=\S)|(?<!\s)#)*?)[ ]*:(?:[ ]+|$)")
_FLOW_TEXT = re.compile(r"(?:[^\s:#'\"\[\]{},&*!|>%@`?-]|[?:-](?=[^\s,\[\]{}]))(?:[^:#,\[\]{}]|:(?=[^\s,\[\]{}])|(?<!\s)#)*")
_MAX_DEPTH = 50


class _NotPlainError(Exception):
    pass


def load_plain(text: str) -> list[Any] | None:
    """Every document of ``text``, or ``None`` if a full parser has to read it."""
    if "\t" in text or "\r" in text or "\ufeff" in text or "\x85" in text or "\u2028" in text or "\u2029" in text:
        return None
    documents: list[list[tuple[int, str]]] = [[]]
    spaces = not text.endswith("\n")  # the end of text over several lines depends on it
    begun = False
    for line in text.split("\n"):
        content = line.lstrip(" ")
        if line.startswith(("---", "...", "%")):
            if line.rstrip() != "---":
                return None
            if begun:
                documents.append([])
            begun = True
        else:
            begun = begun or bool(content) and not content.startswith("#")
            spaces = spaces or line.endswith(" ")
            documents[-1].append((len(line) - len(content), content.rstrip(" ")))
    if not begun:
        return []
    try:
        return [_Reader(lines, spaces).document() for lines in documents]
    except (_NotPlainError, RecursionError):
        return None


@functools.lru_cache(maxsize=4096)
def _resolved(text: str) -> Any:
    """What a full parser makes of a number, a date or a word such as ``null``."""
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    try:
        value = YAML(typ="safe", pure=True).load(text)
    except (YAMLError, ValueError) as exc:
        raise _NotPlainError from exc
    if isinstance(value, dict | list):
        raise _NotPlainError
    return value


def _scalar(text: str) -> Any:
    if _TEXT.fullmatch(text) and text.lower() not in _WORDS:
        return text
    return _resolved(text)


def _quoted(text: str, start: int) -> tuple[str, int]:
    m = (_DOUBLE if text[start] == '"' else _SINGLE).match(text, start)
    if m is None:
        raise _NotPlainError
    if text[start] == "'":
        return m[1].replace("''", "'"), m.end()
    return re.sub(r"\\(.)", lambda e: _ESCAPES[e[1]], m[1]) if "\\" in m[1] else m[1], m.end()


class _Reader:
    def __init__(self, lines: list[tuple[int, str]], spaces: bool = False) -> None:
        self.lines, self.at = lines, 0
        #: Whether lines end in spaces, or the last one in nothing, which counts in text over several lines.
        self.spaces = spaces

    def document(self) -> Any:
        if self._skip() is None:
            return None
        indent, content = self.lines[self.at]
        if not (content.startswith(("- ", "? ")) or content == "-" or self._key(content)):
            raise _NotPlainError
        value = self._block(indent, 0)
        if self._skip() is not None:
            raise _NotPlainError
        return value

    def _skip(self) -> int | None:
        """The indentation of the next line that says anything."""
        lines, at = self.lines, self.at
        while at < len(lines):
            if lines[at][1] and lines[at][1][0] != "#":
                self.at = at
                return lines[at][0]
            at += 1
        self.at = at
        return None

    @staticmethod
    def _key(content: str) -> tuple[Any, str] | None:
        """The key a line begins with, and what follows it."""
        if content[0] in "'\"":
            key, end = _quoted(content, 0)
            m = re.compile(r"[ ]*:(?:[ ]+|$)").match(content, end)
            return (key, content[m.end() :]) if m else None
        plain = _PLAIN_KEY.match(content)
        return (_scalar(plain[1]), content[plain.end() :]) if plain else None

    def _block(self, indent: int, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            raise _NotPlainError
        content = self.lines[self.at][1]
        return self._list(indent, depth) if content.startswith("- ") or content == "-" else self._mapping(indent, depth)

    def _mapping(self, indent: int, depth: int) -> dict[Any, Any]:
        found: dict[Any, Any] = {}
        while (here := self._skip()) is not None and here == indent:
            content = self.lines[self.at][1]
            if content.startswith("? "):  # a key of more than a thousand characters
                key, value = self._long(content[2:].lstrip(" "), indent, depth)
                if key in found:
                    raise _NotPlainError
                found[key] = value
                continue
            read = self._key(content)
            if read is None:
                raise _NotPlainError
            key, rest = read
            if key in found or key == "<<":
                raise _NotPlainError
            self.at += 1
            found[key] = self._value(rest, indent, depth)
        if here is not None and here > indent:
            raise _NotPlainError
        return found

    def _long(self, text: str, indent: int, depth: int) -> tuple[Any, Any]:
        """``? key``, and on the next line ``: value``."""
        key = self._inline(text)
        self.at += 1
        if self._skip() != indent or not self.lines[self.at][1].startswith(": ") or isinstance(key, dict | list):
            raise _NotPlainError
        rest = self.lines[self.at][1][2:].lstrip(" ")
        if rest[0] not in "[{" and self._key(rest) is not None:
            inner = indent + len(self.lines[self.at][1]) - len(rest)
            self.lines[self.at] = (inner, rest)
            return key, self._block(inner, depth + 1)
        self.at += 1
        return key, self._value(rest, indent, depth)

    def _value(self, rest: str, indent: int, depth: int) -> Any:
        if rest and rest[0] != "#":
            if rest[0] in "|>":
                return self._text_block(rest, indent)
            value = self._inline(self._whole(rest))
            if (following := self._skip()) is not None and following > indent:
                raise _NotPlainError  # the text goes on
            return value
        following = self._skip()
        if following is None or following < indent:
            return None
        if following == indent:
            content = self.lines[self.at][1]
            return self._list(indent, depth + 1) if content.startswith("- ") or content == "-" else None
        content = self.lines[self.at][1]
        if not (content.startswith(("- ", "? ")) or content == "-") and self._key(content) is None:
            if content[0] in "[{" or content[0] not in "'\"&*!|>%@`?":
                self.at += 1
                value = self._inline(self._whole(content))
                if (after := self._skip()) is not None and after > indent:
                    raise _NotPlainError
                return value
            raise _NotPlainError
        return self._block(following, depth + 1)

    def _list(self, indent: int, depth: int) -> list[Any]:
        found: list[Any] = []
        while (here := self._skip()) is not None and here == indent:
            content = self.lines[self.at][1]
            if content == "-":
                self.at += 1
                following = self._skip()
                found.append(self._block(following, depth + 1) if following is not None and following > indent else None)
                continue
            if not content.startswith("- "):
                break
            rest = content[2:].lstrip(" ")
            inner = indent + len(content) - len(rest)
            if rest.startswith("- ") or rest == "-" or rest[0] in "|>#":
                raise _NotPlainError
            if rest[0] not in "[{" and self._key(rest) is not None:
                self.lines[self.at] = (inner, rest)
                found.append(self._block(inner, depth + 1))
                continue
            self.at += 1
            found.append(self._inline(self._whole(rest)))
            if (following := self._skip()) is not None and following > indent:
                raise _NotPlainError
        if here is not None and here > indent:
            raise _NotPlainError
        return found

    def _text_block(self, header: str, indent: int) -> str:
        if header not in ("|", "|-", ">", ">-") or self.spaces:
            raise _NotPlainError
        lines: list[str] = []
        base = None
        while self.at < len(self.lines):
            here, content = self.lines[self.at]
            if content:
                if here <= indent:
                    break
                base = here if base is None else base
                if here < base or (here > base and header[0] == ">"):
                    raise _NotPlainError
                content = " " * (here - base) + content
            lines.append(content)
            self.at += 1
        while lines and not lines[-1]:
            lines.pop()
        if not lines or not lines[0] or (header[0] == ">" and "" in lines):
            raise _NotPlainError
        return ("\n" if header[0] == "|" else " ").join(lines) + ("" if header.endswith("-") else "\n")

    def _whole(self, text: str) -> str:
        """``text``, with the lines that follow it if ``{`` or ``[`` is not closed on the first."""
        parts = [text]
        while text[0] in "[{" and parts[-1][-1:] not in ("}", "]") and self.at < len(self.lines):
            parts.append(self.lines[self.at][1])
            self.at += 1
        if len(parts) > 1 and any(p.startswith("#") or " #" in p for p in parts):
            raise _NotPlainError
        return " ".join(p for p in parts if p)

    # ---------------------------------------------------------------- on one line

    def _inline(self, text: str) -> Any:
        first = text[0]
        if first in "'\"":
            value: Any
            value, end = _quoted(text, 0)
        elif first in "[{":
            value, end = self._flow(text, 0, 0)
        elif first in "&*!|>%@`,]}" or first in "?:-" and text[1:2] in ("", " "):
            raise _NotPlainError
        else:
            if (comment := text.find(" #")) >= 0:
                text = text[:comment].rstrip(" ")
            if ": " in text or text.endswith(":"):
                raise _NotPlainError
            return _scalar(text)
        rest = text[end:]
        if rest and not re.match(r"[ ]+#", rest):
            raise _NotPlainError
        return value

    def _flow(self, text: str, at: int, depth: int) -> tuple[Any, int]:
        if depth > _MAX_DEPTH or at >= len(text):
            raise _NotPlainError
        if text[at] in "'\"":
            return _quoted(text, at)
        if text[at] not in "[{":
            m = _FLOW_TEXT.match(text, at)
            if m is None:
                raise _NotPlainError
            return _scalar(m[0].rstrip(" ")), m.end()
        mapping, close = text[at] == "{", "}" if text[at] == "{" else "]"
        entries: dict[Any, Any] = {}
        items: list[Any] = []
        at = self._blank(text, at + 1)
        while text[at : at + 1] != close:
            value, at = self._flow(text, at, depth + 1)
            at = self._blank(text, at)
            if mapping:
                if isinstance(value, dict | list) or value in entries or value == "<<" or text[at : at + 1] != ":":
                    raise _NotPlainError
                key = value
                at = self._blank(text, at + 1)
                if text[at : at + 1] in (",", close):
                    value = None
                else:
                    value, at = self._flow(text, at, depth + 1)
                    at = self._blank(text, at)
                entries[key] = value
            else:
                items.append(value)
            if text[at : at + 1] == ",":
                at = self._blank(text, at + 1)
            elif text[at : at + 1] != close:
                raise _NotPlainError
        return (entries if mapping else items), at + 1

    @staticmethod
    def _blank(text: str, at: int) -> int:
        while text[at : at + 1] == " ":
            at += 1
        return at
