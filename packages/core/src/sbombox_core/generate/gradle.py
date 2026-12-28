"""The repositories a Gradle build script declares, and which packages can come from each.

Build scripts are programs, so this reads the usual ways of writing them and
errs towards naming a repository rather than missing one. What it tells apart:

* where packages come from (``repositories``) and where the project publishes
  to (``publishing { repositories }``), which is left out;
* repositories limited to some groups with a content filter, whose filter says
  which packages can come from them;
* repositories declared after an unfiltered ``mavenCentral()``. Gradle asks
  repositories in order and takes the first that has the module, so a package
  Maven Central has does not come from a later one, and Gradle has already
  asked Maven Central about every package of the project.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field

__all__ = ["GradleRepository", "gradle_repositories", "without_comments"]

#: Longest text read for one repository.
_MAX_ENTRY = 5000
_MAX_NESTING = 50
_MAX_ENTRIES = 1000
#: Strings are matched too, so that ``"**/generated/**"`` and ``"https://..."`` are kept.
_COMMENT = re.compile(
    r"(\"\"\".*?\"\"\"|\'\'\'.*?\'\'\'|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')|/\*.*?\*/|//[^\n]*", re.S
)
_BLOCK = re.compile(r"\b(repositories|publishing|uploadArchives|pluginManagement|exclusiveContent)\s*$")
_ENTRY = re.compile(r"\b(?:(maven)\s*(?=[({])|(mavenCentral)\s*\(\s*\)(\s*\{)?)")
_URL = re.compile(
    r"\bmaven\s*\(\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?([\"'][^\"']+[\"']|\w[\w.]*)"
    r"|\b(?:url\b\s*=?|setUrl\s*\()\s*(?:uri\s*)?\(?\s*([^\s)}]+)"
)
_FILTER = re.compile(
    r"\binclude(Group|GroupByRegex|GroupAndSubgroups|Module|ModuleByRegex|Version|VersionByRegex)\s*\(?\s*"
    r"([\"'])(.*?)\2(?:\s*,\s*([\"'])(.*?)\4)?"
)


@dataclass
class GradleRepository:
    """A Maven repository other than the ones Gradle has a name for."""

    url: str
    #: Whether an unfiltered ``mavenCentral()`` comes before it.
    after_central: bool = False
    #: ``(group pattern, module pattern or None)`` as regular expressions; empty when it is not limited.
    only: list[tuple[str, str | None]] = field(default_factory=list)

    def may_hold(self, group: str, module: str) -> bool:
        """Whether its content filter lets ``group:module`` come from it."""
        return not self.only or any(
            _matches(g, group) and (m is None or _matches(m, module)) for g, m in self.only
        )


def _matches(pattern: str, value: str) -> bool:
    try:
        return re.fullmatch(pattern, value) is not None
    except re.error:  # cannot tell, so it may be
        return True


def without_comments(text: str) -> str:
    """A build script without its comments."""
    return _COMMENT.sub(lambda m: m[1] or " ", text)


def gradle_repositories(text: str) -> list[GradleRepository]:
    """The repositories of one build or settings script, in Groovy or Kotlin."""
    text = without_comments(text)
    blocks = _Blocks(text)
    found: list[GradleRepository] = []
    central: set[int] = set()  # the repositories blocks that have had an unfiltered mavenCentral()
    for count, m in enumerate(_ENTRY.finditer(text)):
        if count >= _MAX_ENTRIES:  # not a script anyone wrote: one unknown repository for the rest
            found.append(GradleRepository(url=""))
            break
        around = blocks.around(m.start())
        names = [name for name, _ in around]
        direct = text.endswith("repositories.", 0, m.start())
        if not (direct or "repositories" in names) or "publishing" in names or "uploadArchives" in names:
            continue
        # A block of another name in between, such as an "if", makes it conditional.
        block = around[0][1] if around and around[0][0] == "repositories" else None
        if m.group(2):
            if not m.group(3) and block is not None:
                central.add(block)
            continue
        entry = m.group() + re.match(r"(?:\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\))?\s*", text[m.end() : m.end() + _MAX_ENTRY]).group()  # type: ignore[union-attr]  # noqa: E501
        opening = m.start() + len(entry)
        if text[opening : opening + 1] == "{":
            entry += blocks.body(opening)
        url = _URL.search(entry)
        exclusive = next((at for name, at in around if name == "exclusiveContent"), None)
        rules = entry if exclusive is None else blocks.body(exclusive)
        found.append(
            GradleRepository(
                url=(url.group(1) or url.group(2)).strip("\"';") if url else "",
                after_central=block in central and exclusive is None,
                only=[_rule(f) for f in _FILTER.finditer(rules)],
            )
        )
    return found


def _rule(m: re.Match[str]) -> tuple[str, str | None]:
    kind, first, second = m.group(1), m.group(3), m.group(5)
    quote = _regex if kind.endswith("ByRegex") else re.escape
    group = quote(first)
    if kind == "GroupAndSubgroups":
        group += r"(\..+)?"
    return group, None if second is None or kind.startswith("Group") else quote(second)


def _regex(value: str) -> str:
    """A pattern from the script. One with groups could take forever to match, so it matches anything."""
    return ".*" if "(" in value else value.replace("\\\\", "\\")


class _Blocks:
    """The ``{ ... }`` blocks of a script, found in one pass."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._closing: dict[int, int] = {}
        self._parent: dict[int, int | None] = {}
        self._at: list[int] = []  # every brace, and the innermost block after it
        self._inside: list[int | None] = []
        stack: list[int] = []
        for m in re.finditer(r"[{}]", text):
            at = m.start()
            if m.group() == "{":
                self._parent[at] = stack[-1] if stack else None
                stack.append(at)
            elif stack:
                self._closing[stack.pop()] = at
            self._at.append(at)
            self._inside.append(stack[-1] if stack else None)

    def around(self, position: int) -> list[tuple[str, int]]:
        """``(name, position)`` of the blocks around ``position``, the innermost first."""
        index = bisect_right(self._at, position) - 1
        block = self._inside[index] if index >= 0 else None
        found: list[tuple[str, int]] = []
        while block is not None and len(found) < _MAX_NESTING:
            m = _BLOCK.search(self._text, max(0, block - 40), block)
            found.append((m.group(1) if m else "", block))
            block = self._parent[block]
        return found

    def body(self, opening: int) -> str:
        """The text of the block opened at ``opening``."""
        end = self._closing.get(opening, len(self._text))
        return self._text[opening : min(end, opening + _MAX_ENTRY)]
