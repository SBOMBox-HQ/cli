"""Version ranges as Maven and Gradle read them: ``[1.0,2.0)``, ``1.+``, ``latest.release``.

Both take the newest published version in the range, so the answer depends on
the day it is asked, as it does for a build. ``generate`` can be told the day.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from functools import cmp_to_key
from itertools import zip_longest
from typing import Any

__all__ = ["RANGE", "admits", "gradle_order", "is_range", "maven_order", "newest"]

#: Component property: the range the version was picked from.
RANGE = "sbombox:version:range"

_LATEST = {"LATEST": False, "RELEASE": True, "latest.integration": False, "latest.release": True}
_INTERVAL = re.compile(r"([\[\](])\s*([\w.+-]*)\s*(?:(,)\s*([\w.+-]*)\s*)?([\])\[])")
_PREFIX = re.compile(r"([\w.-]*)\+")

#: Gradle: numbers over words, ``1.0-rc`` before ``1.0``.
_GRADLE = {"dev": -2, "alpha": -1, "a": -1, "beta": -1, "b": -1, "m": -1, "milestone": -1, "rc": 0, "cr": 0,
           "snapshot": 1, "final": 2, "ga": 2, "release": 2, "sp": 3}  # fmt: skip
_MAVEN = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2, "rc": 3, "cr": 3, "snapshot": 4,
          "": 5, "final": 5, "ga": 5, "release": 5, "sp": 6}  # fmt: skip
#: Parts that say nothing: ``1.0.0`` is ``1``, and ``1.0.Final`` too.
_EMPTY = ((0, _MAVEN[""], ""), (1, 0, ""), (2, 0, ""))


def is_range(version: str | None) -> bool:
    """Whether ``version`` leaves the choice to the build tool."""
    if not version:
        return False
    return version in _LATEST or version[0] in "[](" or _PREFIX.fullmatch(version) is not None


def gradle_order(version: str) -> Any:
    parts: list[tuple[int, int, str]] = []
    for part in re.findall(r"\d+|[A-Za-z]+", version[:200]):
        if part.isdigit():
            parts.append((2, int(part[:18]), ""))
        else:
            parts.append((0, _GRADLE.get(part.lower(), -3), part))
    return (*parts, (1, 0, ""))


def _maven_parts(version: str) -> list[tuple[int, int, str]]:
    """Rank, number or place, and word: words come before ``-1``, and that before ``.1``."""
    parts: list[tuple[int, int, str]] = []
    before = "."
    for separator, number, word in re.findall(r"([.-]?)(?:(\d+)|([a-z]+))", version[:200].lower()):
        if not separator and parts:  # from a digit to a letter, or back
            before = "-"
        elif separator:
            before = separator
        if before == "-" or word:
            while parts and parts[-1] in _EMPTY:
                parts.pop()
        if number:
            parts.append((2 if before == "." else 1, int(number[:18]), ""))
        else:
            place = _MAVEN.get(word, 7)
            parts.append((0, place, word if place == 7 else ""))
    while parts and parts[-1] in _EMPTY:
        parts.pop()
    return parts


def _maven_compare(left: str, right: str) -> int:
    for a, b in zip_longest(_maven_parts(left), _maven_parts(right)):
        a = a or (_EMPTY[0] if b[0] == 0 else (b[0], 0, ""))
        b = b or (_EMPTY[0] if a[0] == 0 else (a[0], 0, ""))
        if a != b:
            return 1 if a > b else -1
    return 0


maven_order = cmp_to_key(_maven_compare)


def admits(spec: str, version: str, order: Any) -> bool:
    """Whether ``version`` is in the range ``spec``."""
    if spec in _LATEST:
        return not (_LATEST[spec] and version.upper().endswith("SNAPSHOT"))
    if prefix := _PREFIX.fullmatch(spec):
        return version.startswith(prefix[1])
    place = order(version)
    for opening, low, comma, high, closing in _INTERVAL.findall(spec):
        if not comma:
            if low and place == order(low):
                return True
            continue
        if low and (place < order(low) or (opening != "[" and place == order(low))):
            continue
        if high and (place > order(high) or (closing != "]" and place == order(high))):
            continue
        # Gradle keeps 2.0-rc1 out of "[1.0,2.0)"; Maven lets it in.
        if high and closing != "]" and order is gradle_order and re.match(rf"{re.escape(high)}(?![\d.])", version):
            continue
        return True
    return False


def newest(
    specs: Iterable[str], published: Iterable[str], order: Any, released: Callable[[str], bool] = lambda _: True
) -> str | None:
    """The newest of the ``published`` versions that every one of ``specs`` admits and that was ``released`` by then."""
    specs = list(specs)
    fitting = sorted((v for v in published if all(admits(s, v, order) for s in specs)), key=order, reverse=True)
    return next((v for v in fitting if released(v)), None)
