"""Version comparison and affected-range evaluation across ecosystems.

Advisories describe affected versions in three shapes: OSV ``events``
(introduced / fixed / last_affected / limit), comparator ``constraints``
(GitHub's ``>= 1.0, < 1.4`` and NVD's start/end bounds), and exact versions.
Components come from every ecosystem, so comparison cannot rely on one scheme:

* PyPI uses PEP 440 (``packaging``), which is what the ecosystem defines.
* Debian and Ubuntu packages use dpkg's algorithm: ``+deb12u3`` is older than
  ``+deb12u4``, so nothing after a ``+`` may be dropped.
* rpm packages use rpm's algorithm, for the same reason: ``-5.el8_5`` is older
  than ``-6.el8_5``.
* Everything else uses a tolerant comparator that understands semver
  pre-releases (``1.0.0-rc.1``), Maven qualifiers (``1.2.3.RELEASE``,
  ``-SNAPSHOT``), Debian epochs, revisions and tildes (``1:2.3-4``,
  ``1.0~rc1``), Go's ``v`` prefix and Yocto/BitBake suffixes
  (``2.6+gitAUTOINC+abc123``).

A version or boundary that cannot be read at all fails closed: the range does
not match. That keeps one malformed advisory from flagging every version.
"""

from __future__ import annotations

import re
from functools import total_ordering

from packaging.version import InvalidVersion, Version

#: Words that sort before the release they qualify (1.0-rc1 < 1.0).
_PRE_RELEASE = {
    "snapshot": -6,
    "dev": -5,
    "alpha": -4,
    "a": -4,
    "milestone": -4,
    "m": -4,
    "beta": -3,
    "b": -3,
    "preview": -3,
    "pre": -3,
    "rc": -2,
    "cr": -2,
}
#: Words that mean "the release itself" (1.2.3.RELEASE == 1.2.3).
_RELEASE_WORDS = {"final", "ga", "release", "r"}
#: Words that sort after the release (1.0-sp1 > 1.0).
_POST_RELEASE = {"sp": 1, "post": 1, "patch": 1, "p": 1, "pl": 1}

_TOKEN = re.compile(r"\d+|[A-Za-z]+")
_EPOCH = re.compile(r"^(\d+):(.+)$")


@total_ordering
class _Key:
    """Sortable form of a version string for non-PyPI ecosystems."""

    __slots__ = ("epoch", "tokens")

    def __init__(self, epoch: int, tokens: list[tuple[int, int, str]]):
        self.epoch = epoch
        self.tokens = tokens

    def _padded(self, other: _Key) -> tuple[list, list]:
        # A missing position reads as "the release itself": above any
        # pre-release word, below any further number.
        filler = (1, 0, "")
        size = max(len(self.tokens), len(other.tokens))
        return (
            self.tokens + [filler] * (size - len(self.tokens)),
            other.tokens + [filler] * (size - len(other.tokens)),
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _Key):
            return NotImplemented
        mine, theirs = self._padded(other)
        return (self.epoch, mine) == (other.epoch, theirs)

    def __lt__(self, other: _Key) -> bool:
        mine, theirs = self._padded(other)
        return (self.epoch, mine) < (other.epoch, theirs)

    def __hash__(self) -> int:  # pragma: no cover - keys are compared, not hashed
        return hash((self.epoch, tuple(self.tokens)))


def _generic_key(raw: str) -> _Key | None:
    text = (raw or "").strip()
    if not text or text in ("*", "-"):
        return None
    if text[:1] in ("v", "V") and text[1:2].isdigit():
        text = text[1:]
    epoch = 0
    match = _EPOCH.match(text)
    if match:
        epoch, text = int(match.group(1)), match.group(2)
    # Build metadata (semver "+build", BitBake "+gitAUTOINC+sha") never orders.
    text = text.split("+", 1)[0]

    parts = _TOKEN.findall(text)
    if not parts or not parts[0].isdigit():
        return None
    release: list[int] = []
    index = 0
    while index < len(parts) and parts[index].isdigit():
        release.append(int(parts[index]))
        index += 1
    while len(release) > 1 and release[-1] == 0:
        release.pop()  # 1.0.0 == 1.0 == 1

    tokens: list[tuple[int, int, str]] = [(2, number, "") for number in release]
    for part in parts[index:]:
        if part.isdigit():
            tokens.append((2, int(part), ""))
            continue
        word = part.lower()
        if word in _PRE_RELEASE:
            tokens.append((0, _PRE_RELEASE[word], ""))
        elif word in _RELEASE_WORDS:
            tokens.append((1, 0, ""))
        elif word in _POST_RELEASE:
            tokens.append((1, _POST_RELEASE[word], ""))
        else:
            tokens.append((1, 0, word))
    # Trailing "release" markers add nothing: 1.2.3.RELEASE == 1.2.3.
    while tokens and tokens[-1] == (1, 0, ""):
        tokens.pop()
    return _Key(epoch, tokens)


def _is_pypi(ecosystem: str) -> bool:
    return (ecosystem or "").strip().lower() in ("pypi", "pip")


def _deb_character(character: str) -> int:
    if character == "~":
        return -1  # sorts before everything, even the end of the text
    return ord(character) if character.isalpha() else ord(character) + 256


def _deb_compare_part(left: str, right: str) -> int:
    """dpkg's ``verrevcmp``: compare text and number runs in turn."""
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = _deb_character(left[i]) if i < len(left) and not left[i].isdigit() else 0
            b = _deb_character(right[j]) if j < len(right) and not right[j].isdigit() else 0
            if a != b:
                return 1 if a > b else -1
            i, j = i + 1, j + 1
        start_i, start_j = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        a, b = int(left[start_i:i] or 0), int(right[start_j:j] or 0)
        if a != b:
            return 1 if a > b else -1
    return 0


_DEB_VERSION = re.compile(r"^(?:(\d+):)?(\d[A-Za-z0-9.+~-]*)$", re.ASCII)


def _deb_compare(left: str, right: str) -> int | None:
    """Compare two Debian versions, or None if either is not one."""
    a, b = _DEB_VERSION.match(left.strip()), _DEB_VERSION.match(right.strip())
    if a is None or b is None:
        return None
    epochs = int(a.group(1) or 0), int(b.group(1) or 0)
    if epochs[0] != epochs[1]:
        return 1 if epochs[0] > epochs[1] else -1
    (a_upstream, _, a_revision), (b_upstream, _, b_revision) = (
        text.rpartition("-") if "-" in text else (text, "", "") for text in (a.group(2), b.group(2))
    )
    return _deb_compare_part(a_upstream, b_upstream) or _deb_compare_part(a_revision, b_revision)


_RPM_VERSION = re.compile(r"^(?:(\d+):)?([^:-]+)(?:-([^:-]+))?$")
_RPM_PART = re.compile(r"\d+|[a-zA-Z]+|~|\^")


def _rpm_compare_part(left: str, right: str) -> int:
    """rpm's ``rpmvercmp``: numbers before letters, ``~`` before the end of the text, ``^`` after it."""
    a, b = _RPM_PART.findall(left), _RPM_PART.findall(right)
    for i in range(max(len(a), len(b))):
        x, y = a[i] if i < len(a) else "", b[i] if i < len(b) else ""
        if x == y:
            continue
        for mark, first in (("~", -1), ("^", 1)):
            if mark in (x, y):
                other = y if x == mark else x
                # "1^git" is after "1" and before "1.1".
                mine = first if mark == "~" or not other else -1
                return mine if x == mark else -mine
        if not x or not y:
            return 1 if x else -1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        if x.isdigit() and int(x) == int(y):
            continue
        return (1 if int(x) > int(y) else -1) if x.isdigit() else (1 if x > y else -1)
    return 0


def _rpm_compare(left: str, right: str) -> int | None:
    """Compare two rpm versions (``epoch:version-release``), or None if either is not one."""
    a, b = _RPM_VERSION.match(left.strip()), _RPM_VERSION.match(right.strip())
    if a is None or b is None:
        return None
    epochs = int(a[1] or 0), int(b[1] or 0)
    if epochs[0] != epochs[1]:
        return 1 if epochs[0] > epochs[1] else -1
    order = _rpm_compare_part(a[2], b[2])
    if order or a[3] is None or b[3] is None:  # without a release it is any of that version
        return order
    return _rpm_compare_part(a[3], b[3])


def compare(left: str, right: str, ecosystem: str = "") -> int | None:
    """Return -1, 0 or 1 comparing two versions, or None if either is unreadable."""
    if _is_pypi(ecosystem):
        try:
            a, b = Version(str(left)), Version(str(right))
        except (InvalidVersion, TypeError):
            pass
        else:
            return (a > b) - (a < b)
    system = (ecosystem or "").strip().lower()
    if system in ("deb", "rpm"):
        result = (_deb_compare if system == "deb" else _rpm_compare)(str(left), str(right))
        if result is not None:
            return result
    a_key, b_key = _generic_key(str(left)), _generic_key(str(right))
    if a_key is None or b_key is None:
        return None
    return (a_key > b_key) - (a_key < b_key)


_OPERATORS = {
    ">=": lambda c: c >= 0,
    ">": lambda c: c > 0,
    "<=": lambda c: c <= 0,
    "<": lambda c: c < 0,
    "=": lambda c: c == 0,
    "==": lambda c: c == 0,
}


#: ``1.14.1-9.module+el8.0.0+4108`` (Rocky, Red Hat) and ``1.14.1-9.module_el8.3.0`` (AlmaLinux).
_MODULE = re.compile(r"\.module[+_]")


def other_build(version: str, fix: str, ecosystem: str) -> bool:
    """Whether ``fix`` is for another build of an rpm than ``version``: one is part of a module and one is not.

    The two are updated apart, so python3-chardet 3.0.4-7.el8 is not waiting
    for 3.0.4-19.module+el8, which belongs to another Python.
    """
    return ecosystem == "rpm" and bool(_MODULE.search(version)) != bool(_MODULE.search(fix))


def _constraints_hold(version: str, constraints: list, ecosystem: str) -> bool:
    if not constraints:
        return False
    for constraint in constraints:
        if not isinstance(constraint, (list, tuple)) or len(constraint) != 2:
            return False
        operator, boundary = constraint
        test = _OPERATORS.get(operator)
        if test is None:
            return False
        result = compare(version, str(boundary), ecosystem)
        if result is None or not test(result):
            return False
    return True


def _events_hold(version: str, events: list, ecosystem: str) -> bool:
    """OSV semantics: affected inside any [introduced, fixed) / [introduced, last_affected]."""
    intervals: list[tuple[str, str | None, bool]] = []
    start: str | None = None
    for event in events:
        if not isinstance(event, dict):
            return False
        if "introduced" in event:
            if start is not None:
                intervals.append((start, None, False))
            start = str(event["introduced"])
        for end_key, inclusive in (("fixed", False), ("limit", False), ("last_affected", True)):
            if end_key in event and event[end_key] not in (None, ""):
                intervals.append((start if start is not None else "0", str(event[end_key]), inclusive))
                start = None
    if start is not None:
        intervals.append((start, None, False))

    for low, high, inclusive in intervals:
        if low not in ("0", ""):
            result = compare(version, low, ecosystem)
            if result is None or result < 0:
                continue
        if high is None:
            return True
        if other_build(version, high, ecosystem):
            continue
        result = compare(version, high, ecosystem)
        if result is None:
            continue
        if result < 0 or (inclusive and result == 0):
            return True
    return False


def in_ranges(version: str, ranges: list, ecosystem: str = "") -> bool:
    """True when *version* is inside any of the advisory's affected *ranges*."""
    if not version:
        return False
    for range_data in ranges or []:
        if not isinstance(range_data, dict):
            continue
        if str(range_data.get("type", "")).upper() == "GIT":
            continue  # commit ranges cannot be compared with release versions
        exact = range_data.get("constraints_any")
        if exact is not None:
            if any(compare(version, str(candidate), ecosystem) == 0 for candidate in exact):
                return True
            continue
        constraints = range_data.get("constraints")
        if constraints is not None:
            if _constraints_hold(version, constraints, ecosystem):
                return True
            continue
        events = range_data.get("events") or []
        if events and _events_hold(version, events, ecosystem):
            return True
    return False
