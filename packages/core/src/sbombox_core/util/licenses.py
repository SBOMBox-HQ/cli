"""SPDX license identifier helpers built on ``license-expression``.

The SPDX license list is loaded once per process and cached: it contains a few
thousand symbols, so re-reading it while walking a large SBOM would dominate
runtime.
"""

from __future__ import annotations

import re
from functools import lru_cache

from license_expression import LicenseExpression, LicenseSymbol, Licensing, get_spdx_licensing

from sbombox_core.util.spdx_ids import ADDED_IN

__all__ = [
    "NO_LICENSE_TEXT",
    "OWN_REFERENCE",
    "SPDX_NOASSERTION",
    "SPDX_NONE",
    "extract_license_ids",
    "is_valid_spdx_license",
    "normalize_license_expression",
    "spdx_expression",
    "spdx_id",
]

#: SPDX reserved value meaning "the license could not be determined".
SPDX_NOASSERTION = "NOASSERTION"
#: SPDX reserved value meaning "no license is applicable".
SPDX_NONE = "NONE"

_RESERVED_VALUES = frozenset({SPDX_NOASSERTION, SPDX_NONE})
_USER_DEFINED = re.compile(r"(?:LicenseRef|DocumentRef|AdditionRef)-[^\s()]+")
#: A licence or addition that a document defines itself. ``DocumentRef-x:LicenseRef-y`` is of another document.
OWN_REFERENCE = re.compile(r"(?<![A-Za-z0-9.:-])(?:LicenseRef|AdditionRef)-[A-Za-z0-9.-]+")
#: A licence or addition that another document defines.
OTHERS_REFERENCE = re.compile(r"(DocumentRef-[A-Za-z0-9.+-]+):((?:LicenseRef|AdditionRef)-[A-Za-z0-9.-]+)")
#: What an SPDX definition says when nobody gave the text. SPDX requires one.
NO_LICENSE_TEXT = "The licence text is not available: the source of this SBOM gives only the reference."
#: The same for a licence of another document, when it is not known which.
NO_LICENSE_DOCUMENT = "Another SPDX document defines this licence. The source of this SBOM does not say which."


@lru_cache(maxsize=1)
def _spdx_licensing() -> Licensing:
    """Return the cached SPDX-aware :class:`~license_expression.Licensing`.

    Without the library's own ``LicenseRef-scancode-*``: it would write those for
    listed licences (``Net-SNMP``) and for the references of others
    (``LicenseRef-GPL``), in documents that do not define them.
    """
    known = {
        symbol.key: LicenseSymbol(
            symbol.key,
            aliases=tuple(a for a in symbol.aliases if not _USER_DEFINED.fullmatch(a)),
            is_deprecated=symbol.is_deprecated,
            is_exception=symbol.is_exception,
        )
        for symbol in get_spdx_licensing().known_symbols.values()
        if not _USER_DEFINED.fullmatch(symbol.key)
    }
    names = {name.lower() for symbol in known.values() for name in (symbol.key, *symbol.aliases)}
    missing = [LicenseSymbol(i) for key, i in _listed_ids(None).items() if key not in names]
    return Licensing([*known.values(), *missing])


def _parse_spdx(text: str) -> LicenseExpression | None:
    """The expression *text* is, when each of its identifiers is known to SPDX or user-defined."""
    licensing = _spdx_licensing()
    try:
        parsed: LicenseExpression | None = licensing.parse(text)
        unknown = licensing.unknown_license_symbols(parsed) if parsed is not None else []
    except Exception:  # noqa: BLE001 - any parse failure means "not valid"
        return None
    return parsed if all(_USER_DEFINED.fullmatch(symbol.key) for symbol in unknown) else None


@lru_cache(maxsize=1)
def _plain_licensing() -> Licensing:
    """Return a cached generic licensing engine for expression normalisation."""
    return Licensing()


def is_valid_spdx_license(license_id: str) -> bool:
    """Return ``True`` when *license_id* is a known SPDX license or exception.

    Accepts a bare identifier (``Apache-2.0``), an ``or-later`` suffix
    (``GPL-2.0+``) and full expressions (``MIT OR Apache-2.0``).  The SPDX
    reserved values ``NOASSERTION`` and ``NONE`` are treated as valid because
    they are legal document content, even though they are not licenses.

    Matching is case-insensitive in line with the SPDX specification's
    recommendation that identifiers be compared without regard to case.
    """
    if not license_id or not isinstance(license_id, str):
        return False

    candidate = license_id.strip()
    if not candidate:
        return False
    if candidate.upper() in _RESERVED_VALUES:
        return True

    licensing = _spdx_licensing()

    # Fast path: exact or case-folded symbol hit.
    if candidate in licensing.known_symbols or candidate.lower() in licensing.known_symbols:
        return True

    # ``LicenseRef-*`` and ``DocumentRef-*`` are user-defined but valid SPDX.
    if _USER_DEFINED.fullmatch(candidate):
        return True
    return _parse_spdx(candidate) is not None


@lru_cache(maxsize=8)
def _listed_ids(cyclonedx: str | None) -> dict[str, str]:
    """Lower-cased identifier -> its spelling, up to and including release *cyclonedx*."""
    lists = [ids for release, ids in ADDED_IN.items() if cyclonedx is None or release <= cyclonedx]
    return {i.lower(): i for ids in lists for i in ids.split()}


def spdx_id(name: str, cyclonedx: str | None = None) -> str | None:
    """*name* as the SPDX list spells it; ``None`` when it is not in the list.

    Unlike :func:`is_valid_spdx_license` this takes no aliases (``GPL``,
    ``BSD-2``), expressions or ``LicenseRef``. With *cyclonedx*, only the
    identifiers which the schema of that CycloneDX version accepts count.
    """
    return _listed_ids(cyclonedx).get(name.strip().lower())


def spdx_expression(text: str) -> str | None:
    """*text* with its identifiers as SPDX spells them; ``None`` when one is an alias or unknown."""
    if not is_valid_spdx_license(text):
        return None
    words = re.split(r"([\s()]+)", text.strip())
    for i, word in enumerate(words[::2]):
        if word.upper() in ("AND", "OR", "WITH"):
            words[2 * i] = word.upper()
        elif word and not _USER_DEFINED.fullmatch(word):
            known = spdx_id(word)
            if known is None:
                return None
            words[2 * i] = known
    return "".join(words)


def normalize_license_expression(expr: str) -> str:
    """Normalise *expr* into canonical SPDX form.

    Operators are upper-cased, redundant parentheses removed and known
    identifiers rendered with their canonical spelling
    (``apache-2.0`` -> ``Apache-2.0``).  Unparseable input is returned
    stripped but otherwise unchanged - normalisation must never lose data.
    """
    if not expr or not isinstance(expr, str):
        return ""

    candidate = expr.strip()
    if not candidate:
        return ""
    if candidate.upper() in _RESERVED_VALUES:
        return candidate.upper()

    parsed = _parse_spdx(candidate)
    if parsed is not None:
        return str(parsed.render())

    # Unknown identifiers: still tidy up the boolean operators.
    try:
        generic = _plain_licensing().parse(candidate, validate=False)
    except Exception:  # noqa: BLE001
        return candidate
    if generic is None:
        return candidate
    return str(generic.render())


def extract_license_ids(expression: str) -> list[str]:
    """Return the individual license identifiers contained in *expression*.

    Operators and parentheses are discarded, duplicates removed and the order
    the identifiers appear in preserved.  Returns an empty list for empty input.
    """
    if not expression or not isinstance(expression, str):
        return []

    candidate = expression.strip()
    if not candidate:
        return []
    if candidate.upper() in _RESERVED_VALUES:
        return [candidate.upper()]

    parsed = None
    for licensing in (_spdx_licensing(), _plain_licensing()):
        try:
            parsed = licensing.parse(candidate, validate=False)
        except Exception:  # noqa: BLE001 - try the next engine
            parsed = None
        if parsed is not None:
            break

    if parsed is None:
        return [candidate]

    seen: dict[str, None] = {}
    for symbol in parsed.symbols:
        key = getattr(symbol, "key", None) or str(symbol)
        if isinstance(symbol, LicenseSymbol) and symbol.obj is not None:
            # Prefer the canonical SPDX spelling over the (lower-cased) key.
            canonical = getattr(symbol.obj, "spdx_license_key", None) or getattr(symbol.obj, "key", None)
            key = canonical or key
        if key:
            seen.setdefault(str(key), None)

    # ``symbols`` walks the parse tree, and the licensing engine is free to
    # canonicalise that tree, so a parenthesised expression can come back
    # re-ordered.  Sorting by first appearance in the source text keeps the
    # documented order and makes the result independent of the grouping.
    lowered = candidate.lower()
    return sorted(seen, key=lambda identifier: (_first_appearance(identifier, lowered), identifier))


def _first_appearance(identifier: str, lowered_expression: str) -> int:
    """Return where *identifier* first occurs, or a sort-last sentinel.

    The sentinel matters because a canonicalised spelling need not occur
    verbatim in the source (``Apache 2.0`` normalises to ``Apache-2.0``); such
    an identifier has no position to claim, so it goes to the end rather than
    to the front where ``str.find``'s ``-1`` would otherwise put it.
    """
    index = lowered_expression.find(identifier.lower())
    return index if index >= 0 else len(lowered_expression)
