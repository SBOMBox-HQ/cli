"""CVSS base scores from the vectors advisories publish."""

from __future__ import annotations

from cvss import CVSS2, CVSS3, CVSS4, CVSSError

#: Newest version first: when a record carries several, publishers label it by the newest.
_VERSIONS = {"CVSS_V4": CVSS4, "CVSS_V3": CVSS3, "CVSS_V2": CVSS2}


def label(score: float) -> str:
    """The CVSS v3 and v4 qualitative rating of a base score."""
    if score <= 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


def osv_score(ratings: list) -> float | None:
    """The base score of an OSV record's ``severity`` list, or None.

    OSV publishes vectors; a plain number is accepted too. An unreadable or
    unknown rating is skipped, never guessed.
    """
    for kind, parser in _VERSIONS.items():
        for rating in ratings:
            if not isinstance(rating, dict) or rating.get("type") != kind:
                continue
            value = str(rating.get("score") or "").strip()
            try:
                score = float(value)
            except ValueError:
                try:
                    score = float(parser(value).scores()[0])
                except (CVSSError, ValueError, KeyError, TypeError):
                    continue
            if 0 <= score <= 10:
                return score
    return None
