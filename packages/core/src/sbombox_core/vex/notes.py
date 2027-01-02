"""What a VEX format has no field for, kept as lines of text that are read back.

CSAF and OpenVEX have no expiry date, OpenVEX no response, and neither has all
of CycloneDX's justifications. Such a detail is written as ``Valid until: …``
at the end of a statement's text, which people can read and an import takes out
again. A line whose value is not one of ours is left as part of the text.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

    from sbombox_core.model.vex import VexStatement

__all__ = [
    "AFFECTED",
    "CDX_JUSTIFICATIONS",
    "CDX_RESPONSES",
    "FIXED",
    "NOT_AFFECTED",
    "OPENVEX_JUSTIFICATIONS",
    "RESPONSE_TEXT",
    "current",
    "extra_lines",
    "is_filler",
    "phrase",
    "take_extra_lines",
]

#: Every ``analysis.justification`` value CycloneDX 1.5 and 1.6 allow.
CDX_JUSTIFICATIONS: frozenset[str] = frozenset({
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
})

#: Every ``analysis.response`` value CycloneDX 1.5 and 1.6 allow.
CDX_RESPONSES: frozenset[str] = frozenset({
    "can_not_fix",
    "will_not_fix",
    "update",
    "rollback",
    "workaround_available",
})

#: The justifications OpenVEX and CSAF share.
OPENVEX_JUSTIFICATIONS: frozenset[str] = frozenset({
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
})

# Both formats want a text for some statuses. These stand in for one nobody wrote.
NOT_AFFECTED = "Not affected."
FIXED = "Update to the fixed version."
AFFECTED = "No fix is available yet."
RESPONSE_TEXT = {
    "update": "Update to a fixed version.",
    "workaround_available": "Apply the workaround.",
    "will_not_fix": "No fix is planned.",
    "can_not_fix": "No fix can be made.",
    "rollback": "Go back to an earlier version.",
}

_LINE = re.compile(r"^(Justification|Response|Valid until): (.+)$")


def phrase(justification: str) -> str:
    """``vulnerable_code_not_present`` as a sentence."""
    return justification.replace("_", " ").capitalize() + "."


_FILLERS = {NOT_AFFECTED, FIXED, AFFECTED, *RESPONSE_TEXT.values(), *map(phrase, OPENVEX_JUSTIFICATIONS)}


def is_filler(text: str) -> bool:
    return text.strip() in _FILLERS


def current(statements: Iterable[VexStatement], now: datetime | None = None) -> list[VexStatement]:
    """The statements that have not expired: a reader of a format without expiry dates could not tell."""
    now = now or datetime.now(UTC)

    def expired(until: datetime | None) -> bool:
        return until is not None and (until if until.tzinfo else until.replace(tzinfo=UTC)) <= now

    return [s for s in statements if not expired(s.expires_at)]


def extra_lines(*, justification: str | None = None, response: Iterable[str] = (), until: datetime | None = None) -> str:
    lines = []
    if justification:
        lines.append(f"Justification: {justification}")
    if named := ", ".join(response):
        lines.append(f"Response: {named}")
    if until is not None:
        lines.append(f"Valid until: {until.isoformat()}")
    return "\n".join(lines)


def take_extra_lines(text: str) -> tuple[str, dict[str, Any]]:
    """``text`` without the lines of :func:`extra_lines`, and what they said."""
    kept, found = [], {}
    for line in text.splitlines():
        match = _LINE.match(line.strip())
        if match is None:
            kept.append(line)
            continue
        name, value = match[1], match[2].strip()
        if name == "Justification" and value in CDX_JUSTIFICATIONS:
            found["justification"] = value
        elif name == "Response" and (names := value.split(", ")) and set(names) <= CDX_RESPONSES:
            found["response"] = names
        elif name == "Valid until" and _is_time(value):
            found["expires_at"] = value
        else:
            kept.append(line)
    return "\n".join(kept).strip(), found


def _is_time(value: str) -> bool:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True
