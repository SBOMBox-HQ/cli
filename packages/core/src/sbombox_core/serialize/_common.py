"""What the CycloneDX and SPDX writers share."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression

if TYPE_CHECKING:
    from collections.abc import Iterator

    from sbombox_core.model.common import LicenseChoice
    from sbombox_core.model.component import Component
    from sbombox_core.model.sbom import Sbom

_RESERVED = ("NOASSERTION", "NONE")


def new_uuid() -> str:
    make = getattr(uuid, "uuid7", None) or uuid.uuid4
    return str(make())


def utc(moment: datetime | None) -> str:
    """``2026-12-27T10:00:00Z``, the only form SPDX allows; now if there is none."""
    moment = moment or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def document_name(sbom: Sbom) -> str:
    root = sbom.metadata.component if sbom.metadata else None
    if root is None:
        return "sbom"
    return f"{full_name(root)}-{root.version}" if root.version else full_name(root)


def full_name(component: Component) -> str:
    """The name with its group, as each ecosystem writes it: ``@acme/ui``, ``org.apache.commons:commons-lang3``."""
    group = component.group
    if not group or component.name.startswith(f"{group}/"):
        return component.name
    maven = (component.purl or "").startswith("pkg:maven/")
    return f"{group}{':' if maven else '/'}{component.name}"


class LicenseTexts:
    """SPDX expressions for licences, giving those SPDX does not list a ``LicenseRef`` of their own."""

    def __init__(self) -> None:
        #: LicenseRef id -> (name, text)
        self.custom: dict[str, tuple[str, str]] = {}

    def expression(self, choices: list[LicenseChoice]) -> str | None:
        parts = [p for choice in choices if (p := self._one(choice))]
        parts = list(dict.fromkeys(parts))
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else " AND ".join(f"({p})" if " " in p else p for p in parts)

    def _one(self, choice: LicenseChoice) -> str | None:
        name = choice.expression or (choice.license.id or choice.license.name if choice.license else None)
        if not name or name.upper() in _RESERVED:
            return None
        if is_valid_spdx_license(name):
            return normalize_license_expression(name) or name
        ref = f"LicenseRef-{re.sub(r'[^A-Za-z0-9.-]+', '-', name).strip('-')[:80] or 'unnamed'}"
        while ref in self.custom and self.custom[ref][0] != name:
            ref += "-x"
        self.custom[ref] = (name, (choice.license.text if choice.license else None) or name)
        return ref


def acknowledgement(choices: list[LicenseChoice]) -> str | None:
    """``declared`` or ``concluded`` when every choice says the same."""
    said = {c.acknowledgement or (c.license.acknowledgement if c.license else None) for c in choices}
    return said.pop() if len(said) == 1 else None


def walk(component: Component, parent: Component | None = None) -> Iterator[tuple[Component, Component | None]]:
    yield component, parent
    for child in component.components:
        yield from walk(child, component)


def without_empty(values: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v not in (None, "", [], {})}


def web_reference(component: Component, *types: str) -> str | None:
    """The first web address among the component's references of these types."""
    for wanted in types:
        for ref in component.external_references:
            if ref.type == wanted and re.match(r"(https?|git|git\+https?|ssh|ftp)://\S+$", ref.url):
                return ref.url
    return None
