"""What the CycloneDX and SPDX writers share."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sbombox_core.util.licenses import (
    NO_LICENSE_DOCUMENT,
    NO_LICENSE_TEXT,
    OTHERS_REFERENCE,
    OWN_REFERENCE,
    is_valid_spdx_license,
    normalize_license_expression,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from sbombox_core.model.common import ExternalDocument, LicenseChoice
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
    """SPDX expressions for licences, and what the document must say about each ``LicenseRef`` in them.

    Licences that SPDX does not list get a ``LicenseRef`` of their own.
    """

    def __init__(self, additions: bool = False) -> None:
        #: Whether the format can define an ``AdditionRef``: SPDX 3 can, 2.3 does not have them.
        self._additions = additions
        self._defined: dict[str, tuple[str | None, str | None]] = {}
        #: The other documents that the expressions refer to, by the name they have in this one.
        self.documents: dict[str, ExternalDocument] = {}

    def definitions(self) -> dict[str, tuple[str | None, str]]:
        """Reference -> the licence's name, if it has one, and its text. Without a text it says so."""
        return {
            ref: (name, text or (name if name and not OWN_REFERENCE.match(name) else NO_LICENSE_TEXT))
            for ref, (name, text) in self._defined.items()
        }

    def expression(self, choices: list[LicenseChoice]) -> str | None:
        parts = [p for choice in choices if (p := self._one(choice))]
        parts = list(dict.fromkeys(parts))
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else " AND ".join(f"({p})" if " " in p else p for p in parts)

    def _one(self, choice: LicenseChoice) -> str | None:
        licence = None if choice.expression else choice.license
        name = choice.expression or (licence.id or licence.name if licence else None)
        if not name or name.upper() in _RESERVED:
            return None
        text = licence.text if licence else None
        if licence:
            for ref, said in choice.references.items():  # the input called this licence so
                if name in (ref, said.name):
                    return self._define(ref, said.name, said.text)
        if is_valid_spdx_license(name):
            expression = self._expression(normalize_license_expression(name) or name, choice, text)
            if expression:
                return expression
        if own := OWN_REFERENCE.findall(name):  # its references are no longer any: keep what they stood for
            known = {ref: choice.references.get(ref) for ref in own}
            about = [f"{ref}: {(d and (d.text or d.name)) or NO_LICENSE_TEXT}" for ref, d in known.items()]
            text = text or "\n\n".join([name, *about])
        return self._define(f"LicenseRef-{name.removeprefix('LicenseRef-')}", name, text, named_after=True)

    def _expression(self, expression: str, choice: LicenseChoice, text: str | None) -> str | None:
        """*expression* with its references defined; ``None`` if this SPDX version cannot hold one of them."""
        words = re.split(r"([\s()]+)", expression)
        own = [i for i in range(0, len(words), 2) if words[i].startswith(("LicenseRef-", "AdditionRef-"))]
        for i in own:
            addition = i > 1 and words[i - 2] == "WITH"
            if words[i].startswith("AdditionRef-") != addition or (addition and not self._additions):
                return None
        for i in range(0, len(words), 2):
            if other := OTHERS_REFERENCE.fullmatch(words[i]):
                known, addition = choice.documents.get(other[1]), other[2].startswith("AdditionRef-")
                if addition != (i > 1 and words[i - 2] == "WITH") or (addition and not (self._additions and known)):
                    return None
                if known is not None and (self._additions or (known.algorithm and known.digest)):
                    words[i] = f"{self._document(other[1], known)}:{other[2]}"
                else:  # a name that nothing in this document would explain
                    words[i] = self._define(f"LicenseRef-{words[i]}", words[i], NO_LICENSE_DOCUMENT, named_after=True)
        if len(words) > 1:
            text = None  # of the whole, not of one licence in it
        for i in own:
            said = choice.references.get(words[i])
            words[i] = self._define(words[i], said.name if said else None, said.text if said else text)
        return "".join(words)

    def _document(self, ref: str, document: ExternalDocument) -> str:
        """The name of *document* in this one: *ref*, or another if that already stands for a different document."""
        while self.documents.setdefault(ref, document) != document:
            ref += "-x"
        return ref

    def _define(self, ref: str, name: str | None, text: str | None, named_after: bool = False) -> str:
        """Define *ref*, under another name if it already stands for something else, and return that name.

        A reference made from a licence's name stands for the name, whatever text came with it.
        """
        kind, _, rest = given = ref.partition("-")
        rest = re.sub(r"[^A-Za-z0-9.-]+", "-", rest)
        if not named_after and rest != given[2]:
            name = name or ref  # SPDX does not allow the reference as it was given
        ref = f"{kind}-{rest.strip('-')[: 80 if named_after else None] or 'unnamed'}"
        while ref in self._defined:
            known_name, known_text = self._defined[ref]
            same_name = name is None or known_name is None or name == known_name
            if same_name and (named_after or text is None or known_text is None or text == known_text):
                break
            ref += "-x"
        known_name, known_text = self._defined.get(ref, (None, None))
        self._defined[ref] = (known_name or name, known_text or text)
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
