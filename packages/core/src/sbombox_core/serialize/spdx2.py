"""The SPDX 2.3 JSON writer."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from sbombox_core.model.component import ComponentType
from sbombox_core.parse.spdx import OUR_NAMESPACE as NAMESPACE
from sbombox_core.serialize._common import (
    LicenseTexts,
    acknowledgement,
    document_name,
    full_name,
    new_uuid,
    utc,
    walk,
    web_reference,
    without_empty,
)
from sbombox_core.util.supplier import inferred_from

if TYPE_CHECKING:
    from sbombox_core.model.component import Component
    from sbombox_core.model.metadata import Metadata
    from sbombox_core.model.sbom import Sbom

#: SPDX 2.3 has no field for when an SBOM was made; CISA's minimum elements ask for it in words.
_CONTEXT = {
    "design": "design",
    "pre-build": "source, before the build",
    "build": "build",
    "post-build": "post-build, from the built software",
    "operations": "deployed software",
}
_PURPOSE = {
    ComponentType.LIBRARY: "LIBRARY",
    ComponentType.FRAMEWORK: "FRAMEWORK",
    ComponentType.APPLICATION: "APPLICATION",
    ComponentType.CONTAINER: "CONTAINER",
    ComponentType.OPERATING_SYSTEM: "OPERATING-SYSTEM",
    ComponentType.DEVICE: "DEVICE",
    ComponentType.FIRMWARE: "FIRMWARE",
    ComponentType.FILE: "FILE",
}
#: Purposes only SPDX has, kept as the document they came from had them.
_OTHER_PURPOSES = frozenset({"SOURCE", "ARCHIVE", "INSTALL", "OTHER"})


def to_spdx_json(sbom: Sbom) -> dict[str, Any]:
    """Convert *sbom* to an SPDX 2.3 JSON document."""
    ids = Ids()
    licences = LicenseTexts()
    packages: list[dict[str, Any]] = []
    relationships: list[dict[str, str]] = []
    doc: dict[str, Any] = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": document_name(sbom),
        "documentNamespace": f"{NAMESPACE}{new_uuid()}",
        "creationInfo": _creation(sbom.metadata),
        "packages": packages,
        "relationships": relationships,
    }

    def relate(source: str, kind: str, target: str) -> None:
        relationships.append({"spdxElementId": source, "relationshipType": kind, "relatedSpdxElement": target})

    seen: set[str] = set()

    def add(top: Component, container: Component | None) -> None:
        for component, parent in walk(top, container):
            ref = ids.of(component)
            if ref not in seen:
                seen.add(ref)
                packages.append(_package(component, ref, licences))
            if parent is not None:
                relate(ids.of(parent), "CONTAINS", ref)

    root = sbom.metadata.component
    if root is not None:
        add(root, None)
        doc["documentDescribes"] = [ids.of(root)]
        relate("SPDXRef-DOCUMENT", "DESCRIBES", ids.of(root))
    for component in sbom.components:
        add(component, root if root is not None and not root.components else None)
    if root is None and len(packages) > 1:  # SPDX wants to know what the document is about: all of them
        for ref in dict.fromkeys(ids.of(c) for c in sbom.components):
            relate("SPDXRef-DOCUMENT", "DESCRIBES", ref)
    for dependency in sbom.dependencies:
        for target in dependency.depends_on:
            relate(ids.ref(dependency.ref), "DEPENDS_ON", ids.ref(target))
    if root is not None and sbom.has_no_dependencies:
        relate(ids.of(root), "DEPENDS_ON", "NONE")
    if definitions := licences.definitions():
        doc["hasExtractedLicensingInfos"] = [
            {"licenseId": ref, "name": name or "NOASSERTION", "extractedText": text}
            for ref, (name, text) in definitions.items()
        ]
    if licences.documents:
        doc["externalDocumentRefs"] = [
            {"externalDocumentId": ref, "spdxDocument": d.uri, "checksum": {"algorithm": d.algorithm, "checksumValue": d.digest}}
            for ref, d in licences.documents.items()
        ]
    return doc


class Ids:
    """SPDX ids for bom-refs: letters, digits, ``.`` and ``-`` only, each used once."""

    def __init__(self) -> None:
        self._ids: dict[str, str] = {}
        self._used: set[str] = {"SPDXRef-DOCUMENT"}

    def of(self, component: Component) -> str:
        return self.ref(component.bom_ref or f"{full_name(component)}@{component.version or ''}")

    def ref(self, ref: str) -> str:
        if ref not in self._ids:
            safe = re.sub(r"[^A-Za-z0-9.-]+", "-", ref.removeprefix("SPDXRef-")).strip("-") or "Package"
            chosen, count = f"SPDXRef-{safe}", 1
            while chosen in self._used:
                count += 1
                chosen = f"SPDXRef-{safe}-{count}"
            self._used.add(chosen)
            self._ids[ref] = chosen
        return self._ids[ref]


def _creation(metadata: Metadata) -> dict[str, Any]:
    creators = [f"Tool: {t.name}-{t.version}" if t.version else f"Tool: {t.name}" for t in metadata.tools if t.name]
    organisation = metadata.manufacture.name if metadata.manufacture else None
    for author in metadata.authors:
        if author.name:
            kind = "Organization" if author.name == organisation else "Person"
            creators.append(f"{kind}: {author.name} ({author.email})" if author.email else f"{kind}: {author.name}")
    if organisation and not any(a.name == organisation for a in metadata.authors):
        creators.append(f"Organization: {organisation}")
    contexts = [_CONTEXT.get(p, p) for p in metadata.lifecycles]
    return without_empty(
        {
            "created": utc(metadata.timestamp),
            "creators": creators or ["Tool: sbombox"],
            "comment": f"Generated from: {'; '.join(contexts)}." if contexts else None,
        }
    )


def _package(component: Component, ref: str, licences: LicenseTexts) -> dict[str, Any]:
    supplier = component.supplier.name if component.supplier else None
    inferred = inferred_from(component)
    expression = licences.expression(component.licenses) or "NOASSERTION"
    concluded = acknowledgement(component.licenses) == "concluded"
    references = []
    if component.purl:
        references.append(("PACKAGE-MANAGER", "purl", component.purl))
    if component.cpe:
        kind = "cpe23Type" if component.cpe.startswith("cpe:2.3:") else "cpe22Type"
        references.append(("SECURITY", kind, component.cpe))
    return without_empty(
        {
            "SPDXID": ref,
            "name": full_name(component),
            "versionInfo": component.version,
            "supplier": f"Organization: {supplier}" if supplier else "NOASSERTION",
            "originator": f"Person: {component.author}" if component.author else None,
            "downloadLocation": component.properties.get("spdx:downloadLocation")
            or web_reference(component, "distribution", "source-distribution")
            or "NOASSERTION",
            "filesAnalyzed": False,
            "homepage": web_reference(component, "website"),
            "licenseConcluded": expression if concluded else "NOASSERTION",
            "licenseDeclared": "NOASSERTION" if concluded else expression,
            "copyrightText": component.properties.get("spdx:copyrightText") or "NOASSERTION",
            "description": component.description,
            # SPDX has no properties: an inferred supplier is said in the package comment.
            "comment": f"Supplier inferred from {inferred}." if inferred else component.properties.get("spdx:comment"),
            "primaryPackagePurpose": _purpose(component),
            "checksums": [
                {"algorithm": re.sub(r"^SHA-", "SHA", h.alg.value), "checksumValue": h.content}
                for h in component.hashes
            ],
            "externalRefs": [
                {"referenceCategory": category, "referenceType": kind, "referenceLocator": locator}
                for category, kind, locator in references
            ],
        }
    )


def _purpose(component: Component) -> str:
    stated = component.properties.get("spdx:primaryPackagePurpose", "").upper()
    return stated if stated in _OTHER_PURPOSES else _PURPOSE.get(component.type, "OTHER")
