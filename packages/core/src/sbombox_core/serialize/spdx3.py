"""The SPDX 3.0.1 JSON-LD writer: the core, software and simple licensing profiles.

SPDX 3 is a flat list of elements that refer to each other by id. Suppliers,
licences and relationships are elements of their own.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sbombox_core.model.component import ComponentType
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
from sbombox_core.serialize.spdx2 import NAMESPACE, Ids
from sbombox_core.util.licenses import OTHERS_REFERENCE, OWN_REFERENCE
from sbombox_core.util.supplier import inferred_from

if TYPE_CHECKING:
    from sbombox_core.model.component import Component
    from sbombox_core.model.metadata import Metadata
    from sbombox_core.model.sbom import Sbom

SPEC_VERSION = "3.0.1"
_CREATION = "_:creationinfo"
#: The element that stands for none.
_NONE = f"https://spdx.org/rdf/{SPEC_VERSION}/terms/Core/NoneElement"
#: CycloneDX lifecycle phase -> SPDX sbomType.
SBOM_TYPES = {
    "design": "design",
    "pre-build": "source",
    "build": "build",
    "post-build": "analyzed",
    "operations": "deployed",
}
_PURPOSE = {
    ComponentType.DEVICE_MODEL: "device",
    ComponentType.MACHINE_LEARNING_MODEL: "model",
    ComponentType.OPERATING_SYSTEM: "operatingSystem",
    ComponentType.CRYPTOGRAPHIC_ASSET: "other",
}
_ALGORITHMS = {
    "BLAKE2b-256": "blake2b256", "BLAKE2b-384": "blake2b384", "BLAKE2b-512": "blake2b512",
    "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512",
}  # fmt: skip


def to_spdx3_json(sbom: Sbom) -> dict[str, Any]:
    """Convert *sbom* to an SPDX 3.0.1 JSON-LD document."""
    return _Graph(sbom).document()


class _Graph:
    def __init__(self, sbom: Sbom) -> None:
        self._sbom = sbom
        self._base = f"{NAMESPACE}{new_uuid()}#"
        self._ids = Ids()
        self._elements: list[dict[str, Any]] = []
        self._shared: dict[tuple[str, str], str] = {}
        self._licences = LicenseTexts(additions=True)
        self._relationships = 0
        # Elements are written once, so every licence is read before the first: a later
        # component may have the text of a reference that an earlier one only names.
        self._licences.expression(sbom.metadata.licenses)
        for top in (*([sbom.metadata.component] if sbom.metadata.component else []), *sbom.components):
            for component, _ in walk(top):
                self._licences.expression(component.licenses)
        self._definitions = self._licences.definitions()

    def document(self) -> dict[str, Any]:
        sbom, metadata = self._sbom, self._sbom.metadata
        creation = {"type": "CreationInfo", "@id": _CREATION, "specVersion": SPEC_VERSION,
                    "created": utc(metadata.timestamp)}  # fmt: skip
        creation["createdBy"] = self._creators(metadata)  # type: ignore[assignment]
        tools = [self._agent("Tool", f"{t.name}-{t.version}" if t.version else str(t.name))
                 for t in metadata.tools if t.name]  # fmt: skip
        if tools:
            creation["createdUsing"] = tools  # type: ignore[assignment]

        root = metadata.component
        described = [root] if root is not None else sbom.components
        inventory = [*([root] if root is not None else []), *sbom.components]
        contains: dict[str, list[str]] = {}
        seen: set[str] = set()
        for top in inventory:
            container = root if root is not None and top is not root and not root.components else None
            for component, parent in walk(top, container):
                spdx_id = self._id(self._ids.of(component))
                if spdx_id not in seen:
                    seen.add(spdx_id)
                    self._package(component, spdx_id)
                if parent is not None:
                    contains.setdefault(self._id(self._ids.of(parent)), []).append(spdx_id)
        for source, targets in contains.items():
            self._relate(source, "contains", list(dict.fromkeys(targets)))
        for dependency in sbom.dependencies:
            source = self._id(self._ids.ref(dependency.ref))
            targets = [t for d in dependency.depends_on if (t := self._id(self._ids.ref(d))) in seen]
            if source in seen and targets:
                self._relate(source, "dependsOn", targets)
        if root is not None and sbom.has_no_dependencies:
            self._relate(self._id(self._ids.of(root)), "dependsOn", [_NONE], completeness="complete")

        roots = list(dict.fromkeys(self._id(self._ids.of(c)) for c in described))
        members = [e["spdxId"] for e in self._elements]
        types = [SBOM_TYPES[p] for p in metadata.lifecycles if p in SBOM_TYPES]
        bom = self._element(
            "software_Sbom", "SPDXRef-SBOM", software_sbomType=types, rootElement=roots, element=members
        )
        data_licence = self._licences.expression(metadata.licenses) or "CC0-1.0"
        document = self._element(
            "SpdxDocument",
            "SPDXRef-DOCUMENT",
            name=document_name(sbom),
            dataLicense=self._licence(data_licence),
            profileConformance=["core", "software", "simpleLicensing"],
            rootElement=[bom["spdxId"]],
        )
        document["element"] = [e["spdxId"] for e in self._elements if e is not document]
        return {
            "@context": f"https://spdx.org/rdf/{SPEC_VERSION}/spdx-context.jsonld",
            "@graph": [creation, *self._elements],
        }

    # -------------------------------------------------------------- elements

    def _id(self, ref: str) -> str:
        return self._base + ref

    def _element(self, kind: str, ref: str, **fields: Any) -> dict[str, Any]:
        element = {"type": kind, "spdxId": self._id(ref), "creationInfo": _CREATION, **without_empty(fields)}
        self._elements.append(element)
        return element

    def _agent(self, kind: str, name: str, email: str | None = None) -> str:
        """One element per person, organisation or tool, however often it is named."""
        if (kind, name) not in self._shared:
            contact = [{"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": email}]
            element = self._element(
                kind, f"SPDXRef-{kind}-{len(self._shared) + 1}", name=name, externalIdentifier=contact if email else []
            )
            self._shared[(kind, name)] = element["spdxId"]
        return self._shared[(kind, name)]

    def _creators(self, metadata: Metadata) -> list[str]:
        organisation = metadata.manufacture.name if metadata.manufacture else None
        found = [
            self._agent("Organization" if a.name == organisation else "Person", a.name, a.email)
            for a in metadata.authors
            if a.name
        ]
        if organisation:
            found.append(self._agent("Organization", organisation))
        # The specification wants an agent. With nobody named, the software that made the file is one.
        return list(dict.fromkeys(found)) or [self._agent("SoftwareAgent", "SBOMBox")]

    def _relate(self, source: str, kind: str, targets: list[str], **fields: Any) -> None:
        self._relationships += 1
        ref = f"SPDXRef-Relationship-{self._relationships}"
        self._element("Relationship", ref, **{"from": source}, relationshipType=kind, to=targets, **fields)

    def _licence(self, expression: str) -> str:
        if ("licence", expression) not in self._shared:
            texts = [
                {"type": "DictionaryEntry", "key": ref, "value": self._licence_text(ref)}
                for ref in dict.fromkeys(OWN_REFERENCE.findall(expression))
            ]
            for document, ref in dict.fromkeys(OTHERS_REFERENCE.findall(expression)):
                uri = f"{self._licences.documents[document].uri.partition('#')[0]}#{ref}"
                texts.append({"type": "DictionaryEntry", "key": f"{document}:{ref}", "value": uri})
            element = self._element(
                "simplelicensing_LicenseExpression",
                f"SPDXRef-License-{len(self._shared) + 1}",
                simplelicensing_licenseExpression=expression,
                simplelicensing_customIdToUri=texts,
            )
            self._shared[("licence", expression)] = element["spdxId"]
        return self._shared[("licence", expression)]

    def _licence_text(self, ref: str) -> str:
        if ("text", ref) not in self._shared:
            name, text = self._definitions[ref]
            element = self._element(
                "simplelicensing_SimpleLicensingText",
                f"SPDXRef-LicenseText-{len(self._shared) + 1}",
                name=name,
                simplelicensing_licenseText=text,
            )
            self._shared[("text", ref)] = element["spdxId"]
        return self._shared[("text", ref)]

    def _package(self, component: Component, spdx_id: str) -> None:
        inferred = inferred_from(component)
        supplier = component.supplier.name if component.supplier else None
        identifiers = []
        if component.cpe:
            kind = "cpe23" if component.cpe.startswith("cpe:2.3:") else "cpe22"
            identifiers.append({"type": "ExternalIdentifier", "externalIdentifierType": kind,
                                "identifier": component.cpe})  # fmt: skip
        source = web_reference(component, "vcs")
        copyright_text = component.properties.get("spdx:copyrightText")
        suppliers = self._agent("Organization", supplier) if supplier else None
        authors = [self._agent("Person", component.author)] if component.author else []
        self._element(
            "software_Package",
            spdx_id.removeprefix(self._base),
            name=full_name(component),
            description=component.description,
            comment=f"Supplier inferred from {inferred}." if inferred else component.properties.get("spdx:comment"),
            suppliedBy=suppliers,
            originatedBy=authors,
            software_packageVersion=component.version,
            software_packageUrl=component.purl,
            software_primaryPurpose=_PURPOSE.get(component.type, component.type.value),
            software_downloadLocation=web_reference(component, "distribution", "source-distribution"),
            software_homePage=web_reference(component, "website"),
            software_copyrightText=copyright_text,
            externalIdentifier=identifiers,
            externalRef=[{"type": "ExternalRef", "externalRefType": "vcs", "locator": [source]}] if source else [],
            verifiedUsing=[
                {"type": "Hash", "algorithm": _algorithm(h.alg.value), "hashValue": h.content} for h in component.hashes
            ],
        )
        expression = self._licences.expression(component.licenses)
        if expression:
            concluded = acknowledgement(component.licenses) == "concluded"
            kind = "hasConcludedLicense" if concluded else "hasDeclaredLicense"
            self._relate(spdx_id, kind, [self._licence(expression)])


def _algorithm(name: str) -> str:
    return _ALGORITHMS.get(name, name.lower().replace("-", ""))
