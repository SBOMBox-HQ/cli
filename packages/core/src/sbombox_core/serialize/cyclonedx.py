"""The CycloneDX JSON writer, for spec versions 1.4 to 1.7."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sbombox_core.serialize._common import acknowledgement, new_uuid, without_empty
from sbombox_core.util.licenses import is_valid_spdx_license, spdx_expression, spdx_id

if TYPE_CHECKING:
    from sbombox_core.model.common import ExternalReference, LicenseChoice, Supplier
    from sbombox_core.model.component import Component
    from sbombox_core.model.metadata import Metadata
    from sbombox_core.model.sbom import Sbom
    from sbombox_core.model.service import Service

VERSIONS = ("1.4", "1.5", "1.6", "1.7")
#: Reference types every supported version allows; a type from another format becomes "other" or is left out.
_REFERENCE_TYPES = frozenset(
    [
        "vcs",
        "issue-tracker",
        "website",
        "advisories",
        "bom",
        "mailing-list",
        "social",
        "chat",
        "documentation",
        "support",
        "distribution",
        "license",
        "build-meta",
        "build-system",
        "release-notes",
        "other",
    ]
)
_REFERENCE_TYPES_1_5 = frozenset(
    [
        "distribution-intake",
        "security-contact",
        "model-card",
        "log",
        "configuration",
        "evidence",
        "formulation",
        "attestation",
        "threat-model",
        "adversary-model",
        "risk-assessment",
        "vulnerability-assertion",
        "exploitability-statement",
        "pentest-report",
        "static-analysis-report",
        "dynamic-analysis-report",
        "runtime-analysis-report",
        "component-analysis-report",
        "maturity-report",
        "certification-report",
        "codified-infrastructure",
        "quality-metrics",
        "poam",
    ]
)
_REFERENCE_TYPES_1_6 = frozenset(["source-distribution", "electronic-signature", "digital-signature", "rfc-9116"])
#: Identifiers SPDX keeps among its references; they have fields of their own here.
_IDENTIFIERS = frozenset({"purl", "cpe23type", "cpe22type"})
_PHASES = frozenset(["design", "pre-build", "build", "post-build", "operations", "discovery", "decommission"])


def to_cyclonedx_json(sbom: Sbom, version: str = "1.6") -> dict[str, Any]:
    """Convert *sbom* to a CycloneDX JSON document of spec *version*."""
    if version not in VERSIONS:
        raise ValueError(f"CycloneDX {version} is not supported. Use one of: {', '.join(VERSIONS)}.")
    write = _Writer(version)
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": version,
        "serialNumber": f"urn:uuid:{new_uuid()}",
        "version": 1,
        "metadata": write.metadata(sbom.metadata),
        "components": [write.component(c) for c in sbom.components],
    }
    if sbom.services:
        doc["services"] = [write.service(s) for s in sbom.services]
    references = write.references(sbom.external_references)
    if references:
        doc["externalReferences"] = references
    if sbom.dependencies:
        doc["dependencies"] = [{"ref": d.ref, "dependsOn": d.depends_on} for d in sbom.dependencies]
    root = sbom.metadata.component
    if sbom.has_no_dependencies and root is not None and root.bom_ref:
        doc["dependencies"] = [{"ref": root.bom_ref, "dependsOn": []}]
        doc["compositions"] = [{"aggregate": "complete", "dependencies": [root.bom_ref]}]
    return doc


class _Writer:
    def __init__(self, version: str) -> None:
        self.version = version
        self.reference_types = _REFERENCE_TYPES
        if version >= "1.5":
            self.reference_types |= _REFERENCE_TYPES_1_5
        if version >= "1.6":
            self.reference_types |= _REFERENCE_TYPES_1_6

    def metadata(self, metadata: Metadata) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        if metadata.timestamp:
            meta["timestamp"] = metadata.timestamp.isoformat()
        if self.version >= "1.5" and metadata.lifecycles:
            meta["lifecycles"] = [{"phase": p} if p in _PHASES else {"name": p} for p in metadata.lifecycles]
        tools = [
            without_empty({"vendor": t.vendor, "name": t.name, "version": t.version, "hashes": _hashes(t.hashes)})
            for t in metadata.tools
            if t.name
        ]
        if tools and self.version >= "1.5":
            meta["tools"] = {
                "components": [
                    {"type": "application", **({"group": t.pop("vendor")} if "vendor" in t else {}), **t} for t in tools
                ]
            }
        elif tools:
            meta["tools"] = tools
        authors = [without_empty({"name": a.name, "email": a.email, "phone": a.phone}) for a in metadata.authors]
        if any(authors):
            meta["authors"] = [a for a in authors if a]
        if metadata.component:
            meta["component"] = self.component(metadata.component)
        if metadata.manufacture and metadata.manufacture.name:
            meta["manufacturer" if self.version >= "1.6" else "manufacture"] = organisation(metadata.manufacture)
        if metadata.supplier and metadata.supplier.name:
            meta["supplier"] = organisation(metadata.supplier)
        if metadata.licenses:
            meta["licenses"] = self.licenses(metadata.licenses)
        if metadata.properties:
            meta["properties"] = _properties(metadata.properties)
        return meta

    def component(self, component: Component) -> dict[str, Any]:
        return without_empty(
            {
                "type": component.type.value,
                "bom-ref": component.bom_ref,
                "supplier": organisation(component.supplier),
                "author": component.author,
                "publisher": component.publisher,
                "group": component.group,
                "name": component.name,
                "version": component.version,
                "description": component.description,
                "scope": component.scope if component.scope in ("required", "optional", "excluded") else None,
                "hashes": _hashes(component.hashes),
                "licenses": self.licenses(component.licenses),
                "cpe": component.cpe,
                "purl": component.purl,
                "externalReferences": self.references(component.external_references),
                "properties": _properties(component.properties),
                "components": [self.component(c) for c in component.components],
            }
        )

    def service(self, service: Service) -> dict[str, Any]:
        data = [
            without_empty({"flow": d.flow.value, "classification": d.classification or "unknown",
                           "name": d.name if self.version >= "1.5" else None,
                           "description": d.description if self.version >= "1.5" else None})
            for d in service.data
        ]  # fmt: skip
        found = without_empty(
            {
                "bom-ref": service.bom_ref,
                "provider": organisation(service.provider),
                "group": service.group,
                "name": service.name,
                "version": service.version,
                "description": service.description,
                "endpoints": service.endpoints,
                "data": data,
                "licenses": self.licenses(service.licenses),
                "externalReferences": self.references(service.external_references),
                "services": [self.service(s) for s in service.services],
            }
        )
        for name, value in (("authenticated", service.authenticated), ("x-trust-boundary", service.x_trust_boundary)):
            if value is not None:
                found[name] = value
        return found

    def licenses(self, choices: list[LicenseChoice]) -> list[dict[str, Any]]:
        """CycloneDX takes a list of single licences, or one expression and nothing else."""
        known = acknowledgement(choices) if self.version >= "1.6" else None
        said = {"acknowledgement": known} if known in ("declared", "concluded") else {}
        if any(c.expression for c in choices):
            texts = [c.expression or (c.license.id if c.license else None) or "" for c in choices]
            spelled = [spdx_expression(t) for t in texts]
            if len(texts) == 1 and not is_valid_spdx_license(texts[0]):
                spelled = [texts[0]]  # may hold a licence newer than our list: leave it as it was given
            if all(spelled):
                parts = [f"({t})" if " " in str(t) and len(texts) > 1 else str(t) for t in spelled]
                return [{"expression": " AND ".join(parts), **said}]
        found = []
        for choice in choices:
            licence = choice.license
            name = choice.expression or (licence.id or licence.name if licence else None)
            if not name:
                continue
            # The schema lists the ids it knows, letter for letter. Anything else is a name:
            # "GPL" and other aliases, a LicenseRef, an expression, NOASSERTION.
            listed = spdx_id(name, self.version)
            entry: dict[str, Any] = {**({"id": listed} if listed else {"name": name}), **said}
            if licence and licence.text:
                entry["text"] = {"contentType": "text/plain", "content": licence.text}
            if licence and licence.url:
                entry["url"] = licence.url
            found.append({"license": entry})
        return found

    def references(self, references: list[ExternalReference]) -> list[dict[str, Any]]:
        found = []
        for ref in references:
            kind = ref.type.lower()
            if not ref.url or kind in _IDENTIFIERS:
                continue
            kind = kind if kind in self.reference_types else "other"
            found.append(without_empty({"type": kind, "url": ref.url, "comment": ref.comment,
                                        "hashes": _hashes(ref.hashes)}))  # fmt: skip
        return found


def organisation(value: Supplier | None) -> dict[str, Any]:
    """An ``organizationalEntity``; empty without a name."""
    if value is None or not value.name:
        return {}
    contacts = [without_empty({"name": c.name, "email": c.email, "phone": c.phone}) for c in value.contact]
    return without_empty({"name": value.name, "url": list(value.url), "contact": [c for c in contacts if c]})


def _hashes(hashes: list[Any]) -> list[dict[str, str]]:
    return [{"alg": h.alg.value, "content": h.content} for h in hashes]


def _properties(properties: dict[str, str]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in sorted(properties.items())]
