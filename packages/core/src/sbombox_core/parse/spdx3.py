"""Read SPDX 3.0 JSON-LD by rewriting its element graph in the SPDX 2.3 shape.

Published files name a field with its profile (``software_packageVersion``) and
an element's type ``type``, as the JSON-LD context defines. Early producers
wrote ``packageVersion`` and ``@type``; both are read.
"""

from __future__ import annotations

import re
from typing import Any

from sbombox_core.parse.sniff import normalize_spec_version
from sbombox_core.parse.spdx import _as_list, _infer_spec_version, _ref, _text, normalize_relationship_type
from sbombox_core.util.licenses import OTHERS_REFERENCE

#: SPDX 3 relationship types with another name in SPDX 2.
_RELATIONSHIPS = {
    "HAS_STATIC_LINK": "STATIC_LINK",
    "HAS_DYNAMIC_LINK": "DYNAMIC_LINK",
    "HAS_OPTIONAL_DEPENDENCY": "DEPENDS_ON",
    "HAS_PROVIDED_DEPENDENCY": "DEPENDS_ON",
    "HAS_OPTIONAL_COMPONENT": "CONTAINS",
}
_LICENSE_FIELDS = {"HAS_DECLARED_LICENSE": "licenseDeclared", "HAS_CONCLUDED_LICENSE": "licenseConcluded"}
_IDENTIFIERS = {"packageurl": "purl", "cpe23": "cpe23Type", "cpe22": "cpe22Type"}
#: SPDX sbomType -> CycloneDX lifecycle phase.
_PHASES = {
    "design": "design", "source": "pre-build", "build": "build", "analyzed": "post-build",
    "deployed": "operations", "runtime": "operations",
}  # fmt: skip


def spdx3_to_spdx2(data: dict[str, Any]) -> dict[str, Any]:
    """Rewrite an SPDX 3.0 element graph as an SPDX 2.3-shaped document."""
    elements = _as_list(data.get("@graph")) or _as_list(data.get("elements"))
    if not elements and _kind(data):
        elements = [data]
    return _Reader([e for e in elements if isinstance(e, dict)]).document(data)


def _kind(element: dict[str, Any]) -> str:
    return str(element.get("type") or element.get("@type") or "").lower()


def _field(element: dict[str, Any], *names: str) -> Any:
    """The first of ``names`` that is there, with or without its profile."""
    for name in names:
        for key in (name, f"software_{name}", f"simplelicensing_{name}", f"expandedlicensing_{name}"):
            if element.get(key) not in (None, "", [], {}):
                return element[key]
    return None


def _id(element: dict[str, Any]) -> str | None:
    return _text(element.get("spdxId")) or _text(element.get("SPDXID")) or _text(element.get("@id"))


class _Reader:
    def __init__(self, elements: list[dict[str, Any]]) -> None:
        self.elements = elements
        self.by_id = {ref: e for e in elements if (ref := _id(e))}
        #: Licences the document defines itself, in the SPDX 2 shape.
        self.custom: dict[str, dict[str, Any]] = {}
        self.documents: dict[str, str] = {}

    def _element(self, value: Any) -> dict[str, Any]:
        """An element written in place, or the one an id names."""
        if isinstance(value, dict):
            return value
        return self.by_id.get(value, {}) if isinstance(value, str) else {}

    def document(self, data: dict[str, Any]) -> dict[str, Any]:
        document: dict[str, Any] = {"SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0", "creationInfo": {}}
        packages: dict[str, dict[str, Any]] = {}
        unnamed: list[dict[str, Any]] = []
        relationships: list[dict[str, Any]] = []
        phases: list[str] = []
        for element in self.elements:
            kind = _kind(element)
            for nested in (*_as_list(element.get("relationship")), *_as_list(element.get("relationships"))):
                if isinstance(nested, dict):  # it omits its subject: the element it is in
                    relationships.append(self._relationship(nested, _id(element)))
            if kind.endswith("relationship"):
                relationships.append(self._relationship(element, None))
            elif kind.endswith("package"):
                package = self._package(element)
                if package["SPDXID"]:
                    packages[package["SPDXID"]] = package
                else:
                    unnamed.append(package)
            elif kind.endswith("spdxdocument") or kind.endswith("collection"):
                document.update(self._document(element))
            elif kind.endswith("sbom"):
                phases += [_PHASES[t] for t in _as_list(_field(element, "sbomType")) if t in _PHASES]
                document.setdefault("documentDescribes", self._roots(element))

        kept = []
        for relationship in relationships:
            target = _LICENSE_FIELDS.get(str(relationship.get("relationshipType")))
            if target is None:
                kept.append(relationship)
                continue
            subject = packages.get(_ref(relationship.get("spdxElementId")) or "")
            licence = next(
                (x for r in _as_list(relationship.get("relatedSpdxElement")) if (x := self._license(r))), None
            )
            if subject is not None and licence:
                subject[target] = licence
        document["spdxVersion"] = document.get("spdxVersion") or f"SPDX-{_infer_spec_version(data)}"
        document["packages"] = [*packages.values(), *unnamed]
        document["relationships"] = kept
        document["hasExtractedLicensingInfos"] = list(self.custom.values())
        document["externalDocumentRefs"] = [{"externalDocumentId": r, "spdxDocument": u} for r, u in self.documents.items()]
        if phases:
            document["lifecycles"] = list(dict.fromkeys(phases))
        return document

    def _roots(self, element: dict[str, Any], depth: int = 0) -> list[str]:
        """What a collection is about: its root elements, looking into an SBOM that is one."""
        found: list[str] = []
        for value in _as_list(element.get("rootElement")):
            target = self._element(value)
            if _kind(target).endswith("sbom") and depth < 5:
                found += self._roots(target, depth + 1)
            elif ref := _ref(value):
                found.append(ref)
        return found

    def _relationship(self, relationship: dict[str, Any], subject: str | None) -> dict[str, Any]:
        """3.0 spells the ends ``from`` and ``to`` and the type in camelCase."""
        converted = {k: v for k, v in relationship.items() if k not in ("from", "to")}
        converted["spdxElementId"] = relationship.get("spdxElementId") or relationship.get("from") or subject
        if "relatedSpdxElement" not in converted and "to" in relationship:
            converted["relatedSpdxElement"] = relationship["to"]
        if relationship.get("relationshipType"):
            kind = normalize_relationship_type(relationship["relationshipType"])
            converted["relationshipType"] = _RELATIONSHIPS.get(kind, kind)
        return converted

    def _package(self, element: dict[str, Any]) -> dict[str, Any]:
        references = [r for r in _as_list(_field(element, "externalRef", "externalRefs")) if isinstance(r, dict)]
        for identifier in _as_list(element.get("externalIdentifier")):
            if isinstance(identifier, dict):
                kind = _IDENTIFIERS.get(str(identifier.get("externalIdentifierType")).lower())
                if kind:
                    references.append({"externalRefType": kind, "externalRefLocator": identifier.get("identifier")})
        purl = _text(_field(element, "packageUrl"))
        if purl:
            references.insert(0, {"externalRefType": "purl", "externalRefLocator": purl})
        checksums = [c for c in _as_list(_field(element, "checksum", "checksums")) if isinstance(c, dict)]
        for method in _as_list(element.get("verifiedUsing")):
            method = self._element(method)
            if method.get("hashValue"):
                algorithm = str(method.get("algorithm")).rpartition("/")[2].replace("_", "-")
                checksums.append({"algorithm": algorithm, "checksumValue": method["hashValue"]})
        authors = [name for a in _as_list(_field(element, "originatedBy", "originator")) if (name := self._actor(a))]
        purpose = _text(_field(element, "primaryPurpose", "primaryPackagePurpose"))
        return {
            "SPDXID": _text(element.get("spdxId")) or _text(element.get("SPDXID")),
            "name": _text(element.get("name")),
            "versionInfo": _text(_field(element, "packageVersion", "versionInfo")),
            "description": _text(_field(element, "description", "summary")),
            "comment": _text(element.get("comment")),
            "supplier": self._actor(element.get("suppliedBy")),
            "originator": authors[0] if authors else None,
            "downloadLocation": _text(_field(element, "downloadLocation")),
            "homepage": _text(_field(element, "homePage")),
            "licenseConcluded": self._license(element.get("licenseConcluded")),
            "licenseDeclared": self._license(element.get("licenseDeclared")),
            "copyrightText": _text(_field(element, "copyrightText")),
            "primaryPackagePurpose": re.sub(r"(?<=[a-z])(?=[A-Z])", "-", purpose) if purpose else None,
            "packageFileName": _text(_field(element, "packageFileName")),
            "checksums": checksums,
            "externalRefs": references,
        }

    def _license(self, value: Any) -> str | None:
        """An expression, whether written in place, in an element, or as the id of a listed licence."""
        element = self._element(value)
        if not element:
            text = _text(value) if isinstance(value, str) else None
            return text.rpartition("/")[2] if text and "spdx.org/licenses/" in text else text
        found = _text(_field(element, "licenseExpression", "licenseId", "licenseText", "name", "identifier"))
        if found is None:
            return self._license(_id(element)) if "spdx.org/licenses/" in (_id(element) or "") else None
        for entry in _as_list(_field(element, "customIdToUri")):
            key = _text(entry.get("key")) if isinstance(entry, dict) else None
            custom = self._element(entry.get("value")) if key else {}
            if key and (other := OTHERS_REFERENCE.fullmatch(key)) and isinstance(entry.get("value"), str):
                self.documents[other[1]] = entry["value"].removesuffix(f"#{other[2]}")
                continue
            if key and custom:
                self.custom[key] = {
                    "licenseId": key,
                    "name": _text(custom.get("name")),
                    "extractedText": _text(_field(custom, "licenseText")),
                }
        return found

    def _actor(self, value: Any) -> str | None:
        if isinstance(value, list):
            value = value[0] if value else None
        element = self._element(value)
        if not element:
            return _text(value) if isinstance(value, str) and "://" not in value else None
        name = _text(element.get("name"))
        if not name:
            return None
        kind = "Organization" if _kind(element).endswith("organization") else "Person"
        email = _text(element.get("email")) or next(
            (
                _text(i.get("identifier"))
                for i in _as_list(element.get("externalIdentifier"))
                if isinstance(i, dict) and i.get("externalIdentifierType") == "email"
            ),
            None,
        )
        return f"{kind}: {name} ({email})" if email else f"{kind}: {name}"

    def _document(self, element: dict[str, Any]) -> dict[str, Any]:
        creation = self._element(element.get("creationInfo"))
        creators = []
        for value in _as_list(creation.get("createdBy")):
            actor = self._element(value)
            if _kind(actor).endswith("softwareagent"):
                creators.append(f"Tool: {_text(actor.get('name'))}")
            elif creator := self._actor(value):
                creators.append(creator)
        for value in _as_list(creation.get("createdUsing")):
            tool = self._element(value)
            name, version = _text(tool.get("name")), _text(tool.get("version"))
            if name:
                creators.append(f"Tool: {name}-{version}" if version else f"Tool: {name}")
            elif isinstance(value, str) and "://" not in value:
                creators.append(f"Tool: {value}")
        described = self._roots(element) or [
            r for i in (_as_list(element.get("element")) or _as_list(element.get("describes"))) if (r := _ref(i))
        ]
        version = _text(element.get("specVersion")) or _text(creation.get("specVersion"))
        context = re.search(r"spdx\.org/rdf/(\d+\.\d+(?:\.\d+)?)", str(element.get("@context")))
        return {
            "SPDXID": _text(element.get("spdxId")) or "SPDXRef-DOCUMENT",
            "name": _text(element.get("name")),
            "documentNamespace": _text(element.get("elementNamespace")) or _text(element.get("documentNamespace")),
            "comment": _text(element.get("_comment")) or _text(element.get("comment")),
            "spdxVersion": f"SPDX-{normalize_spec_version(version)}"
            if version
            else f"SPDX-{context[1]}"
            if context
            else None,
            "creationInfo": {
                "created": creation.get("created"),
                "creators": creators,
                "licenseListVersion": _text(creation.get("licenseListVersion")),
                "comment": _text(creation.get("_comment")) or _text(creation.get("comment")),
            },
            "documentDescribes": described,
        }
