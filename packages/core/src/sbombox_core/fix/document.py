"""Apply fixes to the original document instead of rewriting it.

The model covers part of CycloneDX and SPDX. Writing a document back from the
model drops the rest: services, vulnerability statements, evidence, external
references, files, annotations. :func:`fix_document` runs the same rules as
:func:`sbombox_core.fix.fix`, then makes only those changes in the source JSON.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from sbombox_core.fix import run_rules
from sbombox_core.model.component import Component
from sbombox_core.model.results import FixChange
from sbombox_core.model.sbom import Sbom, SbomFormat
from sbombox_core.util.licenses import NO_LICENSE_TEXT, OWN_REFERENCE, normalize_license_expression

__all__ = ["FixedDocument", "fix_document"]

_NO_LICENSE = {"", "NOASSERTION", "NONE"}
#: The fields of SPDX packages, files and snippets that name licences.
_LICENSE_FIELDS = (
    "licenseConcluded", "licenseDeclared", "licenseInfoFromFiles", "licenseInfoInFiles", "licenseInfoInSnippets",
)  # fmt: skip


@dataclass
class FixedDocument:
    """A repaired document: its text, the parsed result and what changed."""

    text: str
    sbom: Sbom
    changes: list[FixChange] = field(default_factory=list)
    #: False when the source was not CycloneDX JSON or SPDX 2.x JSON. It was then
    #: rewritten from the model as JSON, without the fields the model lacks.
    lossless: bool = True
    #: Side effects worth telling the user about.
    notes: list[str] = field(default_factory=list)


def fix_document(content: bytes | str, rules: list[str] | None = None) -> FixedDocument:
    """Fix the SBOM in *content* and keep everything the fixes do not touch.

    Args:
        content: The document, in any format :func:`sbombox_core.load` reads.
        rules: Rule names to run; ``None`` runs all of them.

    Raises:
        SbomParseError: if *content* is not a readable SBOM.
    """
    from sbombox_core import load
    from sbombox_core.serialize import serialize_sbom

    original = load(content)
    working = original.model_copy(deep=True)
    before = list(working.components)
    purls = [component.purl for component in before]
    working, changes = run_rules(working, rules)
    if not changes:
        text = content if isinstance(content, str) else content.decode("utf-8-sig", errors="replace")
        return FixedDocument(text=text, sbom=original)

    document = _editable_json(content, original)
    if document is None:
        spdx = original.format is SbomFormat.SPDX
        text = serialize_sbom(working, "spdx-2.3" if spdx else f"cyclonedx-{original.spec_version or '1.6'}")
        return FixedDocument(text=text, sbom=load(text), changes=changes, lossless=False)

    edit = _SpdxEdit(document) if original.format is SbomFormat.SPDX else _CycloneDxEdit(document)
    entries = edit.entries(before)
    ran = {change.rule for change in changes}
    if "add-timestamp" in ran:
        edit.set_timestamp(datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    for component, entry, old_purl in zip(before, entries, purls, strict=True):
        if entry is None:
            continue
        if "normalize-licenses" in ran:
            edit.normalize_licenses(entry)
        if component.purl != old_purl and component.purl:
            edit.set_purl(entry, component.purl)
    if "deduplicate" in ran:
        kept = {id(component) for component in working.components}
        first_with: dict[str, dict] = {}
        for component, entry in zip(before, entries, strict=True):
            if entry is not None and id(component) in kept:
                first_with.setdefault(component.identity_key(), entry)
        for component, entry in zip(before, entries, strict=True):
            keeper = first_with.get(component.identity_key())
            if entry is not None and keeper is not None and id(component) not in kept:
                edit.merge(entry, keeper)
        edit.finish_merge()
    edit.mark_changed()
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    return FixedDocument(text=text, sbom=load(text), changes=changes, notes=edit.notes)


def _editable_json(content: bytes | str, sbom: Sbom) -> dict[str, Any] | None:
    """The source document when it is JSON whose layout the edits below know."""
    try:
        document = json.loads(content)
    except ValueError:
        return None
    if not isinstance(document, dict):
        return None
    if sbom.format is SbomFormat.SPDX:
        return document if str(document.get("spdxVersion") or "").upper().startswith("SPDX-2") else None
    return document if isinstance(document.get("components"), list) else None


def _fill(target: dict[str, Any], source: dict[str, Any], skip: set[str]) -> None:
    """Add what *source* has and *target* lacks; lists of the same kind are joined."""
    for key, value in source.items():
        if key in skip:
            continue
        if target.get(key) in (None, "", [], {}):
            target[key] = value
        elif isinstance(value, list) and isinstance(target[key], list) and key not in ("licenses", "tags"):
            target[key].extend(item for item in value if item not in target[key])


class _CycloneDxEdit:
    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.notes: list[str] = []
        self._refs: dict[str, str] = {}
        self._removed: set[int] = set()

    def entries(self, components: list[Component]) -> list[dict[str, Any] | None]:
        """The source entry of each component. Entries the parser dropped have none."""
        raw = self.document["components"]
        if len(raw) != len(components):
            raw = [entry for entry in raw if _is_component(entry)]
        return list(raw) if len(raw) == len(components) else [None] * len(components)

    def set_timestamp(self, value: str) -> None:
        self.document.setdefault("metadata", {})["timestamp"] = value

    def normalize_licenses(self, entry: dict[str, Any]) -> None:
        for choice in entry.get("licenses") or []:
            if not isinstance(choice, dict):
                continue
            if choice.get("expression"):
                choice["expression"] = normalize_license_expression(choice["expression"])
            elif isinstance(choice.get("license"), dict) and choice["license"].get("id"):
                choice["license"]["id"] = normalize_license_expression(choice["license"]["id"])

    def set_purl(self, entry: dict[str, Any], purl: str) -> None:
        entry["purl"] = purl

    def merge(self, duplicate: dict[str, Any], keeper: dict[str, Any]) -> None:
        old, new = duplicate.get("bom-ref"), keeper.get("bom-ref")
        _fill(keeper, duplicate, skip={"bom-ref"})
        if old and new and old != new:
            self._refs[old] = new
        elif old and not new:
            keeper["bom-ref"] = old
        self._removed.add(id(duplicate))

    def finish_merge(self) -> None:
        document, refs = self.document, self._refs
        document["components"] = [entry for entry in document["components"] if id(entry) not in self._removed]
        if not refs:
            return

        def renamed(values: list[Any], itself: str | None = None) -> list[Any]:
            new = [refs.get(value, value) if isinstance(value, str) else value for value in values]
            return [value for index, value in enumerate(new) if value != itself and value not in new[:index]]

        dependencies: dict[str, dict[str, Any]] = {}
        for dependency in document.get("dependencies") or []:
            ref = refs.get(dependency.get("ref"), dependency.get("ref"))
            merged = dependencies.setdefault(ref, {**dependency, "ref": ref})
            for name in ("dependsOn", "provides"):
                if name in dependency:
                    merged[name] = renamed([*(merged.get(name) or []), *(dependency[name] or [])], itself=ref)
        if "dependencies" in document:
            document["dependencies"] = list(dependencies.values())
        for composition in document.get("compositions") or []:
            for name in ("assemblies", "dependencies"):
                if isinstance(composition.get(name), list):
                    composition[name] = renamed(composition[name])
        for vulnerability in document.get("vulnerabilities") or []:
            affects: list[Any] = []
            for target in vulnerability.get("affects") or []:
                if isinstance(target, dict) and target.get("ref") in refs:
                    target = {**target, "ref": refs[target["ref"]]}
                if target not in affects:
                    affects.append(target)
            if "affects" in vulnerability:
                vulnerability["affects"] = affects
        for annotation in document.get("annotations") or []:
            if isinstance(annotation.get("subjects"), list):
                annotation["subjects"] = renamed(annotation["subjects"])

    def mark_changed(self) -> None:
        version = self.document.get("version")
        if isinstance(version, int) and self.document.get("serialNumber"):
            self.document["version"] = version + 1  # same BOM, next version
        if self.document.pop("signature", None) is not None:
            self.notes.append("The signature inside the file was removed, because it no longer matches. Sign it again.")


class _SpdxEdit:
    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.notes: list[str] = []
        self._refs: dict[str, str] = {}

    def entries(self, components: list[Component]) -> list[dict[str, Any] | None]:
        by_id: dict[str, dict[str, Any]] = {}
        for package in self.document.get("packages") or []:
            if isinstance(package, dict) and package.get("SPDXID"):
                by_id.setdefault(package["SPDXID"], package)
        return [by_id.get(component.bom_ref or "") for component in components]

    def set_timestamp(self, value: str) -> None:
        self.document.setdefault("creationInfo", {})["created"] = value

    def normalize_licenses(self, entry: dict[str, Any]) -> None:
        for name in ("licenseConcluded", "licenseDeclared"):
            value = entry.get(name)
            if isinstance(value, str) and value.strip().upper() not in _NO_LICENSE:
                entry[name] = normalize_license_expression(value)

    def set_purl(self, entry: dict[str, Any], purl: str) -> None:
        entry.setdefault("externalRefs", []).append(
            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}
        )

    def merge(self, duplicate: dict[str, Any], keeper: dict[str, Any]) -> None:
        if duplicate is keeper or duplicate["SPDXID"] == keeper["SPDXID"]:
            return
        for name in ("licenseConcluded", "licenseDeclared", "supplier", "originator", "downloadLocation"):
            if str(keeper.get(name) or "").upper() in _NO_LICENSE and duplicate.get(name):
                keeper[name] = duplicate[name]
        _fill(keeper, duplicate, skip={"SPDXID"})
        self._refs[duplicate["SPDXID"]] = keeper["SPDXID"]

    def finish_merge(self) -> None:
        document, refs = self.document, self._refs
        document["packages"] = [
            package for package in document["packages"]
            if not (isinstance(package, dict) and package.get("SPDXID") in refs)
        ]
        relationships: list[Any] = []
        seen: set[str] = set()
        for relationship in document.get("relationships") or []:
            touched = False
            for name in ("spdxElementId", "relatedSpdxElement"):
                if relationship.get(name) in refs:
                    relationship = {**relationship, name: refs[relationship[name]]}
                    touched = True
            if touched and relationship.get("spdxElementId") == relationship.get("relatedSpdxElement"):
                continue
            key = json.dumps(relationship, sort_keys=True)
            if key not in seen:
                seen.add(key)
                relationships.append(relationship)
        if "relationships" in document:
            document["relationships"] = relationships
        if isinstance(document.get("documentDescribes"), list):
            described = [refs.get(ref, ref) for ref in document["documentDescribes"]]
            document["documentDescribes"] = list(dict.fromkeys(described))

    def _define_references(self) -> None:
        """SPDX requires a definition of each ``LicenseRef`` that is used."""
        document = self.document
        entries = [e for kind in ("packages", "files", "snippets") for e in document.get(kind) or []]
        fields = [e.get(name) for e in entries if isinstance(e, dict) for name in _LICENSE_FIELDS]
        used = [r for value in fields for r in OWN_REFERENCE.findall(json.dumps(value)) if r.startswith("LicenseRef-")]
        known = document.get("hasExtractedLicensingInfos") or []
        missing = dict.fromkeys(used)
        for entry in known:
            missing.pop(entry.get("licenseId") if isinstance(entry, dict) else None, None)
        if missing:
            added = [{"licenseId": r, "name": "NOASSERTION", "extractedText": NO_LICENSE_TEXT} for r in missing]
            document["hasExtractedLicensingInfos"] = [*known, *added]
            self.notes.append(f"Added the missing definitions of {', '.join(missing)}, without a licence text.")

    def mark_changed(self) -> None:
        self._define_references()
        # SPDX: a changed document needs a namespace of its own.
        namespace = self.document.get("documentNamespace")
        if isinstance(namespace, str) and namespace:
            suffix = uuid.uuid5(uuid.NAMESPACE_URL, namespace + json.dumps(self.document.get("packages"), sort_keys=True))
            self.document["documentNamespace"] = f"{namespace}-{suffix}"


def _is_component(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    try:
        Component.model_validate(entry)
    except ValidationError:
        return False
    return True
