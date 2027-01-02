"""VEX (Vulnerability Exploitability eXchange) read/write.

Reads and writes CycloneDX VEX, OpenVEX and CSAF 2.0 VEX documents.

Statements are stored in the OpenVEX vocabulary (see
:class:`~sbombox_core.model.vex.VexStatement`). CycloneDX uses different words
for the same ideas, so every read and write goes through the crosswalks below.
They follow the CISA "VEX Status Justifications" mapping and match the browser
VEX generator (``ui-next/lib/sbom/vex.ts``), so a file exported here imports
back without changes.

Usage::

    from sbombox_core.vex import parse_vex_document, vex_to_cyclonedx

    doc = parse_vex_document(json.load(fh))
    cdx = vex_to_cyclonedx(doc.statements)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, unquote

from pydantic import ValidationError

from sbombox_core.model.vex import VexStatement, VexStatus
from sbombox_core.vex.notes import (
    AFFECTED,
    CDX_JUSTIFICATIONS,
    CDX_RESPONSES,
    NOT_AFFECTED,
    OPENVEX_JUSTIFICATIONS,
    RESPONSE_TEXT,
    current,
    extra_lines,
    is_filler,
    take_extra_lines,
)

__all__ = [
    "CDX_JUSTIFICATIONS",
    "CDX_RESPONSES",
    "VexDocument",
    "VexParseError",
    "parse_openvex",
    "parse_vex_document",
    "parse_vex_statements",
    "vex_to_csaf",
    "vex_to_cyclonedx",
    "vex_to_openvex",
]

# --------------------------------------------------------- crosswalks

#: OpenVEX status -> CycloneDX ``analysis.state``.
_STATUS_TO_CDX: dict[VexStatus, str] = {
    VexStatus.NOT_AFFECTED: "not_affected",
    VexStatus.AFFECTED: "exploitable",
    VexStatus.FIXED: "resolved",
    VexStatus.UNDER_INVESTIGATION: "in_triage",
}

#: CycloneDX ``analysis.state`` -> OpenVEX status. ``affected`` is not a
#: CycloneDX state, but SBOMBox exports before November 2026 wrote it, so it is
#: accepted on import.
_CDX_TO_STATUS: dict[str, VexStatus] = {
    "not_affected": VexStatus.NOT_AFFECTED,
    "false_positive": VexStatus.NOT_AFFECTED,
    "exploitable": VexStatus.AFFECTED,
    "affected": VexStatus.AFFECTED,
    "resolved": VexStatus.FIXED,
    "resolved_with_pedigree": VexStatus.FIXED,
    "in_triage": VexStatus.UNDER_INVESTIGATION,
}

#: OpenVEX justification -> CycloneDX justification.
_JUSTIFICATION_TO_CDX: dict[str, str] = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}

#: CycloneDX justification -> OpenVEX justification, where one exists. CycloneDX
#: values with no OpenVEX equivalent (``requires_configuration`` and others) are
#: kept as they are, so no detail is lost and they export unchanged.
_CDX_TO_JUSTIFICATION: dict[str, str] = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary",
    "protected_by_mitigating_control": "inline_mitigations_already_exist",
}


#: Properties of a CycloneDX vulnerability for what the format has no field for: until when a statement
#: counts, and the one release of the product it is about.
_EXPIRES = "sbombox:vex:expires_at"
_RELEASE = "sbombox:vex:release"


def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _cdx_justification(value: str | None) -> str | None:
    """Return the CycloneDX spelling of a stored justification, or ``None``."""
    key = _norm(value)
    if not key:
        return None
    if key in CDX_JUSTIFICATIONS:
        return key
    return _JUSTIFICATION_TO_CDX.get(key)


# --------------------------------------------------------- write


def vex_to_cyclonedx(
    statements: list[VexStatement],
    bom_ref: str | None = None,
) -> dict[str, Any]:
    """Convert VEX statements to a CycloneDX 1.5 VEX document.

    Statuses and justifications are translated to the CycloneDX vocabulary.
    Empty fields are left out rather than written as empty strings, because
    CycloneDX validates ``justification`` and ``response`` against fixed lists.

    Args:
        statements: List of VEX statements.
        bom_ref: Optional bom-ref of the product the statements apply to. When
            given, each vulnerability lists it under ``affects``.

    Returns:
        A CycloneDX-shaped dict.
    """
    vulnerabilities: list[dict[str, Any]] = []
    for stmt in statements:
        analysis: dict[str, Any] = {"state": _STATUS_TO_CDX[stmt.status]}
        if stmt.status == VexStatus.NOT_AFFECTED:
            justification = _cdx_justification(stmt.justification)
            if justification:
                analysis["justification"] = justification
        responses = [r for r in (_norm(r) for r in stmt.response) if r in CDX_RESPONSES]
        if responses:
            analysis["response"] = responses
        if stmt.details:
            analysis["detail"] = stmt.details
        if stmt.timestamp:
            analysis["lastUpdated"] = stmt.timestamp.isoformat()

        vuln: dict[str, Any] = {"id": stmt.vulnerability_id, "analysis": analysis}
        products = stmt.products or ([bom_ref] if bom_ref else [])
        if products:
            vuln["affects"] = [{"ref": product} for product in products]
        properties = {_EXPIRES: stmt.expires_at.isoformat() if stmt.expires_at else None, _RELEASE: stmt.product_version}
        if any(properties.values()):
            vuln["properties"] = [{"name": name, "value": value} for name, value in properties.items() if value]
        vulnerabilities.append(vuln)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "tools": {"components": [{"type": "application", "name": "sbombox"}]},
        },
        "vulnerabilities": vulnerabilities,
    }


def vex_to_csaf(statements: list[VexStatement], **kwargs: Any) -> dict[str, Any]:
    """Convert VEX statements to a CSAF 2.0 ``csaf_vex`` document.

    Thin wrapper over :func:`sbombox_core.csaf.vex_to_csaf`; pass ``product``,
    ``publisher``, ``tracking_id`` and ``title`` to describe the product.
    """
    from sbombox_core.csaf import vex_to_csaf as _build

    return _build(statements, **kwargs)


def vex_to_openvex(
    statements: list[VexStatement],
    *,
    product: str = "pkg:generic/product",
    author: str = "Unknown author",
) -> dict[str, Any]:
    """Convert VEX statements to an OpenVEX 0.2.0 document.

    Args:
        statements: List of VEX statements. Expired ones are left out, as OpenVEX has no expiry date.
        product: Package URL, without a version unless there is only one, of the product the statements apply to.
        author: Who makes the statements.
    """
    entries: list[dict[str, Any]] = []
    now = datetime.now(UTC)
    for stmt in current(statements, now):
        if not stmt.vulnerability_id:
            continue
        subject: dict[str, Any] = {"@id": f"{product}@{quote(stmt.product_version, safe='')}" if stmt.product_version else product}
        if stmt.products:  # a set: OpenVEX refuses one listed twice
            subject["subcomponents"] = [{"@id": ref} for ref in dict.fromkeys(stmt.products)]
        entry: dict[str, Any] = {
            "vulnerability": {"name": stmt.vulnerability_id},
            "products": [subject],
            "status": stmt.status.value,
        }
        if stmt.timestamp:
            entry["timestamp"] = _iso(stmt.timestamp)
        justification = _norm(stmt.justification) if stmt.status == VexStatus.NOT_AFFECTED else ""
        justification = _CDX_TO_JUSTIFICATION.get(justification, justification)
        responses = [r for r in (_norm(r) for r in stmt.response) if r in CDX_RESPONSES]
        details = (stmt.details or "").strip()
        other = justification if justification in CDX_JUSTIFICATIONS else None
        notes = extra_lines(justification=other, response=responses, until=stmt.expires_at)
        if stmt.status == VexStatus.NOT_AFFECTED:
            if justification in OPENVEX_JUSTIFICATIONS:
                entry["justification"] = justification
            if details or "justification" not in entry:
                entry["impact_statement"] = details or NOT_AFFECTED
        elif stmt.status == VexStatus.AFFECTED:
            entry["action_statement"] = details or " ".join(RESPONSE_TEXT[r] for r in responses) or AFFECTED
        elif details:
            notes = "\n\n".join(filter(None, (details, notes)))
        if notes:
            entry["status_notes"] = notes
        if entry not in entries:
            entries.append(entry)
    digest = hashlib.sha256(json.dumps([product, author, entries], sort_keys=True).encode()).hexdigest()
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://sbombox.com/vex/{digest}",
        "author": author,
        "timestamp": _iso(now),
        "version": 1,
        "tooling": "SBOMBox (https://sbombox.com)",
        "statements": entries,
    }


def _iso(value: datetime) -> str:
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------- read


class VexParseError(ValueError):
    """A VEX document could not be read. ``errors`` lists every problem found."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


@dataclass
class VexDocument:
    """The statements read from one VEX document."""

    format: str  # "cyclonedx", "openvex" or "csaf"
    statements: list[VexStatement] = field(default_factory=list)
    #: Entries that carry no decision (a CycloneDX vulnerability with no
    #: ``analysis.state``). They are findings, not VEX statements.
    unanalysed: int = 0


def parse_vex_statements(data: dict[str, Any]) -> list[VexStatement]:
    """Parse VEX statements from a CycloneDX VEX document.

    Lenient: an entry with no ``analysis.state`` is read as ``affected`` and an
    unknown state as ``under_investigation``. Use :func:`parse_vex_document` to
    reject bad input instead.

    Args:
        data: A CycloneDX-shaped dict with vulnerability entries.

    Returns:
        A list of :class:`VexStatement` objects.
    """
    statements: list[VexStatement] = []
    for vuln in data.get("vulnerabilities", []):
        analysis = vuln.get("analysis") or {}
        state = _norm(analysis.get("state") or "affected")
        statements.append(_cdx_statement(vuln, _CDX_TO_STATUS.get(state, VexStatus.UNDER_INVESTIGATION)))
    return statements


def _cdx_statement(vuln: dict[str, Any], status: VexStatus) -> VexStatement:
    analysis = vuln.get("analysis") or {}
    raw_justification = _norm(analysis.get("justification"))
    justification = _CDX_TO_JUSTIFICATION.get(raw_justification, raw_justification) or None
    if _norm(analysis.get("state")) == "false_positive" and not justification:
        # A false positive means the scanner matched the wrong component.
        justification = "component_not_present"
    properties = {str(p.get("name")): p.get("value") for p in reversed(vuln.get("properties") or []) if isinstance(p, dict)}
    release = properties.get(_RELEASE)
    return VexStatement(
        vulnerability_id=str(vuln.get("id") or "").strip(),
        status=status,
        justification=justification if status == VexStatus.NOT_AFFECTED else None,
        response=analysis.get("response") or [],
        details=analysis.get("detail") or None,
        timestamp=analysis.get("lastUpdated") or None,
        expires_at=properties.get(_EXPIRES),
        product_version=str(release) if release else None,
        products=[
            str(affect.get("ref") or "").strip()
            for affect in (vuln.get("affects") or [])
            if isinstance(affect, dict) and str(affect.get("ref") or "").strip()
        ],
    )


def _parse_cyclonedx(data: dict[str, Any]) -> VexDocument:
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise VexParseError(["This CycloneDX file has no 'vulnerabilities' list, so it holds no VEX statements."])
    doc = VexDocument(format="cyclonedx")
    errors: list[str] = []
    for index, vuln in enumerate(vulns):
        label = f"vulnerabilities[{index}]"
        if not isinstance(vuln, dict):
            errors.append(f"{label}: expected an object.")
            continue
        if not str(vuln.get("id") or "").strip():
            errors.append(f"{label}: missing 'id'.")
            continue
        analysis = vuln.get("analysis")
        state = _norm(analysis.get("state")) if isinstance(analysis, dict) else ""
        if not state:
            doc.unanalysed += 1
            continue
        status = _CDX_TO_STATUS.get(state)
        if status is None:
            errors.append(
                f"{label} ({vuln['id']}): unknown analysis.state '{analysis['state']}'. "
                f"Expected one of: {', '.join(sorted(_CDX_TO_STATUS))}."
            )
            continue
        try:
            doc.statements.append(_cdx_statement(vuln, status))
        except ValidationError as exc:
            errors.append(f"{label} ({vuln['id']}): {exc.errors()[0]['msg']}.")
    if errors:
        raise VexParseError(errors)
    return doc


def parse_openvex(data: dict[str, Any]) -> list[VexStatement]:
    """Parse the statements of an OpenVEX document.

    Raises:
        VexParseError: if any statement is missing a vulnerability or status.
    """
    raw = data.get("statements")
    if not isinstance(raw, list):
        raise VexParseError(["This OpenVEX file has no 'statements' list."])
    statements: list[VexStatement] = []
    errors: list[str] = []
    own = str(data.get("tooling") or "").startswith("SBOMBox")
    for index, item in enumerate(raw):
        label = f"statements[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{label}: expected an object.")
            continue
        vuln = item.get("vulnerability")
        if isinstance(vuln, dict):
            vuln_id = vuln.get("name") or vuln.get("@id") or ""
        else:
            vuln_id = vuln or item.get("vulnerability_id") or ""
        vuln_id = str(vuln_id).strip()
        if not vuln_id:
            errors.append(f"{label}: missing 'vulnerability'.")
            continue
        details, extra = take_extra_lines("\n\n".join(
            text.strip()
            for text in (item.get("impact_statement"), item.get("action_statement"), item.get("status_notes"))
            if isinstance(text, str) and text.strip()
        ))
        if own and (is_filler(details) or details == " ".join(RESPONSE_TEXT[r] for r in extra.get("response", ()))):
            details = ""
        try:
            products, version = _openvex_products(item.get("products"), own=own)
        except ValueError as exc:
            errors.append(f"{label} ({vuln_id}): {exc}")
            continue
        try:
            stmt = VexStatement(
                vulnerability_id=vuln_id,
                status=item.get("status"),
                justification=item.get("justification") or extra.get("justification"),
                response=extra.get("response"),
                details=details or None,
                timestamp=item.get("timestamp") or data.get("timestamp") or None,
                expires_at=item.get("expires_at") or item.get("expires") or extra.get("expires_at"),
                products=products,
                product_version=version,
            )
        except ValidationError:
            errors.append(
                f"{label} ({vuln_id}): unknown status '{item.get('status')}'. "
                f"Expected one of: {', '.join(s.value for s in VexStatus)}."
            )
            continue
        if stmt.status != VexStatus.NOT_AFFECTED:
            stmt.justification = None
        statements.append(stmt)
    if errors:
        raise VexParseError(errors)
    return statements


def _openvex_products(value: Any, *, own: bool) -> tuple[list[str], str | None]:
    """The packages a statement is about: a product's subcomponents where it names some, the product itself otherwise.

    In a file SBOMBox wrote (``own``) the product is the project, so naming no subcomponents means all of it,
    and its version is the release the statement was made for, which comes second.
    """

    def ref(item: Any) -> str:
        if isinstance(item, dict):
            known = item.get("identifiers")
            item = item.get("@id") or item.get("id") or (known.get("purl") if isinstance(known, dict) else "")
        return item.strip() if isinstance(item, str) else ""

    found: dict[str, None] = {}
    versions: set[str | None] = set()
    whole = False
    for item in value if isinstance(value, list) else [value] if value else []:
        parts = item.get("subcomponents") if isinstance(item, dict) else None
        if own:
            versions.add(unquote(ref(item).split("?")[0].rpartition("/")[2].partition("@")[2]) or None)
            if not parts:
                whole = True
                continue
        for part in parts if isinstance(parts, list) and parts else [item]:
            if not (name := ref(part)):
                # Taken as "every product", it would apply to far more than was said.
                raise ValueError("a product has no '@id' or package URL.")
            found[name] = None
    if len(versions) > 1:
        raise ValueError("it is about several releases at once. Give each its own statement.")
    return [] if whole else list(found), next(iter(versions), None)


def parse_vex_document(data: Any) -> VexDocument:
    """Detect the format of a VEX document and read every statement in it.

    Strict: any entry that cannot be read raises, listing every problem, so a
    caller can reject the whole file rather than import part of it.

    Supports CycloneDX VEX (1.4 to 1.6, standalone or embedded in an SBOM),
    OpenVEX and CSAF 2.0 VEX.

    Raises:
        VexParseError: if the format is unknown or any statement is invalid.
    """
    if not isinstance(data, dict):
        raise VexParseError(["Expected a JSON object at the top level."])
    document = data.get("document")
    if isinstance(document, dict) and "category" in document:
        if document["category"] != "csaf_vex":
            raise VexParseError([
                f"This CSAF file is a '{document['category']}', not VEX. Upload one whose category is 'csaf_vex'."
            ])
        from sbombox_core.vex.csaf_reader import parse_csaf_vex

        return VexDocument(format="csaf", statements=parse_csaf_vex(data))
    context = str(data.get("@context") or "")
    if "openvex" in context.lower() or ("statements" in data and "vulnerabilities" not in data):
        return VexDocument(format="openvex", statements=parse_openvex(data))
    if data.get("bomFormat") == "CycloneDX" or "vulnerabilities" in data:
        return _parse_cyclonedx(data)
    raise VexParseError(["Not a recognised VEX document. Upload a CycloneDX VEX, OpenVEX or CSAF VEX JSON file."])
