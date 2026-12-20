"""CSAF 2.0 documents: VEX (``csaf_vex``) and security advisories.

Builds documents that satisfy the CSAF 2.0 schema and the profile rules the
OASIS standard makes mandatory (section 4 profiles, section 6.1 tests that a
generator can get wrong), in particular:

* every ``product_id`` used anywhere is defined in the ``product_tree``
  (6.1.1), with vendor → product name → product version branches;
* ``csaf_vex``: each vulnerability has a CVE or ids, a ``product_status``;
  ``known_not_affected`` products carry an impact statement (a flag with a
  VEX justification, or an ``impact`` threat); ``known_affected`` products
  carry a remediation (6.1.27.9/10);
* ``csaf_security_advisory``: has ``notes`` and ``references`` and each
  vulnerability lists remediations for affected products;
* tracking: id, version, status, revision history consistent with version.

``validate`` runs a structural schema plus these rules and returns problems
as strings; an empty list means the document is acceptable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sbombox_core.model.vex import VexStatement, VexStatus

__all__ = [
    "Advisory",
    "Product",
    "Publisher",
    "advisory_to_csaf",
    "validate",
    "vex_to_csaf",
]

#: VEX justification → CSAF flag label (CSAF 2.0 §3.2.3.5).
_FLAG_LABELS = {
    "component_not_present": "component_not_present",
    "vulnerable_code_not_present": "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path": "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary": "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist": "inline_mitigations_already_exist",
}
_STATUS_KEY = {
    VexStatus.NOT_AFFECTED: "known_not_affected",
    VexStatus.AFFECTED: "known_affected",
    VexStatus.FIXED: "fixed",
    VexStatus.UNDER_INVESTIGATION: "under_investigation",
}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_TLP = {"clear": "CLEAR", "white": "CLEAR", "green": "GREEN", "amber": "AMBER", "red": "RED"}


@dataclass(frozen=True)
class Publisher:
    name: str
    namespace: str
    category: str = "vendor"
    contact_details: str = ""


@dataclass(frozen=True)
class Product:
    """A product version that statements and advisories refer to."""

    key: str
    vendor: str
    name: str
    version: str
    purl: str | None = None
    cpe: str | None = None


@dataclass
class Advisory:
    tracking_id: str
    title: str
    summary: str
    vulnerabilities: list[dict[str, Any]]
    products: list[Product]
    revision_history: list[dict[str, str]] = field(default_factory=list)
    references: list[dict[str, str]] = field(default_factory=list)
    tlp: str = "clear"
    status: str = "final"
    initial_release_date: datetime | None = None
    current_release_date: datetime | None = None
    lang: str = "en"


def _iso(value: datetime | None) -> str:
    return (value or datetime.now(UTC)).astimezone(UTC).isoformat().replace("+00:00", "Z")


def _product_tree(products: list[Product]) -> tuple[dict[str, Any], dict[str, str]]:
    """Vendor → product name → product version branches; returns (tree, key→product_id)."""
    ids: dict[str, str] = {}
    vendors: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for index, product in enumerate(products, start=1):
        pid = f"CSAFPID-{index:04d}"
        ids[product.key] = pid
        helper: dict[str, Any] = {}
        if product.purl:
            helper["purl"] = product.purl
        if product.cpe:
            helper["cpe"] = product.cpe
        leaf: dict[str, Any] = {
            "category": "product_version",
            "name": product.version or "all",
            "product": {"name": f"{product.vendor} {product.name} {product.version}".strip(), "product_id": pid},
        }
        if helper:
            leaf["product"]["product_identification_helper"] = helper
        vendors.setdefault(product.vendor, {}).setdefault(product.name, []).append(leaf)
    branches = [
        {
            "category": "vendor",
            "name": vendor,
            "branches": [
                {"category": "product_name", "name": name, "branches": leaves} for name, leaves in sorted(names.items())
            ],
        }
        for vendor, names in sorted(vendors.items())
    ]
    return {"branches": branches}, ids


def _document(category: str, title: str, tracking_id: str, publisher: Publisher, *, tlp: str,
              status: str, history: list[dict[str, str]], initial: datetime | None, current: datetime | None,
              lang: str = "en") -> dict[str, Any]:
    history = history or [{"date": _iso(current), "number": "1", "summary": "Initial version."}]
    pub: dict[str, Any] = {"category": publisher.category, "name": publisher.name, "namespace": publisher.namespace}
    if publisher.contact_details:
        pub["contact_details"] = publisher.contact_details
    return {
        "category": category,
        "csaf_version": "2.0",
        "distribution": {"tlp": {"label": _TLP.get(tlp.lower(), "CLEAR"), "url": "https://www.first.org/tlp/"}},
        "lang": lang,
        "publisher": pub,
        "title": title,
        "tracking": {
            "current_release_date": _iso(current),
            "generator": {"date": _iso(None), "engine": {"name": "SBOMBox"}},
            "id": tracking_id,
            "initial_release_date": _iso(initial),
            "revision_history": history,
            "status": status,
            "version": history[-1]["number"],
        },
    }


def _ids(vulnerability_id: str) -> dict[str, Any]:
    if _CVE.match(vulnerability_id or ""):
        return {"cve": vulnerability_id}
    system = "GHSA" if vulnerability_id.startswith("GHSA-") else "OSV"
    return {"ids": [{"system_name": system, "text": vulnerability_id}]}


def vex_to_csaf(
    statements: list[VexStatement],
    *,
    product: Product | None = None,
    publisher: Publisher | None = None,
    tracking_id: str = "SBOMBOX-VEX",
    title: str = "VEX statements",
    history: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Statements about ``product`` as a ``csaf_vex`` document.

    Each statement's ``products`` (if any) name extra product keys; otherwise
    the statement applies to ``product``.
    """
    product = product or Product(key="product", vendor="Unknown vendor", name="Product", version="")
    publisher = publisher or Publisher(name="SBOMBox user", namespace="https://sbombox.com")
    tree, ids = _product_tree([product])
    pid = ids[product.key]
    by_vuln: dict[str, list[VexStatement]] = {}
    for stmt in statements:
        if stmt.vulnerability_id:
            by_vuln.setdefault(stmt.vulnerability_id, []).append(stmt)

    vulnerabilities = []
    for vuln_id, stmts in sorted(by_vuln.items()):
        stmt = max(stmts, key=lambda s: s.timestamp or datetime.min.replace(tzinfo=UTC))
        entry: dict[str, Any] = {**_ids(vuln_id), "product_status": {_STATUS_KEY[stmt.status]: [pid]}}
        details = (stmt.details or "").strip()
        if stmt.status == VexStatus.NOT_AFFECTED:
            label = _FLAG_LABELS.get(stmt.justification or "")
            if label:
                entry["flags"] = [{"label": label, "product_ids": [pid]}]
            entry["threats"] = [{
                "category": "impact",
                "details": details or (label or "Not affected").replace("_", " ").capitalize() + ".",
                "product_ids": [pid],
            }]
        elif stmt.status in (VexStatus.AFFECTED, VexStatus.FIXED):
            category = "vendor_fix" if stmt.status == VexStatus.FIXED or "update" in stmt.response else "mitigation"
            if stmt.status == VexStatus.AFFECTED and not stmt.response:
                category = "none_available"
            entry["remediations"] = [{
                "category": category,
                "details": details or ("Update to the fixed version." if category == "vendor_fix" else "No fix is available yet."),
                "product_ids": [pid],
            }]
        elif details:
            entry["notes"] = [{"category": "details", "text": details, "title": "Investigation"}]
        vulnerabilities.append(entry)

    doc = {
        "document": _document("csaf_vex", title, tracking_id, publisher, tlp="clear", status="final",
                              history=history or [], initial=None, current=None),
        "product_tree": tree,
        "vulnerabilities": vulnerabilities,
    }
    doc["document"]["notes"] = [{
        "category": "summary", "title": "About this document",
        "text": f"Exploitability statements for {product.name} {product.version}".strip() + ".",
    }]
    return doc


def advisory_to_csaf(advisory: Advisory, publisher: Publisher) -> dict[str, Any]:
    """A ``csaf_security_advisory`` document.

    ``advisory.vulnerabilities`` items: ``{"id", "title"?, "cvss"?: {"version", "vectorString",
    "baseScore", "baseSeverity"}, "known_affected": [product keys], "fixed": [keys],
    "remediation": str, "cwe"?: {"id", "name"}}``.
    """
    tree, ids = _product_tree(advisory.products)
    doc_meta = _document(
        "csaf_security_advisory", advisory.title, advisory.tracking_id, publisher, tlp=advisory.tlp,
        status=advisory.status, history=advisory.revision_history, initial=advisory.initial_release_date,
        current=advisory.current_release_date, lang=advisory.lang,
    )
    doc_meta["notes"] = [{"category": "summary", "title": "Summary", "text": advisory.summary}]
    doc_meta["references"] = advisory.references or [
        {"category": "self", "summary": "This advisory", "url": f"{publisher.namespace.rstrip('/')}/{advisory.tracking_id}"}
    ]
    vulnerabilities = []
    for v in advisory.vulnerabilities:
        affected = [ids[k] for k in v.get("known_affected", []) if k in ids]
        fixed = [ids[k] for k in v.get("fixed", []) if k in ids]
        status: dict[str, list[str]] = {}
        if affected:
            status["known_affected"] = affected
        if fixed:
            status["fixed"] = fixed
        entry: dict[str, Any] = {**_ids(v["id"]), "product_status": status}
        if v.get("title"):
            entry["title"] = v["title"]
        if v.get("cwe"):
            entry["cwe"] = v["cwe"]
        if affected:
            entry["remediations"] = [{
                "category": "vendor_fix" if fixed else "mitigation",
                "details": v.get("remediation") or "See the advisory for remediation guidance.",
                "product_ids": affected,
            }]
        cvss = v.get("cvss")
        if cvss and affected:
            key = "cvss_v3" if str(cvss.get("version", "3.1")).startswith("3") else "cvss_v4"
            entry["scores"] = [{key: cvss, "products": affected}]
        vulnerabilities.append(entry)
    return {"document": doc_meta, "product_tree": tree, "vulnerabilities": vulnerabilities}


# --------------------------------------------------------------------- validation

_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["document"],
    "properties": {
        "document": {
            "type": "object",
            "required": ["category", "csaf_version", "publisher", "title", "tracking"],
            "properties": {
                "category": {"type": "string", "minLength": 1},
                "csaf_version": {"const": "2.0"},
                "publisher": {
                    "type": "object",
                    "required": ["category", "name", "namespace"],
                    "properties": {
                        "category": {"enum": ["coordinator", "discoverer", "other", "translator", "user", "vendor"]},
                        "namespace": {"type": "string", "pattern": "^https?://"},
                    },
                },
                "title": {"type": "string", "minLength": 1},
                "tracking": {
                    "type": "object",
                    "required": ["current_release_date", "id", "initial_release_date", "revision_history",
                                 "status", "version"],
                    "properties": {
                        "id": {"type": "string", "pattern": r"^[\S](.*[\S])?$"},
                        "status": {"enum": ["draft", "final", "interim"]},
                        "revision_history": {
                            "type": "array", "minItems": 1,
                            "items": {"type": "object", "required": ["date", "number", "summary"]},
                        },
                    },
                },
            },
        },
        "product_tree": {"type": "object"},
        "vulnerabilities": {"type": "array", "items": {"type": "object"}},
    },
}


def _defined_ids(tree: dict[str, Any]) -> set[str]:
    out: set[str] = set()

    def walk(branches: list[dict[str, Any]]) -> None:
        for b in branches or []:
            if "product" in b:
                out.add(b["product"]["product_id"])
            walk(b.get("branches", []))

    walk(tree.get("branches", []))
    for fp in tree.get("full_product_names", []) or []:
        out.add(fp["product_id"])
    return out


def _used_ids(vuln: dict[str, Any]) -> set[str]:
    used: set[str] = set()
    for ids in (vuln.get("product_status") or {}).values():
        used.update(ids)
    for key in ("flags", "threats", "remediations"):
        for item in vuln.get(key, []) or []:
            used.update(item.get("product_ids", []))
    for score in vuln.get("scores", []) or []:
        used.update(score.get("products", []))
    return used


def validate(doc: dict[str, Any]) -> list[str]:
    """Problems with ``doc`` (empty when it passes the schema and profile rules)."""
    import jsonschema

    problems = [f"schema: {e.message} at {'/'.join(map(str, e.path))}"
                for e in jsonschema.Draft202012Validator(_SCHEMA).iter_errors(doc)]
    if problems:
        return problems
    meta, vulns = doc["document"], doc.get("vulnerabilities", [])
    history = meta["tracking"]["revision_history"]
    if meta["tracking"]["version"] != history[-1]["number"]:
        problems.append("6.1.16: tracking.version must equal the latest revision number")
    defined = _defined_ids(doc.get("product_tree", {}))
    for i, v in enumerate(vulns):
        missing = _used_ids(v) - defined
        if missing:
            problems.append(f"6.1.1: vulnerabilities[{i}] uses undefined product ids {sorted(missing)}")
        if not v.get("cve") and not v.get("ids"):
            problems.append(f"vulnerabilities[{i}] needs a cve or ids")
    if meta["category"] == "csaf_vex":
        if not doc.get("product_tree"):
            problems.append("csaf_vex: product_tree is required")
        for i, v in enumerate(vulns):
            status = v.get("product_status") or {}
            if not status:
                problems.append(f"csaf_vex: vulnerabilities[{i}] needs product_status")
            for pid in status.get("known_not_affected", []):
                covered = any(pid in f.get("product_ids", []) for f in v.get("flags", [])) or any(
                    t.get("category") == "impact" and pid in t.get("product_ids", []) for t in v.get("threats", [])
                )
                if not covered:
                    problems.append(f"6.1.27.9: {pid} is known_not_affected without an impact statement")
            for pid in status.get("known_affected", []):
                if not any(pid in r.get("product_ids", []) for r in v.get("remediations", [])):
                    problems.append(f"6.1.27.10: {pid} is known_affected without a remediation")
    if meta["category"] == "csaf_security_advisory":
        if not meta.get("notes"):
            problems.append("csaf_security_advisory: document.notes is required")
        if not meta.get("references"):
            problems.append("csaf_security_advisory: document.references is required")
    return problems
