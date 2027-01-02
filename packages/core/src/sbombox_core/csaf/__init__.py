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
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from sbombox_core.model.vex import VexStatement, VexStatus
from sbombox_core.util.purl import parse_purl
from sbombox_core.vex.notes import (
    AFFECTED,
    CDX_JUSTIFICATIONS,
    CDX_RESPONSES,
    FIXED,
    NOT_AFFECTED,
    OPENVEX_JUSTIFICATIONS,
    RESPONSE_TEXT,
    current,
    extra_lines,
    phrase,
)

__all__ = [
    "Advisory",
    "Product",
    "Publisher",
    "advisory_to_csaf",
    "validate",
    "vex_to_csaf",
]

#: CycloneDX response → CSAF remediation category. ``rollback`` has none of its own.
_REMEDIES = {
    "update": "vendor_fix",
    "workaround_available": "workaround",
    "will_not_fix": "no_fix_planned",
    "can_not_fix": "none_available",
}
_STATUS_KEY = {
    VexStatus.NOT_AFFECTED: "known_not_affected",
    VexStatus.AFFECTED: "known_affected",
    VexStatus.FIXED: "fixed",
    VexStatus.UNDER_INVESTIGATION: "under_investigation",
}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
#: CSAF 2.0 has the label TLP:CLEAR had before 2022.
_TLP = {"clear": "WHITE", "white": "WHITE", "green": "GREEN", "amber": "AMBER", "red": "RED"}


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


def _product_tree(products: list[Product], *, by_version: bool = False) -> tuple[dict[str, Any], dict[str, str]]:
    """Vendor → product name → product version branches; returns (tree, key→product_id, or version→product_id)."""
    ids: dict[str, str] = {}
    vendors: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for index, product in enumerate(products, start=1):
        pid = f"CSAFPID-{index:04d}"
        ids[product.version if by_version else product.key] = pid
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
        "distribution": {"tlp": {"label": _TLP.get(tlp.lower(), "WHITE"), "url": "https://www.first.org/tlp/"}},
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


def _utc(value: datetime | None) -> datetime:
    value = value or datetime.min.replace(tzinfo=UTC)
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _add_components(tree: dict[str, Any], ids: dict[str, str], statements: list[VexStatement], product: Product) -> Any:
    """Add the packages statements are about to ``tree``; returns the product ids of a statement."""
    parts: dict[str, str] = {}
    pairs: dict[tuple[str, str], str] = {}

    def new_id() -> str:
        return f"CSAFPID-{len(ids) + len(parts) + len(pairs) + 1:04d}"

    def used(stmt: VexStatement) -> list[str]:
        version = stmt.product_version or product.version
        if not stmt.products:
            return [ids[version]]
        return [pairs[version, ref] for ref in dict.fromkeys(stmt.products)]

    for stmt in statements:
        version = stmt.product_version or product.version
        for ref in stmt.products:
            parsed = parse_purl(ref) if ref.startswith("pkg:") else None
            name = ref if parsed is None else f"{'/'.join(filter(None, (parsed.namespace, parsed.name)))} {parsed.version or ''}".strip()
            if ref not in parts:
                parts[ref] = new_id()
                full: dict[str, Any] = {"name": name, "product_id": parts[ref]}
                if parsed is not None:
                    full["product_identification_helper"] = {"purl": ref}
                tree.setdefault("full_product_names", []).append(full)
            if (version, ref) not in pairs:
                pairs[version, ref] = new_id()
                whole = " ".join(filter(None, (product.vendor, product.name, version)))
                tree.setdefault("relationships", []).append({
                    "category": "default_component_of",
                    "full_product_name": {"name": f"{name} as a component of {whole}", "product_id": pairs[version, ref]},
                    "product_reference": parts[ref],
                    "relates_to_product_reference": ids[version],
                })
    return used


def _add_statement(entry: dict[str, Any], stmt: VexStatement, pids: list[str]) -> None:
    entry["product_status"].setdefault(_STATUS_KEY[stmt.status], []).extend(pids)
    details = (stmt.details or "").strip()
    responses = [r for r in stmt.response if r in CDX_RESPONSES]
    why = stmt.justification if stmt.status == VexStatus.NOT_AFFECTED else None
    remedies = {r: _REMEDIES[r] for r in responses if r in _REMEDIES} if stmt.status == VexStatus.AFFECTED else {}
    extra = extra_lines(
        justification=why if why in CDX_JUSTIFICATIONS else None,
        response=[r for r in responses if r not in remedies],
        until=stmt.expires_at,
    )

    def text(otherwise: str) -> str:
        return "\n\n".join(filter(None, (details or otherwise, extra)))

    if stmt.status == VexStatus.NOT_AFFECTED:
        if why in OPENVEX_JUSTIFICATIONS:
            entry.setdefault("flags", []).append({"label": why, "product_ids": pids})
        entry.setdefault("threats", []).append({
            "category": "impact",
            "details": text(phrase(why) if why in OPENVEX_JUSTIFICATIONS else NOT_AFFECTED),
            "product_ids": pids,
        })
    elif stmt.status == VexStatus.UNDER_INVESTIGATION:
        if details or extra:
            entry.setdefault("threats", []).append({"category": "impact", "details": text(""), "product_ids": pids})
    else:
        found = [(category, RESPONSE_TEXT[r]) for r, category in remedies.items()]
        if stmt.status == VexStatus.FIXED:
            found = [("vendor_fix", FIXED)]
        elif not found:  # with a text, that is what to do; without one nobody has said
            found = [("mitigation", RESPONSE_TEXT.get(next(iter(responses), ""), ""))] if details or responses else [("none_available", AFFECTED)]
        entry.setdefault("remediations", []).extend(
            {"category": category, "details": text(otherwise), "product_ids": pids} for category, otherwise in found
        )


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

    A statement about some packages only (its ``products``) is made about each
    of them as a component of ``product``, never about the product as a whole.
    Expired statements are left out, as CSAF has no expiry date. When two say
    something about the same thing, the newer one counts.
    """
    product = product or Product(key="product", vendor="Unknown vendor", name="Product", version="")
    publisher = publisher or Publisher(name="SBOMBox user", namespace="https://sbombox.com")
    statements = sorted(
        (s for s in current(statements) if s.vulnerability_id), key=lambda s: _utc(s.timestamp), reverse=True
    )
    versions = dict.fromkeys(s.product_version or product.version for s in statements) or [product.version]
    tree, ids = _product_tree([
        product if v == product.version else replace(product, version=v, purl=None, cpe=None) for v in versions
    ], by_version=True)
    used = _add_components(tree, ids, statements, product)

    by_vuln: dict[str, list[tuple[VexStatement, list[str]]]] = {}
    for stmt in statements:
        by_vuln.setdefault(stmt.vulnerability_id or "", []).append((stmt, used(stmt)))
    vulnerabilities = []
    for vuln_id, said in sorted(by_vuln.items()):
        entry: dict[str, Any] = {**_ids(vuln_id), "product_status": {}}
        settled: set[str] = set()
        for stmt, subjects in said:
            pids = [pid for pid in subjects if pid not in settled]
            settled.update(pids)
            if pids:
                _add_statement(entry, stmt, pids)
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
                "distribution": {"properties": {"tlp": {"properties": {"label": {"enum": ["AMBER", "GREEN", "RED", "WHITE"]}}}}},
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
    for relation in tree.get("relationships", []) or []:
        out.add(relation["full_product_name"]["product_id"])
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
