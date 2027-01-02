"""Read the statements of a CSAF 2.0 ``csaf_vex`` document, SBOMBox's own or anyone's.

CSAF says per product what each vulnerability means for it. A product here is
a package (its package URL, also when it is listed as a component of another
product), which becomes the scope of the statement. In a file SBOMBox wrote,
the product itself is the project, so the statement is about all of it, in the
release that the product's version names if it has one. A
product of someone else's without a package URL keeps its name, which matches
no package: a statement about another company's product is never applied to the
whole project.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sbombox_core.model.vex import VexStatement, VexStatus
from sbombox_core.vex import VexParseError
from sbombox_core.vex.notes import is_filler, take_extra_lines

if TYPE_CHECKING:
    from collections.abc import Callable

__all__ = ["parse_csaf_vex"]

_STATUS = {
    "known_not_affected": VexStatus.NOT_AFFECTED,
    "known_affected": VexStatus.AFFECTED,
    "first_affected": VexStatus.AFFECTED,
    "last_affected": VexStatus.AFFECTED,
    "fixed": VexStatus.FIXED,
    "first_fixed": VexStatus.FIXED,
    "under_investigation": VexStatus.UNDER_INVESTIGATION,
}
#: What Red Hat writes as the impact: how severe the vulnerability is, not what it means for the product.
_RATINGS = {"Low", "Moderate", "Important", "Critical", "None"}
_RESPONSE = {
    "vendor_fix": "update",
    "workaround": "workaround_available",
    "no_fix_planned": "will_not_fix",
    "none_available": "can_not_fix",
}
#: A few product groups named over and over are a small file with a huge amount to say. Red Hat's largest say far less.
_MAX_REFERENCES = 2_000_000
_MAX_TEXT = 50_000_000


def _objects(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _texts(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _scopes(tree: dict[str, Any], *, own: bool) -> dict[str, tuple[str, str | None]]:
    """Each product id and the package it is, empty for the project itself, and the release of the project it is in."""
    scopes: dict[str, tuple[str, str | None]] = {}

    def add(product: dict[str, Any], *, project: bool, version: str | None = None) -> None:
        name = str(_object(product.get("product_identification_helper")).get("purl") or product.get("name") or "").strip()
        if isinstance(product.get("product_id"), str):
            scopes[product["product_id"]] = "" if project else name or product["product_id"], version

    branches = _objects(tree.get("branches"))
    while branches:
        branch = branches.pop()
        product, version = _object(branch.get("product")), str(branch.get("name") or "")
        if not own or version == "all" and not str(product.get("name")).endswith(" all"):  # what SBOMBox writes for no release
            version = ""
        add(product, project=own, version=version or None)
        branches.extend(_objects(branch.get("branches")))
    for product in _objects(tree.get("full_product_names")):
        add(product, project=False)
    # "openssl as a component of Gateway 1.0": what the statement is about is openssl.
    parts = {
        str(_object(r.get("full_product_name")).get("product_id")): (str(r.get("product_reference")), str(r.get("relates_to_product_reference")))
        for r in _objects(tree.get("relationships"))
    }
    for product_id in parts:
        part, seen = product_id, set()
        while part in parts and part not in seen:
            seen.add(part)
            part = parts[part][0]
        if part in scopes:
            whole = scopes.get(parts[product_id][1]) if own else None
            scopes[product_id] = scopes[part][0], whole[1] if whole else None
    return scopes


def parse_csaf_vex(data: dict[str, Any]) -> list[VexStatement]:
    """Raises :class:`VexParseError` listing every problem."""
    document, tree = _object(data.get("document")), _object(data.get("product_tree"))
    engine = _object(_object(_object(document.get("tracking")).get("generator")).get("engine"))
    scopes = _scopes(tree, own=engine.get("name") == "SBOMBox")
    groups = {str(g.get("group_id")): _texts(g.get("product_ids")) for g in _objects(tree.get("product_groups"))}

    left = [_MAX_REFERENCES, _MAX_TEXT]

    def spend(kind: int, amount: int) -> None:
        left[kind] -= amount
        if left[kind] < 0:
            raise VexParseError(["This CSAF file repeats its products too often to be read. Split it into smaller files."])

    def products_of(item: dict[str, Any]) -> list[str]:
        lists = [_texts(item.get("product_ids")), *(groups.get(g, []) for g in _texts(item.get("group_ids")))]
        spend(0, sum(map(len, lists)))
        return [p for products in lists for p in products]

    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise VexParseError(["This CSAF file has no 'vulnerabilities' list, so it holds no VEX statements."])
    statements: list[VexStatement] = []
    errors: list[str] = []
    for index, vulnerability in enumerate(vulnerabilities):
        label = f"vulnerabilities[{index}]"
        if not isinstance(vulnerability, dict):
            errors.append(f"{label}: expected an object.")
            continue
        ids = [str(i.get("text") or "").strip() for i in _objects(vulnerability.get("ids"))]
        name = str(vulnerability.get("cve") or "").strip() or next(filter(None, ids), "")
        if not name:
            errors.append(f"{label}: missing 'cve' or 'ids'.")
            continue
        label = f"{label} ({name})"
        try:
            statements += _statements(vulnerability, name, scopes, products_of, spend)
        except VexParseError:
            raise
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
    if errors:
        raise VexParseError(errors)
    return statements


def _statements(
    vulnerability: dict[str, Any], name: str, scopes: dict[str, tuple[str, str | None]],
    products_of: Callable[[dict[str, Any]], list[str]], spend: Callable[[int, int], None],
) -> list[VexStatement]:  # fmt: skip
    status: dict[str, VexStatus] = {}
    for key, listed in _object(vulnerability.get("product_status")).items():
        if key not in _STATUS:  # "recommended" is advice, not a status
            continue
        for product in _texts(listed):
            if product not in scopes:
                raise ValueError(f"product '{product}' is not in the product_tree.")
            if status.setdefault(product, _STATUS[key]) != _STATUS[key]:
                raise ValueError(f"product '{product}' is both {status[product].value} and {_STATUS[key].value}.")

    texts: dict[str, dict[str, None]] = {}
    responses: dict[str, list[str]] = {}
    justifications: dict[str, str] = {}

    def note(product: str, text: Any) -> None:
        if isinstance(text, str) and text.strip() and text not in _RATINGS:
            texts.setdefault(product, {})[text] = None

    for flag in _objects(vulnerability.get("flags")):
        for product in products_of(flag):
            justifications.setdefault(product, str(flag.get("label") or ""))
    for threat in _objects(vulnerability.get("threats")):
        if threat.get("category") == "impact":
            for product in products_of(threat):
                note(product, threat.get("details"))
    for remedy in _objects(vulnerability.get("remediations")):
        response = _RESPONSE.get(str(remedy.get("category")))
        for product in products_of(remedy):
            note(product, remedy.get("details"))
            # Beside "No fix is available yet." the category says only that nobody answered.
            if response and status.get(product) == VexStatus.AFFECTED and remedy.get("details") != "No fix is available yet.":
                known = responses.setdefault(product, [])
                if response not in known:
                    known.append(response)
    general = [n["text"] for n in _objects(vulnerability.get("notes"))
               if n.get("category") == "details" and isinstance(n.get("text"), str)]  # fmt: skip

    # Products that are said the same about are one statement; the project itself is always its own.
    groups: dict[tuple[Any, ...], dict[str, None]] = {}
    read: dict[tuple[str, ...], tuple[str, dict[str, Any]]] = {}
    for product, state in status.items():
        said = tuple(texts.get(product) or (general if state == VexStatus.UNDER_INVESTIGATION else ()))
        if said not in read:
            spend(1, sum(map(len, said)))
            text, extra = take_extra_lines("\n\n".join(said))
            read[said] = "\n\n".join(p for p in text.split("\n\n") if not is_filler(p)).strip(), extra
        details, extra = read[said]
        justification = extra.get("justification") or justifications.get(product) if state == VexStatus.NOT_AFFECTED else None
        answer = [*responses.get(product, [])]
        answer += [r for r in extra.get("response") or [] if r not in answer]
        scope, version = scopes[product]
        key = (state, justification or None, details, tuple(answer), extra.get("expires_at"), version, bool(scope))
        same = groups.setdefault(key, {})
        if scope:
            same[scope] = None
    return [
        VexStatement(vulnerability_id=name, status=state, justification=justification, details=details or None,
                     response=list(answer), expires_at=until, products=list(products), product_version=version)
        for (state, justification, details, answer, until, version, _), products in groups.items()
    ]  # fmt: skip
