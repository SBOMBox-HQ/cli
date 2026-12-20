"""Product SBOM assembly from several part SBOMs."""

from __future__ import annotations

import json

import pytest

from sbombox_core.aggregate import Part, aggregate
from sbombox_core.model.common import Supplier
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.parse import parse_sbom
from sbombox_core.serialize import serialize_sbom


def _cdx(root: str, comps: list[tuple[str, str]], deps: dict[str, list[str]] | None = None) -> str:
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": root, "bom-ref": root}},
        "components": [{"type": "library", "name": n, "version": v, "purl": f"pkg:npm/{n}@{v}", "bom-ref": f"{n}@{v}"}
                       for n, v in comps],
        "dependencies": [{"ref": k, "dependsOn": v} for k, v in (deps or {}).items()],
    })


@pytest.fixture
def parts():
    api = parse_sbom(_cdx("api", [("lodash", "4.17.21"), ("express", "4.19.2"), ("lodash", "4.17.21")],
                          {"api": ["express@4.19.2"], "express@4.19.2": ["lodash@4.17.21"]}))
    web = parse_sbom(_cdx("web", [("lodash", "4.17.21"), ("react", "18.3.1")]))
    return [Part("checkout-api", "2.14.0", api), Part("web", "5.2.0", web)]


def _root():
    return Component(name="Acme Gateway", version="2026.12", type=ComponentType.DEVICE,
                     supplier=Supplier(name="Acme Devices"))


def test_parts_nest_under_product_with_namespaced_refs(parts):
    sbom = aggregate(parts, _root())
    assert sbom.metadata.component.bom_ref == "Acme Gateway@2026.12"
    api, web = sbom.components
    assert api.bom_ref == "checkout-api@2.14.0" and api.properties["sbombox:part"] == "true"
    # duplicate lodash inside the api part collapses to one; web keeps its own lodash
    assert [c.name for c in api.components] == ["lodash", "express"]
    assert {c.bom_ref for c in web.components} == {"web@5.2.0:lodash@4.17.21", "web@5.2.0:react@18.3.1"}


def test_dependency_graph_is_rerooted(parts):
    deps = {d.ref: set(d.depends_on) for d in aggregate(parts, _root()).dependencies}
    assert deps["Acme Gateway@2026.12"] == {"checkout-api@2.14.0", "web@5.2.0"}
    assert deps["checkout-api@2.14.0"] == {"checkout-api@2.14.0:express@4.19.2"}
    assert deps["checkout-api@2.14.0:express@4.19.2"] == {"checkout-api@2.14.0:lodash@4.17.21"}
    # web had no graph: every component is a direct dependency of the part
    assert deps["web@5.2.0"] == {"web@5.2.0:lodash@4.17.21", "web@5.2.0:react@18.3.1"}


def test_cyclonedx_output_roundtrips(parts):
    doc = json.loads(serialize_sbom(aggregate(parts, _root()), "cyclonedx-1.6"))
    assert doc["metadata"]["component"]["name"] == "Acme Gateway"
    assert doc["metadata"]["supplier"]["name"] == "Acme Devices"
    assert [c["name"] for c in doc["components"]] == ["checkout-api", "web"]
    assert doc["components"][0]["components"][0]["bom-ref"] == "checkout-api@2.14.0:lodash@4.17.21"
    refs = {c["bom-ref"] for p in doc["components"] for c in [p, *p["components"]]} | {doc["metadata"]["component"]["bom-ref"]}
    assert all(d["ref"] in refs and set(d["dependsOn"]) <= refs for d in doc["dependencies"])
    again = parse_sbom(json.dumps(doc))
    assert [c.name for c in again.components[0].components] == ["lodash", "express"]


def test_spdx_output_has_describes_and_contains(parts):
    doc = json.loads(serialize_sbom(aggregate(parts, _root()), "spdx-2.3"))
    rels = {(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in doc["relationships"]}
    assert ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Acme-Gateway@2026.12") in rels
    assert ("SPDXRef-Acme-Gateway@2026.12", "CONTAINS", "SPDXRef-checkout-api@2.14.0") in rels
    assert ("SPDXRef-web@5.2.0", "CONTAINS", "SPDXRef-web@5.2.0-react@18.3.1") in rels
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids))


def test_rejects_empty_and_duplicate_parts(parts):
    with pytest.raises(ValueError):
        aggregate([], _root())
    with pytest.raises(ValueError, match="twice"):
        aggregate([parts[0], parts[0]], _root())
